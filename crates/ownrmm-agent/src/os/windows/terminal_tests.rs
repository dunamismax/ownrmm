//! Real terminals on a real Windows (`RT-31` to `RT-37`, `RT-52`, `RT-64`, and section 11 of `terminal.md`; `Q-205`).

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::time::Instant;

use ownrmm_agent_core::terminal::{
    OUTPUT_BUFFER_BYTES, TerminalBackend as _, TerminalEnding, TerminalKey, TerminalLimits, TerminalStatus, Terminals,
};
use ownrmm_proto::terminal::TerminalEnd;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, FILETIME, GetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessHandleCount, GetProcessTimes, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use super::super::tests::{handle_activity_shared, handle_measurement_exclusive};
use super::*;

const LONG: TerminalLimits = TerminalLimits { lease_until_ms: u64::MAX, idle_s: 900, life_s: 14_400 };
/// Prints without an end.
const FLOOD: &str = "for /l %i in (1,1,100000000) do @echo flood flood flood flood flood %i\r";

/// Ignored test trampoline used by unit tests when `current_exe()` is the `libtest` binary (`RT-64`, item 5).
///
/// When invoked directly via `cargo test -- --ignored` without a parent control pipe, `run_host(&[])` exits
/// cleanly without running anything.
#[test]
#[ignore]
fn rt_64_terminal_host_trampoline() {
    let _ = run_host(&[]);
}

/// The agent's state folder of one test.
pub(in crate::os::windows) struct State(PathBuf);

impl State {
    pub(in crate::os::windows) fn new(name: &str) -> Self {
        let mut random = [0; 4];
        OsRandom.fill_bytes(&mut random).expect("random");
        let root = std::env::temp_dir().join(format!("ownrmm-pty-{name}-{:08x}", u32::from_le_bytes(random)));
        ensure_protected_dir(&root, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("a state folder");
        Self(root)
    }

    pub(in crate::os::windows) fn terminals(&self) -> Terminals<ConPtyHost> {
        Terminals::new(ConPtyHost {
            root: self.0.clone(),
            is_strict: false,
            invocation: HelperInvocation::TestTrampoline,
        })
    }

    /// The folders of terminals that are there.
    fn folders(&self) -> usize {
        std::fs::read_dir(self.0.join(FOLDER)).map_or(0, Iterator::count)
    }

    /// Waits until they are deleted, which nothing else waits for.
    fn has_no_folder(&self) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.folders() > 0 {
            assert!(Instant::now() < end, "a folder is left");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        delete_tree(&self.0);
    }
}

/// A terminal with what it has printed so far.
struct Seen {
    terminals: Terminals<ConPtyHost>,
    key: TerminalKey,
    text: String,
}

fn test_terminal_leave() -> ownrmm_agent_core::trust::TerminalLeave {
    let driver = ownrmm_agent_core::sim::SimulatedDriver::new(1);
    ownrmm_agent_core::trust::TrustKeeper::open(&driver, ownrmm_proto::update::Phase::NoUpdate)
        .terminal_leave()
        .expect("unsigned test driver mints TerminalLeave")
}

impl Seen {
    fn open(terminals: &Terminals<ConPtyHost>, shell: TerminalShell, limits: TerminalLimits) -> Self {
        let mut terminals = terminals.clone();
        let key = terminals
            .open(shell, TerminalSize::new(120, 30).expect("a size"), limits, test_terminal_leave())
            .expect("opened");
        let mut seen = Self { terminals, key, text: String::new() };
        seen.waits_for(if shell == TerminalShell::Cmd { ">" } else { "PS " });
        seen
    }

    /// Somebody sits there and does something, so only the time after this counts as idle.
    fn look(&mut self) {
        self.terminals.act(self.key);
        let bytes = self.terminals.take_output(self.key, usize::MAX);
        self.text.push_str(&String::from_utf8_lossy(&bytes));
    }

    /// On a busy machine a program prints a line a second, so this gives up when nothing at all has come for a minute.
    fn waits_for(&mut self, what: &str) {
        let mut last = (self.text.len(), Instant::now());
        while !self.text.contains(what) {
            let is_silent = last.1.elapsed() > Duration::from_secs(60);
            assert!(!is_silent, "{what} never came: {:?} {}", self.terminals.status(self.key), self.text);
            thread::sleep(Duration::from_millis(5));
            self.look();
            if self.text.len() != last.0 {
                last = (self.text.len(), Instant::now());
            }
        }
    }

    fn types(&mut self, line: &str) {
        assert_eq!(self.terminals.offer_input(self.key, line.as_bytes()), line.len());
    }

    fn ending(&mut self) -> TerminalEnding {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(TerminalStatus::Ended(ending)) = self.terminals.status(self.key) {
                return ending;
            }
            assert!(Instant::now() < end, "it never ends: {:?}", self.terminals.status(self.key));
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// Floods, and waits until the buffers are full because nobody takes anything.
    fn floods(&mut self) {
        self.types(FLOOD);
        self.waits_for("flood 50");
        thread::sleep(Duration::from_millis(500));
    }
}

fn handles() -> u32 {
    let mut count = 0;
    // SAFETY: the pseudo handle of this process, and a valid out-pointer.
    unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    count
}

/// Polls briefly for detached teardown threads (`ownrmm-pty-close`, `ownrmm-pty-read`, `ownrmm-pty-write`) to finish
/// dropping their `Arc<Terminal<ConPty>>` after `has_no_folder()` completes (`RT-64`, item 5).
fn wait_for_handles_to_settle(target: u32) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = handles();
        if current <= target || Instant::now() >= deadline {
            return current;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Runs `burst("pass1")` and enforces strict zero-slack handle baseline (`after <= before`).
///
/// On Windows 10, 11, and Server, crossing ~30 s of process uptime can trigger a one-time `ntdll` background
/// threadpool timer adjustment (`+1` net handle once per process lifetime, 0 `Job`/`File`/`Process` leaks).
/// If pass 1 ends at exactly `before + 1`, this runs a full second `burst("pass2")` from `pass2_before = after`
/// and enforces strict zero-slack `pass2_after <= pass2_before`: any real per-terminal or per-case leak repeats
/// immediately on pass 2 and fails. Any delta `>= +2` on pass 1 fails immediately without retrying (`RT-34`, `RT-64`,
/// `Q-205`).
fn assert_zero_handle_leak(context: &str, kept_control: Option<u32>, mut burst: impl FnMut(&str)) {
    let before = handles();
    burst("pass1");
    let after = wait_for_handles_to_settle(before);
    let control = kept_control.map_or_else(String::new, |kept| format!(" (raw Windows control kept={kept}/console)"));
    println!("pass1 {context}: handles before={before}, after={after}{control}");
    if after == before + 1 {
        let pass2_before = after;
        burst("pass2");
        let pass2_after = wait_for_handles_to_settle(pass2_before);
        println!("pass2 {context}: handles before={pass2_before}, after={pass2_after}{control}");
        assert!(
            pass2_after <= pass2_before,
            "handle leak on pass 2 after {context}: pass1=({before}->{after}), pass2=({pass2_before}->{pass2_after}){control}"
        );
    } else {
        assert!(after <= before, "handle leak after {context}: before={before}, after={after}{control}");
    }
}

/// Returns creation-time-validated descendant PIDs of the current process matching `exe_name` (case-insensitive),
/// covering both direct helper children and grandchild `conhost.exe` processes (`RT-64`, item 5).
fn descendant_pids_named(exe_name: &str) -> Option<Vec<u32>> {
    // SAFETY: takes nothing and cannot fail.
    let own = unsafe { GetCurrentProcessId() };
    let (own_born, _own_handle) = observe(own).ok()?;
    let all = snapshot().ok()?;
    let mut visited = BTreeSet::new();
    let mut stack = vec![(own, own_born)];
    let mut found = Vec::new();
    while let Some((parent, since)) = stack.pop() {
        if !visited.insert(parent) {
            continue;
        }
        for (id, name) in all.get(&parent).into_iter().flatten() {
            // A child that just exited between snapshot and OpenProcess is already gone.
            let Ok((born, _handle)) = observe(*id) else {
                continue;
            };
            if born >= since {
                if name.eq_ignore_ascii_case(exe_name) {
                    found.push(*id);
                }
                stack.push((*id, born));
            }
        }
    }
    found.sort_unstable();
    Some(found)
}

/// All living `conhost.exe` descendants of this process (direct or under a `terminal-host` helper, `RT-64`).
fn hosts() -> Option<Vec<u32>> {
    descendant_pids_named(HOST_NAME)
}

/// All living helper child processes of this process (same executable basename as `current_exe()`, `RT-64`).
fn helpers() -> Option<Vec<u32>> {
    let exe_name = std::env::current_exe().ok()?.file_name()?.to_str()?.to_owned();
    descendant_pids_named(&exe_name)
}

/// Asserts that neither any `conhost.exe` nor any `terminal-host` helper remains alive under this process (`RT-64`).
fn assert_no_terminal_processes_left(context: &str) {
    assert_eq!(hosts(), Some(vec![]), "conhost.exe left after {context}");
    assert_eq!(helpers(), Some(vec![]), "terminal-host helper left after {context}");
}

/// Windows control from `65cd622`: how many handles Windows itself keeps for each raw in-process pseudoconsole, with no
/// terminal of ours around it. Windows 10 and Server 2019 keep one, to the console host that has ended; Windows 11 keeps none.
fn kept_by_windows() -> u32 {
    let console = || {
        let ((their_input, input), (output, their_output)) = (pipe(0).expect("a pipe"), pipe(0).expect("a pipe"));
        let mut handle: HPCON = 0;
        // SAFETY: both handles are open, and `handle` is a valid out-pointer.
        let result = unsafe {
            CreatePseudoConsole(COORD { X: 80, Y: 25 }, their_input.raw(), their_output.raw(), 0, &mut handle)
        };
        assert_eq!(result, 0);
        drop((their_input, their_output, output));
        // SAFETY: it is open, and nobody else has it.
        unsafe { ClosePseudoConsole(handle) };
        drop(input);
    };
    console();
    let before = handles();
    (0..4).for_each(|_| console());
    let kept = handles().saturating_sub(before).div_ceil(4);
    // One that has ended can still be in the list of processes for a moment.
    let (left, end) = (direct_hosts(), Instant::now() + Duration::from_secs(20));
    while direct_hosts() != Some(vec![]) {
        assert!(Instant::now() < end, "still there: {:?}", direct_hosts());
        thread::sleep(Duration::from_millis(5));
    }
    println!("Windows keeps {kept} for each raw in-process console (control); in the list at first: {left:?}");
    assert!(kept <= 1);
    kept
}

#[test]
fn rt_18_two_terminals_hear_only_what_was_typed_for_them() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("two");
    let terminals = state.terminals();
    let mut one = Seen::open(&terminals, TerminalShell::Cmd, LONG);
    let mut two = Seen::open(&terminals, TerminalShell::Cmd, LONG);
    assert_eq!(state.folders(), 2);
    for round in 0..20 {
        one.types(&format!("echo mar^ker-one-{round}\r"));
        two.types(&format!("echo mar^ker-two-{round}\r"));
    }
    one.waits_for("marker-one-19");
    two.waits_for("marker-two-19");
    assert!(!one.text.contains("two-") && !two.text.contains("one-"));
    one.terminals.end(one.key, TerminalEnd::Closed);
    assert_eq!(one.terminals.offer_input(one.key, b"echo late\r"), 0);
    assert!(one.ending().tree_ended);
    two.types("echo still-he^re\r");
    two.waits_for("still-here");
    assert!(!two.text.contains("late"));
    terminals.stop();
    assert!(two.ending().tree_ended);
    state.has_no_folder();
    assert_no_terminal_processes_left("rt_18");
}

/// Runs one complete 9-terminal wave covering all 7 termination cases in section 12 (`Closed`, `Stopping` + 20
/// resizes, `Suspended`, `Idle`, `LeaseExpired`, `LifeOver`, `Exited`, plus two extra `Closed` rounds), verifying
/// every exit reason, process-tree teardown, folder deletion, and zero surviving `conhost.exe` or helper processes.
fn run_rt_34_pass(state: &State, pass: &str) {
    let cases = [
        TerminalEnd::Closed,
        TerminalEnd::Stopping,
        TerminalEnd::Suspended,
        TerminalEnd::Idle,
        TerminalEnd::LeaseExpired,
        TerminalEnd::LifeOver,
        TerminalEnd::Exited,
        TerminalEnd::Closed,
        TerminalEnd::Closed,
    ];
    for why in cases {
        let mut terminals = state.terminals();
        let now_ms = WindowsMonotonicClock.now_ms();
        let limits = match why {
            TerminalEnd::Idle => TerminalLimits { idle_s: 10, ..LONG },
            TerminalEnd::LeaseExpired => TerminalLimits { lease_until_ms: now_ms.saturating_add(10_000), ..LONG },
            TerminalEnd::LifeOver => TerminalLimits { life_s: 10, ..LONG },
            _ => LONG,
        };
        let mut seen = Seen::open(&terminals, TerminalShell::Cmd, limits);
        seen.types("start /b ping -n 300 127.0.0.1 >nul\r");
        let began = Instant::now();
        match why {
            TerminalEnd::Closed => {
                seen.floods();
                terminals.end_all(TerminalEnd::Closed);
            }
            TerminalEnd::Stopping => {
                seen.floods();
                for cols in 40..60 {
                    terminals.resize(seen.key, TerminalSize::new(cols, 50).expect("a size"));
                }
                terminals.stop();
            }
            TerminalEnd::Suspended => {
                seen.floods();
                terminals.suspend();
            }
            TerminalEnd::Idle | TerminalEnd::LeaseExpired => {
                seen.floods();
            }
            TerminalEnd::LifeOver => {
                seen.floods();
                // Keep acting so `idle_s` never fires before `life_s`.
                let end = Instant::now() + Duration::from_secs(60);
                while !matches!(seen.terminals.status(seen.key), Some(TerminalStatus::Ended(_))) {
                    assert!(Instant::now() < end, "life_over never fired ({pass})");
                    seen.look();
                    thread::sleep(Duration::from_millis(100));
                }
            }
            TerminalEnd::Exited => {
                seen.types("echo exi^ting & exit 7\r");
            }
            _ => unreachable!("unexpected test case"),
        }
        let ending = seen.ending();
        let expected_code = if why == TerminalEnd::Exited { Some(7) } else { None };
        assert_eq!(ending.why, why, "unexpected end reason for {why:?} ({pass}): {ending:?}");
        assert_eq!(ending.exit_code, expected_code, "exit_code for {why:?} ({pass})");
        assert!(ending.tree_ended, "tree_ended false for {why:?} ({pass})");
        println!("{pass} {why:?} took {:?}", began.elapsed());
        terminals.forget(seen.key);
        drop((seen, terminals));
        state.has_no_folder();
        assert_no_terminal_processes_left(&format!("{pass}:{why:?}"));
    }
}

/// `RT-34`, `RT-64`, `Q-205`: every termination case in section 12, in a flood with a child process, leaves no process,
/// no helper, no console host, no folder, and returns the agent's handle count to exact baseline (`after <= before`) even
/// when the `65cd622` Windows control (`kept_by_windows`) leaks 1 handle per raw pseudoconsole.
#[test]
fn rt_34_every_end_in_a_flood_leaves_no_process_no_folder_and_no_handle() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("flood");
    let kept = kept_by_windows();

    // Two warmup rounds load Windows DLLs / runtime caches before taking the exact baseline.
    for _ in 0..2 {
        let mut terminals = state.terminals();
        let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
        seen.types("start /b ping -n 300 127.0.0.1 >nul\r");
        seen.floods();
        terminals.end_all(TerminalEnd::Closed);
        assert!(seen.ending().tree_ended);
        terminals.forget(seen.key);
        drop((seen, terminals));
        state.has_no_folder();
        assert_no_terminal_processes_left("warmup");
    }
    thread::sleep(Duration::from_millis(500));
    assert_zero_handle_leak("9 terminals", Some(kept), |pass| run_rt_34_pass(&state, pass));
}

#[test]
fn rt_34_a_shell_that_exits_says_its_code_and_its_last_words() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("exit");
    let terminals = state.terminals();
    let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
    // What it started goes with it.
    seen.types("start /b ping -n 300 127.0.0.1 >nul\r");
    seen.types("echo last-wo^rds & exit 3221225477\r");
    let ending = seen.ending();
    seen.look();
    assert!(seen.text.contains("last-words"), "{}", seen.text);
    assert_eq!((ending.why, ending.exit_code, ending.tree_ended), (TerminalEnd::Exited, Some(3_221_225_477), true));
    assert_no_terminal_processes_left("rt_34_exit");
}

/// `RT-31`, `RT-32`, `RT-41`: PowerShell keeps no history, and everything it writes is in the terminal's own folder.
#[test]
fn rt_32_the_shell_has_its_own_folder_and_keeps_no_history() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("folder");
    let terminals = state.terminals();
    let mut seen = Seen::open(&terminals, TerminalShell::Powershell, LONG);
    let folder = std::fs::read_dir(state.0.join(FOLDER)).expect("folders").next().expect("one").expect("one").path();
    let name = folder.file_name().and_then(|name| name.to_str()).expect("a name").to_owned();
    seen.types("'style=' + (Get-PSReadLineOption).HistorySaveStyle + ';'\r");
    seen.waits_for("style=SaveNothing;");
    seen.types("foreach ($n in 'TEMP','TMP','APPDATA','LOCALAPPDATA') { \"$n=\" + [Environment]::GetEnvironmentVariable($n).Substring([Environment]::GetEnvironmentVariable($n).Length - 16) + ';' }\r");
    for variable in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA"] {
        seen.waits_for(&format!("{variable}={name};"));
    }
    assert!(!seen.text.contains("CategoryInfo"), "{}", seen.text);
    assert!(!folder.join("history.txt").exists());
    terminals.stop();
    assert!(seen.ending().tree_ended);
    state.has_no_folder();
    assert_no_terminal_processes_left("rt_32_folder");
    // Section 11, item 6: the profile of `LocalSystem`, whatever `APPDATA` says. Another account's can have one of its own.
    if is_current_process_local_system().expect("an account") {
        let system = windows_system_directory().expect("a folder");
        let real = r"config\systemprofile\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine";
        assert!(!Path::new(&system).join(real).exists());
    }
}

/// Section 11, item 10: a program in the current directory does not run because an operator types a name of Windows'.
#[test]
fn rt_32_a_planted_program_in_the_current_directory_does_not_run() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("planted");
    let there = state.0.join("downloads");
    std::fs::create_dir(&there).expect("a folder");
    std::fs::write(there.join("hostname.cmd"), "@echo plan^ted-ran\r\n").expect("planted");
    let terminals = state.terminals();
    let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
    seen.types(&format!("cd /d {}\r", there.display()));
    seen.types("hostname & echo do^ne-1\r");
    seen.waits_for("done-1");
    assert!(!seen.text.contains("planted-ran"), "{}", seen.text);
    seen.types("cmd /c hostname & echo do^ne-2\r");
    seen.waits_for("done-2");
    assert!(!seen.text.contains("planted-ran"), "{}", seen.text);
    // Section 13, item 7: with a path it does run. So the check above can see it.
    seen.types(".\\hostname & echo do^ne-3\r");
    seen.waits_for("planted-ran");
    terminals.stop();
    assert!(seen.ending().tree_ended);
    assert_no_terminal_processes_left("rt_32_planted");
}

/// `RT-52`: the console host keeps all input of a shell that does not read, up to its limit. What it does there differs: that of
/// Windows 11 ends, and its terminal with it; that of Windows 10 and Server 2019 drops what comes after.
#[test]
fn rt_52_input_that_nobody_reads_is_bounded_and_touches_no_other_terminal() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("input");
    let terminals = state.terminals();
    let mut other = Seen::open(&terminals, TerminalShell::Cmd, LONG);
    let first = hosts().expect("hosts");
    let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
    let host = hosts().expect("hosts").into_iter().find(|id| !first.contains(id)).expect("its own");
    seen.types("ping -n 300 127.0.0.1 >nul\r");
    thread::sleep(Duration::from_millis(500));
    let (mut taken, end) = (0, Instant::now() + Duration::from_secs(100));
    // The host counts the same key twice as one that is held down, so no two neighbours are the same.
    let piece: Vec<u8> = (0..4_096_u32).map(|i| if i % 64 == 63 { b'\r' } else { b'a' + (i % 26) as u8 }).collect();
    let runs_on = |seen: &Seen| seen.terminals.status(seen.key) == Some(TerminalStatus::Running);
    // Without its limit the host would need about 350 MB for this.
    while runs_on(&seen) && taken < 4 << 20 {
        assert!(Instant::now() < end, "only {taken} bytes were taken");
        taken += seen.terminals.offer_input(seen.key, &piece);
        seen.look();
        seen.text.clear();
        thread::sleep(Duration::from_micros(200));
    }
    if runs_on(&seen) {
        let asks = format!("(Get-Process -Id {host}).PeakPagedMemorySize64");
        let said = Command::new("powershell").args(["-NoProfile", "-Command", &asks]).output().expect("ran").stdout;
        let peak: usize = String::from_utf8_lossy(&said).trim().parse().expect("a number");
        println!("runs on after {taken} bytes, and the host had {peak} at most");
        assert!((HOST_MEMORY_BYTES / 2..=HOST_MEMORY_BYTES).contains(&peak), "{peak}");
        seen.terminals.end(seen.key, TerminalEnd::Closed);
        assert_eq!((seen.ending().why, seen.ending().tree_ended), (TerminalEnd::Closed, true));
    } else {
        println!("ended after {taken} bytes");
        let ending = seen.ending();
        assert!(matches!(ending.why, TerminalEnd::Failed | TerminalEnd::Exited) && ending.tree_ended, "{ending:?}");
    }
    other.types("echo not-tou^ched\r");
    other.waits_for("not-touched");
    terminals.stop();
    assert!(other.ending().tree_ended);
    assert_no_terminal_processes_left("rt_52_input");
}

/// The variable that makes the test below the agent that is killed.
const CHILD: &str = "OWNRMM_TEST_PTY_CHILD";

/// `RT-36`, `RT-64`: the agent is killed while a program floods the output. The helper, the shell, what it started, and
/// the console host are all gone, and the next start deletes the folder.
#[test]
fn rt_36_a_killed_agent_leaves_no_process() {
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        let terminals =
            Terminals::new(ConPtyHost { root, is_strict: false, invocation: HelperInvocation::TestTrampoline });
        let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
        seen.types("start /b ping -n 300 127.0.0.1 >nul\r");
        seen.floods();
        println!("READY [{}]", hosts().expect("hosts").len());
        thread::sleep(Duration::from_secs(120));
        return;
    }
    let _alone = handle_measurement_exclusive();
    let state = State::new("killed");
    let exe_path = std::env::current_exe().expect("this program");
    let helper_name = exe_path.file_name().and_then(|n| n.to_str()).expect("exe name").to_owned();
    let mut agent = Command::new(&exe_path)
        .args(["--exact", "--nocapture", "os::windows::terminal::tests::rt_36_a_killed_agent_leaves_no_process"])
        .env(CHILD, &state.0)
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut said = String::new();
    let mut output = agent.stdout.take().expect("its output");
    while !said.contains(']') {
        let mut piece = [0; 256];
        let count = output.read(&mut piece).expect("read");
        assert!(count > 0, "it ended by itself");
        said.push_str(&String::from_utf8_lossy(&piece[..count]));
    }
    let observed = descendants(agent.id(), snapshot, observe);
    let folders = state.folders();
    // Reap our agent even if the observation failed. Never terminate a process found in the snapshot.
    agent.kill().expect("killed");
    agent.wait().expect("ended");
    let end = Instant::now() + Duration::from_secs(10);
    let tree = observed.expect("observe the tree before the kill");
    let named = |name: &str| tree.iter().any(|(_, it)| it.eq_ignore_ascii_case(name));
    assert!(
        named(&helper_name) && named("cmd.exe") && named("conhost.exe") && named("ping.exe"),
        "incomplete terminal tree: {:?}",
        tree.iter().map(|(_, n)| n).collect::<Vec<_>>()
    );
    assert_eq!(folders, 1);
    loop {
        let left = running(&tree, runs).expect("wait on every process");
        if left == 0 {
            break;
        }
        assert!(Instant::now() < end, "{left} terminal processes still running");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(state.folders(), 1);
    ConPtyHost::clear_leftovers(&state.0).expect("one is left").join().expect("deleted");
    assert_eq!(state.folders(), 0);
}

fn observe(id: u32) -> Result<(u64, OwnedHandle), &'static str> {
    // SAFETY: takes no pointers. The new handle cannot be inherited.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, id) };
    let process = OwnedHandle::new(raw).ok_or("open process")?;
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
    // SAFETY: the process is open for queries and all four outputs are writable.
    if unsafe { GetProcessTimes(process.raw(), &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err("read creation time");
    }
    if !runs(&process)? {
        return Err("process ended before the kill");
    }
    Ok(((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime), process))
}

fn runs(process: &OwnedHandle) -> Result<bool, &'static str> {
    // SAFETY: the process remains open for synchronization throughout the wait.
    match unsafe { WaitForSingleObject(process.raw(), 0) } {
        WAIT_OBJECT_0 => Ok(false),
        WAIT_TIMEOUT => Ok(true),
        _ => Err("process wait failed"),
    }
}

fn snapshot() -> Result<Snapshot, &'static str> {
    // SAFETY: takes no pointers.
    let snapshot = OwnedHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }).ok_or("snapshot")?;
    // SAFETY: a plain structure for which zeros are valid.
    let mut entry: PROCESSENTRY32W = unsafe { mem::zeroed() };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).expect("a size");
    let mut all = Snapshot::new();
    // SAFETY: `entry` has its size set and lives through every call.
    if unsafe { Process32FirstW(snapshot.raw(), &mut entry) } == 0 {
        return Err("first process");
    }
    for _ in 0..65_536 {
        let name = entry.szExeFile.split(|v| *v == 0).next().unwrap_or_default();
        all.entry(entry.th32ParentProcessID).or_default().insert((entry.th32ProcessID, String::from_utf16_lossy(name)));
        // SAFETY: as above.
        if unsafe { Process32NextW(snapshot.raw(), &mut entry) } == 0 {
            // SAFETY: reads this thread's error immediately after the failed call.
            return if unsafe { GetLastError() } == ERROR_NO_MORE_FILES { Ok(all) } else { Err("next process") };
        }
    }
    Err("too many processes")
}

type Snapshot = BTreeMap<u32, BTreeSet<(u32, String)>>;

/// A parent ID may have belonged to another process. Check every edge in creation order,
/// then check the same child lists again while we hold handles to the whole tree.
fn descendants<H>(
    root: u32,
    mut snapshot: impl FnMut() -> Result<Snapshot, &'static str>,
    open: impl Fn(u32) -> Result<(u64, H), &'static str>,
) -> Result<Vec<(H, String)>, &'static str> {
    let (started, _agent) = open(root)?;
    let all = snapshot()?;
    let mut older = Vec::new();
    let mut visited = BTreeSet::new();
    let (mut found, mut next) = (Vec::new(), vec![(root, started)]);
    while let Some((parent, since)) = next.pop() {
        if !visited.insert(parent) {
            return Err("repeated process");
        }
        for (id, name) in all.get(&parent).into_iter().flatten() {
            let (born, handle) = open(*id)?;
            if born >= since {
                found.push((handle, name.clone()));
                next.push((*id, born));
            } else {
                older.push(handle);
            }
        }
    }
    let again = snapshot()?;
    if visited.iter().any(|id| all.get(id) != again.get(id)) {
        return Err("tree changed while opening processes");
    }
    Ok(found)
}

/// Check every handle on every poll. A failed wait is neither a survivor nor proof of exit.
fn running<H>(
    tree: &[(H, String)],
    mut runs: impl FnMut(&H) -> Result<bool, &'static str>,
) -> Result<usize, &'static str> {
    let mut left = 0;
    for (process, _) in tree {
        left += usize::from(runs(process)?);
    }
    Ok(left)
}

/// RT-36. The original holder of the parent ID had a child. Its entire branch is unrelated.
/// A real child (including one born in the same clock tick) must count, whatever its name.
#[test]
fn rt_36_checks_the_age_of_each_parent() {
    for parent in 10..=13 {
        for born in [parent, 20] {
            assert!(survives(parent, born, (14, born)));
            assert!(survives(parent, born, (15, 21)));
        }
        assert!(!survives(parent, parent - 1, (14, parent - 1)), "older child of {parent}");
        assert!(!survives(parent, parent - 1, (15, 21)), "branch of older child of {parent}");
    }
}

/// RT-36. Even a replacement with the same name and number is not the process we watched.
#[test]
fn rt_36_watches_the_same_process_after_the_kill() {
    for id in 11..=13 {
        assert!(survives(10, 14, (id, id)));
        assert!(!survives(10, 14, (id, 30)), "replacement of {id}");
    }
}

// The process still there is given as (ID, birth). IDs 10 to 13 all started at their number.
fn survives(parent: u32, born: u32, survivor: (u32, u32)) -> bool {
    let rows = vec![
        (11, 10, "cmd.exe".into()),
        (12, 10, "conhost.exe".into()),
        (13, 11, "ping.exe".into()),
        (14, parent, "extra.exe".into()),
        (15, 14, "child.exe".into()),
    ];
    let birth = |id| match id {
        14 => born,
        15 => 21,
        _ => id,
    };
    assert!(rows.iter().any(|(id, of, _)| *of == parent && *id == 14 && birth(*id) == born));
    let mut snapshot = Snapshot::new();
    for (id, parent, name) in rows {
        snapshot.entry(parent).or_default().insert((id, name));
    }
    let open = |id| Ok((u64::from(birth(id)), (id, birth(id))));
    let tree = descendants(10, || Ok(snapshot.clone()), open).expect("stable tree");
    running(&tree, |handle| Ok(*handle == survivor)).expect("observed") > 0
}

#[test]
fn rt_36_an_incomplete_observation_fails() {
    let children = |id| Snapshot::from([(10, BTreeSet::from([(id, "child.exe".into())]))]);
    let open = |id| Ok((10, id));
    assert!(descendants(10, || Ok(children(10)), open).is_err());
    let mut snapshots = [children(11), children(12)].into_iter();
    assert!(descendants(10, || snapshots.next().ok_or("no snapshot"), open).is_err());
    let inaccessible = |id| if id == 11 { Err("cannot open") } else { open(id) };
    assert!(descendants(10, || Ok(children(11)), inaccessible).is_err());
    let mut waits = [Ok(true), Err("wait"), Ok(false)].into_iter();
    let tree = [(11, "cmd.exe".into()), (12, "other.exe".into())];
    assert_eq!(running(&tree, |_| waits.next().expect("one poll")), Err("wait"));
}

/// `RT-52`, item 2; `RT-64`, `Q-205`: two that start in the same moment each find their own console host, and
/// forgetting them returns the handle count to exact baseline (`after <= before`) across 12 terminals.
#[test]
fn rt_52_two_at_the_same_moment_and_nothing_is_kept_of_one_that_is_forgotten() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("again");
    let mut terminals = state.terminals();
    let kept = kept_by_windows();
    let mut run_round = || {
        let size = TerminalSize::new(80, 25).expect("a size");
        let keys =
            [(); 2].map(|()| terminals.open(TerminalShell::Cmd, size, LONG, test_terminal_leave()).expect("opened"));
        let end = Instant::now() + Duration::from_secs(60);
        while keys.iter().any(|key| terminals.status(*key) != Some(TerminalStatus::Running)) {
            assert!(Instant::now() < end, "{:?}", keys.map(|key| terminals.status(key)));
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(hosts().map(|hosts| hosts.len()), Some(2));
        assert_eq!(helpers().map(|helpers| helpers.len()), Some(2));
        for key in keys {
            terminals.forget(key);
        }
        assert!(terminals.wait_until_gone(Duration::from_secs(20)));
        while terminals.count() > 0 {
            assert!(Instant::now() < end, "a place is still taken");
            thread::sleep(Duration::from_millis(2));
        }
        state.has_no_folder();
        assert_no_terminal_processes_left("rt_52_two");
    };
    // Two warmup rounds before taking the exact baseline.
    for _ in 0..2 {
        run_round();
    }
    thread::sleep(Duration::from_millis(500));
    assert_zero_handle_leak("12 concurrent terminals", Some(kept), |_| {
        for _ in 0..6 {
            run_round();
        }
    });
}

/// `RT-64`, items 4 & 5: killing the helper process externally while the terminal is running (both idle and with its
/// output buffer completely full) ends the terminal cleanly as `Failed` without deadlock, tears down the shell and
/// `conhost.exe`, and returns the handle count to exact baseline.
#[test]
fn rt_64_unexpected_helper_kill_ends_as_failed_even_with_full_output_buffer() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("helper-kill");
    // Warmup before taking baseline.
    {
        let mut terminals = state.terminals();
        let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
        terminals.end(seen.key, TerminalEnd::Closed);
        assert!(seen.ending().tree_ended);
        terminals.forget(seen.key);
        drop((seen, terminals));
        state.has_no_folder();
        assert_no_terminal_processes_left("helper-kill-warmup");
    }
    thread::sleep(Duration::from_millis(500));

    assert_zero_handle_leak("unexpected helper kill", None, |_| {
        for fill_buffer in [false, true] {
            let mut terminals = state.terminals();
            let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
            seen.types("start /b ping -n 300 127.0.0.1 >nul\r");
            if fill_buffer {
                seen.types(FLOOD);
                let deadline = Instant::now() + Duration::from_secs(30);
                while terminals.output_waiting(seen.key) < OUTPUT_BUFFER_BYTES {
                    assert!(Instant::now() < deadline, "output buffer did not fill");
                    thread::sleep(Duration::from_millis(10));
                }
            }
            let [helper_pid] = helpers().expect("helpers")[..] else {
                panic!("expected exactly one helper process");
            };
            // SAFETY: `helper_pid` is our own helper child process.
            let proc = OwnedHandle::new(unsafe { OpenProcess(PROCESS_TERMINATE, 0, helper_pid) }).expect("open helper");
            // SAFETY: terminate our own helper process to simulate an unexpected crash/kill.
            assert_ne!(unsafe { TerminateProcess(proc.raw(), 99) }, 0);
            drop(proc);

            let ending = seen.ending();
            assert_eq!(ending.why, TerminalEnd::Failed, "fill_buffer={fill_buffer}: {ending:?}");
            assert!(ending.tree_ended, "fill_buffer={fill_buffer}: {ending:?}");
            terminals.forget(seen.key);
            drop((seen, terminals));
            state.has_no_folder();
            assert_no_terminal_processes_left("helper-kill");
        }
    });
}

/// `RT-64`, item 1 & 3: invoking `run_host` directly with extra arguments or without a valid control pipe fails closed.
#[test]
fn rt_64_direct_helper_refuses_extra_args_and_invalid_invocation() {
    let _alone = handle_measurement_exclusive();
    assert!(!run_host(&["extra".to_owned()]));
    // Spawning the trampoline with NUL stdin (not a pipe) and with piped garbage/duplicate handles must fail closed.
    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new(&exe)
        .args([
            "--ignored",
            "--exact",
            "os::windows::terminal::tests::rt_64_terminal_host_trampoline",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn trampoline");
    // `libtest` wraps `rt_64_terminal_host_trampoline`, which ignores the `false` return; verify no child processes remain.
    assert!(status.success());
    assert_no_terminal_processes_left("rt_64_direct");

    // If the real `ownrmm-agent.exe` binary sits beside `deps/..`, exercise the real `ownrmm-agent.exe terminal-host`
    // entry point end-to-end (including direct negative checks and a live terminal session).
    if let Some(bin) =
        exe.parent().and_then(Path::parent).map(|dir| dir.join("ownrmm-agent.exe")).filter(|p| p.is_file())
    {
        // 1. Direct invocation with NUL stdin fails.
        let no_pipe = Command::new(&bin)
            .arg("terminal-host")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn ownrmm-agent.exe");
        assert!(!no_pipe.success());

        // 2. Crafted StartRequest with duplicate handles fails.
        let mut child = Command::new(&bin)
            .arg("terminal-host")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ownrmm-agent.exe");
        let bad_req = StartRequest {
            shell: TerminalShell::Cmd,
            size: TerminalSize::new(80, 25).expect("size"),
            resp_write: 0x104,
            their_input: 0x104,
            their_output: 0x108,
            shell_job: 0x10c,
            host_job: 0x110,
            folder: r"C:\Windows\Temp".to_owned(),
        }
        .encode()
        .expect("encode");
        let _ = child.stdin.take().expect("stdin").write_all(&bad_req);
        assert!(!child.wait().expect("wait").success());

        // 3. Crafted StartRequest pointing at a directory junction (reparse point) fails closed (`RT-64`, item 1).
        let link_state = State::new("bin-link");
        let target_dir = link_state.0.join("target");
        let link_dir = link_state.0.join("junction");
        fs::create_dir_all(&target_dir).expect("target dir");
        let mklink =
            Command::new("cmd").args(["/c", "mklink", "/j"]).arg(&link_dir).arg(&target_dir).output().expect("mklink");
        assert!(mklink.status.success());
        let mut child = Command::new(&bin)
            .arg("terminal-host")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ownrmm-agent.exe");
        let link_req = StartRequest {
            shell: TerminalShell::Cmd,
            size: TerminalSize::new(80, 25).expect("size"),
            resp_write: 0x104,
            their_input: 0x108,
            their_output: 0x10c,
            shell_job: 0x110,
            host_job: 0x114,
            folder: link_dir.to_string_lossy().into_owned(),
        }
        .encode()
        .expect("encode");
        let _ = child.stdin.take().expect("stdin").write_all(&link_req);
        assert!(!child.wait().expect("wait").success());

        // 4. Full live terminal session through the real `ownrmm-agent.exe terminal-host` binary.
        let state = State::new("real-bin");
        let mut terminals = Terminals::new(ConPtyHost {
            root: state.0.clone(),
            is_strict: false,
            invocation: HelperInvocation::Binary(bin),
        });
        let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
        seen.types("echo real-bin-o^k\r");
        seen.waits_for("real-bin-ok");
        terminals.stop();
        assert!(seen.ending().tree_ended);
        terminals.forget(seen.key);
        drop((seen, terminals));
        state.has_no_folder();
        assert_no_terminal_processes_left("rt_64_real_bin");
        assert_eq!(descendant_pids_named("ownrmm-agent.exe"), Some(vec![]), "ownrmm-agent.exe helper left behind");
    }
}

/// `RT-64`, item 5 & section 11 item 15: a shell that exits immediately returns `Exited` with its code, leaves no
/// processes behind, and returns handle count to baseline.
#[test]
fn rt_64_fast_exiting_shell_and_baseline_handles() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("fast-exit");
    // Warmup.
    {
        let mut terminals = state.terminals();
        let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
        seen.types("exit 0\r");
        assert_eq!(
            (seen.ending().why, seen.ending().exit_code, seen.ending().tree_ended),
            (TerminalEnd::Exited, Some(0), true)
        );
        terminals.forget(seen.key);
        drop((seen, terminals));
        state.has_no_folder();
        assert_no_terminal_processes_left("fast-exit-warmup");
    }
    thread::sleep(Duration::from_millis(500));
    assert_zero_handle_leak("fast-exiting shells", None, |_| {
        for code in [0_i64, 1, 42, i64::from(STATUS_CONTROL_C_EXIT)] {
            let mut terminals = state.terminals();
            let mut seen = Seen::open(&terminals, TerminalShell::Cmd, LONG);
            seen.types(&format!("exit {code}\r"));
            let ending = seen.ending();
            assert_eq!((ending.why, ending.exit_code, ending.tree_ended), (TerminalEnd::Exited, Some(code), true));
            terminals.forget(seen.key);
            drop((seen, terminals));
            state.has_no_folder();
            assert_no_terminal_processes_left("fast-exit");
        }
    });
}

/// `RT-29`: a start that fails leaves no process and no folder.
#[test]
fn rt_29_a_start_that_fails_leaves_nothing_on_windows() {
    let _alone = handle_measurement_exclusive();
    let state = State::new("fails");
    let not_started = |root: PathBuf, shell| {
        let mut terminals =
            Terminals::new(ConPtyHost { root, is_strict: false, invocation: HelperInvocation::TestTrampoline });
        let key = terminals
            .open(shell, TerminalSize::new(80, 25).expect("a size"), LONG, test_terminal_leave())
            .expect("begun");
        let end = Instant::now() + Duration::from_secs(20);
        while terminals.status(key) == Some(TerminalStatus::Starting) {
            assert!(Instant::now() < end, "it never comes back");
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(terminals.status(key), Some(TerminalStatus::NotStarted));
        terminals.forget(key);
        assert_eq!(terminals.count(), 0);
        assert_no_terminal_processes_left("rt_29");
    };
    not_started(state.0.join("is-not-there"), TerminalShell::Cmd);
    // PowerShell's command holds the path, and this one would need quoting.
    let quoted = state.0.join("a b");
    ensure_protected_dir(&quoted, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("a folder");
    not_started(quoted.clone(), TerminalShell::Powershell);
    assert_eq!(std::fs::read_dir(quoted.join(FOLDER)).expect("the folder of all").count(), 0);
}

/// `RT-32`: what an operator has unpacked there goes as well, and what a link names stays.
#[test]
fn rt_32_a_folder_goes_with_everything_in_it() {
    let _shared = handle_activity_shared();
    let state = State::new("full");
    let (full, other) = (state.0.join("full"), state.0.join("other"));
    fs::create_dir_all(&other).expect("a folder");
    fs::write(other.join("stays.txt"), "stays").expect("a file");
    // Deeper than Windows' old limit for a path, and than the stack of a thread allows a call for each.
    let mut deep = PathBuf::from(format!(r"\\?\{}", full.display()));
    for _ in 0..300 {
        deep.push("a-folder-in-a-folder");
        if deep.as_os_str().len() > 30_000 {
            break;
        }
    }
    fs::create_dir_all(&deep).expect("folders");
    fs::write(deep.join("deep.txt"), "deep").expect("a file");
    for number in 0..500 {
        let file = full.join(format!("file-{number}.txt"));
        fs::write(&file, "text").expect("a file");
        let mut permissions = fs::metadata(&file).expect("a file").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).expect("read-only");
    }
    let made =
        Command::new("cmd").args(["/c", "mklink", "/j"]).arg(full.join("link")).arg(&other).output().expect("ran");
    assert!(made.status.success());
    delete_tree(&full);
    assert!(fs::symlink_metadata(&full).is_err());
    assert_eq!(fs::read_to_string(other.join("stays.txt")).expect("still there"), "stays");
}

/// `RT-32`: a link that stands in place of the folder is taken away, and nothing that it names. Whoever works in a terminal can
/// put one there, and the agent deletes as `LocalSystem`.
#[test]
fn rt_32_a_link_in_place_of_the_folder_is_never_followed() {
    let _shared = handle_activity_shared();
    let state = State::new("link");
    let other = state.0.join("other");
    fs::create_dir_all(other.join("below")).expect("folders");
    fs::write(other.join("below").join("stays.txt"), "stays").expect("a file");
    let link = |at: &Path| {
        let made = Command::new("cmd").args(["/c", "mklink", "/j"]).arg(at).arg(&other).output().expect("ran");
        assert!(made.status.success() && !is_folder(at));
    };
    let stays = || fs::read_to_string(other.join("below").join("stays.txt")).expect("still there");

    let folder = state.0.join("folder");
    link(&folder);
    delete_tree(&folder);
    assert!(fs::symlink_metadata(&folder).is_err());
    assert_eq!(stays(), "stays");

    // In place of the folder that holds them all, and among them.
    let all = state.0.join(FOLDER);
    link(&all);
    assert!(ConPtyHost::clear_leftovers(&state.0).is_none());
    assert!(fs::symlink_metadata(&all).is_err());
    assert_eq!(stays(), "stays");
    fs::create_dir(&all).expect("a folder");
    link(&all.join("0123456789abcdef"));
    fs::write(all.join("a-file"), "text").expect("a file");
    ConPtyHost::clear_leftovers(&state.0).expect("something is left").join().expect("deleted");
    assert_eq!((state.folders(), stays().as_str()), (0, "stays"));
}
