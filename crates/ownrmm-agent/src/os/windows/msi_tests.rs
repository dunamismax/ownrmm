//! Native tests of what the package's actions accept and delete (`P4.4b1`). They work in folders of their own under
//! `C:\ProgramData`, where a standard user may make folders too.

use std::os::windows::fs::{symlink_dir, symlink_file};
use std::os::windows::io::AsRawHandle as _;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use ownrmm_agent_core::store::write_atomic;
use ownrmm_agent_core::uninstall::LocalUninstallAction;
use ownrmm_proto::enroll::EnrollmentToken;

use super::super::acl::{SDDL_STATE_DIR, create_or_verify_protected_dir, ensure_protected_dir};
use super::super::registry::read_hklm_multi_sz;
use super::super::tests::handle_activity_shared;
use super::super::uninstall::begin_windows_remote_uninstall;
use super::*;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FileDispositionInfo, WRITE_DAC,
};

const SDDL_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("OwnRMM-test-msi-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = Path::new(r"C:\ProgramData").join(name);
        ensure_protected_dir(&path, SDDL_STATE_DIR, AclPolicy::ProtectedState, true).expect("a protected folder");
        Self(path)
    }

    /// One that setup or the agent made.
    fn ours() -> Self {
        let folder = Self::new();
        fs::remove_dir(&folder.0).expect("make room");
        own_folder::claim(&folder.0).expect("a folder of ours");
        folder
    }

    fn file(&self, name: &str, text: &str, sddl: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).expect("write");
        apply_protected_dacl(&path, sddl).expect("protect");
        path
    }

    /// `jobs\one`, as the agent makes it. An ordinary new folder belongs to whoever runs the test, and where that is one
    /// administrator and not the group, as on CI's runners, it is somebody else's and rightly not entered (`PK-19`).
    fn job(&self) -> PathBuf {
        let jobs = self.0.join("jobs");
        let one = jobs.join("one");
        for path in [&jobs, &one] {
            ensure_protected_dir(path, SDDL_STATE_DIR, AclPolicy::ProtectedState, true).expect("a job's folder");
        }
        one
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = clear_folder(&self.0, &[]);
        own_folder::forget(&self.0);
        // Some tests leave a folder that the code above rightly does not enter.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn token() -> String {
    EnrollmentToken::from_random(&[0x21; 32]).expose().to_owned()
}

#[test]
fn pk_8_pk_14_a_protected_input_is_read_and_erased_through_one_handle() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let path = folder.file("input", &token(), SDDL_FILE);
    let (handle, raw) = open_input(&path, false).expect("protected").expect("there");
    assert_eq!(raw, token().as_bytes());
    assert!(fs::OpenOptions::new().write(true).open(&path).is_err(), "nobody writes while it is checked");
    drop(handle);
    erase_input(&path, &|_| true).expect("erased");
    assert!(!path.exists());
    assert!(open_input(&path, false).expect("no file is no error").is_none());
    erase_input(&path, &|_| true).expect("nothing to erase");
}

#[test]
fn pk_8_an_input_that_others_can_reach_is_refused() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    for (name, sddl) in [
        ("users-read", "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"),
        ("everybody", "O:BAD:P(A;;FA;;;WD)"),
        // A list entry that allows access under a condition is another type of entry.
        ("conditional", "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(XA;;FR;;;BU;(Member_of {SID(BU)}))"),
    ] {
        let path = folder.file(name, &token(), sddl);
        assert_eq!(open_input(&path, false).err(), Some(Refusal::InputNotProtected), "{name}");
        assert_eq!(erase_input(&path, &|_| true), Err(Refusal::InputNotErased), "{name}");
        assert_eq!(fs::read_to_string(&path).expect("untouched"), token());
    }
    // Inherited rights, also when they are the right ones.
    let inherited = folder.0.join("inherited");
    fs::write(&inherited, token()).expect("write");
    assert_eq!(open_input(&inherited, false).err(), Some(Refusal::InputNotProtected));
}

#[test]
fn pk_8_links_folders_and_open_places_are_refused() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let real = folder.file("real", &token(), SDDL_FILE);
    let link = folder.0.join("link");
    symlink_file(&real, &link).expect("link");
    assert_eq!(open_input(&link, false).err(), Some(Refusal::InputNotProtected));
    let through = folder.0.join("folder-link");
    symlink_dir(&folder.0, &through).expect("link");
    assert_eq!(open_input(&through.join("real"), false).err(), Some(Refusal::InputNotProtected));
    let inner = folder.0.join("inner");
    ensure_protected_dir(&inner, SDDL_STATE_DIR, AclPolicy::ProtectedState, true).expect("folder");
    assert_eq!(open_input(&inner, false).err(), Some(Refusal::InputNotProtected));
    // The file is protected, and the folder it is in is anybody's.
    let open = Folder::new();
    let inside = open.file("input", &token(), SDDL_FILE);
    apply_protected_dacl(&open.0, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1301bf;;;BU)").expect("open it up");
    assert_eq!(open_input(&inside, false).err(), Some(Refusal::InputNotProtected));
}

#[test]
fn pk_7_pk_14_too_long_or_something_else_is_never_erased() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let long = folder.file("long", &"x".repeat(MAX_ENROLL_INPUT_BYTES + 1), SDDL_FILE);
    assert_eq!(open_input(&long, false).err(), Some(Refusal::InputInvalid));
    let other = folder.file("other", "important", SDDL_FILE);
    assert_eq!(erase_input(&other, &|_| true), Err(Refusal::InputNotErased));
    assert_eq!(fs::read_to_string(&other).expect("untouched"), "important");
}

#[test]
fn pk_9_a_folder_of_somebody_else_is_refused_and_not_repaired() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let made = folder.0.join("made");
    create_or_verify_protected_dir(&made, SDDL_STATE_DIR, AclPolicy::ProtectedState).expect("made here");
    create_or_verify_protected_dir(&made, SDDL_STATE_DIR, AclPolicy::ProtectedState).expect("and accepted again");
    let plain = folder.0.join("plain");
    fs::create_dir(&plain).expect("an ordinary folder");
    assert!(create_or_verify_protected_dir(&plain, SDDL_STATE_DIR, AclPolicy::ProtectedState).is_err());
    assert!(verify_path_custody(&plain, AclPolicy::ProtectedState, true).is_err(), "it was not taken over");
    let file = folder.file("file", "", SDDL_FILE);
    assert!(create_or_verify_protected_dir(&file, SDDL_STATE_DIR, AclPolicy::ProtectedState).is_err());
}

#[test]
fn pk_21_clearing_deletes_links_and_never_what_they_name() {
    let _shared = handle_activity_shared();
    let (folder, other) = (Folder::new(), Folder::new());
    let keep = other.file("keep", "keep", SDDL_FILE);
    let job = folder.job();
    symlink_dir(&other.0, job.join("link")).expect("link");
    symlink_file(&keep, folder.0.join("file-link")).expect("link");
    let read_only = job.join("a b.txt");
    fs::write(&read_only, "x").expect("write");
    let mut permissions = fs::metadata(&read_only).expect("there").permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&read_only, permissions).expect("read-only");
    fs::write(folder.0.join("stays"), "x").expect("write");
    assert_eq!(clear_folder(&folder.0, &["stays"]), Ok(()));
    let left: Vec<_> = fs::read_dir(&folder.0).expect("list").map(|entry| entry.expect("entry").file_name()).collect();
    assert_eq!(left, ["stays"]);
    assert_eq!(fs::read_to_string(&keep).expect("untouched"), "keep");

    // What another program holds open is reported and does not stop the rest.
    fs::write(folder.0.join("more"), "x").expect("write");
    let held = fs::OpenOptions::new().read(true).share_mode(1).open(folder.0.join("stays")).expect("hold");
    assert_eq!(clear_folder(&folder.0, &[]), Err(Stuck::InUse));
    assert!(!folder.0.join("more").exists());
    drop(held);
}

/// What a console's removal leaves: the mark, and what the agent and scripts wrote.
fn removed_agent() -> Folder {
    let folder = Folder::ours();
    folder.file(REMOVAL_MARK, "", SDDL_FILE);
    folder.file("config.json", "x", SDDL_FILE);
    fs::write(folder.job().join("a b.txt"), "x").expect("write");
    folder
}

/// Makes a standard user's group the owner, who may always change the list. Only `icacls` turns on the privilege for it.
fn give_to_users(path: &Path) {
    let icacls = format!(r"{}\icacls.exe", windows_system_directory().expect("System32"));
    let done = Command::new(icacls).arg(path).args(["/setowner", "*S-1-5-32-545"]).output().expect("icacls");
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stdout));
}

/// Runs the clean-up with a program that stands for the agent's, and looks what became of it.
fn finish(root: &Path) -> Result<(), Refusal> {
    let programs = Folder::new();
    let exe = programs.file("ownrmm-agent.exe", "", SDDL_FILE);
    let result = finish_console_removal(root, &exe).map_err(|stopped| stopped.refusal);
    assert_eq!(exe.exists(), result.is_err(), "the program has another name once everything is gone");
    assert_eq!(programs.0.join("ownrmm-agent.exe.removed").exists(), result.is_ok());
    result
}

#[test]
fn pk_9_only_a_folder_with_its_proof_is_ours() {
    let _shared = handle_activity_shared();
    // What a standard user can make of a folder in their own profile: Administrators own it, the list is ours to the
    // letter, and they still have it open. Only the proof is missing.
    let planted = Folder::new();
    let theirs = planted.file("config.json", "theirs", SDDL_FILE);
    verify_path_custody(&planted.0, AclPolicy::ProtectedState, true).expect("it looks like ours in every respect");
    for made_up in [None, Some("a".repeat(64)), Some(String::new())] {
        if let Some(text) = &made_up {
            fs::write(planted.0.join(PROOF_FILE_NAME), text).expect("write");
        }
        assert!(WindowsStorage::for_service(planted.0.clone()).is_err(), "taken over with {made_up:?}");
        assert!(WindowsStorage::existing(planted.0.clone()).is_err());
        assert_eq!(finish(&planted.0), Err(Refusal::RemovalIncomplete));
    }
    assert_eq!(fs::read_to_string(&theirs).expect("untouched"), "theirs");
    // A link that somebody holds is not followed, not even to delete a file of that name.
    let (target, link) = (Folder::new(), Folder::new());
    let other = target.file(PROOF_FILE_NAME, "important", SDDL_FILE);
    fs::remove_dir(&link.0).expect("make room");
    symlink_dir(&target.0, &link.0).expect("link");
    let options = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&link.0);
    assert!(WindowsStorage::for_service(link.0.clone()).is_err());
    drop(options);
    assert!(WindowsStorage::for_service(link.0.clone()).is_err() && own_folder::delete(&link.0).is_err());
    assert_eq!(fs::read_to_string(&other).expect("untouched"), "important");
    fs::remove_dir(&link.0).expect("the link");

    // The proof of another folder is none for this one.
    let ours = Folder::ours();
    fs::copy(ours.0.join(PROOF_FILE_NAME), planted.0.join(PROOF_FILE_NAME)).expect("copy");
    assert!(WindowsStorage::existing(planted.0.clone()).is_err());

    // An empty one is replaced, and so is one that was cut off before it was recorded.
    for text in [None, Some(""), Some("half a proof")] {
        let empty = Folder::new();
        if let Some(text) = text {
            fs::write(empty.0.join(PROOF_FILE_NAME), text).expect("write");
        }
        WindowsStorage::for_service(empty.0.clone()).expect("a folder of ours in its place");
        assert_eq!(fs::metadata(empty.0.join(PROOF_FILE_NAME)).expect("its proof").len(), 64);
    }
}

#[test]
fn pk_9_who_has_the_folder_open_gets_nothing() {
    let _shared = handle_activity_shared();
    let open = |path: &Path| {
        // What a user keeps from the time when the folder was theirs.
        let mut options = fs::OpenOptions::new();
        options.access_mode(DELETE | READ_CONTROL | WRITE_DAC).share_mode(7).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        options.open(path).expect("open")
    };
    let empty = Folder::new();
    let kept = open(&empty.0);
    assert!(WindowsStorage::for_service(empty.0.clone()).is_err(), "they could still move it");
    drop(kept);
    WindowsStorage::for_service(empty.0.clone()).expect("a folder of ours in its place");
    // While somebody could still move it away, not even a folder with its proof is taken. Nothing in it is touched.
    let ours = Folder::ours();
    let file = ours.file("config.json", "x", SDDL_FILE);
    let kept = open(&ours.0);
    assert!(WindowsStorage::for_service(ours.0.clone()).is_err());
    drop(kept);
    WindowsStorage::for_service(ours.0.clone()).expect("ours again");
    // A command prompt that stands in the folder has it open without letting anybody delete it. The agent starts.
    let mut prompt = fs::OpenOptions::new();
    prompt.read(true).share_mode(3).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    let prompt = prompt.open(&ours.0).expect("open");
    WindowsStorage::for_service(ours.0.clone()).expect("ours, whoever stands in it");
    drop(prompt);
    // A proof that is a link to a real one is none.
    fs::remove_file(ours.0.join(PROOF_FILE_NAME)).expect("remove");
    let real = Folder::ours();
    symlink_file(real.0.join(PROOF_FILE_NAME), ours.0.join(PROOF_FILE_NAME)).expect("link");
    assert!(WindowsStorage::for_service(ours.0.clone()).is_err());
    assert!(file.is_file());
}

#[test]
fn pk_22_a_folder_that_an_installation_has_begun_to_use_stays_ours() {
    let _shared = handle_activity_shared();
    let folder = Folder::ours();
    folder.file("config.json", "x", SDDL_FILE);
    assert_eq!(own_folder::delete(&folder.0), Err(Stuck::NotEmpty));
    assert!(WindowsStorage::existing(folder.0.clone()).expect("ours").is_some());
    fs::remove_file(folder.0.join("config.json")).expect("remove");
    assert_eq!(own_folder::delete(&folder.0), Ok(()));
    assert!(!folder.0.exists());
}

#[test]
fn pk_9_our_own_folder_stays_ours() {
    let _shared = handle_activity_shared();
    let folder = Folder::ours();
    let file = folder.file("config.json", "x", SDDL_FILE);
    WindowsStorage::for_service(folder.0.clone()).expect("ours");
    // An administrator has opened it up. It is protected again, as before.
    apply_protected_dacl(&folder.0, "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)").expect("open it up");
    WindowsStorage::for_service(folder.0.clone()).expect("still ours");
    verify_path_custody(&folder.0, AclPolicy::ProtectedState, true).expect("protected again");
    assert!(file.is_file());
    // Given to a user, it is not.
    give_to_users(&folder.0);
    assert!(WindowsStorage::for_service(folder.0.clone()).is_err());
    // A folder that is gone and one that is forgotten.
    let gone = Folder::ours();
    clear_folder(&gone.0, &[]).expect("cleared");
    fs::remove_dir(&gone.0).expect("delete");
    assert!(WindowsStorage::existing(gone.0.clone()).expect("no error").is_none());
    let forgotten = Folder::ours();
    own_folder::forget(&forgotten.0);
    assert!(WindowsStorage::existing(forgotten.0.clone()).is_err());
}

#[test]
fn pk_22_a_console_removal_clears_the_folder_and_follows_no_link() {
    let _shared = handle_activity_shared();
    let (folder, other) = (removed_agent(), Folder::new());
    let keep = other.file("keep", "keep", SDDL_FILE);
    symlink_dir(&other.0, folder.0.join(r"jobs\one\link")).expect("link");
    finish(&folder.0).expect("cleared");
    assert!(!folder.0.exists());
    assert_eq!(fs::read_to_string(&keep).expect("untouched"), "keep", "a link was followed");
    assert_eq!(finish(&folder.0), Err(Refusal::RemovalIncomplete), "there is nothing to be sure about");
}

#[test]
fn pk_22_a_console_removal_deletes_nothing_where_somebody_else_could_have_left_the_mark() {
    let _shared = handle_activity_shared();
    // Without its proof, whatever the list says.
    for (what, sddl) in [
        ("our own list", SDDL_STATE_DIR),
        ("others may write", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1301bf;;;BU)"),
        ("others may read", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;BU)"),
        ("not protected", "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        ("under a condition", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(XA;;FA;;;BU;(Member_of {SID(BU)}))"),
    ] {
        let folder = removed_agent();
        own_folder::forget(&folder.0);
        apply_protected_dacl(&folder.0, sddl).expect("open it up");
        if what == "not protected" {
            let icacls = format!(r"{}\icacls.exe", windows_system_directory().expect("System32"));
            assert!(
                Command::new(icacls).arg(&folder.0).arg("/inheritance:e").output().expect("icacls").status.success()
            );
        }
        assert_eq!(finish(&folder.0), Err(Refusal::RemovalIncomplete), "{what}");
        assert!(folder.0.join("config.json").is_file() && folder.0.join(REMOVAL_MARK).is_file(), "{what}");
    }

    // A link to a folder that is ours.
    let (folder, link) = (removed_agent(), Folder::new());
    fs::remove_dir(&link.0).expect("make room");
    symlink_dir(&folder.0, &link.0).expect("link");
    assert_eq!(finish(&link.0), Err(Refusal::RemovalIncomplete));
    fs::remove_dir(&link.0).expect("the link");
    assert!(folder.0.join("config.json").is_file());

    // Without a mark a new installation has this PC.
    let folder = removed_agent();
    fs::remove_file(folder.0.join(REMOVAL_MARK)).expect("take the mark away");
    assert_eq!(finish(&folder.0), Err(Refusal::RemovalIncomplete));
    assert!(folder.0.join("config.json").is_file());
}

#[test]
fn pk_19_pk_22_a_folder_inside_that_a_user_could_change_is_not_entered() {
    let _shared = handle_activity_shared();
    // Made before ours was protected, by a user who can still change its list and turn it into a link at any moment.
    let folder = removed_agent();
    let theirs = folder.0.join("theirs");
    fs::create_dir(&theirs).expect("folder");
    let file = theirs.join("a");
    fs::write(&file, "keep").expect("write");
    for sddl in [
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
        // Enough to turn an empty folder into a junction.
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x100;;;BU)",
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
    ] {
        apply_protected_dacl(&theirs, sddl).expect("list");
        if sddl.ends_with("(A;OICI;FA;;;BA)") {
            give_to_users(&theirs);
        }
        assert_eq!(clear_folder(&folder.0, &[REMOVAL_MARK]), Err(Stuck::NotOurs), "{sddl}");
        assert!(file.is_file(), "it was entered: {sddl}");
    }
    assert!(!folder.0.join("config.json").exists(), "the rest goes");
    // An empty one goes as any other.
    fs::remove_file(&file).expect("remove");
    assert_eq!(clear_folder(&folder.0, &[REMOVAL_MARK]), Ok(()));
    assert!(!theirs.exists());
}

#[test]
fn pk_22_nobody_takes_the_mark_away_while_a_removal_deletes() {
    let _shared = handle_activity_shared();
    let folder = removed_agent();
    // Something holds a file open, so the removal goes on for a while.
    let held = fs::OpenOptions::new().read(true).share_mode(1).open(folder.0.join("config.json")).expect("hold");
    let root = folder.0.clone();
    let removal = thread::spawn(move || finish(&root));
    let started = Instant::now();
    while folder.0.join("jobs").exists() {
        assert!(started.elapsed() < Duration::from_secs(20), "it deletes nothing");
        thread::sleep(Duration::from_millis(5));
    }
    let storage = WindowsStorage::for_service(folder.0.clone()).expect("storage");
    assert!(storage.remove_file(REMOVAL_MARK).is_err(), "an installation took the mark away in the middle");
    drop(held);
    // A scanner that reads the mark at the wrong moment only delays the end.
    let scanner = fs::OpenOptions::new().read(true).share_mode(7).open(folder.0.join(REMOVAL_MARK));
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_secs(1));
        drop(scanner);
    });
    removal.join().expect("ended").expect("cleared");
    release.join().expect("released");
    assert!(!folder.0.exists());
}

#[test]
fn pk_19_a_removal_that_cannot_write_its_mark_still_leaves_no_keys_and_no_identity() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let storage = WindowsStorage::for_admin_dir(folder.0.clone()).expect("storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(folder.0.join("keys")).expect("keys");
    keys.store_seed(KeySlot::Active, &[7; 32]).expect("a key");
    write_atomic(&storage, IDENTITY_CACHE_PATH, b"{}", &OsRandom).expect("an identity");
    // A folder in its place stands for a disk that is full.
    fs::create_dir(folder.0.join(REMOVAL_MARK)).expect("in the way");
    let action = begin_windows_remote_uninstall(None, &storage, &keys, None);
    assert!(matches!(action, LocalUninstallAction::Failed(_)), "{action:?}");
    assert!(matches!(keys.load_seed(KeySlot::Active), Ok(None)), "the key is still there");
    assert!(!folder.0.join(IDENTITY_CACHE_PATH).exists(), "the identity is still there");
    assert!(folder.0.exists(), "without a mark nothing else is deleted");
}

#[test]
fn pk_18_what_another_program_schedules_meanwhile_is_not_lost() {
    let _shared = handle_activity_shared();
    let key = format!(r"SOFTWARE\OwnRMM-test-msi-{}", std::process::id());
    let reg = format!(r"{}\reg.exe", windows_system_directory().expect("System32"));
    let set = |entries: &str| {
        let args = ["add", &format!(r"HKLM\{key}"), "/v", "T", "/t", "REG_MULTI_SZ", "/d", entries, "/f"];
        assert!(Command::new(&reg).args(args).output().expect("reg.exe").status.success());
    };
    set(r"ours\0theirs");
    let mut looks = 0;
    let done = rewrite_hklm_multi_sz(&key, "T", |raw| {
        looks += 1;
        if looks == 1 {
            set(r"ours\0theirs\0new");
        }
        let text = String::from_utf16_lossy(raw);
        let kept: Vec<_> = text.split('\0').filter(|entry| !entry.is_empty() && *entry != "ours").collect();
        Some(kept.iter().flat_map(|entry| entry.encode_utf16().chain([0])).chain([0]).collect())
    });
    let left = read_hklm_multi_sz(&key, "T").expect("readable");
    // One that never keeps still stops the installation, and nobody's entry is written over.
    let mut count = 0;
    let never = rewrite_hklm_multi_sz(&key, "T", |_| {
        count += 1;
        set(&format!(r"theirs\0{count}"));
        Some(vec![0x78, 0, 0])
    });
    let last = read_hklm_multi_sz(&key, "T").expect("readable");
    let _ = Command::new(&reg).args(["delete", &format!(r"HKLM\{key}"), "/f"]).output();
    done.expect("written");
    assert_eq!(left, Some(vec!["theirs".to_owned(), "new".to_owned()]));
    assert!(never.is_err());
    assert_eq!(last, Some(vec!["theirs".to_owned(), count.to_string()]));
}

/// Opens a file as a scanner does and closes it after this long. `share` 7 lets others delete it, 1 does not.
fn scan(path: PathBuf, share: u32, milliseconds: u64) -> thread::JoinHandle<()> {
    let open = fs::OpenOptions::new().read(true).share_mode(share).open(&path).expect("a scanner opens it");
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(milliseconds));
        drop(open);
    })
}

#[test]
fn pk_21_what_a_scanner_has_open_is_deleted_a_moment_later() {
    let _shared = handle_activity_shared();
    for share in [1, 7] {
        let folder = removed_agent();
        let started = Instant::now();
        let scanners = ["config.json", REMOVAL_MARK, PROOF_FILE_NAME, r"jobs\one\a b.txt"]
            .map(|name| scan(folder.0.join(name), share, 1_000));
        assert_eq!(erase_folder(&folder.0), Ok(()), "{share}");
        assert!(!folder.0.exists());
        if share == 1 {
            assert!(started.elapsed() >= Duration::from_secs(1), "nobody could delete them before");
        }
        scanners.into_iter().for_each(|scanner| scanner.join().expect("ended"));
    }
}

/// A program that runs and that a scanner has open makes room a moment later, also where an older one was moved aside.
#[test]
fn pk_18_a_program_that_runs_makes_room_for_the_old_one() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let (exe, aside) = (folder.0.join("ping.exe"), folder.0.join("ping.exe.undone"));
    fs::copy(Path::new(&windows_system_directory().expect("system")).join("ping.exe"), &exe).expect("a program");
    fs::write(&aside, "left over").expect("write");
    let mut runs = Command::new(&exe).args(["-n", "60", "127.0.0.1"]).stdout(Stdio::null()).spawn().expect("it runs");
    let started = Instant::now();
    let scanner = scan(exe.clone(), 1, 1_000);
    let done = set_aside(&exe, &aside);
    let waited = started.elapsed();
    fs::write(&exe, "the old one").expect("the place is free");
    let _ = runs.kill();
    let _ = runs.wait();
    scanner.join().expect("ended");
    assert_eq!(done, Ok(()));
    assert!(waited >= Duration::from_secs(1), "nobody could rename it before");
}

#[test]
fn pk_21_what_is_refused_for_another_reason_is_not_tried_again() {
    let _shared = handle_activity_shared();
    let folder = removed_agent();
    let theirs = folder.0.join("theirs");
    fs::create_dir(&theirs).expect("folder");
    fs::write(theirs.join("a"), "keep").expect("write");
    give_to_users(&theirs);
    // A file that is in use all the while does not hide it.
    let held = fs::OpenOptions::new().read(true).share_mode(1).open(folder.0.join("config.json")).expect("hold");
    let started = Instant::now();
    assert_eq!(erase_folder(&folder.0), Err(Stuck::NotOurs));
    assert!(started.elapsed() < Duration::from_secs(10), "it waited: {:?}", started.elapsed());
    assert!(folder.0.join(REMOVAL_MARK).is_file(), "the mark stays with what is left");
    drop(held);
    let said = Stopped::by(Refusal::RemovalIncomplete, Stuck::Refused(1314)).to_string();
    assert!(said.starts_with(&Refusal::RemovalIncomplete.to_string()) && said.ends_with("(error 1314)."), "{said}");
}

#[test]
fn pk_21_in_use_is_told_from_access_denied() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    // Nobody has it open. A refusal has another reason then.
    let path = folder.file("free", "x", SDDL_FILE);
    assert_eq!(why(&path, ERROR_ACCESS_DENIED), Stuck::Refused(ERROR_ACCESS_DENIED));
    // Open, also in a way that lets others do everything.
    for share in [1, 7] {
        let open = fs::OpenOptions::new().read(true).share_mode(share).open(&path).expect("open");
        assert_eq!(why(&path, ERROR_ACCESS_DENIED), Stuck::InUse, "{share}");
        drop(open);
    }
    // Deleted the old way, the name stays until the last one has closed it.
    let open = fs::OpenOptions::new().access_mode(GENERIC_READ | DELETE).share_mode(7).open(&path).expect("open");
    let gone = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `open` is open for deleting, and `gone` is the structure that the class names, one byte long.
    let marked = unsafe {
        SetFileInformationByHandle(open.as_raw_handle().cast(), FileDispositionInfo, (&raw const gone).cast(), 1)
    };
    assert_ne!(marked, 0);
    assert_eq!(why(&path, ERROR_ACCESS_DENIED), Stuck::InUse, "it waits for its deletion");
    assert_eq!(remove(&path), Err(Stuck::InUse));
    drop(open);
    assert_eq!(remove(&path).map(drop), Ok(()));
    // A program that runs.
    let path = folder.0.join("runs.exe");
    fs::copy(format!(r"{}\ping.exe", windows_system_directory().expect("System32")), &path).expect("copy");
    let mut program =
        Command::new(&path).args(["-n", "60", "127.0.0.1"]).stdout(Stdio::null()).spawn().expect("it starts");
    assert_eq!(remove(&path), Err(Stuck::InUse), "it runs");
    program.kill().expect("end it");
    program.wait().expect("ended");
    assert_eq!(Patience::new().repeat(Stuck::in_use, || remove(&path)).map(drop), Ok(()));
}

#[test]
fn pk_15_the_undo_record_goes_although_a_scanner_has_it_open() {
    let _shared = handle_activity_shared();
    for share in [1, 7] {
        let folder = Folder::new();
        let storage = WindowsStorage::for_admin_dir(folder.0.clone()).expect("storage");
        for name in ["setup-undo/record", "setup-undo/config.json"] {
            write_atomic(&storage, name, b"x", &OsRandom).expect("write");
        }
        let scanners = ["record", "config.json"].map(|name| scan(folder.0.join("setup-undo").join(name), share, 500));
        assert_eq!(msi_setup::drop_undo(&storage), Ok(()), "{share}");
        assert!(!folder.0.join("setup-undo").exists(), "{share}");
        scanners.into_iter().for_each(|scanner| scanner.join().expect("ended"));
    }
}

#[test]
fn f586_pk_18_6_windows_put_kept_back_preserves_locked_kept_file_and_recovers_after_release() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let exe = folder.file("ownrmm-agent.exe", "reverted-program", SDDL_PROGRAM_FILE);
    let kept = folder.file("ownrmm-agent.exe.kept", "intervening-program", SDDL_PROGRAM_FILE);

    // Hold `.kept` open with share_mode(0) so `read_program(&kept)` fails until released.
    let locked = fs::OpenOptions::new().read(true).share_mode(0).open(&kept).expect("lock kept");
    let outcome = put_kept_back(&exe);
    let KeptRestore::Unresolved { preserve } = outcome else {
        panic!("expected Unresolved when .kept is locked, got {outcome:?}");
    };
    assert_eq!(preserve, vec![kept.clone()]);
    settle(&exe, &preserve).expect("settle preserves locked .kept");
    drop(locked);
    assert_eq!(fs::read_to_string(&kept).expect("kept survived settle"), "intervening-program");
    assert_eq!(fs::read_to_string(&exe).expect("exe untouched"), "reverted-program");

    // Once the lock releases, `put_kept_back` restores `.kept` onto `exe` and `settle` removes `.undone`.
    assert_eq!(put_kept_back(&exe), KeptRestore::Restored);
    settle(&exe, &[]).expect("settle clears .undone");
    assert_eq!(fs::read_to_string(&exe).expect("restored exe"), "intervening-program");
    assert!(!kept.exists() && !exe.with_extension(UNDONE_EXTENSION).exists());
}

#[test]
fn p5_6_pk_1_settle_preserves_regular_notices_and_removal_clears_it() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let exe = folder.file("ownrmm-agent.exe", "agent-program", SDDL_PROGRAM_FILE);
    let notices = folder.file(NOTICES_FILE, "OwnRMM third-party notices\n", SDDL_PROGRAM_FILE);
    let stray = folder.file("stray.tmp", "delete-me", SDDL_PROGRAM_FILE);

    settle(&exe, &[]).expect("settle preserves regular THIRD-PARTY-NOTICES.txt");
    assert!(exe.is_file());
    assert_eq!(fs::read_to_string(&notices).expect("notices survived settle"), "OwnRMM third-party notices\n");
    assert!(!stray.exists(), "stray file removed by settle");

    // MSI removal cleanup (`clean_program_dir_non_removal`) removes THIRD-PARTY-NOTICES.txt too.
    clean_program_dir_non_removal(Some(&folder.0));
    assert!(!notices.exists(), "removal cleanup deletes THIRD-PARTY-NOTICES.txt");
}

#[test]
fn q266_pk_13_pk_21_hklm_fallback_removal_marker_write_check_and_clear() {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, RegDeleteKeyExW, RegOpenKeyExW,
        RegSetValueExW,
    };

    let _shared = handle_activity_shared();
    let test_key = format!(r"SOFTWARE\OwnRMM-Test-Removal-{}", std::process::id());
    let first = PathBuf::from(r"C:\ProgramData\OwnRMM-Test-A\");
    let first_same = PathBuf::from(r"c:\programdata\ownrmm-test-a");
    let second = PathBuf::from(r"C:\ProgramData\OwnRMM-Test-B");

    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(key_w) = to_wide_null(&self.0) {
                // SAFETY: `key_w` is NUL-terminated.
                unsafe {
                    let _ = RegDeleteKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), KEY_WOW64_64KEY, 0);
                }
            }
        }
    }
    let _cleanup = Cleanup(test_key.clone());

    assert_eq!(removal_mark::has_in(&test_key, &first), Ok(false));
    removal_mark::write_in(&test_key, &first).expect("write first marker");
    assert_eq!(removal_mark::has_in(&test_key, &first), Ok(true));
    assert_eq!(removal_mark::has_in(&test_key, &first_same), Ok(true));
    assert_eq!(removal_mark::has_in(&test_key, &second), Ok(false));

    // Write a non-string (`REG_DWORD`) value under `second` to prove fail-closed value-existence check.
    let key_w = to_wide_null(&test_key).expect("key");
    let second_name = removal_mark::normalized_value_name(&second).expect("name");
    let second_w = to_wide_null(&second_name).expect("wide name");
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key_w` is NUL-terminated.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut raw) };
    assert_eq!(rc, ERROR_SUCCESS);
    let hkey = super::super::registry::OwnedHkey::new(raw);
    let dword = 1u32.to_le_bytes();
    // SAFETY: `hkey` is open for writing and `dword` is 4 bytes.
    let set_rc = unsafe { RegSetValueExW(hkey.raw(), second_w.as_ptr(), 0, REG_DWORD, dword.as_ptr(), 4) };
    assert_eq!(set_rc, ERROR_SUCCESS);
    drop(hkey);
    assert_eq!(removal_mark::has_in(&test_key, &second), Ok(true), "non-REG_SZ value must still count as marked");

    // Clearing `first` preserves the key while `second` still exists.
    removal_mark::clear_in(&test_key, &first_same).expect("clear first");
    assert_eq!(removal_mark::has_in(&test_key, &first), Ok(false));
    assert_eq!(removal_mark::has_in(&test_key, &second), Ok(true));
    assert_eq!(hklm_key_exists(&test_key), Ok(true));

    // Clearing `second` deletes the now-empty key as well.
    removal_mark::clear_in(&test_key, &second).expect("clear second");
    assert_eq!(removal_mark::has_in(&test_key, &second), Ok(false));
    assert_eq!(hklm_key_exists(&test_key), Ok(false));
}

#[test]
fn q246_pk_18_windows_immediate_rollback_staging_held_fallback_and_way_back_validation() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let exe = folder.file("ownrmm-agent.exe", "new-replacement-bytes", SDDL_PROGRAM_FILE);
    let way_back = folder.file("TB9999.tmp", "previous-agent-bytes", SDDL_PROGRAM_FILE);
    let aside = exe.with_extension(UNDONE_EXTENSION);
    let rollback_exe = exe.with_file_name(ROLLBACK_PROGRAM_FILE);

    // 1. Write and validate `.back` record (including rejecting traversal/separators).
    write_way_back_record(&exe, "TB9999.tmp").expect("write valid .back");
    assert_eq!(recorded(&exe), Some(way_back.clone()));
    assert!(write_way_back_record(&exe, r"..\escape.exe").is_err());
    fs::write(exe.with_extension(WAY_BACK_EXTENSION), r"..\escape.exe").expect("corrupt .back");
    assert_eq!(recorded(&exe), None, "malicious .back content must be ignored");
    write_way_back_record(&exe, "TB9999.tmp").expect("restore valid .back");

    // 2. While `ownrmm-agent.exe` is held open against deletion/rename (`FILE_SHARE_READ` only),
    //    `restore_waiting_program` stages a custody-verified `ownrmm-agent.rollback.exe` and keeps `way_back` intact.
    let held = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&exe).expect("hold exe");
    let mut ops = WindowsRollbackOps;
    let outcome = msi_setup::restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, false, &mut ops);
    assert_eq!(
        outcome,
        RollbackRestore::RunningRollbackCopy { way_back: way_back.clone(), rollback_exe: rollback_exe.clone() }
    );
    assert_eq!(fs::read_to_string(&rollback_exe).expect("read rollback copy"), "previous-agent-bytes");
    assert_eq!(fs::read_to_string(&way_back).expect("way_back stays intact"), "previous-agent-bytes");
    assert!(verify_path_custody(&rollback_exe, AclPolicy::ProgramBinary, true).is_ok());
    // `.held` fresh check round-trips the image hash and clears cleanly.
    let img = Sha256Hex::of(b"new-replacement-bytes");
    write_held(&exe, img);
    assert!(fresh_held(&exe, Some(img)));
    assert!(!fresh_held(&exe, Some(Sha256Hex::of(b"other"))));
    clear_held(&exe);
    assert!(!fresh_held(&exe, None));
    drop(held);

    // 3. Once the hold releases, `restore_waiting_program` copies `way_back` onto `exe` in place while keeping
    //    `way_back` intact until the caller clears `PendingFileRenameOperations` and calls `settle`.
    let outcome = msi_setup::restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, false, &mut ops);
    assert_eq!(outcome, RollbackRestore::RestoredInPlace);
    assert_eq!(fs::read_to_string(&exe).expect("restored exe"), "previous-agent-bytes");
    assert_eq!(fs::read_to_string(&way_back).expect("way_back survives until settle"), "previous-agent-bytes");
    assert!(verify_path_custody(&exe, AclPolicy::ProgramBinary, true).is_ok());
}

#[test]
fn q246_pk_18_canonical_startup_reconciliation_removes_undone_and_rollback_and_refuses_reparse_points() {
    let _shared = handle_activity_shared();
    let folder = Folder::new();
    let exe = folder.file("ownrmm-agent.exe", "canonical-agent-bytes", SDDL_PROGRAM_FILE);
    let undone = exe.with_extension(UNDONE_EXTENSION);
    let rollback = exe.with_file_name(ROLLBACK_PROGRAM_FILE);
    let back = exe.with_extension(WAY_BACK_EXTENSION);
    let kept = exe.with_extension(KEPT_EXTENSION);

    // 1. Even while Windows Installer still holds `_MSIExecute` (`installer_busy = true`, as during `StopServices`
    //    rollback), startup reconciliation removes a leftover regular `ownrmm-agent.exe.undone` (retrying briefly
    //    while a just-exiting `UndoRemoval` finishes unmapping it) while preserving `ownrmm-agent.exe`.
    folder.file("ownrmm-agent.exe.undone", "previous-mapped-image", SDDL_PROGRAM_FILE);
    let releaser = scan(undone.clone(), 1, 150);
    assert!(clean_canonical_leftovers(&exe, true, STARTUP_UNDONE_WAIT));
    releaser.join().expect("releaser");
    assert!(!undone.exists(), ".undone should be removed before SERVICE_RUNNING");
    assert_eq!(fs::read_to_string(&exe).expect("canonical exe preserved"), "canonical-agent-bytes");

    // 2. When `ownrmm-agent.exe.kept` is present (`KeptRestore::Unresolved`), `.undone` stays untouched.
    folder.file("ownrmm-agent.exe.undone", "kept-sibling", SDDL_PROGRAM_FILE);
    folder.file("ownrmm-agent.exe.kept", "intervening-agent", SDDL_PROGRAM_FILE);
    assert!(!clean_canonical_leftovers(&exe, true, Duration::ZERO));
    assert!(undone.is_file(), ".undone must stay while .kept exists");
    fs::remove_file(&kept).expect("remove kept");

    // 3. While `installer_busy = true`, `ownrmm-agent.rollback.exe` and `.back` wait for installer idle, while
    //    `.undone` is still cleaned immediately; once `installer_busy = false`, all leftovers are removed.
    folder.file(ROLLBACK_PROGRAM_FILE, "rollback-copy", SDDL_PROGRAM_FILE);
    folder.file("ownrmm-agent.exe.back", "TB1234.tmp", SDDL_PROGRAM_FILE);
    assert!(!clean_canonical_leftovers(&exe, true, Duration::ZERO));
    assert!(!undone.exists());
    assert!(rollback.is_file() && back.is_file(), "rollback/back wait while installer is busy");
    assert!(clean_canonical_leftovers(&exe, false, Duration::ZERO));
    assert!(!rollback.exists() && !back.exists());
    assert_eq!(fs::read_to_string(&exe).expect("canonical exe preserved"), "canonical-agent-bytes");

    // 4. Reparse points in place of `.undone` or `ownrmm-agent.rollback.exe` are refused (neither link nor target is
    //    deleted or followed).
    let other = Folder::new();
    let victim = other.file("victim.txt", "do-not-delete", SDDL_FILE);
    symlink_file(&victim, &undone).expect("symlink undone");
    symlink_file(&victim, &rollback).expect("symlink rollback");
    assert!(!clean_canonical_leftovers(&exe, false, Duration::ZERO));
    assert!(fs::symlink_metadata(&undone).is_ok(), "reparse .undone must be refused, not deleted");
    assert!(fs::symlink_metadata(&rollback).is_ok(), "reparse rollback must be refused, not deleted");
    assert_eq!(fs::read_to_string(&victim).expect("target untouched"), "do-not-delete");
    assert_eq!(fs::read_to_string(&exe).expect("canonical exe untouched"), "canonical-agent-bytes");
    fs::remove_file(&undone).expect("remove symlink undone");
    fs::remove_file(&rollback).expect("remove symlink rollback");
}
