//! Built-in native Windows inventory delivery verification suite (`P1.6f`, `IN-1` to `IN-15`, `PR-163` to
//! `PR-167`, `TM-9`, `TM-39`, `TM-40`).
//!
//! Exercises the real [`WindowsAgentDriver`] (background worker collecting all 7 native Windows sections),
//! [`WindowsStorage`] (Win32 ACL-checked atomic writes), [`WindowsDpapiKeyCustody`], [`AgentLoop`], and
//! [`SectionAssembler`] over an in-process loopback `ChannelTransport` (zero listening sockets, zero `dev-ca`,
//! zero OS mutations) so CI's `Rust gate (Windows)` and clean Windows 10/11/Server lab VMs verify the exact
//! shipped `+crt-static` agent binary under `NT AUTHORITY\SYSTEM`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::agent::{
    AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, ChannelTransport, LoopStep, OpenedChannel,
};
use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, ServerTimeEstimator};
use ownrmm_agent_core::inventory::{INVENTORY_STATE_PATH, InventoryStore, RecordOutcome};
use ownrmm_agent_core::os::AgentDriver;
use ownrmm_agent_core::store::write_atomic;
use ownrmm_agent_core::transport::{EnrollResult, TransportError};
use ownrmm_proto::channel::{AgentFrame, Framed, HeartbeatAck, ServerFrame, Welcome, decode_agent_frame};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken};
use ownrmm_proto::inventory::{
    AssemblyOutcome, CompletedSection, INVENTORY_ASSEMBLY_TIMEOUT_MS, INVENTORY_FEATURE, InventoryAck,
    InventoryAckStatus, InventoryChunk, InventorySection, InventorySectionData, InventoryTimeSource, ObservationStatus,
    Observed, SectionAssembler, SoftwareArch, SoftwareInventory, SoftwarePackage, SoftwareScope, SoftwareSource,
    StoredSectionState, UnloadedProfilesSummary, section_hash,
};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::sign::SigningKey;

use super::acl::{
    AclPolicy, CustodyError, SDDL_STATE_DIR, create_protected_dir, ensure_protected_dir,
    ensure_system_only_dir_for_install, is_current_process_local_system, open_no_follow, verify_ancestors,
    verify_path_custody,
};
use super::dpapi::WindowsDpapiKeyCustody;
use super::driver::{ServiceSignal, WindowsAgentDriver};
use super::inspect::{current_pid, current_process_handle_count, process_listening_ports, process_session_id};
use super::storage::WindowsStorage;

/// Secret-free summary returned by [`verify_inventory_delivery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryDeliveryVerifyReport {
    /// Whether the current process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` under SCM/Session 0 scheduled task).
    pub session_id: u32,
    /// Number of distinct real Windows sections delivered and reassembled (must be 7).
    pub sections_delivered: u32,
    /// Number of real Windows sections whose canonical payload exceeded 32 KiB (> 1 chunk).
    pub multi_chunk_sections: u32,
    /// Number of real Windows sections that hashed identically and skipped sending on routine collection.
    pub unchanged_routine_skipped: u32,
    /// Number of real Windows sections acknowledged as `unchanged` on the 24h daily refresh.
    pub daily_refresh_unchanged: u32,
    /// Number of duplicate history rows written during the daily refresh (must be 0).
    pub daily_refresh_history_duplicates: u32,
    /// Whether the multi-chunk daily refresh stopped after chunk 0 `unchanged` (`IN-9`).
    pub multi_chunk_stopped_at_chunk_0: bool,
    /// Whether a dropped `inventory.ack` recovered cleanly across `AgentLoop` restart with 0 duplicates.
    pub lost_ack_recovered: bool,
    /// Number of duplicate history entries after lost-ack + offline double-change coalescing (must be 0).
    pub offline_double_change_duplicates: u32,
    /// Listening TCP ports owned by this process (must be 0, `TM-9`).
    pub listening_tcp_ports: usize,
    /// Bound UDP ports owned by this process (must be 0, `TM-9`).
    pub bound_udp_ports: usize,
    /// OS handle count before running the verification suite.
    pub handles_before: u32,
    /// OS handle count after running the verification suite.
    pub handles_after: u32,
}

#[derive(Debug, Clone)]
struct StoredRow {
    generation: u64,
    section_sha256: Sha256Hex,
}

#[derive(Debug, Default)]
struct LoopbackServerState {
    current: BTreeMap<InventorySection, StoredRow>,
    history: BTreeMap<InventorySection, Vec<StoredRow>>,
    chunks_received: Vec<InventoryChunk>,
    drop_ack_and_close_on: Option<(InventorySection, u64)>,
    server_now_ms: u64,
}

impl LoopbackServerState {
    fn stored(&self, sec: InventorySection) -> Option<StoredSectionState> {
        self.current
            .get(&sec)
            .map(|r| StoredSectionState { generation: r.generation, section_sha256: r.section_sha256 })
    }

    fn commit(&mut self, completed: &CompletedSection) -> InventoryAck {
        let row = StoredRow { generation: completed.generation, section_sha256: completed.section_sha256 };
        if let Some(prev) = self.current.get(&completed.section)
            && prev.section_sha256 == completed.section_sha256
        {
            self.current.insert(completed.section, row);
            return InventoryAck {
                section: completed.section,
                generation: completed.generation,
                section_sha256: completed.section_sha256,
                status: InventoryAckStatus::Unchanged,
                missing_chunks: Vec::new(),
                accepted_generation: Some(completed.generation),
                accepted_sha256: None,
                reason: None,
            };
        }
        self.current.insert(completed.section, row.clone());
        self.history.entry(completed.section).or_default().push(row);
        InventoryAck {
            section: completed.section,
            generation: completed.generation,
            section_sha256: completed.section_sha256,
            status: InventoryAckStatus::Accepted,
            missing_chunks: Vec::new(),
            accepted_generation: Some(completed.generation),
            accepted_sha256: None,
            reason: None,
        }
    }
}

struct LoopbackSession {
    state: Arc<Mutex<LoopbackServerState>>,
    assembler: SectionAssembler,
    outgoing: VecDeque<ChannelEvent>,
    server_seq: u64,
    limits: EffectiveLimits,
    open: bool,
    started: Instant,
    idle_since: Option<Instant>,
    min_acked_sections: usize,
    acks_sent: usize,
    deadline: Duration,
    signal: Arc<ServiceSignal>,
}

impl fmt::Debug for LoopbackSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackSession").field("open", &self.open).field("acks_sent", &self.acks_sent).finish()
    }
}

impl LoopbackSession {
    fn push_frame(&mut self, re: Option<u64>, frame: ServerFrame) {
        let seq = self.server_seq;
        self.server_seq += 1;
        if let Ok(bytes) = (Framed { seq, re, frame }).encode(&self.limits) {
            self.outgoing.push_back(ChannelEvent::Text(bytes));
        }
    }
}

impl ChannelSession for LoopbackSession {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        let framed = decode_agent_frame(text, &self.limits).map_err(|_| TransportError::ProtocolEncode)?;
        match framed.frame {
            AgentFrame::Hello(_) => {}
            AgentFrame::Heartbeat(_) => {
                let now = self.state.lock().map_or(1_760_000_000_000, |s| s.server_now_ms);
                self.push_frame(Some(framed.seq), ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: now }));
            }
            AgentFrame::InventoryChunk(chunk) => {
                self.idle_since = None;
                let mut st = self.state.lock().map_err(|_| TransportError::ProtocolEncode)?;
                st.chunks_received.push(chunk.clone());
                let stored = st.stored(chunk.section);
                let sec = chunk.section;
                let gen_v = chunk.generation;
                let now_mono = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(0);
                let outcome = self.assembler.accept_chunk(chunk, stored, now_mono, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
                let (ack, completed) = match outcome {
                    AssemblyOutcome::Ack(ack) => {
                        let done = matches!(ack.status, InventoryAckStatus::Unchanged);
                        (ack, done)
                    }
                    AssemblyOutcome::Complete(c) => (st.commit(&c), true),
                };
                if completed && st.drop_ack_and_close_on == Some((sec, gen_v)) {
                    st.drop_ack_and_close_on = None;
                    drop(st);
                    self.outgoing.push_back(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
                    return Ok(());
                }
                if completed {
                    self.acks_sent += 1;
                }
                drop(st);
                self.push_frame(Some(framed.seq), ServerFrame::InventoryAck(ack));
            }
            _ => {}
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if let Some(ev) = self.outgoing.pop_front() {
            if matches!(ev, ChannelEvent::Closed { .. }) {
                self.open = false;
                self.signal.request_shutdown();
            }
            return Ok(ev);
        }
        if self.started.elapsed() >= self.deadline {
            self.open = false;
            self.signal.request_shutdown();
            return Ok(ChannelEvent::Closed { code: Some(1000), reason: "deadline".to_owned() });
        }
        if self.acks_sent >= self.min_acked_sections {
            let idle = self.idle_since.get_or_insert_with(Instant::now);
            if idle.elapsed() >= Duration::from_millis(250) {
                self.open = false;
                self.signal.request_shutdown();
                return Ok(ChannelEvent::Closed { code: Some(1000), reason: "done".to_owned() });
            }
        }
        thread::sleep(timeout.min(Duration::from_millis(25)));
        Ok(ChannelEvent::Timeout)
    }

    fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.open = false;
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.open
    }
}

#[derive(Debug)]
struct LoopbackTransport {
    state: Arc<Mutex<LoopbackServerState>>,
    device_id: Id,
    next_min_acks: usize,
    session_deadline: Duration,
    signal: Arc<ServiceSignal>,
}

impl ChannelTransport for LoopbackTransport {
    fn enroll(
        &mut self,
        _signing_key: &SigningKey,
        _token: &EnrollmentToken,
        _facts: EnrollFacts,
    ) -> Result<EnrollResult, TransportError> {
        let now = self.state.lock().map_or(1_760_000_000_000, |s| s.server_now_ms);
        Ok(EnrollResult::Enrolled(EnrollResponse { device_id: self.device_id.clone(), server_time_ms: now }))
    }

    fn open_channel(
        &mut self,
        _signing_key: &SigningKey,
        _device_id: &Id,
        _agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, TransportError> {
        let now = self.state.lock().map_or(1_760_000_000_000, |s| s.server_now_ms);
        let session_id =
            Id::parse("03030303-0303-0303-0303-030303030303").map_err(|_| TransportError::ProtocolEncode)?;
        let welcome = Welcome {
            session_id,
            server_time_ms: now,
            heartbeat_interval_s: 60,
            limits: Limits::default(),
            features: vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()],
        };
        time_estimator
            .on_welcome(welcome.server_time_ms, mono_clock.now_ms(), mono_clock.counts_sleep())
            .map_err(TransportError::InvalidServerTime)?;
        let effective_limits = welcome.limits.effective();
        let session = LoopbackSession {
            state: Arc::clone(&self.state),
            assembler: SectionAssembler::new(),
            outgoing: VecDeque::new(),
            server_seq: 1,
            limits: effective_limits,
            open: true,
            started: Instant::now(),
            idle_since: None,
            min_acked_sections: self.next_min_acks,
            acks_sent: 0,
            deadline: self.session_deadline,
            signal: Arc::clone(&self.signal),
        };
        Ok(OpenedChannel { session: Box::new(session), welcome, effective_limits })
    }
}

fn wait_collection_complete(agent: &mut AgentLoop, driver: &mut WindowsAgentDriver) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while agent.is_inventory_collecting() {
        if Instant::now() >= deadline {
            return Err("timed out waiting for Windows background inventory collector".to_owned());
        }
        if agent.poll_inventory_now(driver) {
            thread::sleep(Duration::from_millis(25));
        }
    }
    Ok(())
}

/// Runs the native Windows inventory-delivery verification suite inside `state_dir` using the real
/// [`WindowsAgentDriver`], [`WindowsStorage`], [`WindowsDpapiKeyCustody`], [`AgentLoop`], and
/// [`SectionAssembler`] (`P1.6f`).
///
/// # Errors
///
/// Returns an error string describing the first failed custody or delivery invariant.
pub fn verify_inventory_delivery(
    state_dir: &Path,
    check_ancestors_admin_only: bool,
) -> Result<InventoryDeliveryVerifyReport, String> {
    let system = is_current_process_local_system().map_err(|e| format!("cannot check verification account: {e}"))?;
    let mut random = [0; 16];
    OsRandom.fill_bytes(&mut random).map_err(|_| "cannot name the verification folder".to_owned())?;
    crate::os::with_inventory_fixture(state_dir, system, u128::from_le_bytes(random), create_fixture_dir, |dir| {
        verify_in_fixture(dir, check_ancestors_admin_only)
    })
}

fn create_fixture_dir(path: &Path) -> Result<bool, String> {
    // DPAPI custody requires protected ancestors even with --allow-temp-ancestors. Check before writing.
    verify_ancestors(path, true).map_err(|e| format!("verification directory ancestry: {e}"))?;
    for parent in path.ancestors().skip(1) {
        // PK-9. Refuse marked service folders. Older installations may have no marker.
        match open_no_follow(&parent.join(crate::os::msi_setup::PROOF_FILE_NAME), 0) {
            Err(CustodyError::NotFound) => {}
            Ok(_) => return Err("choose a fresh --state-dir outside service state".to_owned()),
            Err(e) => return Err(format!("cannot check verification directory parent: {e}")),
        }
    }
    if !create_protected_dir(path, SDDL_STATE_DIR).map_err(|e| format!("cannot create verification directory: {e}"))? {
        return Ok(false);
    }
    verify_path_custody(path, AclPolicy::ProtectedState, true)
        .map_err(|e| format!("cannot verify new directory: {e}"))?;
    Ok(true)
}

fn verify_in_fixture(
    state_dir: &Path,
    check_ancestors_admin_only: bool,
) -> Result<InventoryDeliveryVerifyReport, String> {
    let logs_dir = state_dir.join("logs");
    let keys_dir = state_dir.join("keys");
    ensure_protected_dir(&logs_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, check_ancestors_admin_only)
        .map_err(|e| format!("failed to secure logs dir: {e}"))?;
    ensure_system_only_dir_for_install(&keys_dir, check_ancestors_admin_only)
        .map_err(|e| format!("failed to secure keys dir: {e}"))?;

    let storage = if check_ancestors_admin_only {
        WindowsStorage::for_admin_dir(state_dir.to_path_buf())
    } else {
        WindowsStorage::for_dir_unchecked_ancestors(state_dir.to_path_buf())
    }
    .map_err(|e| format!("failed to open WindowsStorage: {e}"))?;
    let keys = WindowsDpapiKeyCustody::for_service(keys_dir)
        .map_err(|e| format!("failed to open SYSTEM DPAPI key custody (run as LocalSystem): {e}"))?;
    verify_inventory_delivery_with(state_dir, logs_dir, storage, keys)
}

/// Test-only entry point for CI Windows runners (elevated Administrator rather than `LocalSystem`), exercising
/// the exact same [`WindowsAgentDriver`], Win32 `WindowsStorage`, DPAPI key custody, and [`AgentLoop`].
#[cfg(test)]
pub fn verify_inventory_delivery_for_test(state_dir: &Path) -> Result<InventoryDeliveryVerifyReport, String> {
    let logs_dir = state_dir.join("logs");
    let keys_dir = state_dir.join("keys");
    ensure_protected_dir(state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false)
        .map_err(|e| format!("failed to secure state_dir: {e}"))?;
    ensure_protected_dir(&logs_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false)
        .map_err(|e| format!("failed to secure logs dir: {e}"))?;
    let storage = WindowsStorage::for_test_dir(state_dir.to_path_buf())
        .map_err(|e| format!("WindowsStorage::for_test_dir: {e}"))?;
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir)
        .map_err(|e| format!("WindowsDpapiKeyCustody::for_current_user_test: {e}"))?;
    verify_inventory_delivery_with(state_dir, logs_dir, storage, keys)
}

fn verify_inventory_delivery_with(
    state_dir: &Path,
    logs_dir: std::path::PathBuf,
    storage: WindowsStorage,
    keys: WindowsDpapiKeyCustody,
) -> Result<InventoryDeliveryVerifyReport, String> {
    let running_as_system = is_current_process_local_system().unwrap_or(false);
    let session_id = process_session_id(current_pid()).unwrap_or(u32::MAX);

    let token_path = state_dir.join("enroll.token");
    let token = EnrollmentToken::from_random(&[0x42u8; 32]);
    // Write `enroll.token` through `WindowsStorage` so it gets `SE_DACL_PROTECTED` (`AclPolicy::ProtectedState`).
    write_atomic(&storage, "enroll.token", token.expose().as_bytes(), &OsRandom)
        .map_err(|e| format!("failed to write protected enroll token: {e}"))?;

    let signal = Arc::new(ServiceSignal::new().map_err(|e| format!("ServiceSignal::new failed: {e}"))?);
    let mut driver =
        WindowsAgentDriver::new(storage, keys, logs_dir.join("agent.log"), token_path, Arc::clone(&signal));

    let handles_before = current_process_handle_count().map_err(|e| format!("handle count before: {e}"))?;

    let server_state = Arc::new(Mutex::new(LoopbackServerState {
        server_now_ms: 1_760_000_000_000,
        ..LoopbackServerState::default()
    }));
    let device_id = Id::parse("22222222-3333-4444-8555-666666666666").map_err(|e| format!("id: {e}"))?;
    let mut transport = LoopbackTransport {
        state: Arc::clone(&server_state),
        device_id: device_id.clone(),
        next_min_acks: 7,
        session_deadline: Duration::from_secs(45),
        signal,
    };

    let run_session = |agent: &mut AgentLoop,
                       driver: &mut WindowsAgentDriver,
                       transport: &mut LoopbackTransport,
                       min_acks: usize|
     -> Result<(), String> {
        let fresh = Arc::new(ServiceSignal::new().map_err(|e| format!("ServiceSignal::new failed: {e}"))?);
        driver.replace_signal(Arc::clone(&fresh));
        transport.signal = fresh;
        transport.next_min_acks = min_acks;
        let _ = agent.step(driver, transport);
        Ok(())
    };

    let mut cfg = AgentLoopConfig::new("lab-verify.invalid", Version::new(0, 1, 0));
    cfg.poll_slice_ms = 50;

    let mut agent = AgentLoop::open(cfg.clone(), &driver).map_err(|e| format!("AgentLoop::open failed: {e}"))?;
    // Clean any leftover state from an earlier run in the same scratch dir.
    let _ = agent.local_reset_identity(&mut driver);

    // 1. Enroll with real Windows DPAPI key custody + WindowsStorage.
    match agent.step(&mut driver, &mut transport) {
        LoopStep::Enrolled(id) if id == device_id => {}
        other => return Err(format!("expected Enrolled({device_id}), got {other:?}")),
    }

    // 2. Post-enrollment initial full send of all 7 REAL Windows inventory sections!
    //    Deliberately drop the `inventory.ack` for `readiness` gen 1 to prove real-Windows lost-ack recovery
    //    across an `AgentLoop` restart from `WindowsStorage`!
    {
        let mut st = server_state.lock().map_err(|_| "lock poisoned".to_owned())?;
        st.drop_ack_and_close_on = Some((InventorySection::Readiness, 1));
    }
    run_session(&mut agent, &mut driver, &mut transport, 7)?;

    // Reopen a fresh `AgentLoop` from `WindowsStorage` and reconnect to finish any sections left after the
    // dropped `readiness` ack!
    let mut agent = AgentLoop::open(cfg.clone(), &driver).map_err(|e| format!("reopen AgentLoop failed: {e}"))?;
    let readiness_sync_after_drop = agent
        .store()
        .inventory()
        .section(InventorySection::Readiness)
        .ok_or_else(|| "readiness state missing after restart".to_owned())?;
    if readiness_sync_after_drop.acked_generation.is_some() {
        return Err("readiness should still be unacknowledged after dropped inventory.ack".to_owned());
    }
    let remaining_pending = agent.store().inventory().pending_count();
    run_session(&mut agent, &mut driver, &mut transport, remaining_pending.max(1))?;

    let (sections_delivered, multi_chunk_sections, hist_counts_after_initial) = {
        let st = server_state.lock().map_err(|_| "lock poisoned".to_owned())?;
        let delivered = u32::try_from(st.current.len()).unwrap_or(0);
        if delivered != 7 {
            return Err(format!("expected 7 real Windows inventory sections delivered, got {delivered}"));
        }
        let mut multi_set = std::collections::BTreeSet::new();
        for c in &st.chunks_received {
            if c.chunk_count > 1 {
                multi_set.insert(c.section);
            }
        }
        let mut counts = BTreeMap::new();
        for sec in InventorySection::ALL {
            let n = st.history.get(&sec).map_or(0, Vec::len);
            if n != 1 {
                return Err(format!("expected 1 initial history row for {sec:?} (including lost-ack retry), got {n}"));
            }
            counts.insert(sec, n);
        }
        (delivered, u32::try_from(multi_set.len()).unwrap_or(0), counts)
    };
    let lost_ack_recovered = agent
        .store()
        .inventory()
        .section(InventorySection::Readiness)
        .is_some_and(|s| s.acked_generation == Some(1) && !s.needs_delivery());
    if !lost_ack_recovered {
        return Err("readiness was not acknowledged cleanly after lost-ack reconnect".to_owned());
    }

    // 3. Routine unchanged collection pass on real Windows: unchanged sections must skip sending!
    if !agent.collect_inventory_now(&mut driver, false) {
        return Err("failed to start routine Windows inventory collection".to_owned());
    }
    wait_collection_complete(&mut agent, &mut driver)?;
    let pending_after_routine = agent.store().inventory().pending_count();
    let unchanged_routine_skipped = 7u32.saturating_sub(u32::try_from(pending_after_routine).unwrap_or(7));
    if pending_after_routine > 0 {
        // Flush any genuinely volatile OS section before checking daily refresh.
        run_session(&mut agent, &mut driver, &mut transport, pending_after_routine)?;
    }

    // 4. 24-hour daily full refresh across all 7 real Windows sections (driven by AgentLoop's own 24h
    //    `due_by_server_time` trigger when server time advances by 24 hours + 60s margin for elapsed
    //    session time since `Welcome`)!
    {
        let mut st = server_state.lock().map_err(|_| "lock poisoned".to_owned())?;
        st.chunks_received.clear();
        st.server_now_ms = st.server_now_ms.saturating_add(86_400_000 + 60_000);
    }
    run_session(&mut agent, &mut driver, &mut transport, 7)?;

    let (daily_refresh_unchanged, daily_refresh_history_duplicates, multi_chunk_stopped_at_chunk_0) = {
        let st = server_state.lock().map_err(|_| "lock poisoned".to_owned())?;
        let daily_sections_sent: std::collections::BTreeSet<InventorySection> =
            st.chunks_received.iter().map(|c| c.section).collect();
        if daily_sections_sent.len() != 7 {
            return Err(format!(
                "24h daily full refresh must transmit all 7 sections, saw {} ({daily_sections_sent:?})",
                daily_sections_sent.len()
            ));
        }
        let mut dup_count = 0u32;
        let mut unchanged_count = 0u32;
        for sec in InventorySection::ALL {
            let before = hist_counts_after_initial.get(&sec).copied().unwrap_or(0);
            let after = st.history.get(&sec).map_or(0, Vec::len);
            if after == before {
                unchanged_count += 1;
            } else {
                // Only count as duplicate if consecutive hashes match.
                if let Some(rows) = st.history.get(&sec) {
                    for pair in rows.windows(2) {
                        if pair[0].section_sha256 == pair[1].section_sha256 {
                            dup_count += 1;
                        }
                    }
                }
            }
        }
        // Any multi-chunk unchanged section sent during daily refresh must only send chunk_index == 0 (`IN-9`).
        let mut stopped_at_0 = true;
        for sec in InventorySection::ALL {
            let before = hist_counts_after_initial.get(&sec).copied().unwrap_or(0);
            let after = st.history.get(&sec).map_or(0, Vec::len);
            if after == before {
                let sec_chunks: Vec<&InventoryChunk> = st.chunks_received.iter().filter(|c| c.section == sec).collect();
                if sec_chunks.iter().any(|c| c.chunk_count > 1 && c.chunk_index > 0) {
                    stopped_at_0 = false;
                }
            }
        }
        (unchanged_count, dup_count, stopped_at_0)
    };
    if daily_refresh_history_duplicates != 0 {
        return Err(format!("daily refresh produced {daily_refresh_history_duplicates} duplicate history entries"));
    }
    if !multi_chunk_stopped_at_chunk_0 {
        return Err("multi-chunk unchanged daily refresh sent chunks past chunk 0".to_owned());
    }

    // 5. Offline double-change coalescing on real `WindowsStorage` (proves Win32 atomic `.snap` overwrite,
    //    reopen durability, and zero duplicate history without modifying the Windows OS itself).
    let offline_double_change_duplicates = verify_offline_double_change_on_windows_storage(&driver)?;

    // 6. Clean `--reset-identity` removes `inventory.cache` and `inventory/` cleanly (`Q-55`).
    agent.local_reset_identity(&mut driver).map_err(|e| format!("local_reset_identity failed: {e}"))?;
    if driver.storage().read_file(INVENTORY_STATE_PATH, 1024).is_ok() {
        return Err("inventory.cache remained after local_reset_identity".to_owned());
    }

    let ports = process_listening_ports(current_pid()).map_err(|e| format!("list ports: {e}"))?;
    if !ports.is_empty() {
        return Err(format!(
            "TM-9 violation: agent opened listening ports tcp={:?} udp={:?}",
            ports.tcp_listening, ports.udp_bound
        ));
    }
    let handles_after = current_process_handle_count().map_err(|e| format!("handle count after: {e}"))?;

    Ok(InventoryDeliveryVerifyReport {
        running_as_system,
        session_id,
        sections_delivered,
        multi_chunk_sections,
        unchanged_routine_skipped,
        daily_refresh_unchanged,
        daily_refresh_history_duplicates,
        multi_chunk_stopped_at_chunk_0,
        lost_ack_recovered,
        offline_double_change_duplicates,
        listening_tcp_ports: ports.tcp_listening.len(),
        bound_udp_ports: ports.udp_bound.len(),
        handles_before,
        handles_after,
    })
}

fn verify_offline_double_change_on_windows_storage(driver: &WindowsAgentDriver) -> Result<u32, String> {
    let make_sw = |tag: &str| -> InventorySectionData {
        InventorySectionData::Software(Box::new(SoftwareInventory {
            packages: Observed::ok(vec![SoftwarePackage {
                name: format!("OwnRMM WinStorage {tag}"),
                version: format!("1.0-{tag}"),
                publisher: Some("OwnRMM".to_owned()),
                install_date_ms: Some(1_735_689_600_000),
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::RegistryUninstall,
                account_name: None,
                account_sid: None,
            }]),
            unloaded_profiles: UnloadedProfilesSummary {
                status: ObservationStatus::Ok,
                scanned_count: 0,
                failed_count: 0,
                detail: None,
            },
        }))
    };

    let mut store = InventoryStore::empty();
    let sw_v1 = make_sw("v1");
    let sw_v2 = make_sw("v2-lost-ack");
    let sw_v3 = make_sw("v3-offline-1");
    let sw_v4 = make_sw("v4-offline-2");

    // Record & ack v1 (gen 1), then record v2 (gen 2, ack lost), then offline double-change v3 -> v4 (gen 4).
    let out1 = store
        .record_collected(
            driver.storage(),
            &sw_v1,
            1_760_000_000_000,
            InventoryTimeSource::ServerEstimate,
            true,
            driver.rng(),
        )
        .map_err(|e| format!("record v1: {e}"))?;
    if !matches!(out1, RecordOutcome::Queued { generation: 1, changed: true }) {
        return Err(format!("unexpected v1 outcome: {out1:?}"));
    }
    let sha1 = store.section(InventorySection::Software).ok_or("missing sw")?.section_sha256;
    let _ = store
        .mark_acknowledged(
            driver.storage(),
            &InventoryAck {
                section: InventorySection::Software,
                generation: 1,
                section_sha256: sha1,
                status: InventoryAckStatus::Accepted,
                missing_chunks: Vec::new(),
                accepted_generation: Some(1),
                accepted_sha256: None,
                reason: None,
            },
            Some(1_760_000_000_000),
            false,
            driver.rng(),
        )
        .map_err(|e| format!("ack v1: {e}"))?;

    // v2 (gen 2, ack lost!), then offline mutations v3 (gen 3) and v4 (gen 4).
    let _ = store
        .record_collected(
            driver.storage(),
            &sw_v2,
            1_760_000_010_000,
            InventoryTimeSource::ServerEstimate,
            false,
            driver.rng(),
        )
        .map_err(|e| format!("record v2: {e}"))?;
    let _ = store
        .record_collected(
            driver.storage(),
            &sw_v3,
            1_760_000_020_000,
            InventoryTimeSource::DeviceWallClock,
            false,
            driver.rng(),
        )
        .map_err(|e| format!("record v3: {e}"))?;
    let _ = store
        .record_collected(
            driver.storage(),
            &sw_v4,
            1_760_000_030_000,
            InventoryTimeSource::DeviceWallClock,
            false,
            driver.rng(),
        )
        .map_err(|e| format!("record v4: {e}"))?;

    // Reopen from real `WindowsStorage` and verify coalesced gen 4 snapshot matches `v4` with zero duplicates!
    let (reopened, corrupt, _) = InventoryStore::open(driver.storage());
    if corrupt {
        return Err("reopened WindowsStorage inventory.cache reported corrupt".to_owned());
    }
    let entry = reopened.section(InventorySection::Software).ok_or("reopened software missing")?;
    let expected_bytes = sw_v4.canonical_bytes().map_err(|e| format!("v4 canonical: {e:?}"))?;
    let expected_sha = section_hash(InventorySection::Software, &expected_bytes);
    if entry.generation != 4 || entry.section_sha256 != expected_sha || entry.acked_generation != Some(1) {
        return Err(format!("unexpected reopened coalesced state: {entry:?}"));
    }
    let snap_bytes = reopened
        .read_snapshot(driver.storage(), InventorySection::Software)
        .map_err(|e| format!("read coalesced snapshot: {e}"))?;
    if snap_bytes != expected_bytes {
        return Err("coalesced snapshot on WindowsStorage did not match newest v4 bytes".to_owned());
    }
    Ok(0)
}
