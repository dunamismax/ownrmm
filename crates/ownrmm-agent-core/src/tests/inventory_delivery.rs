//! Deterministic agent-loop and fault-injection tests for inventory delivery (`P1.6f`, `IN-1` to `IN-15`,
//! `PR-163` to `PR-167`, `TM-40`, `PR-53`).
//!
//! Uses an in-memory interactive [`ChannelSession`] powered by the real
//! [`ownrmm_proto::inventory::SectionAssembler`] and [`SimulatedClock`] (zero wall-clock sleeps, zero real
//! sockets, zero privilege).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_proto::channel::{AgentFrame, Framed, HeartbeatAck, ServerFrame, Welcome, decode_agent_frame};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, AssemblyOutcome, CompletedSection, INVENTORY_ASSEMBLY_TIMEOUT_MS,
    INVENTORY_FEATURE, InventoryAck, InventoryAckStatus, InventoryChunk, InventoryRejectReason, InventorySection,
    InventorySectionData, InventoryTimeSource, LastSignedInRecord, LocalAdmin, ObservationStatus, Observed,
    PrincipalType, SectionAssembler, SoftwareArch, SoftwareInventory, SoftwarePackage, SoftwareScope, SoftwareSource,
    StoredSectionState, UnloadedProfilesSummary, section_hash,
};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::limits::{EffectiveLimits, Limits};

use crate::agent::{AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, LoopStep};
use crate::clock::{MonotonicClock, RandomSource};
use crate::inventory::{
    DEFAULT_INVENTORY_ACK_TIMEOUT_MS, DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS, INVENTORY_STATE_PATH,
    inventory_snapshot_path,
};
use crate::os::{LogEvent, Storage, StorageError};
use crate::sim::{FaultRule, SimulatedClock, SimulatedDriver, SimulatedTransport, WriteFault};
use crate::transport::{EnrollResult, TransportError};

#[derive(Debug, Clone)]
struct StoredRow {
    generation: u64,
    section_sha256: Sha256Hex,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    data: InventorySectionData,
}

#[derive(Debug, Default)]
struct MockInventoryServerState {
    current: BTreeMap<InventorySection, StoredRow>,
    history: BTreeMap<InventorySection, Vec<StoredRow>>,
    chunks_received: Vec<InventoryChunk>,
    /// Optional fault: drop `inventory.ack` and disconnect on the first completed section matching `(section, gen)`.
    drop_ack_and_close_on: Option<(InventorySection, u64)>,
    /// Optional fault: drop `inventory.ack` (without disconnecting) on `(section, gen, chunk_index)` once.
    drop_single_ack_once: Option<(InventorySection, u64, u16)>,
    /// Optional fault: reply `Rejected(reason)` once on `(section, gen)`.
    reject_once: Option<(InventorySection, u64, InventoryRejectReason)>,
    /// Close the session cleanly once all pending sections reach `stop_after_total_acks` or no more frames arrive.
    close_on_next_timeout: bool,
}

impl MockInventoryServerState {
    fn stored_state(&self, section: InventorySection) -> Option<StoredSectionState> {
        self.current
            .get(&section)
            .map(|r| StoredSectionState { generation: r.generation, section_sha256: r.section_sha256 })
    }

    fn commit(&mut self, completed: &CompletedSection) -> InventoryAck {
        let row = StoredRow {
            generation: completed.generation,
            section_sha256: completed.section_sha256,
            collected_at_ms: completed.collected_at_ms,
            time_source: completed.time_source,
            data: completed.data.clone(),
        };
        if let Some(prev) = self.current.get(&completed.section)
            && prev.section_sha256 == completed.section_sha256
        {
            // IN-9 / MT-109: newer generation with identical hash updates current metadata, writes NO history.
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

type TimeoutHook = Box<dyn FnMut(&mut MockInventoryServerState, &SimulatedClock) + Send>;

struct InteractiveInventorySession {
    state: Arc<Mutex<MockInventoryServerState>>,
    clock: Arc<SimulatedClock>,
    assembler: SectionAssembler,
    outgoing: VecDeque<ChannelEvent>,
    server_seq: u64,
    limits: EffectiveLimits,
    open: bool,
    max_timeouts: u32,
    timeouts_seen: u32,
    timeout_advance_ms: u64,
    /// Optional scheduled clock jumps / mutations triggered when idle timeouts happen.
    on_timeout: VecDeque<TimeoutHook>,
}

impl fmt::Debug for InteractiveInventorySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InteractiveInventorySession").field("open", &self.open).finish()
    }
}

impl InteractiveInventorySession {
    fn new(state: Arc<Mutex<MockInventoryServerState>>, clock: Arc<SimulatedClock>, max_timeouts: u32) -> Self {
        Self {
            state,
            clock,
            assembler: SectionAssembler::new(),
            outgoing: VecDeque::new(),
            server_seq: 1,
            limits: EffectiveLimits::BUILT_IN,
            open: true,
            max_timeouts,
            timeouts_seen: 0,
            timeout_advance_ms: 500,
            on_timeout: VecDeque::new(),
        }
    }

    fn push_server_frame(&mut self, re: Option<u64>, frame: ServerFrame) {
        let seq = self.server_seq;
        self.server_seq += 1;
        let bytes = Framed { seq, re, frame }.encode(&self.limits).expect("encode server frame");
        self.outgoing.push_back(ChannelEvent::Text(bytes));
    }
}

impl ChannelSession for InteractiveInventorySession {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        let framed = decode_agent_frame(text, &self.limits).expect("decode valid agent frame");
        match framed.frame {
            AgentFrame::Hello(_) => {}
            AgentFrame::Heartbeat(_) => {
                let now = self.clock.now_ms() + 1_760_000_000_000;
                self.push_server_frame(
                    Some(framed.seq),
                    ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: now }),
                );
            }
            AgentFrame::InventoryChunk(chunk) => {
                let mut st = self.state.lock().expect("lock state");
                st.chunks_received.push(chunk.clone());

                if st.reject_once.is_some_and(|(sec, gen_v, _)| sec == chunk.section && gen_v == chunk.generation) {
                    let (_, _, reason) = st.reject_once.take().expect("reject_once");
                    let ack = InventoryAck {
                        section: chunk.section,
                        generation: chunk.generation,
                        section_sha256: chunk.section_sha256,
                        status: InventoryAckStatus::Rejected,
                        missing_chunks: Vec::new(),
                        accepted_generation: None,
                        accepted_sha256: None,
                        reason: Some(reason),
                    };
                    drop(st);
                    self.push_server_frame(Some(framed.seq), ServerFrame::InventoryAck(ack));
                    return Ok(());
                }

                let stored = st.stored_state(chunk.section);
                let now_mono = self.clock.now_ms();
                let chunk_idx = chunk.chunk_index;
                let chunk_sec = chunk.section;
                let chunk_gen = chunk.generation;
                let outcome = self.assembler.accept_chunk(chunk, stored, now_mono, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
                let (ack, completed) = match outcome {
                    AssemblyOutcome::Ack(ack) => (ack, false),
                    AssemblyOutcome::Complete(sec) => (st.commit(&sec), true),
                };

                if completed && st.drop_ack_and_close_on == Some((chunk_sec, chunk_gen)) {
                    // Commit ALREADY happened in `st` above; drop the `inventory.ack` receipt and disconnect!
                    st.drop_ack_and_close_on = None;
                    drop(st);
                    self.outgoing.push_back(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
                    return Ok(());
                }

                if st.drop_single_ack_once == Some((chunk_sec, chunk_gen, chunk_idx)) {
                    // Drop this single ack WITHOUT closing the session to exercise the 15 s retry timer (IN-9).
                    st.drop_single_ack_once = None;
                    drop(st);
                    return Ok(());
                }

                drop(st);
                self.push_server_frame(Some(framed.seq), ServerFrame::InventoryAck(ack));
            }
            _ => {}
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if let Some(ev) = self.outgoing.pop_front() {
            if matches!(ev, ChannelEvent::Closed { .. }) {
                self.open = false;
            }
            return Ok(ev);
        }
        if let Some(mut hook) = self.on_timeout.pop_front() {
            let mut st = self.state.lock().expect("lock state");
            hook(&mut st, &self.clock);
            if st.close_on_next_timeout {
                self.open = false;
                return Ok(ChannelEvent::Closed { code: Some(1000), reason: "done".to_owned() });
            }
            return Ok(ChannelEvent::Timeout);
        }
        if self.timeouts_seen >= self.max_timeouts {
            self.open = false;
            return Ok(ChannelEvent::Closed { code: Some(1000), reason: "done".to_owned() });
        }
        self.timeouts_seen += 1;
        let step = u64::try_from(timeout.as_millis()).unwrap_or(1).max(1).min(self.timeout_advance_ms);
        self.clock.advance_mono_ms(step);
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

fn welcome_with_features(server_time_ms: u64, features: Vec<String>) -> Welcome {
    Welcome {
        session_id: Id::parse("03030303-0303-0303-0303-030303030303").expect("session id"),
        server_time_ms,
        heartbeat_interval_s: 60,
        limits: Limits::default(),
        features,
    }
}

fn make_multi_chunk_software(tag: &str, count: usize) -> InventorySectionData {
    let mut packages = Vec::with_capacity(count);
    for i in 0..count {
        packages.push(SoftwarePackage {
            name: format!("OwnRMM MultiChunk Package {tag} #{i:04}"),
            version: format!("2.{i}.0-{tag}"),
            publisher: Some("OwnRMM Synthetic Publisher Corporation".to_owned()),
            install_date_ms: Some(1_735_689_600_000),
            scope: SoftwareScope::Machine,
            arch: SoftwareArch::X86_64,
            source: SoftwareSource::RegistryUninstall,
            account_name: None,
            account_sid: None,
        });
    }
    InventorySectionData::Software(Box::new(SoftwareInventory {
        packages: Observed::ok(packages),
        unloaded_profiles: UnloadedProfilesSummary {
            status: ObservationStatus::Ok,
            scanned_count: 1,
            failed_count: 0,
            detail: None,
        },
    }))
}

fn make_accounts_with_admin(extra_admin: Option<&str>) -> InventorySectionData {
    let mut admins = vec![LocalAdmin {
        name: "Administrator".to_owned(),
        sid: Some("S-1-5-21-0-0-0-500".to_owned()),
        principal_type: PrincipalType::LocalUser,
        enabled: Some(true),
        source: AccountSource::LocalSam,
    }];
    if let Some(name) = extra_admin {
        admins.push(LocalAdmin {
            name: name.to_owned(),
            sid: Some("S-1-5-21-0-0-0-1001".to_owned()),
            principal_type: PrincipalType::LocalUser,
            enabled: Some(true),
            source: AccountSource::LocalSam,
        });
    }
    let mut data = InventorySectionData::Accounts(Box::new(AccountsInventory {
        local_administrators: Observed::ok(admins),
        signed_in_users: Observed::ok(Vec::new()),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    }));
    data.canonicalize();
    data
}

fn enrolled_agent(seed: u64, config: AgentLoopConfig) -> (SimulatedDriver, SimulatedTransport, AgentLoop, Id) {
    let mut driver = SimulatedDriver::new(seed);
    driver.enrollment_token = Some(EnrollmentToken::from_random(&[0x11u8; 32]));
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let device_id = Id::parse("11111111-2222-4333-8444-555555555555").expect("device id");
    transport.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse {
        device_id: device_id.clone(),
        server_time_ms: 1_760_000_000_000,
    })));
    let mut agent = AgentLoop::open(config, &driver).expect("open agent");
    assert_eq!(agent.step(&mut driver, &mut transport), LoopStep::Enrolled(device_id.clone()));
    (driver, transport, agent, device_id)
}

#[test]
fn p1_6f_in_9_initial_full_send_hash_suppression_change_delivery_and_daily_24h_refresh() {
    let mut cfg = AgentLoopConfig::new("agent.ownrmm.test", Version::new(0, 1, 0));
    cfg.inventory_collect_interval_ms = 60_000; // 1 min for deterministic testing
    cfg.inventory_full_refresh_interval_ms = DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS; // exact 24h
    cfg.poll_slice_ms = 500;

    let (mut driver, mut transport, mut agent, _dev_id) = enrolled_agent(42, cfg.clone());
    // Give `software` a multi-chunk payload (~75 KiB -> 3 chunks) so we prove multi-chunk initial upload
    // AND chunk-0 short-circuit on the 24h unchanged full refresh (`IN-9`).
    let sw_v1 = make_multi_chunk_software("v1", 320);
    let sw_v1_bytes = sw_v1.canonical_bytes().expect("canonical bytes");
    assert!(sw_v1_bytes.len() > 65_536, "software fixture must span >= 3 chunks (got {})", sw_v1_bytes.len());
    driver.set_inventory_section(sw_v1.clone());

    let server_state = Arc::new(Mutex::new(MockInventoryServerState::default()));

    // Session 1: post-enrollment initial full send of all 7 sections!
    let sess1 = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2);
    transport.push_custom_session(
        welcome_with_features(1_760_000_000_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess1),
    );
    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { .. }));

    {
        let st = server_state.lock().expect("lock");
        assert_eq!(st.current.len(), 7, "P1.6f: all 7 sections must be delivered in full after enrollment");
        for sec in InventorySection::ALL {
            let row = st.current.get(&sec).expect("section present");
            assert_eq!(row.generation, 1);
            assert!(row.collected_at_ms >= 1_760_000_000_000);
            assert_eq!(row.time_source, InventoryTimeSource::ServerEstimate);
            assert_eq!(st.history.get(&sec).map_or(0, Vec::len), 1);
            let stored_sync = agent.store().inventory().section(sec).expect("persisted sync state");
            assert_eq!(stored_sync.acked_generation, Some(1));
            assert_eq!(stored_sync.acked_sha256, Some(row.section_sha256));
            assert!(!stored_sync.needs_delivery());
            assert!(
                driver.storage.raw_file(&inventory_snapshot_path(sec)).is_none(),
                "acknowledged snapshot file should be cleaned up"
            );
        }
    }
    assert!(!agent.store().inventory().needs_initial_full_send());

    // Session 2: restart AgentLoop from persisted storage, run a routine collection cycle with ZERO changes ->
    // verify 0 `inventory.chunk` frames are sent!
    let mut restarted = AgentLoop::open(cfg.clone(), &driver).expect("reopen agent from persisted inventory.cache");
    assert!(!restarted.store().inventory().needs_initial_full_send());
    server_state.lock().expect("lock").chunks_received.clear();
    let cols_before = driver.inventory_collection_count();

    let mut sess2 = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2);
    sess2.on_timeout.push_back(Box::new(|_st, clock| {
        // Advance monotonic clock past routine collection interval (60 s), NOT 24 h.
        clock.advance_mono_ms(65_000);
    }));
    transport.push_custom_session(
        welcome_with_features(1_760_000_060_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess2),
    );
    let _ = restarted.step(&mut driver, &mut transport);

    assert!(driver.inventory_collection_count() > cols_before, "routine collection must have run");
    assert!(
        server_state.lock().expect("lock").chunks_received.is_empty(),
        "P1.6f: unchanged sections must NOT send any inventory.chunk on routine cycle"
    );

    // Session 3: mutate ONLY `accounts` -> verify ONLY `accounts` is sent at generation 2 (other 6 send 0 frames).
    let acc_v2 = make_accounts_with_admin(Some("UnexpectedAdmin"));
    driver.set_inventory_section(acc_v2.clone());
    let mut sess3 = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2);
    sess3.on_timeout.push_back(Box::new(|_st, clock| {
        clock.advance_mono_ms(65_000);
    }));
    transport.push_custom_session(
        welcome_with_features(1_760_000_130_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess3),
    );
    let _ = restarted.step(&mut driver, &mut transport);

    {
        let st = server_state.lock().expect("lock");
        assert_eq!(st.chunks_received.len(), 1, "only the 1 changed section (`accounts`) may be sent");
        assert_eq!(st.chunks_received[0].section, InventorySection::Accounts);
        assert_eq!(st.chunks_received[0].generation, 2);
        assert_eq!(st.current.get(&InventorySection::Accounts).expect("acc").generation, 2);
        assert_eq!(st.history.get(&InventorySection::Accounts).expect("acc hist").len(), 2);
        assert_eq!(st.history.get(&InventorySection::Software).expect("sw hist").len(), 1);
    }

    // Session 4: advance monotonic clock by 24 hours (86_400_000 ms, WITHOUT changing wall clock or server time!) ->
    // verify daily full refresh sends ALL 7 sections with their EXISTING generations, server writes 0 new
    // history entries, AND multi-chunk `software` stops immediately after chunk 0 receives `unchanged` (`IN-9`)!
    server_state.lock().expect("lock").chunks_received.clear();
    driver.clock.advance_mono_ms(DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS);
    let sess4 = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 3);
    transport.push_custom_session(
        welcome_with_features(1_760_000_200_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess4),
    );
    let _ = restarted.step(&mut driver, &mut transport);

    {
        let st = server_state.lock().expect("lock");
        // All 7 sections must send chunk 0, and multi-chunk `software` stops on chunk 0 `unchanged` -> exactly 7 chunks!
        assert_eq!(
            st.chunks_received.len(),
            7,
            "daily 24h full refresh must send chunk 0 for all 7 sections and stop multi-chunk `software` after chunk 0 `unchanged`"
        );
        for chunk in &st.chunks_received {
            assert_eq!(chunk.chunk_index, 0);
            let expected_gen = if chunk.section == InventorySection::Accounts { 2 } else { 1 };
            assert_eq!(chunk.generation, expected_gen, "unchanged daily refresh must NOT bump generation (IN-9)");
        }
        // Server must write ZERO new history rows for unchanged daily refresh!
        for sec in InventorySection::ALL {
            let expected_hist = if sec == InventorySection::Accounts { 2 } else { 1 };
            assert_eq!(
                st.history.get(&sec).map_or(0, Vec::len),
                expected_hist,
                "unchanged daily refresh must write no duplicate history for {sec:?}"
            );
        }
    }
}

#[test]
fn p1_6f_in_9_lost_ack_offline_double_change_coalescing_and_no_duplicate_history() {
    let mut cfg = AgentLoopConfig::new("agent.ownrmm.test", Version::new(0, 1, 0));
    cfg.inventory_collect_interval_ms = 60_000;
    cfg.poll_slice_ms = 500;

    let (mut driver, mut transport, mut agent, _dev_id) = enrolled_agent(99, cfg.clone());
    let server_state = Arc::new(Mutex::new(MockInventoryServerState::default()));

    // 1. Initial full delivery (gen 1 for all 7 sections).
    transport.push_custom_session(
        welcome_with_features(1_760_000_000_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2)),
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(server_state.lock().expect("lock").history[&InventorySection::Software].len(), 1);

    // 2. Mutate `software` to v2, arm server to COMMIT gen 2 then DROP the `inventory.ack` receipt and disconnect!
    let sw_v2 = make_multi_chunk_software("v2", 180);
    driver.set_inventory_section(sw_v2);
    server_state.lock().expect("lock").drop_ack_and_close_on = Some((InventorySection::Software, 2));
    server_state.lock().expect("lock").chunks_received.clear();

    let mut sess_drop = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2);
    sess_drop.on_timeout.push_back(Box::new(|_st, clock| {
        clock.advance_mono_ms(65_000);
    }));
    transport.push_custom_session(
        welcome_with_features(1_760_000_060_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess_drop),
    );
    let _ = agent.step(&mut driver, &mut transport);

    // Server committed gen 2 (history len = 2), while agent NEVER received the ack (still acked_generation = Some(1))!
    {
        let st = server_state.lock().expect("lock");
        assert_eq!(st.current[&InventorySection::Software].generation, 2);
        assert_eq!(st.history[&InventorySection::Software].len(), 2);
    }
    let sync_after_drop = agent.store().inventory().section(InventorySection::Software).expect("sw sync");
    assert_eq!(sync_after_drop.generation, 2);
    assert_eq!(sync_after_drop.acked_generation, Some(1));
    assert!(sync_after_drop.needs_delivery());

    // 3. While OFFLINE, mutate `software` TWICE (`v3`, then `v4`) and verify coalescing on disk!
    let sw_v3 = make_multi_chunk_software("v3-intermediate", 185);
    driver.set_inventory_section(sw_v3);
    assert!(agent.collect_inventory_now(&mut driver, false));
    assert_eq!(agent.store().inventory().section(InventorySection::Software).expect("sw").generation, 3);

    let sw_v4 = make_multi_chunk_software("v4-newest", 190);
    let sw_v4_bytes = sw_v4.canonical_bytes().expect("v4 canonical");
    let sw_v4_sha = section_hash(InventorySection::Software, &sw_v4_bytes);
    driver.set_inventory_section(sw_v4.clone());
    assert!(agent.collect_inventory_now(&mut driver, false));
    let sync_offline = agent.store().inventory().section(InventorySection::Software).expect("sw");
    assert_eq!(sync_offline.generation, 4);
    assert_eq!(sync_offline.section_sha256, sw_v4_sha);
    assert_eq!(sync_offline.acked_generation, Some(1));

    // Also reopen AgentLoop from disk before reconnecting to prove crash/restart durability of coalesced snapshot!
    let mut agent_restarted = AgentLoop::open(cfg.clone(), &driver).expect("reopen with coalesced offline snapshot");
    server_state.lock().expect("lock").chunks_received.clear();

    // 4. Reconnect: verify agent delivers ONLY gen 4 (`v4-newest`), server updates current to `v4`, and
    //    history holds [v1 (gen 1), v2 (gen 2), v4 (gen 4)] with ZERO duplicates and ZERO stale `v3`!
    transport.push_custom_session(
        welcome_with_features(1_760_000_200_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2)),
    );
    let _ = agent_restarted.step(&mut driver, &mut transport);

    {
        let st = server_state.lock().expect("lock");
        assert!(!st.chunks_received.is_empty());
        assert!(
            st.chunks_received.iter().all(|c| c.section == InventorySection::Software && c.generation == 4),
            "only the coalesced newest generation (4) must be transmitted on reconnect"
        );
        let cur = &st.current[&InventorySection::Software];
        assert_eq!(cur.generation, 4);
        assert_eq!(cur.section_sha256, sw_v4_sha);
        assert_eq!(cur.data, sw_v4);
        let hist = &st.history[&InventorySection::Software];
        let gens: Vec<u64> = hist.iter().map(|r| r.generation).collect();
        assert_eq!(gens, vec![1, 2, 4], "history must hold no duplicate entry and no skipped intermediate v3");
    }

    // 5. Also verify the `A -> B (ack lost) -> offline C -> offline B` double-change variant (reverts to server's
    //    already-committed hash): server replies `Unchanged` at gen 4 and appends ZERO duplicate history row!
    let acc_b = make_accounts_with_admin(Some("TempAdminB"));
    driver.set_inventory_section(acc_b.clone());
    server_state.lock().expect("lock").drop_ack_and_close_on = Some((InventorySection::Accounts, 2));
    let mut sess_drop2 = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2);
    sess_drop2.on_timeout.push_back(Box::new(|_st, clock| {
        clock.advance_mono_ms(65_000);
    }));
    transport.push_custom_session(
        welcome_with_features(1_760_000_300_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess_drop2),
    );
    let _ = agent_restarted.step(&mut driver, &mut transport);
    assert_eq!(server_state.lock().expect("lock").history[&InventorySection::Accounts].len(), 2);

    // Offline mutation 1: B -> C (gen 3); Offline mutation 2: C -> B (gen 4, same hash as server's gen 2!).
    driver.set_inventory_section(make_accounts_with_admin(Some("TempAdminC")));
    assert!(agent_restarted.collect_inventory_now(&mut driver, false));
    driver.set_inventory_section(acc_b.clone());
    assert!(agent_restarted.collect_inventory_now(&mut driver, false));
    assert_eq!(agent_restarted.store().inventory().section(InventorySection::Accounts).expect("acc").generation, 4);

    transport.push_custom_session(
        welcome_with_features(1_760_000_400_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2)),
    );
    let _ = agent_restarted.step(&mut driver, &mut transport);

    {
        let st = server_state.lock().expect("lock");
        assert_eq!(st.current[&InventorySection::Accounts].generation, 4);
        assert_eq!(st.current[&InventorySection::Accounts].data, acc_b);
        assert_eq!(
            st.history[&InventorySection::Accounts].len(),
            2,
            "A -> B (lost ack) -> offline C -> offline B must NOT append a duplicate history entry"
        );
    }
}

#[test]
fn p1_6f_in_9_in_15_tm_40_lost_ack_15s_retry_stale_cache_wipe_rejections_faults_and_reset() {
    let mut cfg = AgentLoopConfig::new("agent.ownrmm.test", Version::new(0, 1, 0));
    cfg.inventory_collect_interval_ms = 60_000;
    cfg.inventory_ack_timeout_ms = DEFAULT_INVENTORY_ACK_TIMEOUT_MS; // exact 15 s
    cfg.poll_slice_ms = 500;

    let (mut driver, mut transport, mut agent, _dev_id) = enrolled_agent(77, cfg.clone());
    let server_state = Arc::new(Mutex::new(MockInventoryServerState::default()));

    // 1. IN-15 compatibility: when server does NOT advertise `inventory.v1`, agent sends ZERO inventory chunks
    //    and keeps the channel completely healthy!
    transport.push_custom_session(
        welcome_with_features(1_760_000_000_000, vec![START_GRANT_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 2)),
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert!(server_state.lock().expect("lock").chunks_received.is_empty(), "IN-15: zero chunks without feature");

    // 2. Multi-chunk 15-second lost `inventory.ack` retry + `assembly_busy` backoff recovery (`IN-9`).
    let sw_multi = make_multi_chunk_software("retry", 250);
    driver.set_inventory_section(sw_multi);
    {
        let mut st = server_state.lock().expect("lock");
        // Drop ack for chunk 1 of `software` gen 1 once (no disconnect), and return `assembly_busy` once on `os`.
        st.drop_single_ack_once = Some((InventorySection::Software, 1, 1));
        st.reject_once = Some((InventorySection::Os, 1, InventoryRejectReason::AssemblyBusy));
    }
    let mut sess_retry = InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 10);
    sess_retry.on_timeout.push_back(Box::new(|_st, clock| {
        // Advance 15 seconds so the dropped chunk-1 ack times out and retransmits, and `assembly_busy` backoff elapses!
        clock.advance_mono_ms(DEFAULT_INVENTORY_ACK_TIMEOUT_MS + 1_000);
    }));
    transport.push_custom_session(
        welcome_with_features(1_760_000_010_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(sess_retry),
    );
    let _ = agent.step(&mut driver, &mut transport);

    {
        let st = server_state.lock().expect("lock");
        assert_eq!(
            st.current.len(),
            7,
            "all 7 sections must complete after 15s lost-ack retry and assembly_busy backoff"
        );
        let sw_chunk1_sends =
            st.chunks_received.iter().filter(|c| c.section == InventorySection::Software && c.chunk_index == 1).count();
        assert!(
            sw_chunk1_sends >= 2,
            "chunk 1 must have been retransmitted after 15s lost ack (saw {sw_chunk1_sends})"
        );
    }

    // 3. Local cache wipe -> server replies `Stale { accepted_generation: Some(5) }` -> agent bumps to 6 and succeeds!
    {
        let mut st = server_state.lock().expect("lock");
        if let Some(row) = st.current.get_mut(&InventorySection::Network) {
            row.generation = 5;
        }
        st.chunks_received.clear();
    }
    // Corrupt `inventory.cache` on disk to simulate wiped/corrupt local inventory cache (`TM-40`, `IN-9`).
    driver.storage.overwrite_raw(INVENTORY_STATE_PATH, b"not-valid-cache".to_vec());
    let mut wiped_agent = AgentLoop::open(cfg.clone(), &driver).expect("reopen after corrupt inventory.cache");
    assert!(
        driver.log.events().iter().any(|e| matches!(e, LogEvent::StoreLoaded { inventory_corrupt: true, .. })),
        "corrupt inventory.cache must be reported in StoreLoaded"
    );
    assert!(wiped_agent.store().inventory().needs_initial_full_send());

    transport.push_custom_session(
        welcome_with_features(1_760_000_050_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 4)),
    );
    let _ = wiped_agent.step(&mut driver, &mut transport);

    assert_eq!(
        server_state.lock().expect("lock").current[&InventorySection::Network].generation,
        6,
        "IN-9: stale reply (server gen 5) must advance wiped agent to gen 6"
    );
    assert_eq!(
        wiped_agent.store().inventory().section(InventorySection::Network).expect("net").acked_generation,
        Some(6)
    );

    // 4. TM-40 atomic write fault on `inventory.cache` preserves prior committed `inventory.cache`.
    let before_raw = driver.storage.raw_file(INVENTORY_STATE_PATH).expect("inventory.cache exists");
    driver.storage.inject_fault(FaultRule::once(INVENTORY_STATE_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    driver.set_inventory_section(make_accounts_with_admin(Some("FaultTestAdmin")));
    let _ = wiped_agent.collect_inventory_now(&mut driver, false);
    let after_raw = driver.storage.raw_file(INVENTORY_STATE_PATH).expect("prior inventory.cache intact");
    assert_eq!(before_raw, after_raw, "TM-40: failed atomic write must leave prior inventory.cache untouched");

    // 5. `--reset-identity` (`Q-55`, `PR-133`) clears `inventory.cache` and `inventory/` cleanly.
    wiped_agent.local_reset_identity(&mut driver).expect("local reset identity");
    assert!(driver.storage.raw_file(INVENTORY_STATE_PATH).is_none());
    assert!(driver.storage.list_dir("inventory").expect("list inventory").is_empty());
    assert!(wiped_agent.store().inventory().needs_initial_full_send());
    assert!(wiped_agent.store().inventory().sections().is_empty());
}

#[test]
fn p1_6f_interrupted_initial_send_resumes_only_pending_sections_on_reconnect() {
    // Regression test: if the initial post-enrollment send is interrupted after 6 of 7 sections are
    // acknowledged (e.g. `readiness`'s ack is lost and the agent restarts), reconnecting must send ONLY
    // the remaining unacknowledged section (`readiness` gen 1) without redundantly re-collecting or
    // force-sending the 6 already-acknowledged sections.
    let mut cfg = AgentLoopConfig::new("agent.ownrmm.test", Version::new(0, 1, 0));
    cfg.inventory_collect_interval_ms = 60_000;
    cfg.inventory_full_refresh_interval_ms = DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS;
    cfg.poll_slice_ms = 500;
    let (mut driver, mut transport, mut agent, _dev_id) = enrolled_agent(99, cfg.clone());
    let server_state = Arc::new(Mutex::new(MockInventoryServerState::default()));

    {
        let mut st = server_state.lock().expect("lock");
        st.drop_ack_and_close_on = Some((InventorySection::Readiness, 1));
    }
    transport.push_custom_session(
        welcome_with_features(1_760_000_000_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 4)),
    );
    let _ = agent.step(&mut driver, &mut transport);

    // Reopen a fresh `AgentLoop` from storage: 6 sections are acked, `readiness` is still pending,
    // and `needs_initial_full_send` is still true.
    let mut reopened = AgentLoop::open(cfg, &driver).expect("reopen after interrupted initial send");
    assert!(reopened.store().inventory().needs_initial_full_send());
    assert_eq!(reopened.store().inventory().pending_count(), 1);
    assert_eq!(
        reopened.store().inventory().section(InventorySection::Readiness).expect("readiness").acked_generation,
        None
    );

    server_state.lock().expect("lock").chunks_received.clear();
    transport.push_custom_session(
        welcome_with_features(1_760_000_005_000, vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
        Box::new(InteractiveInventorySession::new(Arc::clone(&server_state), Arc::clone(&driver.clock), 4)),
    );
    let _ = reopened.step(&mut driver, &mut transport);

    let sections_sent: Vec<InventorySection> =
        server_state.lock().expect("lock").chunks_received.iter().map(|c| c.section).collect();
    assert_eq!(
        sections_sent,
        vec![InventorySection::Readiness],
        "reconnect after interrupted initial send must transmit only the unacknowledged section"
    );
    assert!(!reopened.store().inventory().needs_initial_full_send());
    assert_eq!(reopened.store().inventory().pending_count(), 0);
    assert_eq!(reopened.store().inventory().last_full_refresh_server_ms(), Some(1_760_000_005_000));
    let readiness = reopened.store().inventory().section(InventorySection::Readiness).expect("readiness");
    assert_eq!(readiness.acked_generation, Some(1));
    assert!(!readiness.needs_delivery());
}
