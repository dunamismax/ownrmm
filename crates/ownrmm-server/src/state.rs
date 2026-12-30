//! What every request handler shares.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::time::Duration;

use ownrmm_db::credentials::{Decoy, PASSWORD_PARAMS, PasswordHash, PasswordParams, RelyingParty, SealingKeys};
use ownrmm_db::cross_tenant::{FLEET_PAGE, TENANTS_PAGE};
use ownrmm_db::platform::{CeremonyBounds, OPERATORS_PAGE};
use ownrmm_db::{
    ALERT_DELIVERIES_PAGE, ALERT_DELIVERIES_PAGE_MAX, ALERT_ROUTES_PAGE, ALERT_ROUTES_PER_TENANT, ALERTS_PAGE_MAX,
    BACKUP_DEVICES_PAGE, BACKUP_DEVICES_PAGE_MAX, BACKUP_MAX_TENANTS, BACKUP_SUMMARY_SITES_MAX, COMPLIANCE_PAGE,
    COMPLIANCE_PAGE_MAX, COMPLIANCE_SUMMARY_SITES_MAX, DEVICES_PAGE, DEVICES_PER_TENANT, Db, ENROLLMENT_TOKENS_PAGE,
    ENROLLMENT_TOKENS_PER_TENANT, EXPORT_DEFENDER_DIFFS_MAX, INVENTORY_HISTORY_PAGE, INVENTORY_HISTORY_PER_SECTION,
    JOB_OUTPUT_PAGE, JOBS_PAGE, PATCH_COMPLIANCE_MAX_TENANTS, PATCH_COMPLIANCE_PAGE, PATCH_COMPLIANCE_PAGE_MAX,
    PATCH_COMPLIANCE_SUMMARY_SITES_MAX, PATCH_HISTORY_OUTCOMES_MAX, POLICIES_PAGE, POLICIES_PER_TENANT,
    POLICY_ASSIGNMENTS_PAGE, RULE_RUNS_PAGE, RULE_RUNS_PAGE_MAX, RULES_PAGE, RolloutTimes, SCRIPT_VERSIONS_PAGE,
    SCRIPTS_PAGE, SITE_OFFLINE_MEMBERS_PAGE_MAX, SITES_PAGE, SITES_PER_TENANT, SOFTWARE_SEARCH_PAGE, TAGS_PAGE,
    TAGS_PER_TENANT, UNINSTALL_HISTORY_PAGE, UNINSTALL_HISTORY_PAGE_MAX,
};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_proto::api::{
    ENROLLMENT_TOKEN_LIFETIME_DEFAULT_S, ENROLLMENT_TOKEN_LIFETIME_MAX_S, ENROLLMENT_TOKEN_LIFETIME_MIN_S,
    ENROLLMENT_TOKEN_USES_DEFAULT, ENROLLMENT_TOKEN_USES_MAX, JOB_DEVICES_MAX, JOB_EXPIRY_DEFAULT_S, JOB_EXPIRY_MAX_S,
    JOB_EXPIRY_MIN_S, TAGS_PER_DEVICE_MAX,
};
use ownrmm_proto::backup::BACKUP_FEATURE;
use ownrmm_proto::event_log::{DEFAULT_EVENT_LOG_WATCH_SPECS, EVENT_LOG_FEATURE, StaticEventLogWatchSpec};
use ownrmm_proto::install::INSTALL_FEATURE;
use ownrmm_proto::intent::{PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE};
use ownrmm_proto::inventory::{
    DAILY_SERVICES_FEATURE, INVENTORY_ASSEMBLIES_IN_FLIGHT, INVENTORY_ASSEMBLY_TIMEOUT_MS, INVENTORY_FEATURE,
};
use ownrmm_proto::job::{SIGNED_JOB_FEATURE, START_GRANT_FEATURE};
use ownrmm_proto::limits::{ENROLL_REQUEST_BYTES, FRAME_BYTES_TO_AGENT, FRAME_BYTES_TO_SERVER, KIB, Limits};
use ownrmm_proto::metrics::METRIC_SAMPLE_BATCH_MAX;
use ownrmm_proto::patch::PATCH_FEATURE;
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::remote_access::REMOTE_ACCESS_FEATURE;
use ownrmm_proto::restart::RESTART_FEATURE;
use ownrmm_proto::sign::PublicKey;
use ownrmm_proto::terminal::TERMINAL_FEATURE;
use ownrmm_proto::uninstall::UNINSTALL_FEATURE;
use ownrmm_proto::update::{DOWNLOAD_MS, UPDATE_FEATURE};

use crate::alerts::ALERTS_PAGE_DEFAULT;
use crate::backups::{
    BackupMonitorSweeper, DEFAULT_BACKUP_REEVAL_QUEUE_MAX, DEFAULT_BACKUP_SWEEP_DEVICES_PAGE,
    DEFAULT_BACKUP_SWEEP_INTERVAL, DEFAULT_BACKUP_SWEEP_MAX_PAGES_PER_TENANT, DEFAULT_BACKUP_SWEEP_TENANTS_PER_PASS,
};
use crate::client::{ProxyMark, Salt};
use crate::config::Config;
use crate::delivery::{
    AlertDeliveryCoordinator, DEFAULT_DELIVERY_DISPATCH_BATCH_LIMIT, DEFAULT_DELIVERY_FANOUT_BATCH_LIMIT,
    DEFAULT_DELIVERY_FANOUT_MAX_BATCHES_PER_PASS, DEFAULT_DELIVERY_GLOBAL_RATE, DEFAULT_DELIVERY_IN_FLIGHT_QUEUE_MAX,
    DEFAULT_DELIVERY_MAX_ATTEMPTS, DEFAULT_DELIVERY_MAX_CONCURRENCY, DEFAULT_DELIVERY_MAX_CONCURRENCY_PER_TENANT,
    DEFAULT_DELIVERY_MAX_RATE_DEFERRALS, DEFAULT_DELIVERY_QUEUE_PER_TENANT, DEFAULT_DELIVERY_RETRY_BASE_BACKOFF,
    DEFAULT_DELIVERY_RETRY_MAX_BACKOFF, DEFAULT_DELIVERY_SWEEP_INTERVAL, DEFAULT_DELIVERY_TENANT_RATE,
    DEFAULT_OUTBOUND_TEST_SEND_CONCURRENCY, DEFAULT_OUTBOUND_TEST_SEND_RATE,
};
use crate::entropy::{Clock, Wall};
use crate::log::Log;
use crate::metrics_ingest::{DEFAULT_METRIC_INGEST_INTERVAL, DEFAULT_METRIC_INGEST_QUEUE_MAX, MetricIngester};
use crate::metrics_maintenance::MetricsMaintenance;
use crate::monitor_worker::{
    DEFAULT_HEARTBEAT_MONITOR_BATCH_MAX, DEFAULT_HEARTBEAT_MONITOR_QUEUE_MAX, DEFAULT_LOCAL_ADMIN_ALLOWLIST,
    DEFAULT_PENDING_REBOOT_THRESHOLD_MS, DEFAULT_SERVICE_WATCH_RULES, DEFAULT_SITE_OFFLINE_BATCH_LIMIT,
    DEFAULT_SITE_OFFLINE_MAX_BATCHES_PER_PASS, DEFAULT_SITE_OFFLINE_SWEEP_INTERVAL, DEFAULT_STALE_MONITOR_BATCH_LIMIT,
    DEFAULT_STALE_MONITOR_MAX_BATCHES_PER_PASS, DEFAULT_STALE_MONITOR_SWEEP_INTERVAL, HeartbeatMonitorIngester,
    SiteOfflineSweeper, StaleMonitorSweeper, StaticLocalAdminAllowlist, StaticServiceWatchRule,
};
use crate::outbound::{OutboundBounds, OutboundClient};
use crate::presence::{MAX_PRESENCE_BATCH, PresenceTracker};
use crate::ratelimit::{HandshakeThrottle, Limiter, LockoutLimiter, LockoutRule, Rule};
use crate::recompiler::PolicyRecompiler;
use crate::registry::ChannelRegistry;
use crate::releases::Releases;
use crate::remote_access::{
    DEFAULT_REMOTE_ACCESS_REEVAL_BATCH_LIMIT, DEFAULT_REMOTE_ACCESS_REEVAL_MAX_BATCHES_PER_PASS,
    DEFAULT_REMOTE_ACCESS_REEVAL_QUEUE_MAX, RemoteAccessReevaluator,
};
use crate::room::{Room, Stage};
use crate::scheduler::JobScheduler;
use crate::stream::OutputHub;
use crate::turns::Turns;

/// Which of the two listeners a request arrived on (D-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// The agent API: `/v1/agent/*` and nothing else.
    Agent,
    /// The operator API.
    Operator,
}

/// Whether `ownrmm-server serve` is running as the live active server or an isolated upgrade candidate
/// (`TM-56`, `P1.9c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerMode {
    /// Full active server: acquires the active-server PostgreSQL fence lock, takes a fresh presence epoch,
    /// runs startup/periodic sweeps and job dispatch, and serves both API route tables.
    #[default]
    Active,
    /// Isolated release candidate: clamps pool to 1 connection, checks schema and sealing readiness, serves
    /// ONLY `GET /healthz` on the operator listener and `404` on the agent listener, and never acquires the
    /// active fence, takes a presence epoch, dispatches jobs, runs sweeps, writes `OWNRMM_STATE_DIR`, or
    /// accepts agent/operator traffic.
    Candidate,
}

impl ServerMode {
    /// Fixed log label for this server mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Candidate => "candidate",
        }
    }
}

impl Listener {
    /// The listener's name in a log line.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Operator => "operator",
        }
    }
}

/// The server's own bounds: every number that is not a setting of the host's. The defaults are production's,
/// and `docs/security.md` lists them; a test lowers one to reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Requests to the operator API from one client address.
    pub operator_requests: Rule,
    /// Requests to the agent listener from one client address (IPv6 `/64`), checked in `guard::admit` before
    /// routing (`TM-13`, `PR-114`, `Q-285`).
    pub agent_requests: Rule,
    /// Enrollment requests from one client address (PR-32, protocol section 16).
    pub enroll_requests: Rule,
    /// Refused enrollments from one client address: 10 in 10 minutes, then locked out for 10 full minutes
    /// from the tenth refusal (PR-32, PR-159).
    pub enroll_refusals: LockoutRule,
    /// Channel upgrades from one client address: 600 a minute (protocol section 16).
    pub channel_upgrades: Rule,
    /// Release downloads from one client address: 120 in 10 minutes (`PR-211`).
    pub release_downloads: Rule,
    /// Release downloads that may run at once, server-wide. One more is refused (`PR-211`: 128).
    pub release_downloads_at_once: usize,
    /// The same for one client address: the 50 PCs that may update at once can all be in one office (`PR-211`, `UP-29`).
    pub release_downloads_of_one_address: usize,
    /// How long one release download may take: as long as an agent waits for it (`PR-211`, `UP-7`: 60 minutes).
    pub release_time: Duration,
    /// How long a client may take nothing of a release that it downloads (`PR-211`: 5 minutes).
    pub release_idle: Duration,
    /// Reads of releases that may occupy a thread at once.
    pub release_reads: usize,
    /// How often the server looks into the release store (`PR-210`: 60 seconds).
    pub release_look_interval: Duration,
    /// Devices between an update offer and its outcome at once, over all rollouts (UP-29: 50).
    pub rollout_places: u64,
    /// How long the server offers nothing after its start (UP-29: 5 minutes).
    pub rollout_quiet: Duration,
    /// Time between two looks at the open rollout (UP-37: 10 seconds).
    pub rollout_interval: Duration,
    /// The times of a target: how long an offer lives, when the next one comes, and how old a sign of life may be (UP-28, UP-29,
    /// UP-33, UP-34, UP-38).
    pub rollout_times: RolloutTimes,
    /// Failed handshakes from one client address: 30 in 1 minute, slowing that address for 1 full minute
    /// without refusing honest machines with `429` (protocol section 16).
    pub handshake_failures: LockoutRule,
    /// Concurrent handshakes permitted for one client address while it is slowed by `handshake_failures`
    /// (protocol section 16: 2 at a time).
    pub handshake_failure_slow_concurrency: usize,
    /// Handshakes and enrollments allowed in their database step at once, server-wide (protocol section 16,
    /// MT-104).
    pub agent_db_concurrency: usize,
    /// How long an enrollment or handshake waits for a database admission slot before failing (protocol
    /// section 16).
    pub agent_db_wait: Duration,
    /// The most keys one rate limit remembers.
    pub limiter_keys: usize,
    /// The largest body any request to the agent listener may declare.
    pub agent_body_bytes: usize,
    /// The largest body any request to the operator listener may declare.
    pub operator_body_bytes: usize,
    /// The largest body a route reads unless it sets its own limit.
    pub route_body_bytes: usize,
    /// The most connections open at once on the agent listener.
    pub agent_connections: usize,
    /// The most connections open at once on the operator listener.
    pub operator_connections: usize,
    /// How long a connection may take to send a request's headers, or sit idle between requests.
    pub header_timeout: Duration,
    /// Default total deadline for writing an ordinary HTTP response (`TM-57`, `Q-300`: 30 seconds).
    pub response_time: Duration,
    /// Default idle deadline while a client takes nothing of an ordinary HTTP response (`TM-57`, `Q-300`: 10 seconds).
    pub response_idle: Duration,
    /// The most connections on the agent listener that may be waiting for a request's headers at once. When
    /// one more waits, the one that has waited longest is closed.
    pub agent_waiting: usize,
    /// The same, on the operator listener.
    pub operator_waiting: usize,
    /// How long a request's body may take to arrive, from its headers to its last byte.
    pub body_timeout: Duration,
    /// The most requests on the agent listener whose body may be arriving at once. When one more begins, the
    /// one that has taken longest is answered `503`.
    pub agent_bodies: usize,
    /// The same, on the operator listener.
    pub operator_bodies: usize,
    /// How long an upgraded connection on the operator listener may take to complete what it was upgraded for.
    pub upgrade_timeout: Duration,
    /// Listener backstop deadline for an incomplete upgrade on the agent listener: 12 seconds, giving a
    /// 2-second margin above `channel_handshake_timeout` so `4408` is sent reliably before the listener drops
    /// the socket (PR-43, PR-161).
    pub agent_upgrade_timeout: Duration,
    /// How long an agent channel handshake has from `101` before closing with `4408` (PR-43: 10 seconds).
    pub channel_handshake_timeout: Duration,
    /// How long an authenticated agent has after `welcome` to send `hello` before closing with `4408` (PR-58:
    /// 10 seconds).
    pub channel_hello_timeout: Duration,
    /// Heartbeat interval advertised in `welcome.heartbeat_interval_s` (PR-50: 30..=300, default 60).
    pub channel_heartbeat_interval_s: u32,
    /// Silence timer on an established agent channel: 2.5 heartbeat intervals (150 s by default, PR-63).
    pub channel_silence_timeout: Duration,
    /// How long a displaced live connection waits for a WebSocket pong before closing with `4409` (PR-51,
    /// PR-160: 5 seconds).
    pub channel_duplicate_ping_timeout: Duration,
    /// Connection replacements within `channel_rapid_replace_window` that raise a `duplicate_identity` alert
    /// regardless of pong (PR-51, PR-160: 3).
    pub channel_rapid_replace_limit: u32,
    /// Sliding monotonic window for `channel_rapid_replace_limit` (PR-51, PR-160: 10 minutes).
    pub channel_rapid_replace_window: Duration,
    /// Maximum devices remembered in the in-memory rapid-replacement tracker (PR-160: 65,536).
    pub channel_rapid_replace_entries: usize,
    /// Outbound server frames buffered per connection before closing with `bye` + `4429` (PR-115, protocol
    /// section 16: 64).
    pub channel_outbound_queue: usize,
    /// Sustained inbound agent frames per second per connection (protocol section 16: 20).
    pub channel_frames_per_second: u32,
    /// Burst inbound agent frames per connection before `bye` + `4429` (protocol section 16: 64).
    pub channel_frames_burst: u32,
    /// Per-connection inbound WebSocket control frames (`Ping`/`Pong`) per minute on established agent
    /// channels (`TM-10`, `PR-64`: 60).
    pub channel_control_frames_per_minute: u32,
    /// Maximum WebSocket control frames (`Ping`/`Pong`) permitted during pre-auth handshake or displaced
    /// duplicate-identity probe (`TM-10`, `TM-11`, `PR-64`: 8).
    pub channel_handshake_control_frames: u32,
    /// `error` frames the server will send on one connection within 60 seconds before closing `4400`
    /// (protocol section 16: 10).
    pub channel_errors_per_minute: u32,
    /// Minimum interval between subsequent `hello` frames on one connection (PR-69, protocol section 16: 60 s).
    pub channel_hello_min_interval: Duration,
    /// Bounded write timeout for flushing a WebSocket frame on an established connection.
    pub channel_write_timeout: Duration,
    /// How long an agent channel is still read after the server's close frame, until the agent answers it
    /// (RFC 6455 section 7.1.1): 5 seconds, inside `drain_timeout`.
    pub channel_close_timeout: Duration,
    /// Maximum inbound frame size from agent to server after `welcome` (protocol section 16: 256 KiB).
    pub channel_frame_bytes_to_server: usize,
    /// Maximum outbound frame size from server to agent after `welcome` (protocol section 16: 1 MiB).
    pub channel_frame_bytes_to_agent: usize,
    /// Minimum interval between `policy.set` frames sent to one device across connections (`PR-95`,
    /// `PR-175`, protocol section 16: 60 seconds).
    pub policy_set_min_interval: Duration,
    /// Maximum devices remembered in the in-memory `policy.set` rate-limit tracker (`PR-175`, `MT-115`: 65,536).
    pub policy_set_tracker_entries: usize,
    /// How long a key list waits that a PC refused for a reason that can pass (`PR-201`: 10 minutes).
    pub trust_list_retry: Duration,
    /// Optional v1 features advertised by this server in `welcome.features` (PR-122, PR-149).
    pub channel_features: &'static [&'static str],
    /// The most upgraded connections on the agent listener that may be short of that at once. When one more
    /// is upgraded, the one that has taken longest is closed.
    pub agent_upgrades: usize,
    /// The same, on the operator listener.
    pub operator_upgrades: usize,
    /// How long `GET /healthz` waits for the database before it answers `503`.
    pub health_timeout: Duration,
    /// Maximum concurrent TCP connections on the dedicated loopback metrics listener (`MT-315.4`: 8).
    pub metrics_connections: usize,
    /// Header/idle deadline on the loopback metrics listener (`MT-315.4`: 5 seconds).
    pub metrics_header_timeout: Duration,
    /// Header-wait room places on the loopback metrics listener (`MT-315.4`: 4, strictly `< metrics_connections`).
    pub metrics_waiting: usize,
    /// Total handler and response-write deadline on the loopback metrics listener (`MT-315.4`: 5 seconds).
    pub metrics_request_timeout: Duration,
    /// Live database probe timeout for `/metrics` (`MT-315.4`, `MT-317`: 2 seconds).
    pub metrics_probe_timeout: Duration,
    /// Maximum concurrent DB-probing scrapes on `/metrics` (`MT-315.4`: 2).
    pub metrics_concurrency: usize,
    /// How long a new active server waits at startup for a stopping incumbent to release the PostgreSQL
    /// active-server session advisory lock before failing cleanly (`TM-56`, `P1.9c`: 30 seconds).
    pub active_fence_timeout: Duration,
    /// How long a shutdown waits for requests in flight.
    pub drain_timeout: Duration,
    /// Sign-in attempts from one client address (TM-25).
    pub sign_in_client: Rule,
    /// Sign-in ceremonies begun from one client address (OA-74).
    pub sign_in_ceremonies: Rule,
    /// Sign-in attempts that name one account (TM-25).
    pub sign_in_account: Rule,
    /// Step-up attempts by one operator.
    pub step_up_attempts: Rule,
    /// How long a session lasts from sign-in, whatever happens.
    pub session_lifetime: Duration,
    /// How long a session may go unused before it ends.
    pub session_idle: Duration,
    /// How often, at most, a session's last use is written to the database.
    pub session_touch: Duration,
    /// How long a proof of a second factor lets a session take high-risk actions (D-14, MT-67).
    pub step_up_window: Duration,
    /// The cost a new password hash is made with, and the cost of a sign-in that names no account.
    pub password_params: PasswordParams,
    /// How many password hashes are computed at once. Each takes `password_params.memory_kib` of memory.
    pub password_checks_at_once: usize,
    /// How long a request waits for its operator's turn before it is answered `503` (MT-95, "A turn before
    /// a connection"). It is the host's limit on a statement and five seconds more, so that a change ahead
    /// that is slow in one statement is ended before this wait runs out (Q-82).
    pub turn_wait: Duration,
    /// The most requests that wait for one operator's turn, not counting the one that holds it. One more
    /// is answered `429`.
    pub turn_waiting_per_operator: usize,
    /// The most requests that wait for a turn, all operators together. One more is answered `503`.
    pub turn_waiting: usize,
    /// Requests that carry a setup token, from one client address (OA-74).
    pub setup_requests: Rule,
    /// Requests of the signing tool, from one client address (MT-164, item 3).
    pub signing_tool: Rule,
    /// How long a signing request and its code live (MT-164, item 6).
    pub signing_request_life: Duration,
    /// The signing requests one operator has at once. One more takes the place of the oldest.
    pub signing_requests_per_operator: usize,
    /// The signing requests the server holds at once. One more is answered `503`.
    pub signing_requests: usize,
    /// How long a setup token lives when the request that issues it names no time (OA-25).
    pub setup_token_lifetime: Duration,
    /// The shortest life a request may ask for a setup token.
    pub setup_token_lifetime_least: Duration,
    /// The longest.
    pub setup_token_lifetime_most: Duration,
    /// How long a ceremony lives from when it begins (OA-13).
    pub ceremony_lifetime: Duration,
    /// The `timeout` a browser is sent for a WebAuthn ceremony (OA-13).
    pub ceremony_browser_timeout: Duration,
    /// The open ceremonies of one purpose that one session, one setup token or one browser may have (OA-16).
    pub ceremonies_open: u32,
    /// The ceremonies with no session that the server holds at once (OA-16).
    pub ceremonies_without_session: u32,
    /// The ceremonies that are no longer open which one beginning deletes (OA-16).
    pub ceremony_cleanup: u32,
    /// The passkeys one operator may have (OA-67).
    pub passkeys_per_operator: u32,
    /// The operators in one page of the list (OA-24).
    pub operators_page: u32,
    /// The tenants in one page of `GET /api/v1/tenants` (MT-103, MT-104).
    pub tenants_page: u32,
    /// The sites in one page of `GET /api/v1/tenants/{tenant_id}/sites` (MT-103, MT-104).
    pub sites_page: u32,
    /// The enrollment tokens in one page of `GET /api/v1/tenants/{tenant_id}/enrollment-tokens` (MT-103, MT-104).
    pub enrollment_tokens_page: u32,
    /// The devices in one page of `GET /api/v1/tenants/{tenant_id}/devices` (MT-103, MT-104).
    pub devices_page: u32,
    /// The devices in one page of `GET /api/v1/fleet/devices` (MT-103, MT-104).
    pub fleet_page: u32,
    /// Maximum active tenants merged in a non-`super_admin` `GET /api/v1/fleet/devices` request (MT-44,
    /// MT-100, MT-104, Q-95). More than this returns `409 conflict`.
    pub fleet_max_tenants: usize,
    /// Minimum steady-state interval between `last_seen_at` database writes for one connected device
    /// (MT-40, MT-104: 60 seconds). Connects and disconnects flush in the next batch immediately.
    pub presence_flush_interval: Duration,
    /// Background batch tick cadence for draining changed device presence to PostgreSQL (MT-40: 1 second).
    pub presence_batch_interval: Duration,
    /// Maximum devices written in one `app.x_presence_flush` statement (MT-40, MT-104: 5,000).
    pub presence_batch_max: usize,
    /// The most sites one tenant may hold (MT-104, Q-96).
    pub sites_per_tenant: u32,
    /// The most enrollment tokens (active, spent, expired and revoked together) one tenant may hold (MT-104, Q-96).
    pub enrollment_tokens_per_tenant: u32,
    /// The most devices (active and revoked together) one tenant may hold (MT-104, Q-96).
    pub devices_per_tenant: u32,
    /// How long an enrollment token lives when the request names no time (PR-28, MT-104).
    pub enrollment_token_lifetime: Duration,
    /// The shortest life a request may ask for an enrollment token (MT-104).
    pub enrollment_token_lifetime_least: Duration,
    /// The longest life a request may ask for an enrollment token (PR-28, MT-104).
    pub enrollment_token_lifetime_most: Duration,
    /// How many devices may enroll with a token when the request names no count (PR-28, MT-104).
    pub enrollment_token_uses_default: u32,
    /// The most uses a request may ask for an enrollment token (PR-28, MT-104).
    pub enrollment_token_uses_most: u32,
    /// Scripts in one page of `GET /api/v1/tenants/{tenant_id}/scripts`.
    pub scripts_page: u32,
    /// Versions in one page of `GET /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions`.
    pub script_versions_page: u32,
    /// Jobs in one page of `GET /api/v1/tenants/{tenant_id}/jobs`.
    pub jobs_page: u32,
    /// Output chunks in one page of `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output` (PR-90).
    pub job_output_page: u32,
    /// Maximum distinct target devices in one job-creation request.
    pub job_devices_max: usize,
    /// Default job lifetime when `expires_in_s` is `null` (24 hours).
    pub job_expiry_default: Duration,
    /// Shortest allowed job lifetime (1 minute).
    pub job_expiry_least: Duration,
    /// Longest allowed job lifetime (30 days, PR-70 / PR-146).
    pub job_expiry_most: Duration,
    /// Maximum concurrent incomplete multi-chunk inventory assemblies server-wide (IN-9, IN-14, PR-165, MT-109).
    pub inventory_assemblies_in_flight: usize,
    /// Fixed deadline from the first chunk of an incomplete multi-chunk inventory assembly (IN-9, PR-165: 30 s).
    pub inventory_assembly_timeout: Duration,
    /// Historical revisions retained per `(device_id, section)` (MT-109, Q-97: 100).
    pub inventory_history_per_section: u32,
    /// History entries in one page of `GET .../inventory/{section}/history` (MT-107, MT-109: 100).
    pub inventory_history_page: u32,
    /// Software hits in one page of `GET .../inventory/software` (MT-107, MT-109: 100).
    pub software_search_page: u32,
    /// Periodic per-tenant job reconcile interval (PR-145, PR-157: 30 seconds).
    pub job_reconcile_interval: Duration,
    /// Retry backoff after an agent refuses an offer with `busy` if no result frees a slot sooner
    /// (PR-76, PR-157: 5 minutes).
    pub job_busy_retry_interval: Duration,
    /// Retry backoff after an agent refuses an offer with `journal_full` (PR-145, PR-157: 5 minutes).
    pub job_journal_full_retry_interval: Duration,
    /// Periodic sweep cadence for ungranted job expiry and 30-day granted reconciliation
    /// (PR-84, PR-144, PR-157: 60 seconds, well within the 5-minute ceiling).
    pub job_expiry_sweep_interval: Duration,
    /// Server-wide concurrency cap on simultaneous per-device `claim_queued_jobs` transactions so a burst
    /// of wakeups never starves operator requests or handshakes (MT-23, PR-145: 4).
    pub job_dispatch_concurrency: usize,
    /// Initial backoff before reconnecting the single dedicated `LISTEN` connection after a failure (PR-145).
    pub job_listen_reconnect_initial: Duration,
    /// Maximum backoff before reconnecting the single dedicated `LISTEN` connection after repeated failures.
    pub job_listen_reconnect_max: Duration,
    /// Maximum concurrent live operator streams server-wide (`MT-112`, `Q-100`: 64).
    pub operator_streams_total: usize,
    /// Maximum concurrent live operator streams per operator (`MT-112`, `Q-100`: 8).
    pub operator_streams_per_operator: usize,
    /// Maximum concurrent live operator streams per job (`MT-112`, `Q-100`: 16).
    pub operator_streams_per_job: usize,
    /// Bounded live output pieces buffered per operator stream before drop-to-catchup (`PR-90`, `MT-112`: 32).
    pub operator_stream_queue: usize,
    /// Bounded WebSocket write timeout per frame on an operator output stream (`MT-112`: 10 seconds).
    pub operator_stream_write_timeout: Duration,
    /// Maximum incoming client WebSocket frame size on a read-only operator stream (`MT-112`: 1,024 bytes).
    pub operator_stream_max_client_frame_bytes: usize,
    /// Maximum incoming WebSocket control frames (`Ping`/`Pong`) per 60 seconds per operator stream (`MT-112`: 30).
    pub operator_stream_control_frames_per_minute: u32,
    /// Fallback periodic `REPEATABLE READ` authority recheck interval for open operator streams
    /// (`MT-112`, `Q-100`: 5 seconds).
    pub stream_auth_recheck_interval: Duration,
    /// Open terminals, those that are closing included, for the server and for one operator (`RT-26`: 16 and 4).
    pub terminals_total: usize,
    /// See `terminals_total`.
    pub terminals_per_operator: usize,
    /// How long a terminal stays open without an act of the operator, in seconds (`RT-27`: 900).
    pub terminal_idle_s: u32,
    /// How long it stays open at most, in seconds (`RT-27`: 14,400).
    pub terminal_life_s: u32,
    /// How long the browser may take to say `open` (`RT-43`: 10 seconds).
    pub terminal_open_timeout: Duration,
    /// From the browser's `open` to the begin of the commit (`MT-159`, item 2: 20 seconds).
    pub terminal_opening_timeout: Duration,
    /// A judgement of input, once it has the operator's turn (`RT-8`: 10 seconds).
    pub terminal_judgement_timeout: Duration,
    /// One frame of the browser (`RT-21`, item 4: 8 KiB), and how many a second and at once (50 and 100).
    pub terminal_client_frame_bytes: usize,
    /// See `terminal_client_frame_bytes`.
    pub terminal_client_frames_per_second: u32,
    /// See `terminal_client_frame_bytes`.
    pub terminal_client_frames_burst: u32,
    /// How often a terminal's browser is pinged, and after how much silence it is lost (`RT-17`: 10 and 30 seconds).
    pub terminal_ping_interval: Duration,
    /// See `terminal_ping_interval`.
    pub terminal_browser_silence: Duration,
    /// How often the server looks for terminals that nobody is responsible for (`MT-160`, item 4: 30 seconds).
    pub terminal_sweep_interval: Duration,
    /// Policies in one page of `GET /api/v1/tenants/{tenant_id}/policies` (`MT-118`: 100).
    pub policies_page: u32,
    /// Policy assignments in one page of `GET /api/v1/tenants/{tenant_id}/policy-assignments` (`MT-118`: 100).
    pub policy_assignments_page: u32,
    /// Tags in one page of `GET /api/v1/tenants/{tenant_id}/tags` (`MT-118`: 100).
    pub tags_page: u32,
    /// Maximum tenant policies per tenant (`MT-118`: 500).
    pub policies_per_tenant: u32,
    /// Maximum tags per tenant (`MT-118`: 500).
    pub tags_per_tenant: u32,
    /// Maximum tags attached to one device (`MT-118`: 64).
    pub tags_per_device: usize,
    /// Maximum deduplicated weakening findings returned in one preview response (`MT-118`: 200).
    pub policy_preview_findings_max: usize,
    /// Maximum sample device previews returned in one preview response (`MT-118`: 10).
    pub policy_preview_sample_devices_max: usize,
    /// Maximum target-baseline previews returned in one preview response (`MT-118`: 10).
    pub policy_preview_targets_max: usize,
    /// Decisions on Windows updates in force in one tenant (`WU-97`: 2,000).
    pub update_decisions_per_tenant: u32,
    /// Decisions on Windows updates in force for every tenant (`WU-126`: 128).
    pub global_update_decisions: u32,
    /// Exceptions of one tenant (`MT-187`: 10,000).
    pub update_exceptions_per_tenant: u32,
    /// Rows in one page of updates, decisions and exceptions (`MT-187`: 100).
    pub update_rows_page: u32,
    /// Previews of decisions that run at the same time (`MT-187`: 4), one of them for every tenant and one for each operator.
    pub update_previews: usize,
    /// Previews that wait for the one of the same operator that runs (`MT-187`: 3).
    pub update_previews_waiting_per_operator: usize,
    /// Previews that wait so, all operators together (`MT-187`: 32).
    pub update_previews_waiting: usize,
    /// Devices whose reports a preview of a decision reads at a time (`MT-187`: 200).
    pub update_preview_devices_at_once: usize,
    /// Updates, and limits of an approval, that one preview names (`MT-189`: 100 each).
    pub update_preview_rows_max: usize,
    /// Tenants that the preview of a decision for all of them reads (`MT-187`: 500).
    pub update_preview_tenants: usize,
    /// Devices that it reads in all of them (`MT-187`: 10,000).
    pub update_preview_devices: usize,
    /// Changes and previews of policies that are judged at the same time (`MT-186`, item 9: 4). The others wait.
    pub policy_judges: usize,
    /// The first wait after a requested pass of cross-tenant policy recompilation. Each later one is twice as long, up to
    /// the sweep cadence (`MT-122`, item 7: 250 milliseconds).
    pub policy_recompile_first_wait: Duration,
    /// Periodic fallback sweep cadence for cross-tenant policy recompilation (`MT-86`, `MT-122`: 60 seconds).
    pub policy_recompile_sweep_interval: Duration,
    /// Maximum devices claimed per `app.x_due_recompile` batch (`MT-93`, `MT-122`: 100, clamped to `1..=500`).
    pub policy_recompile_batch_limit: u32,
    /// Maximum batches drained in one pass before yielding (`MT-122`: 25).
    pub policy_recompile_max_batches_per_pass: usize,
    /// How often the worker looks for due schedules and waiting occurrences of rules (`MT-154`: 10 seconds).
    pub rule_sweep_interval: Duration,
    /// The most schedules, and the most batches of occurrences, that one pass of it handles (`MT-154`: 200).
    pub rule_pass_limit: u32,
    /// Periodic daily cadence for `app.x_roll_partitions()` and full rollup-before-drop passes (`MT-84`,
    /// `MT-126`: 24 hours).
    pub partition_roll_interval: Duration,
    /// Periodic rollup cadence for completed UTC hours and late-arriving samples (`MT-125`, `MT-126`:
    /// 15 minutes).
    pub metric_rollup_interval: Duration,
    /// Periodic stale authentication data purge cadence for `app.x_purge_stale_auth_data` (`MT-313`,
    /// `MT-314`: 15 minutes).
    pub stale_auth_purge_interval: Duration,
    /// Maximum primary stale authentication rows deleted per `app.x_purge_stale_auth_data` call (`MT-313`,
    /// `MT-314`: 1,000, clamped `1..=1,000`).
    pub stale_auth_purge_batch: u32,
    /// Completed UTC hours rolled up per `app.x_rollup_metrics` call (`MT-23`, `MT-125`, `MT-126`: 4,
    /// clamped to `1..=24`).
    pub metric_rollup_hours_per_call: u32,
    /// Maximum `app.x_rollup_metrics` calls per maintenance pass before yielding (`MT-126`: 24).
    pub metric_rollup_max_batches_per_pass: usize,
    /// Maximum samples submitted per `app.x_insert_metric_samples` batch (`MT-124`, `MT-126`: 5,000).
    pub metric_sample_batch_max: usize,
    /// Periodic background flush interval for queued heartbeat metric samples (`P2.6b`, `MT-124`, `Q-104`:
    /// 5 seconds).
    pub metric_ingest_interval: Duration,
    /// Maximum metric samples buffered in memory across all devices before evicting the oldest sample
    /// (`P2.6b`, `MT-124`, `Q-104`: 10,000).
    pub metric_ingest_queue_max: usize,
    /// Default Defender compliance matrix page size (`MT-128`, `DF-65`: 100).
    pub compliance_page: u32,
    /// Maximum Defender compliance matrix page size (`MT-128`, `DF-65`: 200).
    pub compliance_page_max: u32,
    /// Maximum site rollup rows returned in one Defender compliance matrix response (`MT-128`: 2,000).
    pub compliance_summary_sites_max: usize,
    /// Default patch compliance device / pending-reboot page size (`MT-294`, `MT-295`, `MT-297`: 100).
    pub patch_compliance_page: u32,
    /// Maximum patch compliance device / pending-reboot page size (`MT-297`: 200).
    pub patch_compliance_page_max: u32,
    /// Maximum site rollup rows returned in one patch compliance summary (`MT-294`, `MT-297`: 2,000).
    pub patch_compliance_summary_sites_max: usize,
    /// Maximum active tenants evaluated by an unscoped `super_admin` fleet patch-compliance query (`MT-294`, `MT-297`: 500).
    pub patch_compliance_max_tenants: usize,
    /// Maximum recent outcomes returned by `GET .../devices/{device_id}/patch-history` (`MT-296`, `MT-297`: 200).
    pub patch_history_outcomes_max: u32,
    /// Default alert listing page size (`AL-20`, `MT-134`: 100).
    pub alerts_page: u32,
    /// Maximum alert listing page size (`AL-20`, `MT-134`: 200).
    pub alerts_page_max: u32,
    /// Maximum site-offline members returned inline or per `/members` page (`AL-19`, `MT-134`: 200).
    pub site_offline_members_page_max: u32,
    /// Periodic background sweep cadence for `app.x_due_stale_monitors` (`AL-8`, `MT-132.3`, `Q-106`: 30 seconds).
    pub stale_monitor_sweep_interval: Duration,
    /// Maximum `app.monitor_states` rows claimed per `app.x_due_stale_monitors` call (`MT-132.3`, `Q-106`: 100,
    /// clamped `1..=500`).
    pub stale_monitor_batch_limit: u32,
    /// Maximum `app.x_due_stale_monitors` batches drained per pass before yielding (`Q-106`: 25).
    pub stale_monitor_max_batches_per_pass: usize,
    /// Periodic background sweep cadence for `app.x_due_offline_sites` (`AL-17`, `MT-132.2`, `Q-107`: 15 seconds).
    pub site_offline_sweep_interval: Duration,
    /// Maximum `app.sites` rows claimed per `app.x_due_offline_sites` call (`MT-132.2`, `Q-107`: 100,
    /// clamped `1..=500`).
    pub site_offline_batch_limit: u32,
    /// Maximum `app.x_due_offline_sites` batches drained per pass before yielding (`Q-107`: 25).
    pub site_offline_max_batches_per_pass: usize,
    /// Maximum heartbeat monitor payloads buffered in memory before evicting the oldest (`AL-10`, `AL-15`, `Q-108`: 10,000).
    pub heartbeat_monitor_queue_max: usize,
    /// Maximum queued heartbeat monitor payloads evaluated per pass before yielding (`AL-10`, `AL-15`, `Q-108`: 256).
    pub heartbeat_monitor_batch_max: usize,
    /// Continuous `heartbeat.pending_reboot = true` duration required to open a `pending_reboot` warning incident
    /// (`AL-15`: default `259_200_000` ms = 72 hours, clamped `<= 7 days`).
    pub pending_reboot_threshold_ms: u64,
    /// Built-in watched OS services evaluated on `inventory.services` commits (`AL-11`, `Q-109`).
    pub service_watch_rules: &'static [StaticServiceWatchRule],
    /// Built-in local administrator allowlist evaluated on `inventory.accounts` commits (`AL-13`, `D-20`).
    pub local_admin_allowlist: StaticLocalAdminAllowlist,
    /// Built-in Windows Event Log watch rules evaluated on `event_log.report` frames (`AL-12`, `PR-178`, `PR-179`, `Q-110`).
    pub event_log_rules: &'static [StaticEventLogWatchSpec],
    /// Constrained outbound HTTP/TLS transport timeouts, payload ceilings, and allowed HTTPS ports (`AL-23`–`AL-27`, `TM-38`).
    pub outbound: OutboundBounds,
    /// Periodic sweep cadence for Stage 1 and Stage 2 outbound alert delivery (`AL-29.2`: 5 seconds).
    pub delivery_sweep_interval: Duration,
    /// Maximum alerts claimed per `app.x_due_alert_delivery` fan-out batch (`AL-29.2`: 100, clamped `1..=500`).
    pub delivery_fanout_batch_limit: u32,
    /// Maximum Stage 1 fan-out batches drained per pass before yielding (`AL-29.2`: 25).
    pub delivery_fanout_max_batches_per_pass: usize,
    /// Durable pending/retrying delivery queue cap per tenant (`AL-29.2`: 1,000).
    pub delivery_queue_per_tenant: usize,
    /// Maximum `app.alert_deliveries` rows claimed per `app.x_due_alert_delivery_attempts` batch (`AL-29.2`: 64).
    pub delivery_dispatch_batch_limit: u32,
    /// Bounded in-memory dispatch queue cap (`AL-29.2`: 256).
    pub delivery_in_flight_queue_max: usize,
    /// Maximum global concurrent outbound alert deliveries (`AL-29.2`: 8).
    pub delivery_max_concurrency: usize,
    /// Maximum concurrent outbound alert deliveries per tenant (`AL-29.2`: 2).
    pub delivery_max_concurrency_per_tenant: usize,
    /// Global outbound alert send rate (`AL-29.3`: 60 per 60 s).
    pub delivery_global_rate: Rule,
    /// Per-tenant outbound alert send rate (`AL-29.3`: 20 per 60 s).
    pub delivery_tenant_rate: Rule,
    /// Maximum rate-limit deferrals before `rate_limit_exhausted` permanent failure (`AL-29.3`: 20).
    pub delivery_max_rate_deferrals: u32,
    /// Maximum total delivery attempts (`1` initial + retries, `AL-29.4`: 5, clamped `1..=10`).
    pub delivery_max_attempts: u32,
    /// Base retry backoff after first transient failure (`AL-29.4`: 10 s).
    pub delivery_retry_base_backoff: Duration,
    /// Maximum retry backoff cap (`AL-29.4`: 300 s).
    pub delivery_retry_max_backoff: Duration,
    /// Per-tenant synchronous outbound test-send rate (`AL-29.6`: 10 per 60 s).
    pub outbound_test_send_rate: Rule,
    /// Global concurrent synchronous outbound test-send cap (`AL-29.6`: 4).
    pub outbound_test_send_concurrency: usize,
    /// Maximum alert routes permitted per tenant (`AL-35`, `MT-138`, `Q-112`: 100).
    pub alert_routes_per_tenant: u32,
    /// Default and maximum alert routes per page of `GET /api/v1/tenants/{tenant_id}/alert-routes` (`AL-35`: 100).
    pub alert_routes_page: u32,
    /// Default and maximum rules per page of `GET /api/v1/tenants/{tenant_id}/rules` (`MT-155`: 100).
    pub rules_page: u32,
    /// Default occurrences per page of `GET /api/v1/tenants/{tenant_id}/rules/{rule_id}/runs` (`MT-155`: 50).
    pub rule_runs_page: u32,
    /// Maximum occurrences per page of the same (`MT-155`: 200).
    pub rule_runs_page_max: u32,
    /// Default alert deliveries per page of `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries` (`AL-35`: 50).
    pub alert_deliveries_page: u32,
    /// Maximum alert deliveries per page (`AL-35`: 200).
    pub alert_deliveries_page_max: u32,
    /// Default confirmed uninstall history page size (`MT-141.2`: 100).
    pub uninstall_history_page: u32,
    /// Maximum confirmed uninstall history page size (`MT-141.2`: 200).
    pub uninstall_history_page_max: u32,
    /// Maximum distinct tenants queued for background remote-access policy re-evaluation (`MT-145.2`: 1,024).
    pub remote_access_reeval_queue_max: usize,
    /// Active devices listed per keyset page during remote-access policy re-evaluation (`MT-145.2`: 100, clamped `1..=500`).
    pub remote_access_reeval_batch_limit: u32,
    /// Maximum device pages processed per pass before yielding during remote-access policy re-evaluation (`MT-145.2`: 25).
    pub remote_access_reeval_max_batches_per_pass: usize,
    /// Maximum detail rows in a CSV export (`MT-299`, `WU-109`: 100,000).
    pub export_csv_max_rows: usize,
    /// Maximum detail rows in a PDF export (`MT-299`, `WU-109`: 5,000).
    pub export_pdf_max_rows: usize,
    /// Maximum serialized byte size of any export (`MT-299`: 64 MiB).
    pub export_max_bytes: usize,
    /// Maximum active tenants evaluated by an unscoped `super_admin` fleet export (`MT-299`: 500).
    pub export_max_tenants: usize,
    /// Maximum differing Defender settings loaded for one Defender export (`MT-303`: 250,000).
    pub export_defender_diffs_max: usize,
    /// Maximum concurrent frozen-scope exports server-wide (`MT-299`: 4).
    pub export_concurrency: usize,
    /// Maximum concurrent frozen-scope exports per operator (`MT-299`: 2).
    pub export_per_operator: usize,
    /// Maximum wait for a global export concurrency slot (`MT-299`: 10 s).
    pub export_wait: Duration,
    /// Total response-write deadline for a compliance or inventory export (`TM-57`, `MT-299`, `Q-300`: 5 minutes).
    pub export_time: Duration,
    /// Idle response-write deadline while a client takes nothing of an export (`TM-57`, `MT-299`, `Q-300`: 30 seconds).
    pub export_idle: Duration,
    /// Default page size for `/backups/devices` (`MT-306.3`, `MT-308.2`: 100).
    pub backup_devices_page: u32,
    /// Maximum page size (`limit`) for `/backups/devices` (`MT-306.3`, `MT-308.2`: 200).
    pub backup_devices_page_max: u32,
    /// Maximum site rollup rows returned in `/backups/summary` (`MT-306.3`, `MT-308.2`: 2,000).
    pub backup_summary_sites_max: usize,
    /// Maximum active tenants evaluated by an unscoped `super_admin` fleet backup query (`MT-306.2`, `MT-308.2`: 500).
    pub backup_max_tenants: usize,
    /// Periodic cadence for `BackupMonitorSweeper` (`MT-308.2`: 60 seconds).
    pub backup_sweep_interval: Duration,
    /// Maximum active tenants swept per periodic backup sweep pass (`MT-308.2`: 100).
    pub backup_sweep_tenants_per_pass: u32,
    /// Active devices listed per keyset page during backup sweeps (`MT-308.2`: 100).
    pub backup_sweep_devices_page: u32,
    /// Maximum device pages scanned per tenant per backup sweep pass (`MT-308.2`: 100 = 10,000 devices).
    pub backup_sweep_max_pages_per_tenant: usize,
    /// Maximum distinct tenants queued for backup monitor re-evaluation on settings updates (`MT-308.2`: 1,024).
    pub backup_reeval_queue_max: usize,
}

impl Bounds {
    /// OA-16's three numbers, as the database layer takes them.
    #[must_use]
    pub fn ceremonies(&self) -> CeremonyBounds {
        CeremonyBounds {
            open: self.ceremonies_open,
            without_session: self.ceremonies_without_session,
            cleanup: self.ceremony_cleanup,
        }
    }

    /// The `welcome.limits` object advertised to connecting agents (PR-140).
    #[must_use]
    pub fn welcome_limits(&self) -> Limits {
        Limits {
            frame_bytes_to_server: Some(u64::try_from(self.channel_frame_bytes_to_server).unwrap_or(u64::MAX)),
            frame_bytes_to_agent: Some(u64::try_from(self.channel_frame_bytes_to_agent).unwrap_or(u64::MAX)),
            frames_per_second_to_server: Some(u64::from(self.channel_frames_per_second)),
            ..Limits::defaults()
        }
    }
}

/// What this server announces (`PR-122`). `TERMINAL_FEATURE` is the door of the terminals (`RT-45`).
const CHANNEL_FEATURES: &[&str] = &[
    START_GRANT_FEATURE,
    INVENTORY_FEATURE,
    DAILY_SERVICES_FEATURE,
    POLICY_REPORT_FEATURE,
    EVENT_LOG_FEATURE,
    UNINSTALL_FEATURE,
    REMOTE_ACCESS_FEATURE,
    PATCH_FEATURE,
    BACKUP_FEATURE,
    SIGNED_MODE_FEATURE,
    SIGNED_JOB_FEATURE,
    PROTECTION_FLOOR_FEATURE,
    INSTALL_FEATURE,
    RESTART_FEATURE,
    TERMINAL_FEATURE,
];

impl Default for Bounds {
    fn default() -> Self {
        Self {
            operator_requests: Rule::OPERATOR_REQUESTS,
            agent_requests: Rule::AGENT_REQUESTS,
            enroll_requests: Rule::ENROLL_REQUESTS,
            enroll_refusals: LockoutRule::ENROLL_REFUSALS,
            channel_upgrades: Rule::CHANNEL_UPGRADES,
            release_downloads: Rule::RELEASE_DOWNLOADS,
            release_downloads_at_once: 128,
            release_downloads_of_one_address: 50,
            release_time: Duration::from_millis(DOWNLOAD_MS),
            release_idle: Duration::from_secs(5 * 60),
            release_reads: 8,
            release_look_interval: Duration::from_secs(60),
            rollout_places: 50,
            rollout_quiet: Duration::from_secs(5 * 60),
            rollout_interval: Duration::from_secs(10),
            rollout_times: RolloutTimes::default(),
            handshake_failures: LockoutRule::HANDSHAKE_FAILURES,
            handshake_failure_slow_concurrency: 2,
            agent_db_concurrency: 4,
            agent_db_wait: Duration::from_secs(10),
            limiter_keys: 65_536,
            // The only body an agent sends outside the channel is an enrollment (PR-7, section 16).
            agent_body_bytes: ENROLL_REQUEST_BYTES,
            operator_body_bytes: 512 * KIB,
            route_body_bytes: 64 * KIB,
            agent_connections: 8_192,
            operator_connections: 512,
            header_timeout: Duration::from_secs(60),
            response_time: Duration::from_secs(30),
            response_idle: Duration::from_secs(10),
            agent_waiting: 1_024,
            operator_waiting: 128,
            body_timeout: Duration::from_secs(10),
            agent_bodies: 256,
            operator_bodies: 64,
            upgrade_timeout: Duration::from_secs(10),
            agent_upgrade_timeout: Duration::from_secs(12),
            channel_handshake_timeout: Duration::from_secs(10),
            channel_hello_timeout: Duration::from_secs(10),
            channel_heartbeat_interval_s: 60,
            channel_silence_timeout: Duration::from_secs(150),
            channel_duplicate_ping_timeout: Duration::from_secs(5),
            channel_rapid_replace_limit: 3,
            channel_rapid_replace_window: Duration::from_secs(600),
            channel_rapid_replace_entries: 65_536,
            channel_outbound_queue: 64,
            channel_frames_per_second: 20,
            channel_frames_burst: 64,
            channel_control_frames_per_minute: 60,
            channel_handshake_control_frames: 8,
            channel_errors_per_minute: 10,
            channel_hello_min_interval: Duration::from_secs(60),
            channel_write_timeout: Duration::from_secs(5),
            channel_close_timeout: Duration::from_secs(5),
            channel_frame_bytes_to_server: FRAME_BYTES_TO_SERVER,
            channel_frame_bytes_to_agent: FRAME_BYTES_TO_AGENT,
            policy_set_min_interval: Duration::from_secs(60),
            policy_set_tracker_entries: 65_536,
            trust_list_retry: Duration::from_secs(600),
            channel_features: CHANNEL_FEATURES,
            agent_upgrades: 4_096,
            operator_upgrades: 32,
            health_timeout: Duration::from_secs(2),
            metrics_connections: 8,
            metrics_header_timeout: Duration::from_secs(5),
            metrics_waiting: 4,
            metrics_request_timeout: Duration::from_secs(5),
            metrics_probe_timeout: Duration::from_secs(2),
            metrics_concurrency: 2,
            active_fence_timeout: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(10),
            sign_in_client: Rule::SIGN_IN_CLIENT,
            sign_in_ceremonies: Rule::SIGN_IN_CEREMONIES,
            sign_in_account: Rule::SIGN_IN_ACCOUNT,
            step_up_attempts: Rule::STEP_UP_ATTEMPTS,
            session_lifetime: Duration::from_secs(12 * 60 * 60),
            session_idle: Duration::from_secs(60 * 60),
            session_touch: Duration::from_secs(60),
            step_up_window: Duration::from_secs(5 * 60),
            password_params: PASSWORD_PARAMS,
            password_checks_at_once: 2,
            turn_wait: Duration::from_secs(35),
            // More than twice the sign-ins that may name one account in a window: a limit's window allows
            // its number at the end of one window and again at the start of the next.
            turn_waiting_per_operator: 24,
            turn_waiting: 128,
            setup_requests: Rule::SETUP_REQUESTS,
            signing_tool: Rule::SIGNING_TOOL,
            signing_request_life: Duration::from_secs(30 * 60),
            signing_requests_per_operator: 4,
            signing_requests: 64,
            setup_token_lifetime: Duration::from_secs(3_600),
            setup_token_lifetime_least: Duration::from_secs(600),
            setup_token_lifetime_most: Duration::from_secs(86_400),
            ceremony_lifetime: Duration::from_secs(600),
            ceremony_browser_timeout: Duration::from_secs(300),
            ceremonies_open: CeremonyBounds::OA_16.open,
            ceremonies_without_session: CeremonyBounds::OA_16.without_session,
            ceremony_cleanup: CeremonyBounds::OA_16.cleanup,
            passkeys_per_operator: 10,
            operators_page: OPERATORS_PAGE,
            tenants_page: TENANTS_PAGE,
            sites_page: SITES_PAGE,
            enrollment_tokens_page: ENROLLMENT_TOKENS_PAGE,
            devices_page: DEVICES_PAGE,
            fleet_page: FLEET_PAGE,
            fleet_max_tenants: 50,
            presence_flush_interval: Duration::from_secs(60),
            presence_batch_interval: Duration::from_secs(1),
            presence_batch_max: MAX_PRESENCE_BATCH,
            sites_per_tenant: SITES_PER_TENANT,
            enrollment_tokens_per_tenant: ENROLLMENT_TOKENS_PER_TENANT,
            devices_per_tenant: DEVICES_PER_TENANT,
            enrollment_token_lifetime: Duration::from_secs(ENROLLMENT_TOKEN_LIFETIME_DEFAULT_S),
            enrollment_token_lifetime_least: Duration::from_secs(ENROLLMENT_TOKEN_LIFETIME_MIN_S),
            enrollment_token_lifetime_most: Duration::from_secs(ENROLLMENT_TOKEN_LIFETIME_MAX_S),
            enrollment_token_uses_default: ENROLLMENT_TOKEN_USES_DEFAULT,
            enrollment_token_uses_most: ENROLLMENT_TOKEN_USES_MAX,
            scripts_page: SCRIPTS_PAGE,
            script_versions_page: SCRIPT_VERSIONS_PAGE,
            jobs_page: JOBS_PAGE,
            job_output_page: JOB_OUTPUT_PAGE,
            job_devices_max: JOB_DEVICES_MAX,
            job_expiry_default: Duration::from_secs(JOB_EXPIRY_DEFAULT_S),
            job_expiry_least: Duration::from_secs(JOB_EXPIRY_MIN_S),
            job_expiry_most: Duration::from_secs(JOB_EXPIRY_MAX_S),
            inventory_assemblies_in_flight: INVENTORY_ASSEMBLIES_IN_FLIGHT,
            inventory_assembly_timeout: Duration::from_millis(INVENTORY_ASSEMBLY_TIMEOUT_MS),
            inventory_history_per_section: INVENTORY_HISTORY_PER_SECTION,
            inventory_history_page: INVENTORY_HISTORY_PAGE,
            software_search_page: SOFTWARE_SEARCH_PAGE,
            job_reconcile_interval: Duration::from_secs(30),
            job_busy_retry_interval: Duration::from_secs(300),
            job_journal_full_retry_interval: Duration::from_secs(300),
            job_expiry_sweep_interval: Duration::from_secs(60),
            job_dispatch_concurrency: 4,
            job_listen_reconnect_initial: Duration::from_millis(200),
            job_listen_reconnect_max: Duration::from_secs(5),
            operator_streams_total: 64,
            operator_streams_per_operator: 8,
            operator_streams_per_job: 16,
            operator_stream_queue: 32,
            operator_stream_write_timeout: Duration::from_secs(10),
            operator_stream_max_client_frame_bytes: 1_024,
            operator_stream_control_frames_per_minute: 30,
            stream_auth_recheck_interval: Duration::from_secs(5),
            terminals_total: 16,
            terminals_per_operator: 4,
            terminal_idle_s: 900,
            terminal_life_s: 14_400,
            terminal_open_timeout: Duration::from_secs(10),
            terminal_opening_timeout: Duration::from_secs(20),
            terminal_judgement_timeout: Duration::from_secs(10),
            terminal_client_frame_bytes: 8 * 1024,
            terminal_client_frames_per_second: 50,
            terminal_client_frames_burst: 100,
            terminal_ping_interval: Duration::from_secs(10),
            terminal_browser_silence: Duration::from_secs(30),
            terminal_sweep_interval: Duration::from_secs(30),
            policies_page: POLICIES_PAGE,
            policy_assignments_page: POLICY_ASSIGNMENTS_PAGE,
            tags_page: TAGS_PAGE,
            policies_per_tenant: POLICIES_PER_TENANT,
            tags_per_tenant: TAGS_PER_TENANT,
            tags_per_device: TAGS_PER_DEVICE_MAX,
            policy_preview_findings_max: 200,
            policy_preview_sample_devices_max: 10,
            policy_preview_targets_max: 10,
            update_decisions_per_tenant: ownrmm_db::UPDATE_DECISIONS_PER_TENANT,
            global_update_decisions: ownrmm_db::GLOBAL_UPDATE_DECISIONS,
            update_exceptions_per_tenant: ownrmm_db::UPDATE_EXCEPTIONS_PER_TENANT,
            update_rows_page: ownrmm_db::UPDATE_DECISIONS_PAGE,
            update_previews: 4,
            update_previews_waiting_per_operator: 3,
            update_previews_waiting: 32,
            update_preview_devices_at_once: 200,
            update_preview_rows_max: 100,
            update_preview_tenants: 500,
            update_preview_devices: 10_000,
            policy_judges: 4,
            policy_recompile_first_wait: Duration::from_millis(250),
            policy_recompile_sweep_interval: Duration::from_secs(60),
            policy_recompile_batch_limit: 100,
            policy_recompile_max_batches_per_pass: 25,
            rule_sweep_interval: Duration::from_secs(10),
            rule_pass_limit: 200,
            partition_roll_interval: Duration::from_secs(24 * 60 * 60),
            metric_rollup_interval: Duration::from_secs(15 * 60),
            stale_auth_purge_interval: Duration::from_secs(15 * 60),
            stale_auth_purge_batch: ownrmm_db::cross_tenant::STALE_AUTH_PURGE_BATCH,
            metric_rollup_hours_per_call: 4,
            metric_rollup_max_batches_per_pass: 24,
            metric_sample_batch_max: METRIC_SAMPLE_BATCH_MAX,
            metric_ingest_interval: DEFAULT_METRIC_INGEST_INTERVAL,
            metric_ingest_queue_max: DEFAULT_METRIC_INGEST_QUEUE_MAX,
            compliance_page: COMPLIANCE_PAGE,
            compliance_page_max: COMPLIANCE_PAGE_MAX,
            compliance_summary_sites_max: COMPLIANCE_SUMMARY_SITES_MAX,
            patch_compliance_page: PATCH_COMPLIANCE_PAGE,
            patch_compliance_page_max: PATCH_COMPLIANCE_PAGE_MAX,
            patch_compliance_summary_sites_max: PATCH_COMPLIANCE_SUMMARY_SITES_MAX,
            patch_compliance_max_tenants: PATCH_COMPLIANCE_MAX_TENANTS,
            patch_history_outcomes_max: PATCH_HISTORY_OUTCOMES_MAX,
            alerts_page: ALERTS_PAGE_DEFAULT,
            alerts_page_max: ALERTS_PAGE_MAX,
            site_offline_members_page_max: SITE_OFFLINE_MEMBERS_PAGE_MAX,
            stale_monitor_sweep_interval: DEFAULT_STALE_MONITOR_SWEEP_INTERVAL,
            stale_monitor_batch_limit: DEFAULT_STALE_MONITOR_BATCH_LIMIT,
            stale_monitor_max_batches_per_pass: DEFAULT_STALE_MONITOR_MAX_BATCHES_PER_PASS,
            site_offline_sweep_interval: DEFAULT_SITE_OFFLINE_SWEEP_INTERVAL,
            site_offline_batch_limit: DEFAULT_SITE_OFFLINE_BATCH_LIMIT,
            site_offline_max_batches_per_pass: DEFAULT_SITE_OFFLINE_MAX_BATCHES_PER_PASS,
            heartbeat_monitor_queue_max: DEFAULT_HEARTBEAT_MONITOR_QUEUE_MAX,
            heartbeat_monitor_batch_max: DEFAULT_HEARTBEAT_MONITOR_BATCH_MAX,
            pending_reboot_threshold_ms: DEFAULT_PENDING_REBOOT_THRESHOLD_MS,
            service_watch_rules: DEFAULT_SERVICE_WATCH_RULES,
            local_admin_allowlist: DEFAULT_LOCAL_ADMIN_ALLOWLIST,
            event_log_rules: DEFAULT_EVENT_LOG_WATCH_SPECS,
            outbound: OutboundBounds::default(),
            delivery_sweep_interval: DEFAULT_DELIVERY_SWEEP_INTERVAL,
            delivery_fanout_batch_limit: DEFAULT_DELIVERY_FANOUT_BATCH_LIMIT,
            delivery_fanout_max_batches_per_pass: DEFAULT_DELIVERY_FANOUT_MAX_BATCHES_PER_PASS,
            delivery_queue_per_tenant: DEFAULT_DELIVERY_QUEUE_PER_TENANT,
            delivery_dispatch_batch_limit: DEFAULT_DELIVERY_DISPATCH_BATCH_LIMIT,
            delivery_in_flight_queue_max: DEFAULT_DELIVERY_IN_FLIGHT_QUEUE_MAX,
            delivery_max_concurrency: DEFAULT_DELIVERY_MAX_CONCURRENCY,
            delivery_max_concurrency_per_tenant: DEFAULT_DELIVERY_MAX_CONCURRENCY_PER_TENANT,
            delivery_global_rate: DEFAULT_DELIVERY_GLOBAL_RATE,
            delivery_tenant_rate: DEFAULT_DELIVERY_TENANT_RATE,
            delivery_max_rate_deferrals: DEFAULT_DELIVERY_MAX_RATE_DEFERRALS,
            delivery_max_attempts: DEFAULT_DELIVERY_MAX_ATTEMPTS,
            delivery_retry_base_backoff: DEFAULT_DELIVERY_RETRY_BASE_BACKOFF,
            delivery_retry_max_backoff: DEFAULT_DELIVERY_RETRY_MAX_BACKOFF,
            outbound_test_send_rate: DEFAULT_OUTBOUND_TEST_SEND_RATE,
            outbound_test_send_concurrency: DEFAULT_OUTBOUND_TEST_SEND_CONCURRENCY,
            alert_routes_per_tenant: ALERT_ROUTES_PER_TENANT,
            alert_routes_page: ALERT_ROUTES_PAGE,
            rules_page: RULES_PAGE,
            rule_runs_page: RULE_RUNS_PAGE,
            rule_runs_page_max: RULE_RUNS_PAGE_MAX,
            alert_deliveries_page: ALERT_DELIVERIES_PAGE,
            alert_deliveries_page_max: ALERT_DELIVERIES_PAGE_MAX,
            uninstall_history_page: UNINSTALL_HISTORY_PAGE,
            uninstall_history_page_max: UNINSTALL_HISTORY_PAGE_MAX,
            remote_access_reeval_queue_max: DEFAULT_REMOTE_ACCESS_REEVAL_QUEUE_MAX,
            remote_access_reeval_batch_limit: DEFAULT_REMOTE_ACCESS_REEVAL_BATCH_LIMIT,
            remote_access_reeval_max_batches_per_pass: DEFAULT_REMOTE_ACCESS_REEVAL_MAX_BATCHES_PER_PASS,
            export_csv_max_rows: 100_000,
            export_pdf_max_rows: 5_000,
            export_max_bytes: 64 * 1024 * 1024,
            export_max_tenants: 500,
            export_defender_diffs_max: EXPORT_DEFENDER_DIFFS_MAX,
            export_concurrency: 4,
            export_per_operator: 2,
            export_wait: Duration::from_secs(10),
            export_time: Duration::from_secs(5 * 60),
            export_idle: Duration::from_secs(30),
            backup_devices_page: BACKUP_DEVICES_PAGE,
            backup_devices_page_max: BACKUP_DEVICES_PAGE_MAX,
            backup_summary_sites_max: BACKUP_SUMMARY_SITES_MAX,
            backup_max_tenants: BACKUP_MAX_TENANTS,
            backup_sweep_interval: DEFAULT_BACKUP_SWEEP_INTERVAL,
            backup_sweep_tenants_per_pass: DEFAULT_BACKUP_SWEEP_TENANTS_PER_PASS,
            backup_sweep_devices_page: DEFAULT_BACKUP_SWEEP_DEVICES_PAGE,
            backup_sweep_max_pages_per_tenant: DEFAULT_BACKUP_SWEEP_MAX_PAGES_PER_TENANT,
            backup_reeval_queue_max: DEFAULT_BACKUP_REEVAL_QUEUE_MAX,
        }
    }
}

/// The commit this build was made from: `OWNRMM_REVISION` in the build's environment, when it is 7 to 40
/// lower-case hex characters, and `unknown` otherwise. A deploy builds from an archive with no `.git`, so the
/// deploy script passes the commit in.
#[must_use]
pub fn build_revision() -> &'static str {
    revision_or_unknown(option_env!("OWNRMM_REVISION"))
}

fn revision_or_unknown(given: Option<&'static str>) -> &'static str {
    match given {
        Some(revision)
            if (7..=40).contains(&revision.len())
                && revision.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            revision
        }
        _ => "unknown",
    }
}

/// One stage's room on each listener.
pub(crate) struct Pair {
    agent: Arc<Room>,
    operator: Arc<Room>,
}

/// Every room: three stages, two listeners (`crate::room`).
pub(crate) struct Rooms {
    headers: Pair,
    body: Pair,
    upgrade: Pair,
}

pub(crate) struct Shared {
    pub(crate) db: Db,
    pub(crate) log: Log,
    pub(crate) clock: Clock,
    pub(crate) salt: Salt,
    pub(crate) bounds: Bounds,
    pub(crate) revision: &'static str,
    pub(crate) operator_origin: String,
    pub(crate) agent_origin: String,
    pub(crate) agent_mark: ProxyMark,
    pub(crate) operator_mark: ProxyMark,
    pub(crate) operator_requests: Limiter,
    /// Requests to the agent listener from one client address (IPv6 `/64`), checked before routing (`TM-13`, `Q-285`).
    pub(crate) agent_requests: Limiter,
    /// Enrollment requests from one client address, checked before the body is read (PR-32).
    pub(crate) enroll_requests: Limiter,
    /// Refused enrollments from one client address, locking out for 10 full minutes from the tenth (PR-159).
    pub(crate) enroll_refusals: LockoutLimiter,
    /// Channel upgrades from one client address: 600 a minute (protocol section 16).
    pub(crate) channel_upgrades: Limiter,
    /// Release downloads from one client address (`PR-211`).
    pub(crate) release_downloads: Limiter,
    /// The agent's releases that this server holds (`PR-210`).
    pub(crate) releases: Releases,
    /// Monotonic counter incremented whenever a rollout starts or resumes (`TM-10`, `TM-13`, `UP-34.1`), so
    /// per-connection `update.status` deduplication re-evaluates once after a rollout change without spinning
    /// DB transactions on repeated identical frames.
    pub(crate) rollout_epoch: AtomicU64,
    /// Failed handshakes from one client address: slows to 2 concurrent for 1 minute after 30 failures.
    pub(crate) handshake_failures: HandshakeThrottle,
    /// Fixed dummy Ed25519 public key used to verify handshakes claiming an unknown device (PR-48).
    pub(crate) handshake_dummy_key: PublicKey,
    /// Unaudited handshake failures since the last periodic PR-125/PR-127 log line: `[unknown_device,
    /// archived_tenant, cooldown_suppressed]`.
    pub(crate) handshake_failures_unaudited: [AtomicU64; 3],
    /// When the last periodic unaudited handshake failure summary was logged, on the monotonic clock.
    pub(crate) handshake_failures_logged_ms: AtomicU64,
    /// Live and displaced authenticated agent channels, keyed by device and tenant.
    pub(crate) channels: Arc<ChannelRegistry>,
    /// Live accepted open TCP connections on the agent listener (`MT-316.3`).
    pub(crate) agent_open_connections: Arc<AtomicUsize>,
    /// Concurrency gate for DB-probing `/metrics` scrapes (`MT-315.4`: 2).
    pub(crate) metrics_slots: Arc<tokio::sync::Semaphore>,
    /// In-memory device presence table flushed to PostgreSQL in batches (MT-40, MT-104).
    pub(crate) presence: Arc<PresenceTracker>,
    /// Job dispatch scheduler, startup expiry gate, and per-tenant reconcile coordinator (PR-145, PR-146).
    pub(crate) scheduler: Arc<JobScheduler>,
    /// Immutable compiled-in Defender baseline defaults used across compilation and weakening checks (`MT-121`).
    pub(crate) builtins: DefenderBuiltins,
    /// The places for judging a change of policies (`MT-186`, item 9).
    pub(crate) policy_judges: Arc<tokio::sync::Semaphore>,
    /// The previews of decisions that run (`MT-187`).
    pub(crate) update_previews: Arc<tokio::sync::Semaphore>,
    /// The one among them that looks at every tenant.
    pub(crate) update_preview_of_all: Arc<tokio::sync::Semaphore>,
    /// One preview at a time for each operator. It is no turn of a change (`MT-95`): a change never waits for a preview.
    pub(crate) preview_turns: Arc<Turns>,
    /// Cross-tenant policy recompilation sweep coordinator (`MT-86`, `MT-121`, `MT-122`).
    pub(crate) recompiler: Arc<PolicyRecompiler>,
    /// Metric partition rolling and hourly rollup maintenance coordinator (`MT-84`, `MT-125`, `MT-126`).
    pub(crate) metrics_maintenance: Arc<MetricsMaintenance>,
    /// Bounded asynchronous heartbeat metric sample ingester (`P2.6b`, `MT-124`).
    pub(crate) metrics_ingest: Arc<MetricIngester>,
    /// Cross-tenant stale-monitor expiry sweep coordinator (`P2.6c`, `AL-8`, `MT-132.3`).
    pub(crate) stale_monitors: Arc<StaleMonitorSweeper>,
    /// Cross-tenant site-grouped `device_offline` sweep coordinator (`P2.6c`, `AL-17`, `MT-132.2`).
    pub(crate) site_offline: Arc<SiteOfflineSweeper>,
    /// Bounded asynchronous heartbeat monitor evaluator (`P2.6c`, `AL-10` `disk_space`, `Q-108`).
    pub(crate) heartbeat_monitors: Arc<HeartbeatMonitorIngester>,
    /// Constrained outbound alert delivery coordinator and shared SSRF-hardened client (`P2.6d`, `AL-22`, `AL-29`).
    pub(crate) delivery: Arc<AlertDeliveryCoordinator>,
    /// Bounded background re-evaluation worker for `unapproved_remote_access` after tenant policy updates (`P2.6`, `MT-145.2`).
    pub(crate) remote_access_reeval: Arc<RemoteAccessReevaluator>,
    /// Periodic freshness/overdue sweeper and settings-change re-evaluator for Duplicati backup monitors (`P4.2`, `BK-26`, `MT-308`).
    pub(crate) backup_monitors: Arc<BackupMonitorSweeper>,
    /// Live operator output stream pub/sub and immediate authority-revocation hub (`MT-112`, `PR-90`).
    pub(crate) output_hub: Arc<OutputHub>,
    /// Every terminal of this server, and what ends one from outside (`MT-240`).
    pub(crate) terminals: Arc<crate::terminal_registry::Terminals>,
    /// Server-wide concurrency cap on per-device `claim_queued_jobs` transactions (PR-145).
    pub(crate) job_dispatch_slots: Arc<tokio::sync::Semaphore>,
    /// Server-wide and per-operator concurrency gate for frozen-scope CSV/PDF exports (`MT-299`).
    pub(crate) export_gate: Arc<crate::exports::ExportGate>,
    /// Test-only deterministic synchronization hook for proving `MT-298` / `WU-109` snapshot isolation
    /// and pre-send revocation checks.
    #[cfg(test)]
    pub(crate) export_hook: std::sync::Mutex<Option<crate::exports::ExportHook>>,
    /// Test-only deterministic synchronization hook for proving `PR-134` revocation races.
    #[cfg(test)]
    pub(crate) handshake_hook: std::sync::Mutex<Option<crate::channel::HandshakeHook>>,
    /// Test-only deterministic synchronization hook for proving `P1.4e` cancel-vs-grant and restart races.
    #[cfg(test)]
    pub(crate) job_hook: std::sync::Mutex<Option<crate::channel::JobHook>>,
    /// Test-only one-shot commit fault for proving `F538` uncertain `claim_jobs_for` commits.
    #[cfg(test)]
    pub(crate) dispatch_commit_fault: std::sync::Mutex<Option<crate::channel::CommitFault>>,
    /// Test-only one-shot commit fault for proving `F546` uncertain `append_job_output` commits.
    #[cfg(test)]
    pub(crate) output_commit_fault: std::sync::Mutex<Option<crate::channel::CommitFault>>,
    #[cfg(test)]
    pub(crate) policy_commit_fault: std::sync::Mutex<Option<crate::channel::CommitFault>>,
    /// Test-only one-shot failure toggle for proving `F539` `rapid_replace` fallback to `live_pong`.
    #[cfg(test)]
    pub(crate) fail_next_rapid_replace: std::sync::atomic::AtomicBool,
    /// Test-only deterministic synchronization hook for proving `MT-112` upgrade-window withdrawal races.
    #[cfg(test)]
    pub(crate) stream_hook: std::sync::Mutex<Option<crate::stream::StreamHook>>,
    /// Holds a terminal's task between its commit and the device's connection (`MT-159`, item 4).
    #[cfg(test)]
    pub(crate) terminal_hook: std::sync::Mutex<Option<crate::terminal_route::TerminalHook>>,
    /// Test-only deterministic synchronization hook for proving enrollment vs revoke/archive races.
    #[cfg(test)]
    pub(crate) enroll_hook: std::sync::Mutex<Option<crate::enroll::EnrollHook>>,
    /// Test-only synchronization hook fired inside [`Kept::commit_then`] right before `tx.finish().await`
    /// so tests can drop an operator HTTP request mid-commit and prove post-commit hooks still run (`PR-110`,
    /// `MT-97`, `TM-6`).
    #[cfg(test)]
    pub(crate) commit_hook: std::sync::Mutex<Option<crate::turns::CommitHook>>,
    /// Test-only synchronization hook fired inside [`crate::monitor_worker::evaluate_and_commit_monitor`]
    /// right before `tx.commit().await` so tests can deterministically race monitor recovery against
    /// real-socket `POST .../acknowledge` (`AL-9`, `MT-131`).
    #[cfg(test)]
    pub(crate) monitor_commit_hook: std::sync::Mutex<Option<crate::monitor_worker::MonitorCommitHook>>,
    #[cfg(test)]
    pub(crate) update_status_tx_count: AtomicU64,
    #[cfg(test)]
    pub(crate) backup_fleet_hook: std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    pub(crate) patch_fleet_hook: std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    /// Server-wide concurrency bound on enrollments and handshakes in their database step (protocol section 16).
    pub(crate) agent_db_slots: Arc<tokio::sync::Semaphore>,
    /// Server-wide cap on concurrent incomplete multi-chunk inventory assemblies (IN-9, PR-165, MT-109: 64).
    pub(crate) inventory_assemblies: Arc<tokio::sync::Semaphore>,
    /// Unaudited enrollment refusals since the last periodic PR-125 log line: `[malformed_proof,
    /// unknown_or_archived, cooldown_suppressed]`.
    pub(crate) enroll_refusals_unaudited: [AtomicU64; 3],
    /// When the last PR-125 unaudited enrollment refusal summary was logged, on the monotonic clock.
    pub(crate) enroll_refusals_logged_ms: AtomicU64,
    /// The wall clock: what an expiry, a step-up's age and a TOTP code's step are read against.
    pub(crate) wall: Wall,
    pub(crate) sealing_keys: SealingKeys,
    pub(crate) sign_in_client: Limiter,
    pub(crate) sign_in_ceremonies: Limiter,
    pub(crate) sign_in_account: Limiter,
    pub(crate) step_up_attempts: Limiter,
    /// Bounds the password hashes computed at once, and so the memory they take together.
    pub(crate) password_turns: Arc<crate::password::Turns>,
    /// Each operator's turn: a change takes its operator's before it asks the pool for a connection.
    pub(crate) turns: Arc<Turns>,
    /// The stages a client can hold a connection at, each with its places, for each listener.
    pub(crate) rooms: Rooms,
    /// A hash of a password nobody knows, checked when a sign-in names no account that has one, so that
    /// such a sign-in costs what a real one costs (TM-25).
    pub(crate) decoy_hash: PasswordHash,
    /// The relying party of the operator origin, or `None` for an origin whose host is an IP address, which
    /// has no valid RP ID: the routes that take a passkey then answer `404` (OA-3).
    pub(crate) relying_party: Option<RelyingParty>,
    /// A key that is nobody's, for the one verification an assertion costs when its checks end before the
    /// signature (OA-42).
    pub(crate) passkey_decoy: Decoy,
    /// How many passkey sign-in and step-up assertion verifications (real or decoy) the server has computed
    /// since it started: what the tests of OA-42 and OA-90 count.
    pub(crate) passkey_verifications: AtomicU64,
    /// Requests that carry a setup token, by client address (OA-74).
    pub(crate) setup_requests: Limiter,
    /// Requests of the signing tool, by client address (MT-164).
    pub(crate) signing_tool: Limiter,
    /// The runs that wait for their signatures (MT-164). They live here and nowhere else.
    pub(crate) signing: Arc<crate::signing::Runs>,
    /// Rules that wait for their signature (MT-169).
    pub(crate) signing_rules: Arc<crate::signing_rules::Rules>,
    /// Protection-floor statements that wait for their signature (MT-288).
    pub(crate) signing_protection: Arc<crate::protection::Protections>,
    /// Codes with which the signing tool hands in what an operator took back (MT-210).
    pub(crate) withdrawal_codes: Arc<crate::signature_withdrawals::Codes>,
    /// Requests without the proxy's mark since the last log line about them, for each listener.
    pub(crate) unmarked: [AtomicU64; 2],
    /// When the last log line about unmarked requests was written, on the monotonic clock.
    pub(crate) unmarked_logged_ms: AtomicU64,
    /// Wakes the background TM-53 platform audit watermark writer when `OWNRMM_STATE_DIR` is configured.
    pub(crate) watermark_notify: Option<Arc<tokio::sync::Notify>>,
    /// Whether this instance is the active serving process or an isolated upgrade candidate (`TM-56`).
    pub(crate) mode: ServerMode,
}

impl Shared {
    /// Whether this server opens terminals at all (`RT-45`, `MT-243`).
    pub(crate) fn offers_terminals(&self) -> bool {
        self.bounds.channel_features.contains(&TERMINAL_FEATURE)
    }

    /// The features that `welcome` lists (`PR-122`): those of the bounds, and `update.v1` if this server can serve releases
    /// (`PR-209`). Listing it offers nothing: that takes a rollout which a person has started (`UP-32`).
    pub(crate) fn channel_features(&self) -> Vec<&'static str> {
        let mut features = self.bounds.channel_features.to_vec();
        if !features.contains(&INVENTORY_FEATURE) {
            features.retain(|name| *name != DAILY_SERVICES_FEATURE);
        }
        if self.releases.can_serve() {
            features.push(UPDATE_FEATURE);
        }
        features
    }
}

/// The state every handler is given. Cloning it is cheap.
#[derive(Clone)]
pub struct AppState(pub(crate) Arc<Shared>);

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState").field("revision", &self.0.revision).finish_non_exhaustive()
    }
}

impl AppState {
    /// The state for one running server. `salt` is 32 random bytes made for this process, `decoy_hash` is
    /// the hash of random bytes that were then thrown away, and `passkey_decoy` a key made from random bytes
    /// that were thrown away too.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "constructed once at server start with explicit cryptographic inputs"
    )]
    pub fn new(
        config: &Config,
        bounds: Bounds,
        db: Db,
        log: Log,
        salt: Salt,
        decoy_hash: PasswordHash,
        passkey_decoy: Decoy,
        handshake_dummy_key: PublicKey,
    ) -> Self {
        Self::new_with_mode(
            config,
            bounds,
            db,
            log,
            salt,
            decoy_hash,
            passkey_decoy,
            handshake_dummy_key,
            ServerMode::Active,
        )
    }

    /// Constructs [`AppState`] in an explicit [`ServerMode`] (`Active` or `Candidate`).
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "constructed once at server start with explicit cryptographic inputs"
    )]
    pub fn new_with_mode(
        config: &Config,
        bounds: Bounds,
        db: Db,
        log: Log,
        salt: Salt,
        decoy_hash: PasswordHash,
        passkey_decoy: Decoy,
        handshake_dummy_key: PublicKey,
        mode: ServerMode,
    ) -> Self {
        Self::new_with_mode_and_builtins(
            config,
            bounds,
            db,
            log,
            salt,
            decoy_hash,
            passkey_decoy,
            handshake_dummy_key,
            mode,
            DefenderBuiltins::v1(),
        )
    }

    /// Constructs [`AppState`] with explicit [`ServerMode`] and [`DefenderBuiltins`] (`MT-121`).
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "constructed once at server start with explicit cryptographic inputs and built-ins"
    )]
    pub fn new_with_mode_and_builtins(
        config: &Config,
        bounds: Bounds,
        db: Db,
        log: Log,
        salt: Salt,
        decoy_hash: PasswordHash,
        passkey_decoy: Decoy,
        handshake_dummy_key: PublicKey,
        mode: ServerMode,
        builtins: DefenderBuiltins,
    ) -> Self {
        let relying_party = RelyingParty::of_origin(&config.operator_origin);
        if relying_party.is_none() {
            // Said once, when the server starts (OA-3). The origin is a setting, and is not shown.
            log.warn(
                "passkeys_unavailable",
                &[("reason", crate::log::Value::Text("the operator origin has no RP ID"))],
            );
        }
        let clock = Clock::start();
        let wall = Wall::default();
        let outbound = Arc::new(OutboundClient::production(bounds.outbound, wall.clone()));
        let delivery = AlertDeliveryCoordinator::new(
            outbound,
            bounds.delivery_global_rate,
            bounds.delivery_tenant_rate,
            bounds.limiter_keys,
            bounds.outbound_test_send_rate,
            bounds.outbound_test_send_concurrency,
        );
        let pair = |stage, agent, operator| Pair {
            agent: Room::new(stage, Listener::Agent, agent, log.clone(), clock.clone()),
            operator: Room::new(stage, Listener::Operator, operator, log.clone(), clock.clone()),
        };
        let turns = Turns::new(
            bounds.turn_wait,
            bounds.turn_waiting_per_operator,
            bounds.turn_waiting,
            log.clone(),
            clock.clone(),
        );
        let preview_turns = Turns::new(
            bounds.turn_wait,
            bounds.update_previews_waiting_per_operator,
            bounds.update_previews_waiting,
            log.clone(),
            clock.clone(),
        );
        Self(Arc::new(Shared {
            turns,
            rooms: Rooms {
                headers: pair(Stage::Headers, bounds.agent_waiting, bounds.operator_waiting),
                body: pair(Stage::Body, bounds.agent_bodies, bounds.operator_bodies),
                upgrade: pair(Stage::Upgrade, bounds.agent_upgrades, bounds.operator_upgrades),
            },
            db,
            log: log.clone(),
            clock,
            bounds,
            revision: build_revision(),
            operator_origin: config.operator_origin.clone(),
            agent_origin: config.agent_origin.clone(),
            agent_mark: ProxyMark::new(&salt, config.agent_proxy_secret.expose()),
            operator_mark: ProxyMark::new(&salt, config.operator_proxy_secret.expose()),
            operator_requests: Limiter::new(bounds.operator_requests, bounds.limiter_keys),
            agent_requests: Limiter::new(bounds.agent_requests, bounds.limiter_keys),
            enroll_requests: Limiter::new(bounds.enroll_requests, bounds.limiter_keys),
            enroll_refusals: LockoutLimiter::new(bounds.enroll_refusals, bounds.limiter_keys),
            channel_upgrades: Limiter::new(bounds.channel_upgrades, bounds.limiter_keys),
            release_downloads: Limiter::new(bounds.release_downloads, bounds.limiter_keys),
            releases: Releases::new(config, &bounds),
            rollout_epoch: AtomicU64::new(0),
            handshake_failures: HandshakeThrottle::new(
                bounds.handshake_failures,
                bounds.handshake_failure_slow_concurrency,
                bounds.limiter_keys,
            ),
            handshake_dummy_key,
            handshake_failures_unaudited: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            handshake_failures_logged_ms: AtomicU64::new(0),
            channels: ChannelRegistry::with_policy_tracker_capacity(
                bounds.channel_outbound_queue,
                u64::try_from(bounds.channel_rapid_replace_window.as_millis()).unwrap_or(600_000),
                bounds.channel_rapid_replace_limit,
                bounds.channel_rapid_replace_entries,
                bounds.policy_set_tracker_entries,
            ),
            agent_open_connections: Arc::new(AtomicUsize::new(0)),
            metrics_slots: Arc::new(tokio::sync::Semaphore::new(bounds.metrics_concurrency.max(1))),
            presence: PresenceTracker::new(bounds.presence_flush_interval, bounds.presence_batch_max),
            scheduler: JobScheduler::new(),
            builtins,
            policy_judges: Arc::new(tokio::sync::Semaphore::new(bounds.policy_judges.max(1))),
            update_previews: Arc::new(tokio::sync::Semaphore::new(bounds.update_previews.max(1))),
            update_preview_of_all: Arc::new(tokio::sync::Semaphore::new(1)),
            preview_turns,
            recompiler: PolicyRecompiler::new(),
            metrics_maintenance: MetricsMaintenance::new(),
            metrics_ingest: MetricIngester::new(bounds.metric_ingest_queue_max, bounds.metric_sample_batch_max),
            stale_monitors: StaleMonitorSweeper::new(),
            site_offline: SiteOfflineSweeper::new(),
            heartbeat_monitors: HeartbeatMonitorIngester::new(
                bounds.heartbeat_monitor_queue_max,
                bounds.heartbeat_monitor_batch_max,
            ),
            delivery,
            remote_access_reeval: RemoteAccessReevaluator::new(bounds.remote_access_reeval_queue_max, log.clone()),
            backup_monitors: BackupMonitorSweeper::new(bounds.backup_reeval_queue_max, log.clone()),
            output_hub: OutputHub::new(
                bounds.operator_streams_total,
                bounds.operator_streams_per_operator,
                bounds.operator_streams_per_job,
                bounds.operator_stream_queue,
            ),
            terminals: crate::terminal_registry::Terminals::new(
                bounds.terminals_total,
                bounds.terminals_per_operator,
                ownrmm_proto::terminal::TERMINALS_PER_DEVICE,
            ),
            job_dispatch_slots: Arc::new(tokio::sync::Semaphore::new(bounds.job_dispatch_concurrency.max(1))),
            export_gate: crate::exports::ExportGate::new(
                bounds.export_concurrency,
                bounds.export_per_operator,
                bounds.export_wait,
            ),
            #[cfg(test)]
            export_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            terminal_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            handshake_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            job_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            dispatch_commit_fault: std::sync::Mutex::new(None),
            #[cfg(test)]
            output_commit_fault: std::sync::Mutex::new(None),
            #[cfg(test)]
            policy_commit_fault: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_next_rapid_replace: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            stream_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            enroll_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            commit_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            monitor_commit_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            update_status_tx_count: AtomicU64::new(0),
            #[cfg(test)]
            backup_fleet_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            patch_fleet_hook: std::sync::Mutex::new(None),
            agent_db_slots: Arc::new(tokio::sync::Semaphore::new(bounds.agent_db_concurrency.max(1))),
            inventory_assemblies: Arc::new(tokio::sync::Semaphore::new(bounds.inventory_assemblies_in_flight)),
            enroll_refusals_unaudited: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            enroll_refusals_logged_ms: AtomicU64::new(0),
            wall,
            sealing_keys: config.sealing_keys.clone(),
            sign_in_client: Limiter::new(bounds.sign_in_client, bounds.limiter_keys),
            sign_in_ceremonies: Limiter::new(bounds.sign_in_ceremonies, bounds.limiter_keys),
            sign_in_account: Limiter::new(bounds.sign_in_account, bounds.limiter_keys),
            step_up_attempts: Limiter::new(bounds.step_up_attempts, bounds.limiter_keys),
            password_turns: crate::password::Turns::new(bounds.password_checks_at_once),
            decoy_hash,
            relying_party,
            passkey_decoy,
            passkey_verifications: AtomicU64::new(0),
            setup_requests: Limiter::new(bounds.setup_requests, bounds.limiter_keys),
            signing_tool: Limiter::new(bounds.signing_tool, bounds.limiter_keys),
            signing: Arc::default(),
            signing_rules: Arc::default(),
            signing_protection: Arc::default(),
            withdrawal_codes: Arc::default(),
            unmarked: [AtomicU64::new(0), AtomicU64::new(0)],
            unmarked_logged_ms: AtomicU64::new(0),
            watermark_notify: (mode == ServerMode::Active && config.state_dir.is_some())
                .then(|| Arc::new(tokio::sync::Notify::new())),
            mode,
            salt,
        }))
    }

    pub(crate) fn mark(&self, listener: Listener) -> &ProxyMark {
        match listener {
            Listener::Agent => &self.0.agent_mark,
            Listener::Operator => &self.0.operator_mark,
        }
    }

    pub(crate) fn body_ceiling(&self, listener: Listener) -> usize {
        match listener {
            Listener::Agent => self.0.bounds.agent_body_bytes,
            Listener::Operator => self.0.bounds.operator_body_bytes,
        }
    }

    /// The room that bounds one stage on one listener.
    pub(crate) fn room(&self, stage: Stage, listener: Listener) -> &Arc<Room> {
        let rooms = &self.0.rooms;
        let pair = match stage {
            Stage::Headers => &rooms.headers,
            Stage::Body => &rooms.body,
            Stage::Upgrade => &rooms.upgrade,
        };
        match listener {
            Listener::Agent => &pair.agent,
            Listener::Operator => &pair.operator,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revision_is_a_commit_id_or_unknown() {
        assert_eq!(revision_or_unknown(Some("32bf0a9")), "32bf0a9");
        assert_eq!(
            revision_or_unknown(Some("32bf0a9c0ffee32bf0a9c0ffee32bf0a9c0ffee0")),
            "32bf0a9c0ffee32bf0a9c0ffee32bf0a9c0ffee0"
        );
        for bad in [None, Some(""), Some("32bf0a"), Some("32BF0A9"), Some("main"), Some("32bf0a9\n"), Some("v1.0.0")] {
            assert_eq!(revision_or_unknown(bad), "unknown", "{bad:?}");
        }
        let too_long: &'static str = "0123456789abcdef0123456789abcdef012345678";
        assert_eq!(revision_or_unknown(Some(too_long)), "unknown");
    }

    #[test]
    fn the_default_bounds_are_the_documented_ones() {
        let bounds = Bounds::default();
        assert_eq!(bounds.operator_requests, Rule { limit: 600, window_ms: 60_000 });
        assert_eq!(bounds.agent_requests, Rule { limit: 1_200, window_ms: 60_000 });
        assert_eq!(bounds.enroll_requests, Rule { limit: 30, window_ms: 300_000 });
        assert_eq!(bounds.enroll_refusals, LockoutRule { limit: 10, window_ms: 600_000, lockout_ms: 600_000 });
        assert_eq!(bounds.channel_upgrades, Rule { limit: 600, window_ms: 60_000 });
        assert_eq!(bounds.release_downloads, Rule { limit: 120, window_ms: 600_000 });
        assert_eq!((bounds.release_downloads_at_once, bounds.release_downloads_of_one_address), (128, 50));
        assert_eq!(bounds.release_reads, 8);
        assert_eq!(bounds.release_time, Duration::from_secs(3_600));
        assert_eq!(bounds.release_idle, Duration::from_secs(300));
        assert_eq!(bounds.release_look_interval, Duration::from_secs(60));
        assert_eq!(bounds.rollout_places, 50);
        assert_eq!(
            (bounds.rollout_quiet, bounds.rollout_interval),
            (Duration::from_secs(300), Duration::from_secs(10))
        );
        assert_eq!(bounds.rollout_times, RolloutTimes::default());
        assert_eq!(ownrmm_db::ROLLOUT_START_WAIT, Duration::from_secs(3));
        // UP-29: everybody who has an offer finds a place for its download, also behind one address.
        assert!(bounds.rollout_places <= bounds.release_downloads_of_one_address as u64);
        assert_eq!(bounds.handshake_failures, LockoutRule { limit: 30, window_ms: 60_000, lockout_ms: 60_000 });
        assert_eq!(bounds.handshake_failure_slow_concurrency, 2);
        assert_eq!((bounds.agent_db_concurrency, bounds.agent_db_wait), (4, Duration::from_secs(10)));
        assert_eq!(bounds.channel_handshake_timeout, Duration::from_secs(10));
        assert_eq!(bounds.agent_upgrade_timeout, Duration::from_secs(12));
        assert!(bounds.agent_upgrade_timeout > bounds.channel_handshake_timeout);
        assert_eq!(bounds.channel_hello_timeout, Duration::from_secs(10));
        assert_eq!(bounds.channel_heartbeat_interval_s, 60);
        assert_eq!(
            bounds.channel_silence_timeout,
            Duration::from_millis(u64::from(bounds.channel_heartbeat_interval_s) * 2_500)
        );
        assert_eq!(bounds.channel_duplicate_ping_timeout, Duration::from_secs(5));
        assert_eq!(
            (
                bounds.channel_rapid_replace_limit,
                bounds.channel_rapid_replace_window,
                bounds.channel_rapid_replace_entries
            ),
            (3, Duration::from_secs(600), 65_536)
        );
        assert_eq!(bounds.channel_outbound_queue, 64);
        assert_eq!((bounds.channel_frames_per_second, bounds.channel_frames_burst), (20, 64));
        assert_eq!((bounds.channel_control_frames_per_minute, bounds.channel_handshake_control_frames), (60, 8));
        assert_eq!(bounds.channel_errors_per_minute, 10);
        assert_eq!(bounds.channel_hello_min_interval, Duration::from_secs(60));
        assert_eq!(bounds.channel_write_timeout, Duration::from_secs(5));
        assert_eq!(bounds.channel_close_timeout, Duration::from_secs(5));
        assert!(bounds.channel_close_timeout < bounds.drain_timeout, "a silent agent does not hold up a shutdown");
        assert_eq!(
            (bounds.channel_frame_bytes_to_server, bounds.channel_frame_bytes_to_agent),
            (256 * 1024, 1024 * 1024)
        );
        assert_eq!(
            bounds.channel_features,
            &[
                START_GRANT_FEATURE,
                INVENTORY_FEATURE,
                DAILY_SERVICES_FEATURE,
                POLICY_REPORT_FEATURE,
                EVENT_LOG_FEATURE,
                UNINSTALL_FEATURE,
                REMOTE_ACCESS_FEATURE,
                PATCH_FEATURE,
                BACKUP_FEATURE,
                SIGNED_MODE_FEATURE,
                SIGNED_JOB_FEATURE,
                PROTECTION_FLOOR_FEATURE,
                INSTALL_FEATURE,
                RESTART_FEATURE,
                TERMINAL_FEATURE,
            ]
        );
        assert_eq!(bounds.policy_set_min_interval, Duration::from_secs(60));
        assert_eq!(bounds.policy_set_tracker_entries, 65_536);
        assert_eq!(bounds.trust_list_retry, Duration::from_secs(600));
        assert_eq!(bounds.agent_body_bytes, 8 * 1024);
        assert_eq!(bounds.operator_body_bytes, 512 * 1024);
        assert_eq!(bounds.route_body_bytes, 64 * 1024);
        assert!(bounds.route_body_bytes <= bounds.operator_body_bytes);
        // `docs/security.md`, sections 11 to 13.
        assert_eq!(bounds.sign_in_client, Rule { limit: 10, window_ms: 300_000 });
        assert_eq!(bounds.sign_in_account, Rule { limit: 10, window_ms: 900_000 });
        assert_eq!(bounds.step_up_attempts, Rule { limit: 10, window_ms: 300_000 });
        assert_eq!(bounds.session_lifetime, Duration::from_secs(43_200));
        assert_eq!(bounds.session_idle, Duration::from_secs(3_600));
        assert_eq!(bounds.step_up_window, Duration::from_secs(300));
        assert_eq!(bounds.password_params, PasswordParams { memory_kib: 65_536, passes: 3, lanes: 4 });
        assert_eq!(bounds.password_checks_at_once, 2);
        // `docs/spec/operator-accounts.md`, OA-73 and OA-74.
        assert_eq!(bounds.sign_in_ceremonies, Rule { limit: 30, window_ms: 300_000 });
        assert_eq!(bounds.setup_requests, Rule { limit: 10, window_ms: 300_000 });
        assert_eq!(bounds.signing_tool, Rule { limit: 20, window_ms: 300_000 });
        assert_eq!(
            (bounds.signing_request_life, bounds.signing_requests_per_operator, bounds.signing_requests),
            (Duration::from_secs(1_800), 4, 64)
        );
        assert_eq!(
            (bounds.setup_token_lifetime, bounds.setup_token_lifetime_least, bounds.setup_token_lifetime_most),
            (Duration::from_secs(3_600), Duration::from_secs(600), Duration::from_secs(86_400))
        );
        assert_eq!(
            (bounds.ceremony_lifetime, bounds.ceremony_browser_timeout),
            (Duration::from_secs(600), Duration::from_secs(300))
        );
        assert_eq!(bounds.ceremonies(), CeremonyBounds { open: 4, without_session: 4_096, cleanup: 64 });
        assert_eq!((bounds.passkeys_per_operator, bounds.operators_page), (10, 100));
        // `docs/spec/multi-tenancy.md`, MT-104.
        assert_eq!(
            (
                bounds.tenants_page,
                bounds.sites_page,
                bounds.enrollment_tokens_page,
                bounds.devices_page,
                bounds.fleet_page,
            ),
            (100, 100, 100, 100, 100)
        );
        assert_eq!(bounds.fleet_max_tenants, 50);
        // MT-122, items 6 and 7.
        assert_eq!(
            (bounds.policy_recompile_first_wait, bounds.policy_recompile_sweep_interval),
            (Duration::from_millis(250), Duration::from_secs(60))
        );
        assert_eq!(
            (bounds.presence_flush_interval, bounds.presence_batch_interval, bounds.presence_batch_max),
            (Duration::from_secs(60), Duration::from_secs(1), 5_000)
        );
        assert_eq!(
            (bounds.sites_per_tenant, bounds.enrollment_tokens_per_tenant, bounds.devices_per_tenant),
            (500, 1_000, 10_000)
        );
        assert_eq!(
            (
                bounds.enrollment_token_lifetime,
                bounds.enrollment_token_lifetime_least,
                bounds.enrollment_token_lifetime_most,
            ),
            (Duration::from_secs(86_400), Duration::from_secs(60), Duration::from_secs(2_592_000))
        );
        assert_eq!((bounds.enrollment_token_uses_default, bounds.enrollment_token_uses_most), (1, 10_000));
        assert_eq!(
            (bounds.scripts_page, bounds.script_versions_page, bounds.jobs_page, bounds.job_output_page),
            (100, 20, 100, 1_000)
        );
        assert_eq!(bounds.job_devices_max, 100);
        assert_eq!(
            (bounds.job_expiry_default, bounds.job_expiry_least, bounds.job_expiry_most),
            (Duration::from_secs(86_400), Duration::from_secs(60), Duration::from_secs(2_592_000))
        );
        // `docs/spec/inventory.md`, IN-9 / IN-14; `docs/spec/multi-tenancy.md`, MT-109.
        assert_eq!(bounds.inventory_assemblies_in_flight, 64);
        assert_eq!(bounds.inventory_assembly_timeout, Duration::from_secs(30));
        assert_eq!(
            (bounds.inventory_history_per_section, bounds.inventory_history_page, bounds.software_search_page),
            (100, 100, 100)
        );
        // `docs/spec/protocol.md`, PR-76, PR-84, PR-144, PR-145, PR-157.
        assert_eq!(bounds.job_reconcile_interval, Duration::from_secs(30));
        assert_eq!(bounds.job_busy_retry_interval, Duration::from_secs(300));
        assert_eq!(bounds.job_journal_full_retry_interval, Duration::from_secs(300));
        assert_eq!(bounds.job_expiry_sweep_interval, Duration::from_secs(60));
        assert_eq!(bounds.job_dispatch_concurrency, 4);
        assert_eq!(
            (bounds.job_listen_reconnect_initial, bounds.job_listen_reconnect_max),
            (Duration::from_millis(200), Duration::from_secs(5))
        );
        // `docs/spec/multi-tenancy.md`, MT-112; `docs/security.md`, section 6.
        assert_eq!(
            (bounds.operator_streams_total, bounds.operator_streams_per_operator, bounds.operator_streams_per_job),
            (64, 8, 16)
        );
        assert_eq!(bounds.operator_stream_queue, 32);
        assert_eq!(bounds.operator_stream_write_timeout, Duration::from_secs(10));
        assert_eq!(bounds.operator_stream_max_client_frame_bytes, 1_024);
        assert_eq!(bounds.operator_stream_control_frames_per_minute, 30);
        assert_eq!(bounds.stream_auth_recheck_interval, Duration::from_secs(5));
        // `docs/spec/terminal.md`, RT-8, RT-21, RT-26, RT-27, RT-43; `docs/spec/multi-tenancy.md`, MT-159, MT-160.
        assert_eq!((bounds.terminals_total, bounds.terminals_per_operator), (16, 4));
        assert_eq!((bounds.terminal_idle_s, bounds.terminal_life_s), (900, 14_400));
        assert_eq!(
            (bounds.terminal_open_timeout, bounds.terminal_opening_timeout, bounds.terminal_judgement_timeout),
            (Duration::from_secs(10), Duration::from_secs(20), Duration::from_secs(10))
        );
        assert_eq!(
            (
                bounds.terminal_client_frame_bytes,
                bounds.terminal_client_frames_per_second,
                bounds.terminal_client_frames_burst
            ),
            (8_192, 50, 100)
        );
        assert_eq!(
            (bounds.terminal_ping_interval, bounds.terminal_browser_silence, bounds.terminal_sweep_interval),
            (Duration::from_secs(10), Duration::from_secs(30), Duration::from_secs(30))
        );
        // `docs/spec/multi-tenancy.md`, MT-118; `docs/security.md`, section 6.
        assert_eq!((bounds.policies_page, bounds.policy_assignments_page, bounds.tags_page), (100, 100, 100));
        assert_eq!((bounds.policies_per_tenant, bounds.tags_per_tenant, bounds.tags_per_device), (500, 500, 64));
        assert_eq!(
            (
                bounds.policy_preview_findings_max,
                bounds.policy_preview_sample_devices_max,
                bounds.policy_preview_targets_max,
            ),
            (200, 10, 10)
        );
        assert_eq!(bounds.policy_judges, 4);
        // WU-97, WU-126, MT-187, MT-189.
        assert_eq!((bounds.update_decisions_per_tenant, bounds.global_update_decisions), (2_000, 128));
        assert_eq!((bounds.update_exceptions_per_tenant, bounds.update_rows_page), (10_000, 100));
        assert_eq!(bounds.update_previews, 4);
        assert_eq!((bounds.update_previews_waiting_per_operator, bounds.update_previews_waiting), (3, 32));
        assert_eq!((bounds.update_preview_devices_at_once, bounds.update_preview_rows_max), (200, 100));
        assert_eq!((bounds.update_preview_tenants, bounds.update_preview_devices), (500, 10_000));
        // `docs/spec/multi-tenancy.md`, MT-126; `docs/security.md`, section 6.
        assert_eq!(bounds.partition_roll_interval, Duration::from_secs(24 * 60 * 60));
        assert_eq!(bounds.metric_rollup_interval, Duration::from_secs(15 * 60));
        assert_eq!(bounds.metric_rollup_hours_per_call, 4);
        assert_eq!(bounds.metric_rollup_max_batches_per_pass, 24);
        assert_eq!(bounds.metric_sample_batch_max, METRIC_SAMPLE_BATCH_MAX);
        assert_eq!(bounds.metric_ingest_interval, Duration::from_secs(5));
        assert_eq!(bounds.metric_ingest_queue_max, 10_000);
        assert!((1..=ownrmm_proto::metrics::METRIC_ROLLUP_HOURS_MAX).contains(&bounds.metric_rollup_hours_per_call));
        assert!(bounds.metric_rollup_interval <= bounds.partition_roll_interval);
        assert!((1..=METRIC_SAMPLE_BATCH_MAX).contains(&bounds.metric_sample_batch_max));
        assert!(bounds.metric_ingest_queue_max >= bounds.metric_sample_batch_max);
        assert!(bounds.metric_rollup_max_batches_per_pass >= 1);
        // `docs/spec/multi-tenancy.md`, MT-128, MT-132, MT-134; `docs/security.md`, section 6.
        assert_eq!(
            (bounds.compliance_page, bounds.compliance_page_max, bounds.compliance_summary_sites_max),
            (100, 200, 2_000)
        );
        // `docs/spec/multi-tenancy.md`, MT-297; `docs/security.md`, section 6.
        assert_eq!(
            (
                bounds.patch_compliance_page,
                bounds.patch_compliance_page_max,
                bounds.patch_compliance_summary_sites_max,
                bounds.patch_compliance_max_tenants,
                bounds.patch_history_outcomes_max,
            ),
            (100, 200, 2_000, 500, 200)
        );
        assert_eq!((bounds.alerts_page, bounds.alerts_page_max, bounds.site_offline_members_page_max), (100, 200, 200));
        assert_eq!(
            (
                bounds.alert_routes_per_tenant,
                bounds.alert_routes_page,
                bounds.alert_deliveries_page,
                bounds.alert_deliveries_page_max,
            ),
            (100, 100, 50, 200)
        );
        assert_eq!((bounds.rules_page, bounds.rule_runs_page, bounds.rule_runs_page_max), (100, 50, 200));
        assert_eq!(bounds.stale_monitor_sweep_interval, Duration::from_secs(30));
        assert_eq!(bounds.stale_monitor_batch_limit, 100);
        assert_eq!(bounds.stale_monitor_max_batches_per_pass, 25);
        assert!((1..=500).contains(&bounds.stale_monitor_batch_limit));
        assert!(bounds.stale_monitor_max_batches_per_pass >= 1);
        assert_eq!(bounds.site_offline_sweep_interval, Duration::from_secs(15));
        assert_eq!(bounds.site_offline_batch_limit, 100);
        assert_eq!(bounds.site_offline_max_batches_per_pass, 25);
        assert!((1..=500).contains(&bounds.site_offline_batch_limit));
        assert!(bounds.site_offline_max_batches_per_pass >= 1);
        assert_eq!(bounds.heartbeat_monitor_queue_max, 10_000);
        assert_eq!(bounds.heartbeat_monitor_batch_max, 256);
        assert!(bounds.heartbeat_monitor_batch_max >= 1);
        assert!(bounds.heartbeat_monitor_queue_max >= bounds.heartbeat_monitor_batch_max);
        assert_eq!(bounds.pending_reboot_threshold_ms, 259_200_000);
        assert!(bounds.pending_reboot_threshold_ms <= ownrmm_policy::monitor::MAX_MONITOR_WINDOW_MS);
        assert_eq!(bounds.service_watch_rules, DEFAULT_SERVICE_WATCH_RULES);
        assert!(!bounds.service_watch_rules.is_empty());
        assert!(bounds.service_watch_rules.iter().all(|rule| {
            !rule.service_name.is_empty() && rule.service_name.len() <= 256 && !rule.service_name.contains('\0')
        }));
        assert_eq!(bounds.local_admin_allowlist, DEFAULT_LOCAL_ADMIN_ALLOWLIST);
        assert!(bounds.local_admin_allowlist.allow_builtin_administrator);
        assert!(bounds.local_admin_allowlist.allow_domain_admins);
        assert!(bounds.local_admin_allowlist.allowed_sids.is_empty());
        assert!(bounds.local_admin_allowlist.allowed_names.is_empty());
        assert_eq!(bounds.event_log_rules, DEFAULT_EVENT_LOG_WATCH_SPECS);
        assert!(!bounds.event_log_rules.is_empty());
        assert!(bounds.channel_features.contains(&EVENT_LOG_FEATURE));
        assert!(bounds.channel_features.contains(&UNINSTALL_FEATURE));
        assert!(bounds.channel_features.contains(&REMOTE_ACCESS_FEATURE));
        assert_eq!((bounds.uninstall_history_page, bounds.uninstall_history_page_max), (100, 200));
        assert_eq!(
            (
                bounds.remote_access_reeval_queue_max,
                bounds.remote_access_reeval_batch_limit,
                bounds.remote_access_reeval_max_batches_per_pass,
            ),
            (1_024, 100, 25)
        );
        // `docs/spec/multi-tenancy.md`, MT-299, MT-303; `docs/security.md`, section 6.
        assert_eq!((bounds.export_csv_max_rows, bounds.export_pdf_max_rows), (100_000, 5_000));
        assert_eq!(bounds.export_max_bytes, 64 * 1024 * 1024);
        assert_eq!((bounds.export_max_tenants, bounds.export_defender_diffs_max), (500, 250_000));
        assert_eq!(
            (bounds.export_concurrency, bounds.export_per_operator, bounds.export_wait),
            (4, 2, Duration::from_secs(10))
        );
        assert_eq!((bounds.export_time, bounds.export_idle), (Duration::from_secs(300), Duration::from_secs(30)));
        assert_eq!((bounds.response_time, bounds.response_idle), (Duration::from_secs(30), Duration::from_secs(10)));
        // `docs/spec/multi-tenancy.md`, MT-306, MT-308; `docs/security.md`, section 6.
        assert_eq!(
            (
                bounds.backup_devices_page,
                bounds.backup_devices_page_max,
                bounds.backup_summary_sites_max,
                bounds.backup_max_tenants,
            ),
            (100, 200, 2_000, 500)
        );
        assert_eq!(
            (
                bounds.backup_sweep_interval,
                bounds.backup_sweep_tenants_per_pass,
                bounds.backup_sweep_devices_page,
                bounds.backup_sweep_max_pages_per_tenant,
                bounds.backup_reeval_queue_max,
            ),
            (Duration::from_secs(60), 100, 100, 100, 1_024)
        );
        // `docs/spec/multi-tenancy.md`, MT-315–MT-317; `docs/security.md`, section 6.
        assert_eq!(
            (
                bounds.metrics_connections,
                bounds.metrics_header_timeout,
                bounds.metrics_waiting,
                bounds.metrics_request_timeout,
                bounds.metrics_probe_timeout,
                bounds.metrics_concurrency,
            ),
            (8, Duration::from_secs(5), 4, Duration::from_secs(5), Duration::from_secs(2), 2)
        );
        assert!(
            bounds.metrics_waiting >= 1 && bounds.metrics_waiting < bounds.metrics_connections,
            "metrics header room must be strictly below metrics_connections"
        );
    }

    #[test]
    fn every_stage_a_client_can_hold_has_a_finite_deadline_and_fewer_places_than_the_listener_has_connections() {
        let bounds = Bounds::default();
        // `docs/security.md`, section 6.
        assert_eq!(bounds.header_timeout, Duration::from_secs(60));
        assert_eq!(bounds.body_timeout, Duration::from_secs(10));
        // Operator listener upgrade deadline (10 s) and agent listener backstop deadline (12 s, 2 s margin
        // above PR-43's 10 s `4408` handshake timeout per PR-161).
        assert_eq!(bounds.upgrade_timeout, Duration::from_secs(10));
        assert_eq!(bounds.agent_upgrade_timeout, Duration::from_secs(12));
        assert!(bounds.agent_upgrade_timeout > bounds.channel_handshake_timeout);
        assert_eq!((bounds.agent_connections, bounds.operator_connections), (8_192, 512));
        assert_eq!((bounds.agent_waiting, bounds.agent_bodies, bounds.agent_upgrades), (1_024, 256, 4_096));
        assert_eq!((bounds.operator_waiting, bounds.operator_bodies, bounds.operator_upgrades), (128, 64, 32));
        // With every stage held to its last place, a listener still has connections to accept a request on.
        for (connections, waiting, bodies, upgrades) in [
            (bounds.agent_connections, bounds.agent_waiting, bounds.agent_bodies, bounds.agent_upgrades),
            (bounds.operator_connections, bounds.operator_waiting, bounds.operator_bodies, bounds.operator_upgrades),
        ] {
            assert!(waiting >= 1 && bodies >= 1 && upgrades >= 1);
            assert!(waiting + bodies + upgrades < connections, "{waiting} + {bodies} + {upgrades} of {connections}");
        }
        // On the agent listener what is left holds 2,500 channels, the fleet of `P17.2`. 1.0 proves 500 (D-23).
        // The downloads of releases have their places beside the stages (`PR-211`).
        let staged =
            bounds.agent_waiting + bounds.agent_bodies + bounds.agent_upgrades + bounds.release_downloads_at_once;
        assert!(bounds.agent_connections - staged >= 2_500);
    }

    #[test]
    fn mt_95_the_bounds_of_a_turn_are_the_documented_ones_and_stand_in_their_relations() {
        let bounds = Bounds::default();
        // `docs/security.md`, section 6; MT-95, "Bounded, and what is answered at each bound".
        assert_eq!(bounds.turn_wait, Duration::from_secs(35));
        // Longer than the limit the host puts on a statement, by more than the database is late in ending one
        // (0.15 seconds, measured): one slow change ahead never costs a request its turn (Q-82).
        let limit = include_str!("../../ownrmm-db/provision/cluster.sql")
            .lines()
            .find_map(|line| line.split_once("SET statement_timeout = '")?.1.strip_suffix("s';")?.parse().ok())
            .map(Duration::from_secs)
            .expect("the web role's statement limit");
        assert!(bounds.turn_wait >= limit + Duration::from_secs(5), "{:?} against {limit:?}", bounds.turn_wait);
        assert_eq!((bounds.turn_waiting_per_operator, bounds.turn_waiting), (24, 128));
        // A limit's window allows its number at the end of one window and again at the start of the next,
        // so twice the account's limit can name one operator within seconds. They must not fill that
        // operator's queue by themselves.
        let strangers = usize::try_from(bounds.sign_in_account.limit).unwrap_or(usize::MAX);
        assert!(bounds.turn_waiting_per_operator > 2 * strangers, "{strangers} sign-ins, twice over");
        assert!(bounds.turn_waiting >= bounds.turn_waiting_per_operator);
        // A request that waits for a turn or holds an open operator stream holds a connection to the
        // operator listener. With every queue, stream and stage full, the listener still accepts.
        let held = bounds.operator_waiting + bounds.operator_bodies + bounds.operator_upgrades + bounds.turn_waiting;
        assert_eq!(held, 352);
        let held_with_streams = held
            + bounds.operator_streams_total
            + bounds.update_previews_waiting
            + bounds.terminals_total
            + bounds.export_concurrency;
        assert_eq!(held_with_streams, 468);
        assert!(
            held_with_streams < bounds.operator_connections,
            "{held_with_streams} of {}",
            bounds.operator_connections
        );
    }
}
