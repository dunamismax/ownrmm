//! The database layer for OwnRMM: the schema and its migrations, tenant-scoped queries and the append-only audit
//! log.
//!
//! This is the only crate that holds SQL, and it is never linked into the agent. It is built from
//! `docs/spec/multi-tenancy.md`, sections 1 to 8; `docs/schema.md` explains every table, index and function.
//!
//! The connection pool is private to this crate (MT-25). A tenant-owned table is reached only through a
//! [`TenantTx`], which a [`TenantScope`] opens and which sets the tenant before anything else; the few lookups
//! that must run before the tenant is known, or across tenants, are in [`cross_tenant`]. The platform's own rows
//! (operators, their credentials and their sessions) are reached through [`platform`], and [`credentials`] says
//! how each secret is made, kept and checked. The caller supplies identifiers and time in milliseconds
//! so tests are deterministic. Only sweeps (MT-93) and the retention cutoff for stored output reads
//! use the database clock. [`TenantTx::job_output`] uses PostgreSQL transaction start for that cutoff
//! (MT-111, Q-249).

mod alerts;
mod audit;
mod authority;
mod backup;
mod compliance;
mod convert;
pub mod credentials;
pub mod cross_tenant;
mod db;
mod deliveries;
mod devices;
mod enrollment;
mod error;
mod install_jobs;
mod inventory;
mod jobs;
mod library;
mod listen;
pub mod maintenance;
mod metrics;
mod migrate;
mod patch;
mod patch_compliance;
pub mod platform;
mod policy;
mod policy_authoring;
mod policy_inputs;
pub mod recovery;
pub mod releases;
mod remote_access;
mod restart_jobs;
mod roles;
mod rollout;
mod rollouts;
mod rules;
mod scope;
mod signature_withdrawals;
mod signing;
mod tenants;
mod terminals;
mod trust;
mod trust_changes;
mod uninstall;
mod update_decisions;
mod update_offers;
mod updates;
mod withdrawal;

#[cfg(any(test, feature = "test-support"))]
pub mod testing;

#[cfg(test)]
mod tests;

pub use alerts::{
    ALERT_EVENTS_INLINE_MAX, ALERTS_PAGE_MAX, AcknowledgeOutcome, AlertEventWrite, AlertTransitionWrite,
    DevicePatchSilenceRow, MonitorStateRecord, MonitorStateWrite, SITE_OFFLINE_MEMBERS_PAGE_MAX, SiteOfflineDeviceRow,
    SiteOfflineMemberUpsert, TenantAlertFilter,
};
pub use audit::{AuditRecord, ChainHead};
pub use authority::{Hold, LockedSession, Renewable};
pub use backup::{
    BACKUP_DEVICES_PAGE, BACKUP_DEVICES_PAGE_MAX, BACKUP_MAX_TENANTS, BACKUP_SUMMARY_SITES_MAX,
    BACKUP_SWEEP_DEVICES_PAGE, BackupSweepDeviceRow, CommitBackupReportInput, CommitBackupReportOutcome,
    DeviceBackupAlertRow, DeviceBackupDetailSnapshot, LockedBackupMonitorDevice, StoredBackupReport,
    TenantBackupDeviceRow, TenantBackupSettings, TenantBackupSnapshot, UpdateTenantBackupSettingsInput,
    UpdatedTenantBackupSettings,
};
pub use compliance::{
    COMPLIANCE_PAGE, COMPLIANCE_PAGE_MAX, COMPLIANCE_SUMMARY_SITES_MAX, ComplianceDeviceRow, ComplianceDevicesQuery,
    ComplianceDiffRow, ComplianceSiteRollupRow, ComplianceSummaryRows, DefenderExportDiffRow,
    DeviceComplianceDetailRow, EXPORT_DEFENDER_DIFFS_MAX, StoredReportRollupMetrics, TenantDefenderExportLoad,
    TenantDefenderExportSnapshot,
};
pub use cross_tenant::ServiceQueueMetrics;
pub use db::{Db, PoolStats, RolledBack, validate_database_url};
pub use deliveries::{
    ALERT_DELIVERIES_PAGE, ALERT_DELIVERIES_PAGE_MAX, ALERT_ROUTES_PAGE, ALERT_ROUTES_PER_TENANT, AlertDeliveriesPage,
    AlertDeliveryRecord, AlertDeliverySnapshot, AlertDeliveryTransition, AlertDeliveryWithRoute, AlertFanoutOutcome,
    AlertRouteHealth, AlertRouteRecord, AlertRouteSecretMutation, AlertRouteTestTarget, CommitAlertDeliveryInput,
    CommitAlertDeliveryOutcome, CreatedAlertRoute, DELIVERY_FANOUT_EVENTS_PER_PASS, DeletedAlertRoute, GroupedOpening,
    NewAlertRoute, QUEUE_OVERFLOW_ERROR_CODE, QUEUE_OVERFLOW_ERROR_SUMMARY, UpdateAlertRouteInput, UpdatedAlertRoute,
};
pub use devices::{
    DEVICES_PAGE, DUPLICATE_IDENTITY_AUDIT_COOLDOWN_MS, Device, DeviceDetail, DeviceSummaryRow, DuplicateIdentityEvent,
    DuplicateTrigger, HANDSHAKE_FAILURE_AUDIT_COOLDOWN_MS, HandshakeDevice, HandshakeFailureReason, LockedRunDevice,
    NewDevice, RecordedDuplicateIdentity, RevokedDevice,
};
pub use enrollment::{
    AdmissionOutcome, CreatedEnrollmentTokenRecord, DEVICES_PER_TENANT, ENROLL_REFUSAL_AUDIT_COOLDOWN_MS,
    ENROLLMENT_TOKENS_PAGE, ENROLLMENT_TOKENS_PER_TENANT, EnrollmentAdmission, EnrollmentRefusalReason,
    EnrollmentTokenRecord, LockedEnrollmentToken, NewEnrollmentToken, RevokedEnrollmentToken,
};
pub use error::{Error, ErrorKind};
pub use install_jobs::{BegunOutcome, NewInstallJob, names_value};
pub use inventory::{
    CommitInventoryInput, CommitInventoryOutcome, DeviceInventoryHeader, INVENTORY_HISTORY_PAGE,
    INVENTORY_HISTORY_PER_SECTION, InventoryExportDeviceRow, InventoryHistoryRow, SOFTWARE_SEARCH_PAGE, SectionCheck,
    SoftwareSearchFilter, SoftwareSearchRow, StoredInventorySnapshot, TenantInventoryExportLoad,
    TenantInventoryExportSnapshot,
};
pub use jobs::{
    CLAIM_UNREADABLE_MAX_PASSES, CancelJobOutcome, ClaimedJobs, ClaimedOffer, DEVICE_MAX_ACTIVE_JOBS,
    EnqueueRequestOutcome, JOB_OUTPUT_PAGE, JOBS_PAGE, Job, JobAckOutcome, JobOutputChunk, JobOutputOutcome, JobRecord,
    JobResultOutcome, JobState, JobStatusOutcome, JobSweepOutcome, JournalIdOutcome, MAX_JOB_AUDIT_PARAMS_BYTES,
    NewJob, RECONNECT_PAGE, RECONNECT_SENT_OFFERS_LIMIT, ReconnectCursor, ReconnectRemindersPage, ReconnectSentOffers,
    ReconnectWork, StartGrantOutcome, TakenRequests, open_job_secret_env, seal_job_secret_env,
    secret_env_fits_sealed_bound, worst_case_result_audit_bytes,
};
pub use library::{
    ApprovalChange, NewScript, NewScriptVersion, SCRIPT_VERSIONS_PAGE, SCRIPTS_PAGE, ScriptApprovalResult,
    ScriptRecord, ScriptVersionRecord,
};
pub use listen::{
    ACTIVE_FENCE_KEY_HI, ACTIVE_FENCE_KEY_LO, FenceAttempt, JOB_WAKE_CHANNEL, JobWakeListener,
    LISTENER_APPLICATION_NAME, WakeEvent,
};
pub use metrics::{METRIC_QUERY_LIMIT_MAX, StoredMetricRollup, StoredMetricSample};
#[cfg(any(test, feature = "test-support"))]
pub use migrate::migrate_up_to;
pub use migrate::{
    DEFAULT_MIGRATE_LOCK_TIMEOUT, MIGRATE_LOCK_TIMEOUT_MAX_MS, MIGRATE_LOCK_TIMEOUT_MIN_MS, migrate,
    migrate_with_lock_timeout, migration_versions,
};
pub use patch::{
    CommitPatchReportInput, CommitPatchReportOutcome, PATCH_EVIDENCE_PER_DEVICE, PATCH_OUTCOMES_PER_DEVICE,
    SetPatchLatencyTargets, StoredEvidenceReleaseKind, StoredPatchEvidence, StoredPatchEvidenceState,
    StoredPatchLatencyTargets, StoredPatchOutcome, StoredPatchReport,
};
pub use patch_compliance::{
    DeviceCompiledPolicyDoc, DevicePatchHistorySnapshot, PATCH_COMPLIANCE_MAX_TENANTS, PATCH_COMPLIANCE_PAGE,
    PATCH_COMPLIANCE_PAGE_MAX, PATCH_COMPLIANCE_SUMMARY_SITES_MAX, PATCH_HISTORY_OUTCOMES_MAX, ProjectedPatchPolicy,
    SnapshotActiveDecision, SnapshotDevice, SnapshotException, SnapshotHeartbeatPendingReboot, SnapshotHistoricalHold,
    SnapshotOpenOutcome, SnapshotPatchReport, SnapshotSite, TenantPatchComplianceSnapshot,
    TenantPendingRebootsSnapshot,
};
pub use platform::PlatformTx;
pub use policy::{
    CommitPolicyReportInput, CommitPolicyReportOutcome, CompiledPolicyRow, DevicePolicyDeliveryState,
    DeviceProtectionMeta, PolicyCompileLimitDetail, PolicyTarget, ProtectionDeviceState, RecompileDeviceCheck,
    RecordHelloPolicyOutcome, RecordPolicyAckOutcome, SaveCompiledPolicyInput, SaveCompiledPolicyOutcome,
    StorePolicyStatementOutcome, StoredComplianceSetting, StoredPolicyReport, ring_str as ring_name,
};
pub use policy_authoring::{
    ActiveDevicePolicyInput, CreatedPolicy, CreatedTag, DeletedTag, DevicePlacementRow, GlobalPolicyRow,
    GlobalPolicySnapshot, POLICIES_PAGE, POLICIES_PER_TENANT, POLICY_ASSIGNMENTS_PAGE, PolicyAssignmentRow, PolicyRow,
    PolicySummaryRow, TAGS_PAGE, TAGS_PER_TENANT, TagRow, UpdatedPolicy, UpdatedTag,
};
pub use policy_inputs::{DevicePolicyCascade, GlobalPolicies, POLICY_FAMILIES, TenantPolicies};
pub use remote_access::{
    ACTIVE_DEVICES_REEVAL_PAGE_MAX, DeviceRemoteAccessObservation, RecordRemoteAccessObservationInput,
    RecordRemoteAccessObservationOutcome, TenantRemoteAccessPolicy, UpdatedTenantRemoteAccessPolicy,
};
pub use restart_jobs::NewRestartJob;
pub use rollout::{
    Answer, Moment, PassedOver, Pc, ROLLOUT_OFFERS, ROLLOUT_WAITING_MAX_MS, RolloutProgram, RolloutTimes, Step, Target,
    TargetState,
};
pub use rollouts::{
    AsidePc, Candidate, ListedTarget, NewRollout, Offer, Offering, ROLLOUT_ASIDE_MAX, ROLLOUT_START_WAIT,
    ROLLOUTS_PAGE, Rollout, RolloutReach, RolloutState, SetAside, StartedRollout, Tallied, Tally, TargetFilter,
    open_rollout, rollout_places, rollout_tally,
};
pub use rules::{
    DueScheduleOutcome, LockedRuleRun, NewRuleSignature, RULE_BATCH_DEVICES, RULE_COOLDOWN_DEFAULT_S,
    RULE_CUTOFF_DEFAULT_RUNS, RULE_LATE_LIMIT_DEFAULT_S, RULE_LATE_LIMIT_ENROLLMENT_DEFAULT_S, RULE_RUNS_PAGE,
    RULE_RUNS_PAGE_MAX, RULES_PAGE, RULES_PER_TENANT, RuleDefinition, RuleNames, RuleOffer, RuleRecord, RuleRefusal,
    RuleRunCause, RuleRunOutcome, RuleRunRecord, RuleRunStatus, RuleRunStep, RuleSchedule, RuleScript, RuleSignature,
    RuleStatements, RuleStopReason, RuleTrigger, RuleWithdrawal, SaveRuleOutcome,
};
pub use scope::{Role, SuperAdminView, TenantScope, TenantTx};
pub use signature_withdrawals::{
    CancelledStatement, ListedWithdrawal, NewSignatureWithdrawal, PendingDevice, SIGNATURE_WITHDRAWALS_PER_TENANT,
    StoredStatement, WaitingWithdrawal, WithdrawalAnswer, withdrawal_ends_ms,
};
pub use signing::{
    JobSignatures, RequireSignaturesOutcome, SealedSignature, SigningDevice, TenantProtectionExceptions, TenantSigning,
    TenantSigningSettings, seal_statement_salt,
};
pub use tenants::{
    ArchiveOutcome, ArchivedTenantCounts, CreatedSite, DeletedSite, RenamedSite, SITES_PAGE, SITES_PER_TENANT, Site,
    Tenant,
};
pub use terminals::{
    EndedTerminal, NewTerminal, TerminalDevice, TerminalEndReason, TerminalEnding, TerminalFacts, TerminalOperator,
    TerminalPolicy, TerminalSession,
};
pub use trust::{CarriedOut, CommitTrustReportOutcome, StoredTrustReport};
pub use trust_changes::{
    EndedTrustChange, ListedTrustChange, NewTrustChange, StoredTrustChange, TrustChangeAct, TrustChangeDevice,
    TrustChangePc, has_its_list,
};
pub use uninstall::{
    ConfirmUninstallInput, ConfirmUninstallOutcome, RequestUninstallOutcome, UNINSTALL_HISTORY_PAGE,
    UNINSTALL_HISTORY_PAGE_MAX, UninstallHistoryFilter,
};
pub use update_decisions::{
    DecisionEnd, EndedDecision, GLOBAL_UPDATE_DECISIONS, NewDecision, PageAfter, RecordClosingException, SetDecision,
    StoredDecision, TargetedDecision, UPDATE_DECISIONS_PAGE, UPDATE_DECISIONS_PER_TENANT, UPDATE_EXCEPTIONS_PER_TENANT,
    UpdateException,
};
pub use update_offers::{DeviceContact, DeviceOffers, HoldRow, OfferCursor, OfferPage, Offers, TenantOffer};
pub use updates::{CommitUpdateStatusOutcome, DeviceUpdate, UpdateNews, UpdateOutcome};
pub use withdrawal::{OwedCancel, WithdrawnJobs};

/// The most connections the server's pool may hold: the host gives the web role 12, and the server keeps one
/// more outside the pool to `LISTEN` (MT-23, Q-15).
pub const MAX_POOL_CONNECTIONS: u32 = 10;
