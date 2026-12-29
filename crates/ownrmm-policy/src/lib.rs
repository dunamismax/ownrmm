//! The policy engine for OwnRMM: the cascade that compiles one device's effective policy with its provenance,
//! and the diff of desired state against actual state.
//!
//! This crate is pure. It depends on `ownrmm-proto` alone and has no I/O, no async runtime and no system clock.

use std::fmt;

use ownrmm_proto::DecodeError;
use ownrmm_proto::policy::{PolicyLevel, ProvenanceSource};

pub mod applicability;
pub mod backup;
pub mod compliance;
pub mod decisions;
pub mod defender;
pub mod device;
pub mod diff;
pub mod export_csv;
pub mod export_pdf;
pub mod floor;
pub mod fold;
pub mod monitor;
pub mod patch_compliance;
pub mod patch_rollup;
pub mod remote_access;
pub mod request;
pub mod servicing;
pub mod updates;
pub mod weaken;
pub mod windows;

pub use applicability::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, Applicability,
    CAP_DEFENDER_MODERN, CAP_SECURITY_CENTER2, DefenderApplicability, DeviceProfile, NotApplicableReason,
    WINDOWS_10_1903_BUILD, WINDOWS_1809_BUILD, WMI_PARAM_ASR_RULE_EXCLUSIONS, WMI_PARAM_ASR_RULE_EXCLUSIONS_ID,
    WindowsRole, evaluate_defender_applicability,
};
pub use backup::{
    BACKUP_DEFAULT_MODE, BACKUP_DEFAULT_NO_REPORT_GRACE_HOURS, BACKUP_DEFAULT_OVERDUE_AFTER_HOURS,
    BACKUP_DEFAULT_REPORT_STALE_AFTER_HOURS, BACKUP_DEFAULT_TRANSIENT_AFTER_HOURS, BACKUP_FUTURE_SKEW_TOLERANCE_MS,
    BACKUP_HOUR_MS, BACKUP_NO_REPORT_GRACE_HOURS_MAX, BACKUP_NO_REPORT_GRACE_HOURS_MIN, BACKUP_OVERDUE_HOURS_MAX,
    BACKUP_OVERDUE_HOURS_MIN, BACKUP_STALE_HOURS_MAX, BACKUP_STALE_HOURS_MIN, BACKUP_TRANSIENT_HOURS_MAX,
    BACKUP_TRANSIENT_HOURS_MIN, BackupAlertAction, BackupInstallationKey, BackupJobKey, BackupMonitorSettings,
    BackupReportInput, BackupSummaryAccumulator, BackupTrackerState, DeviceBackupEvalInput, DeviceTimeAge,
    EvaluatedDeviceBackup, TrackedSeenJob, backup_device_sort_key, backup_monitor_dedup_key, device_time_age,
    evaluate_device_backup, report_since_made_ms,
};
pub use compliance::{
    DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES, DEFENDER_FUTURE_SKEW_TOLERANCE_MS, DEFENDER_STALE_MS_PER_DRIFT_MINUTE,
    DefenderComplianceClassification, DefenderComplianceInput, DefenderReportSnapshot, PolicyReportSummaryMetrics,
    classify_defender_device, defender_stale_after_ms, is_blocking_not_enforced_reason,
    summarize_policy_report_settings,
};
pub use decisions::{
    DecisionEffect, LimitReports, approval_limits, changes_patching, effect_of_deciding, effect_of_withdrawing,
    global_changes_patching,
};
pub use defender::{
    CompiledPolicy, DefenderBuiltins, DefenderCompileInput, DefenderLayer, PolicyLayer, SharedPolicy, SourceDocument,
    compile_defender, compile_defender_unblocked, compile_defender_unblocked_with_builtins,
    compile_defender_with_builtins, compile_families, compile_for_device, compile_for_device_with_builtins,
};
pub use device::{DeviceInput, Room, SAVED_POLICY_BYTES, TENANT_KEYS_PER_DEVICE};
pub use diff::{
    ASR_WARN_MIN_ENGINE, ASR_WARN_MIN_PLATFORM, AgentAddedExclusion, ComplianceDetail, ComplianceState,
    DefenderActualState, DefenderDiff, DefenderRunningMode, ExclusionsByKind, HIDDEN_EXCLUSIONS_SENTINEL,
    MANAGED_DEFENDER_CONFIGMGR, NotAuditableReason, NotEnforcedReason, ObservedAsrRuleMode, ObservedCloudBlockLevel,
    ObservedSet, ObservedSetting, PolicyOwner, PolicySettingStatus, SIGNATURE_ALERT_GRACE_MS, ScalarDiff, SetDiff,
    SettingErrorReason, SignatureAge, UnlistedExclusion, UnmetDependency, classify_running_mode, compute_signature_age,
    diff_defender, diff_defender_in_mode, is_hidden_exclusion_sentinel, normalize_exclusion_for_compare,
    signature_age_alert_due, tamper_protection_alert_due, version_at_least,
};
pub use floor::{
    CLASSIFIED, Classified, CommittedFloor, FREE_WAIT_DAYS, Floor, FloorCommit, Judgement, Rule, Scale, Setting,
    SettingName, Start, TooWeak, TransitionNeed, UPDATE_PLAN, UPDATE_SETTINGS, Values, WINDOWS_UPDATE_FAMILY,
    classified, classify_needed_exceptions, covers_refused_settings, format_setting_names, merge_required_exceptions,
    setting_wire_name,
};
pub use fold::{FoldMode, SetGrowth, fold_choice, fold_graded, fold_map_graded, fold_map_set, fold_set};
pub use monitor::{
    AlertMutation, DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT, DISK_CRITICAL_FREE_PERMILLE_DEFAULT,
    DISK_WARNING_FREE_PERMILLE_DEFAULT, DiskSpaceConfig, DiskSpaceFinding, EVENT_LOG_QUIET_RECOVERY_MS_DEFAULT,
    EVENT_LOG_STALE_AFTER_MS, EvalOutcome, EventLogRuleConfig, HEARTBEAT_STALE_AFTER_MS, INVENTORY_STALE_AFTER_MS,
    LocalAdminAllowlist, MAX_MONITOR_WINDOW_MS, MIN_MONITOR_WINDOW_MS, MonitorConfigError, MonitorEval,
    MonitorEvalOutput, MonitorObservation, MonitorPolicyConfig, MonitorSnapshot, PENDING_REBOOT_STALE_AFTER_MS,
    PENDING_REBOOT_THRESHOLD_MS_DEFAULT, PlannedAlertEvent, SITE_OFFLINE_COALESCE_MS_DEFAULT,
    SITE_OFFLINE_SAMPLE_IDS_MAX, ServiceWatchRule, SiteOfflineConfig, SiteOfflineDeviceInput, SiteOfflineEvaluation,
    UNEXPECTED_ADMIN_DETAIL_MAX, evaluate_defender_managed_elsewhere, evaluate_defender_off,
    evaluate_defender_server_undeclared, evaluate_defender_signature_age, evaluate_defender_tamper_protection,
    evaluate_defender_unauthorized_exclusions, evaluate_disk_space, evaluate_event_log_matches, evaluate_monitor,
    evaluate_pending_reboot, evaluate_secure_boot_2023, evaluate_service_state, evaluate_site_offline,
    evaluate_unexpected_local_admins, expire_stale_monitor, parse_windows_domain_rid, resolve_monitor_disabled,
};
pub use patch_compliance::{
    BEHIND_FALLBACK_TARGET_DAYS, DEFAULT_CRITICAL_TARGET_DAYS, DEFAULT_IMPORTANT_TARGET_DAYS, DevicePatchState,
    DevicePatchStateInput, LatencyBucket, LatencySummary, MAX_PATCH_TARGET_DAYS, MIN_PATCH_TARGET_DAYS,
    MissingUpdateFact, OutsideReason, PATCH_DAY_MS, PATCH_LATENCY_WINDOW_DAYS, PatchEvidenceState, PatchLatencyTargets,
    StoredReleaseEvidence, StoredReleaseEvidenceKind, UpdateLatencyInput, classify_patch_device_state,
    classify_update_latency, effective_release_ms, latency_days_rounded_up, select_best_release_evidence,
};
pub use patch_rollup::{
    ActiveDecisionInput, DevicePatchEvalInput, EvaluatedDevicePatch, EvidenceRowInput, ExplicitExceptionInput,
    HeartbeatPendingRebootInput, HistoricalHoldInput, OpenOutcomeInput, PatchSummaryAccumulator,
    PendingRebootEvalInput, SummarySiteMeta, evaluate_device_patch_compliance, evaluate_device_pending_reboot,
    normalize_moment_ms, pending_reboot_priority, pending_reboot_sort_key, synthesize_cold_start_evidence,
    to_api_device_state, to_api_evidence_kind, to_api_evidence_state, to_api_outside_reason, to_api_restart_policy,
};
pub use remote_access::{
    REMOTE_ACCESS_CATALOG, REMOTE_ACCESS_CATALOG_VERSION, RUSTDESK_PRODUCT_ID, RemoteAccessEvidenceHit,
    RemoteAccessEvidenceSource, RemoteAccessMonitorInput, RemoteAccessProductSpec, RustDeskRelayVerdict,
    UNAPPROVED_REMOTE_ACCESS_DETAIL_EVIDENCE_PER_PRODUCT_MAX, UNAPPROVED_REMOTE_ACCESS_DETAIL_PRODUCTS_MAX,
    UNAPPROVED_REMOTE_ACCESS_EVIDENCE_MAX_BYTES, catalog_entries, evaluate_rustdesk_relay_identity,
    evaluate_unapproved_remote_access, extract_tracked_sources, find_remote_access_product, is_observation_fresh,
    match_installed_software, match_running_processes, match_services, remote_access_catalog,
    validate_allowed_remote_access_products,
};
pub use request::{NameVerdict, RequestFacts, judge_names};
pub use servicing::{
    CalendarDate, EditionGroup, EsuYearRow, LIFECYCLE_TABLE_VERSION, LIFECYCLE_VERIFIED_DATE, LifecycleRow,
    OutOfServicingReason, ServicingAssessment, ServicingInput, ServicingStatus, UnknownServicingReason,
    WINDOWS_10_ESU_YEARS, WINDOWS_LIFECYCLE_ROWS, WindowsProduct, active_windows_10_esu_year,
    end_of_day_pacific_exclusive_ms, evaluate_servicing, is_pacific_midnight_dst, parse_build_number,
    start_of_day_pacific_ms,
};
pub use updates::{
    Cause, Decided, DecisionLayer, Evidence, NoticeRules, Offer, OuterEffect, RestartRules, RingRule,
    UpdatePolicyWarning, UpdateSettings, WindowsUpdateInput, WindowsUpdateLayer, compile_windows_update, decide,
    is_snapshot_current, update_policy_warnings,
};
pub use weaken::{
    DeviceComparison, DeviceWeakening, FleetWeakeningReport, IMAGINED_DEVICE_ID_BYTES, WeakeningFinding, WeakeningKind,
    WeakeningPass, WeakeningReport, compare_defender_device, compare_defender_device_with_builtins,
    compare_defender_device_with_output, compare_defender_empty_target, compare_defender_fleet,
    compare_defender_global_policy, compare_defender_global_policy_with_builtins, compare_defender_settings,
    compare_defender_target_with_builtins, compare_defender_target_with_output,
};

/// Why compiling a policy cascade failed (`MT-51`, `MT-52`, `MT-55`, `PR-92`, `PR-168` to `PR-170`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// A source policy document failed `PR-170` validation.
    InvalidSourceDocument {
        /// Which cascade layer held the invalid document.
        source: ProvenanceSource,
        /// The underlying validation error.
        error: DecodeError,
    },
    /// A layer's provenance violated `PR-168` (or tried to pass `PolicyLevel::Builtin` as an assigned layer).
    InvalidLayerSource(DecodeError),
    /// `builtin_version` was 0, exceeded `2^53 - 1`, or did not match `DefenderBuiltins::version`.
    InvalidBuiltinVersion,
    /// A [`DefenderBuiltins`] baseline failed `PR-170` validation (`MT-121`).
    InvalidBuiltins,
    /// Two layers occupied the same non-tag cascade level (`MT-51`).
    DuplicateLevel(PolicyLevel),
    /// Two tag layers shared the same `tag_priority` (`MT-52`).
    DuplicateTagPriority(i32),
    /// Two tag layers named the same `tag_id` (`MT-51`).
    DuplicateTagId(String),
    /// Two decisions about one update at the same level (`WU-61`), or one that cannot be made for its key (`WU-62`).
    InvalidDecision(String),
    /// An effective set exceeded its family limit (`MT-55`, `DF-30`; the compiler never truncates).
    SetLimitExceeded {
        /// Family name (e.g. `"defender"`).
        family: &'static str,
        /// Setting name (e.g. `"exclusion_paths"`).
        setting: &'static str,
        /// Number of effective members produced.
        count: usize,
        /// Maximum allowed effective members.
        limit: usize,
    },
    /// The canonical compiled document exceeded `POLICY_BYTES` (`PR-92`, `MT-55`).
    DocumentTooLarge {
        /// Maximum allowed document size in bytes.
        limit: usize,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSourceDocument { source, error } => {
                write!(f, "invalid source policy document at level {}: {error}", source.level.as_str())
            }
            Self::InvalidLayerSource(error) => write!(f, "invalid policy layer source: {error}"),
            Self::InvalidBuiltinVersion => write!(f, "invalid built-in policy version"),
            Self::InvalidBuiltins => write!(f, "invalid built-in policy defaults"),
            Self::DuplicateLevel(level) => write!(f, "duplicate policy assignment at level {}", level.as_str()),
            Self::DuplicateTagPriority(priority) => write!(f, "duplicate tag priority {priority}"),
            Self::DuplicateTagId(tag_id) => write!(f, "duplicate tag assignment for {tag_id}"),
            Self::InvalidDecision(key) => write!(f, "invalid or duplicate decision for {key}"),
            Self::SetLimitExceeded { family, setting, count, limit } => {
                write!(f, "{family}.{setting} effective set has {count} entries, limit is {limit}")
            }
            Self::DocumentTooLarge { limit } => {
                write!(f, "compiled policy document exceeds {limit} bytes")
            }
        }
    }
}

impl std::error::Error for CompileError {}
