//! Planned patch maintenance alert silencing (`P3.2` criterion 1; `docs/spec/patching.md`, `WU-99`;
//! `docs/spec/alerting.md`, `AL-21.1` to `AL-21.6`).
//!
//! Pure, deterministic, fail-closed evaluation of whether a currently offline device's `device_offline`
//! notification should be held back during an active Windows Update maintenance window or an active
//! `restarting` reboot grace period. No I/O and no clock reads: `now_ms` is passed in explicitly.

use std::collections::BTreeMap;

use ownrmm_db::DevicePatchSilenceRow;
use ownrmm_policy::UpdateSettings;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{PatchReport, RestartCause, RestartReport, RestartState};
use ownrmm_proto::policy::{
    CompiledPolicyDocument, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, RestartPolicy, WINDOWS_UPDATE_FAMILY,
    WINDOWS_UPDATE_SCHEMA_V1_0,
};

use crate::installs::updates_of;

/// Duration (30 minutes) a `restarting` patch report may silence `device_offline` notifications from
/// the server's receipt time (`WU-99`, `AL-21.2`).
pub const RESTARTING_SILENCE_MS: u64 = 1_800_000;

/// Hard ceiling (24 hours) on any reported maintenance window duration (`WU-65`, `WU-99`, `AL-21.2`).
pub const MAX_POLICY_WINDOW_MS: u64 = 86_400_000;

/// Maximum forward clock-skew tolerance (5 minutes) on `device_patch_reports.received_at`, matching
/// `AL-6.1` (`AL-21.2`).
pub const FORWARD_SKEW_TOLERANCE_MS: u64 = 300_000;

/// Maximum offline devices loaded per read-only chunk when evaluating site-grouped `WU-99` silence
/// (`AL-21.5`).
pub const SITE_OFFLINE_PATCH_SILENCE_CHUNK_SIZE: usize = 16;

/// Upper bound on stored `device_patch_reports.report` JSON text parsed back (`MT-158`).
const MAX_STORED_PATCH_REPORT_BYTES: usize = 1024 * 1024;

/// Parses a stored `app.device_patch_reports.report` JSON document (which omits `"outcomes"` per `MT-158`).
fn parse_stored_patch_report(text: &str) -> Option<PatchReport> {
    let value = json::parse(text.as_bytes(), MAX_STORED_PATCH_REPORT_BYTES).ok()?;
    let Value::Object(mut members) = value else {
        return None;
    };
    members.insert("outcomes".to_owned(), Value::Array(Vec::new()));
    PatchReport::from_value(Value::Object(members)).ok()
}

/// Verifies `compiled_policies.document` against its `sha256` and `device_id` and extracts `UpdateSettings`
/// for the `windows_update` family (applying all `WU-54` cautious fallbacks). Returns `None` if decoding
/// fails or the `windows_update` family is absent.
fn decode_update_settings(device_id: &Id, sha256: [u8; 32], document: &[u8]) -> Option<UpdateSettings> {
    let families = BTreeMap::from([
        (DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major),
        (WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major),
    ]);
    let compiled =
        CompiledPolicyDocument::decode_canonical_bytes(document, &Sha256Hex(sha256), device_id, &families).ok()?;
    let family = updates_of(&compiled)?;
    Some(UpdateSettings::of(Some(&family)))
}

/// Pure, clock-injected `WU-99` / `AL-21.2` evaluator for one offline device over decoded inputs.
///
/// Returns `Some(silence_until_ms)` with `silence_until_ms > now_ms` iff all `WU-99` / `AL-21.2`
/// conditions hold at `now_ms`; otherwise returns `None` (fail closed).
#[expect(clippy::too_many_arguments, reason = "pure deterministic evaluator takes explicit facts with no I/O")]
#[must_use]
pub fn evaluate_device_patch_silence_parsed(
    settings: Option<&UpdateSettings>,
    policy_confirmed_or_reported: bool,
    policy_refused: bool,
    report: &PatchReport,
    report_received_ms: u64,
    has_install_restart_pending: bool,
    has_running_operator_restart: bool,
    now_ms: u64,
) -> Option<u64> {
    // Uniform forward clock-skew guard matching `AL-6.1` (`AL-21.2`).
    if report_received_ms > now_ms.saturating_add(FORWARD_SKEW_TOLERANCE_MS) {
        return None;
    }

    // Policy eligibility (`WU-99`, `WU-74`, `AL-21.2`): device holds/acted on this exact compiled policy,
    // did not refuse it, `enforcement_mode == enforce`, `restart_policy != suppress`, and `window_only`
    // has at least one configured maintenance window.
    let policy_allows_restarts = policy_confirmed_or_reported
        && !policy_refused
        && settings.is_some_and(|s| {
            s.enforce
                && s.restarts.policy != RestartPolicy::Suppress
                && !(s.restarts.policy == RestartPolicy::WindowOnly && s.windows.is_empty())
        });

    // Report reboot state (`WU-99`, `AL-21.2`): match restart cause to authorization path and gate
    // `restart_pending` outcomes on `RestartReport::Needed` (`cause != Other`).
    let is_policy_restarting = matches!(
        report.restart,
        RestartReport::Needed(r) if r.state == RestartState::Restarting && r.cause == RestartCause::Ownrmm
    );
    let is_operator_restarting = matches!(
        report.restart,
        RestartReport::Needed(r) if r.state == RestartState::Restarting && r.cause == RestartCause::Operator
    );
    let has_restart_pending = has_install_restart_pending
        && matches!(report.restart, RestartReport::Needed(r) if r.cause != RestartCause::Other);

    // Candidate 1: validated policy maintenance window `[start_ms, end_ms)` (`WU-66`, `WU-70`, `WU-99`, `AL-21.2`).
    let window_end_ms = if policy_allows_restarts
        && (is_policy_restarting || has_restart_pending)
        && report.collected.time_source == InventoryTimeSource::ServerEstimate
        && let Some(slot) = report.next_window
        && let Some(settings) = settings
        && slot.start_ms < slot.end_ms
        && slot.start_ms <= now_ms
        && now_ms < slot.end_ms
    {
        let length_ms = slot.end_ms - slot.start_ms;
        let length_matches = length_ms <= MAX_POLICY_WINDOW_MS
            && settings.windows.iter().any(|w| u64::from(w.length_minutes()) * 60_000 == length_ms);
        length_matches.then_some(slot.end_ms)
    } else {
        None
    };

    // Candidate 2: 30-minute server-receipt window for an active `restarting` report (`WU-99`, `AL-21.2`).
    let restarting_end_ms = if (policy_allows_restarts && is_policy_restarting)
        || (has_running_operator_restart && is_operator_restarting)
    {
        let end_ms = report_received_ms.saturating_add(RESTARTING_SILENCE_MS);
        (now_ms < end_ms).then_some(end_ms)
    } else {
        None
    };

    match (window_end_ms, restarting_end_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Evaluates `WU-99` / `AL-21.2` planned patch maintenance silence for one offline device from its
/// database row (`DevicePatchSilenceRow`). Fails closed (`None`) on any missing or unreadable input.
#[must_use]
pub fn evaluate_device_patch_silence(row: &DevicePatchSilenceRow, now_ms: u64) -> Option<u64> {
    let report_json = row.patch_report_json.as_deref()?;
    let report_received_ms = row.patch_report_received_ms?;
    let report = parse_stored_patch_report(report_json)?;

    let (settings, policy_confirmed_or_reported, policy_refused) =
        if let (Some(sha), Some(doc)) = (row.compiled_sha256, row.compiled_document.as_deref()) {
            let confirmed_or_reported =
                row.reported_policy_sha256 == Some(sha) || report.policy_sha256.is_some_and(|h| h.0 == sha);
            let refused = row.policy_refused_sha256 == Some(sha);
            let settings =
                if confirmed_or_reported && !refused { decode_update_settings(&row.device_id, sha, doc) } else { None };
            (settings, confirmed_or_reported, refused)
        } else {
            (None, false, false)
        };

    evaluate_device_patch_silence_parsed(
        settings.as_ref(),
        policy_confirmed_or_reported,
        policy_refused,
        &report,
        report_received_ms,
        row.has_install_restart_pending,
        row.has_running_operator_restart,
        now_ms,
    )
}

/// Aggregates per-device silence deadlines across all currently offline devices in one site (`AL-21.3`).
///
/// Returns `Some(min(end_ms))` iff `per_device` is non-empty and **every** device is silenced (`Some`);
/// returns `None` if the site has no offline devices or any offline device is unsilenced.
#[must_use]
pub fn aggregate_site_patch_silence(per_device: impl IntoIterator<Item = Option<u64>>) -> Option<u64> {
    let mut min_end: Option<u64> = None;
    for item in per_device {
        let end = item?;
        min_end = Some(min_end.map_or(end, |cur| cur.min(end)));
    }
    min_end
}

#[cfg(test)]
mod tests {
    use ownrmm_policy::{FoldMode, WindowsUpdateInput, WindowsUpdateLayer, compile_windows_update};
    use ownrmm_proto::api::DeviceRing;
    use ownrmm_proto::encoding::{Id, sha256};
    use ownrmm_proto::patch::{
        AutomaticUpdates, Moment, PatchControl, PatchReport, PatchRestart, PatchSource, PatchWindow, RestartCause,
        RestartReport, RestartState, SourceKind, UpdateManager,
    };
    use ownrmm_proto::policy::{
        CompiledFamily, EnforcementMode, MaintenanceWindow, POLICY_DOCUMENT_FORMAT_V1, PolicySource, ProvenanceSource,
        RestartPolicy, ScalarOverride, Weekday, WindowsUpdatePolicyDocument,
    };

    use super::*;

    const T0: u64 = 1_700_000_000_000;
    const TWO_HOURS_MS: u64 = 2 * 3_600_000;
    const ONE_HOUR_MS: u64 = 3_600_000;

    fn make_compiled_wu(
        device_id: &Id,
        mode: EnforcementMode,
        restart_policy: RestartPolicy,
        window_lengths_min: &[u16],
    ) -> (Box<ownrmm_proto::policy::CompiledWindowsUpdateSettings>, Vec<ProvenanceSource>) {
        let windows: Vec<MaintenanceWindow> = window_lengths_min
            .iter()
            .enumerate()
            .map(|(i, &len)| {
                let start = u16::try_from(i * 60).expect("start");
                MaintenanceWindow::new([Weekday::Sunday], start, len).expect("window")
            })
            .collect();
        let doc = WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(mode)),
            restart_policy: Some(ScalarOverride::unlocked(restart_policy)),
            maintenance_windows: Some(ScalarOverride::unlocked(windows)),
            ..WindowsUpdatePolicyDocument::default()
        };
        let layer = WindowsUpdateLayer {
            source: ProvenanceSource::tenant(&Id::from_bytes([0x44; 16]), Id::from_bytes([0x55; 16]), 1),
            document: doc,
        };
        let input = WindowsUpdateInput { ring: DeviceRing::Standard, layers: vec![layer], decisions: Vec::new() };
        compile_windows_update(device_id, &input, FoldMode::EnforceLocks).expect("compile")
    }

    fn make_settings(
        mode: EnforcementMode,
        restart_policy: RestartPolicy,
        window_lengths_min: &[u16],
    ) -> UpdateSettings {
        let (compiled, _) = make_compiled_wu(&Id::from_bytes([0x22; 16]), mode, restart_policy, window_lengths_min);
        UpdateSettings::of(Some(&compiled))
    }

    fn make_report(
        restart: RestartReport,
        next_window: Option<PatchWindow>,
        time_source: InventoryTimeSource,
        policy_sha256: Option<Sha256Hex>,
    ) -> PatchReport {
        PatchReport {
            report_id: Id::from_bytes([0x11; 16]),
            sequence: 1,
            collected: Moment { at_ms: T0, time_source },
            policy_sha256,
            control: PatchControl::Enforce,
            manager: UpdateManager::None,
            source: PatchSource { kind: SourceKind::WindowsUpdate, service_id: None },
            automatic_updates: AutomaticUpdates::Held,
            hold: None,
            blocked: None,
            unknown_settings: Vec::new(),
            attempt: None,
            snapshot: None,
            outcomes: Vec::new(),
            restart,
            next_window,
            missed_window: None,
            restarts_left: Some(4),
            last_restart: None,
            raised_settings: Vec::new(),
        }
    }

    fn needed(state: RestartState, cause: RestartCause) -> RestartReport {
        RestartReport::Needed(PatchRestart {
            state,
            cause,
            since: Moment { at_ms: T0, time_source: InventoryTimeSource::ServerEstimate },
            until_ms: None,
            snoozes_used: 0,
            problem: None,
            people: None,
        })
    }

    #[test]
    fn wu_99_al_21_2_valid_policy_window_silences_exact_half_open_boundaries() {
        let settings = make_settings(EnforcementMode::Enforce, RestartPolicy::WindowOnly, &[120]);
        let window = PatchWindow { start_ms: T0, end_ms: T0 + TWO_HOURS_MS };
        let report = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(window),
            InventoryTimeSource::ServerEstimate,
            None,
        );

        // Before window start -> NOT silenced (rejects future windows).
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&settings), true, false, &report, T0 - 1, true, false, T0 - 1),
            None
        );
        // At exact window start -> silenced until window end.
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&settings), true, false, &report, T0, true, false, T0),
            Some(T0 + TWO_HOURS_MS)
        );
        // 1 ms before window end -> still silenced.
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&settings),
                true,
                false,
                &report,
                T0,
                true,
                false,
                T0 + TWO_HOURS_MS - 1
            ),
            Some(T0 + TWO_HOURS_MS)
        );
        // At exact window end -> NOT silenced (WU-66 half-open [start, end)).
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&settings),
                true,
                false,
                &report,
                T0,
                true,
                false,
                T0 + TWO_HOURS_MS
            ),
            None
        );
    }

    #[test]
    fn wu_99_al_21_2_forged_or_mismatched_window_lengths_are_rejected() {
        let settings = make_settings(EnforcementMode::Enforce, RestartPolicy::WindowOnly, &[120]);

        // 1-year forged window -> rejected.
        let one_year = PatchWindow { start_ms: T0, end_ms: T0 + 365 * 86_400_000 };
        let r_year = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(one_year),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&settings), true, false, &r_year, T0, true, false, T0 + 1_000),
            None
        );

        // 48-hour forged window -> rejected.
        let two_days = PatchWindow { start_ms: T0, end_ms: T0 + 48 * 3_600_000 };
        let r_48h = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(two_days),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&settings), true, false, &r_48h, T0, true, false, T0 + 1_000),
            None
        );

        // 3-hour window when policy only configures a 2-hour window -> rejected.
        let three_hours = PatchWindow { start_ms: T0, end_ms: T0 + 3 * 3_600_000 };
        let r_3h = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(three_hours),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&settings), true, false, &r_3h, T0, true, false, T0 + 1_000),
            None
        );

        // 2-hour + 1 ms window -> rejected.
        let off_by_one = PatchWindow { start_ms: T0, end_ms: T0 + TWO_HOURS_MS + 1 };
        let r_off = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(off_by_one),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&settings), true, false, &r_off, T0, true, false, T0 + 1_000),
            None
        );

        // Compromised device sends `restarting` + forged 1-year window: forged window rejected,
        // capped strictly to the 30-minute server receipt grace period (`WU-99`).
        let r_restarting_forged = make_report(
            needed(RestartState::Restarting, RestartCause::Ownrmm),
            Some(one_year),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&settings),
                true,
                false,
                &r_restarting_forged,
                T0,
                true,
                false,
                T0 + 60_000
            ),
            Some(T0 + RESTARTING_SILENCE_MS)
        );
    }

    #[test]
    fn wu_99_al_21_2_suppress_observe_empty_window_only_unconfirmed_and_refused_refuse_silencing() {
        let window = PatchWindow { start_ms: T0, end_ms: T0 + TWO_HOURS_MS };
        let r_restarting = make_report(
            needed(RestartState::Restarting, RestartCause::Ownrmm),
            Some(window),
            InventoryTimeSource::ServerEstimate,
            None,
        );

        // `suppress` policy -> refused.
        let suppress = make_settings(EnforcementMode::Enforce, RestartPolicy::Suppress, &[120]);
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&suppress),
                true,
                false,
                &r_restarting,
                T0,
                true,
                false,
                T0 + 1_000
            ),
            None
        );

        // `observe` policy -> refused.
        let observe = make_settings(EnforcementMode::Observe, RestartPolicy::Notify, &[120]);
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&observe),
                true,
                false,
                &r_restarting,
                T0,
                true,
                false,
                T0 + 1_000
            ),
            None
        );

        // `window_only` with empty windows -> refused (WU-74).
        let empty_wo = make_settings(EnforcementMode::Enforce, RestartPolicy::WindowOnly, &[]);
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&empty_wo),
                true,
                false,
                &r_restarting,
                T0,
                true,
                false,
                T0 + 1_000
            ),
            None
        );

        // Unconfirmed / unsent policy -> refused.
        let valid = make_settings(EnforcementMode::Enforce, RestartPolicy::Notify, &[120]);
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&valid),
                false,
                false,
                &r_restarting,
                T0,
                true,
                false,
                T0 + 1_000
            ),
            None
        );

        // Refused policy -> refused.
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&valid), true, true, &r_restarting, T0, true, false, T0 + 1_000),
            None
        );

        // `device_wall_clock` cannot claim a policy maintenance window (`WU-70`).
        let r_wall = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(window),
            InventoryTimeSource::DeviceWallClock,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&valid), true, false, &r_wall, T0, true, false, T0 + 1_000),
            None
        );

        // `RestartReport::None` or `RestartCause::Other` with stale `restart_pending` outcome -> refused (`M-2`).
        let r_none = make_report(RestartReport::None, Some(window), InventoryTimeSource::ServerEstimate, None);
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&valid), true, false, &r_none, T0, true, false, T0 + 1_000),
            None
        );
        let r_other = make_report(
            needed(RestartState::Pending, RestartCause::Other),
            Some(window),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&valid), true, false, &r_other, T0, true, false, T0 + 1_000),
            None
        );
    }

    #[test]
    fn wu_99_al_21_2_restarting_30m_grace_and_operator_restart_exact_boundaries() {
        let suppress = make_settings(EnforcementMode::Enforce, RestartPolicy::Suppress, &[120]);
        let window = PatchWindow { start_ms: T0, end_ms: T0 + TWO_HOURS_MS };

        // Under `suppress`, an active operator restart with `cause = Operator` and `state = Restarting`
        // silences strictly for 30 minutes from server receipt (NOT the 2-hour policy window!).
        let r_op_restarting = make_report(
            needed(RestartState::Restarting, RestartCause::Operator),
            Some(window),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&suppress),
                true,
                false,
                &r_op_restarting,
                T0,
                true,
                true,
                T0 + RESTARTING_SILENCE_MS - 1
            ),
            Some(T0 + RESTARTING_SILENCE_MS)
        );
        // Exact 30-minute boundary -> no longer silenced.
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&suppress),
                true,
                false,
                &r_op_restarting,
                T0,
                true,
                true,
                T0 + RESTARTING_SILENCE_MS
            ),
            None
        );

        // Under `suppress`, an active operator restart with `cause = Ownrmm` (mismatch!) -> NOT silenced (`M-3`).
        let r_wrong_cause = make_report(
            needed(RestartState::Restarting, RestartCause::Ownrmm),
            Some(window),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&suppress),
                true,
                false,
                &r_wrong_cause,
                T0,
                false,
                true,
                T0 + 1_000
            ),
            None
        );

        // Operator restart works even with NO `windows_update` policy at all (`Q-240`).
        assert_eq!(
            evaluate_device_patch_silence_parsed(None, false, false, &r_op_restarting, T0, false, true, T0 + 1_000),
            Some(T0 + RESTARTING_SILENCE_MS)
        );

        // Operator restart still in `noticing` (not `restarting` yet) -> NOT silenced.
        let r_op_noticing = make_report(
            needed(RestartState::Noticing, RestartCause::Operator),
            None,
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(None, false, false, &r_op_noticing, T0, false, true, T0 + 1_000),
            None
        );

        // Policy `notify` restarting near end of 1h window: takes max(window_end, receipt + 30m).
        let notify = make_settings(EnforcementMode::Enforce, RestartPolicy::Notify, &[60]);
        let late_window = PatchWindow { start_ms: T0 - 50 * 60_000, end_ms: T0 + 10 * 60_000 };
        let r_late = make_report(
            needed(RestartState::Restarting, RestartCause::Ownrmm),
            Some(late_window),
            InventoryTimeSource::ServerEstimate,
            None,
        );
        assert_eq!(
            evaluate_device_patch_silence_parsed(Some(&notify), true, false, &r_late, T0, true, false, T0 + 60_000),
            Some(T0 + RESTARTING_SILENCE_MS)
        );

        // Forward clock skew > 5 min on `report_received_ms` -> rejected (`m-3`).
        assert_eq!(
            evaluate_device_patch_silence_parsed(
                Some(&notify),
                true,
                false,
                &r_late,
                T0 + FORWARD_SKEW_TOLERANCE_MS + 1,
                true,
                false,
                T0
            ),
            None
        );
    }

    #[test]
    fn wu_99_al_21_3_site_aggregation_requires_every_offline_device_and_takes_minimum() {
        assert_eq!(aggregate_site_patch_silence(std::iter::empty()), None);
        assert_eq!(aggregate_site_patch_silence([None]), None);
        assert_eq!(aggregate_site_patch_silence([Some(T0 + TWO_HOURS_MS)]), Some(T0 + TWO_HOURS_MS));
        assert_eq!(
            aggregate_site_patch_silence([Some(T0 + TWO_HOURS_MS), Some(T0 + ONE_HOUR_MS)]),
            Some(T0 + ONE_HOUR_MS)
        );
        // Any unsilenced device in the site immediately drives aggregate silence to None!
        assert_eq!(aggregate_site_patch_silence([Some(T0 + TWO_HOURS_MS), None]), None);
    }

    #[test]
    fn wu_99_al_21_2_row_wrapper_verifies_policy_sha_and_decodes_canonical_document() {
        let device_id = Id::from_bytes([0x22; 16]);
        let (compiled_wu, sources) =
            make_compiled_wu(&device_id, EnforcementMode::Enforce, RestartPolicy::WindowOnly, &[120]);
        let doc = CompiledPolicyDocument {
            format_version: POLICY_DOCUMENT_FORMAT_V1,
            device_id: device_id.clone(),
            families: BTreeMap::from([(
                WINDOWS_UPDATE_FAMILY.to_owned(),
                CompiledFamily::WindowsUpdate { schema_version: WINDOWS_UPDATE_SCHEMA_V1_0, settings: compiled_wu },
            )]),
            sources: sources
                .into_iter()
                .map(|provenance| PolicySource { family: WINDOWS_UPDATE_FAMILY.to_owned(), provenance })
                .collect(),
        };
        let bytes = doc.encode_canonical().expect("encode");
        let sha = Sha256Hex(sha256(&bytes));
        let report = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(PatchWindow { start_ms: T0, end_ms: T0 + TWO_HOURS_MS }),
            InventoryTimeSource::ServerEstimate,
            Some(sha),
        );
        let Value::Object(mut members) = report.to_value().expect("to_value") else {
            panic!("object");
        };
        members.remove("outcomes");
        let report_json = String::from_utf8(json::to_canonical(&Value::Object(members))).expect("utf8");

        let row = DevicePatchSilenceRow {
            device_id: device_id.clone(),
            reported_policy_sha256: Some(sha.0),
            policy_refused_sha256: None,
            compiled_sha256: Some(sha.0),
            compiled_document: Some(bytes),
            patch_report_json: Some(report_json),
            patch_report_received_ms: Some(T0),
            has_install_restart_pending: true,
            has_running_operator_restart: false,
        };
        assert_eq!(evaluate_device_patch_silence(&row, T0 + 1_000), Some(T0 + TWO_HOURS_MS));

        // Wrong `reported_policy_sha256` AND wrong `report.policy_sha256` -> refused (`M-1`).
        let mut unconfirmed = row.clone();
        unconfirmed.reported_policy_sha256 = Some([0x99; 32]);
        let report_other = make_report(
            needed(RestartState::Pending, RestartCause::Ownrmm),
            Some(PatchWindow { start_ms: T0, end_ms: T0 + TWO_HOURS_MS }),
            InventoryTimeSource::ServerEstimate,
            Some(Sha256Hex([0x99; 32])),
        );
        let Value::Object(mut m2) = report_other.to_value().expect("to_value") else {
            panic!("object");
        };
        m2.remove("outcomes");
        unconfirmed.patch_report_json = Some(String::from_utf8(json::to_canonical(&Value::Object(m2))).expect("utf8"));
        assert_eq!(evaluate_device_patch_silence(&unconfirmed, T0 + 1_000), None);
    }
}
