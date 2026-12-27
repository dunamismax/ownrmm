//! Pure Defender compliance freshness (`Q-50`, `DF-65`) and six-bucket rollup classification (`DF-56`).
//!
//! This module is pure: it takes `now_ms` and stored report/compiled-policy snapshots as data and reads no
//! clock or I/O. The server, database parity tests, and operator compliance matrix share this single
//! classification definition.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::api::{ComplianceStaleReason, ComplianceStatus, ComplianceUnknownReason, Df56Counts};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::policy::{DRIFT_INTERVAL_BUILTIN_MINUTES, DRIFT_INTERVAL_MAX_MINUTES, DRIFT_INTERVAL_MIN_MINUTES};
use ownrmm_proto::policy_report::{ComplianceState, PolicyOwner, PolicySettingReport};

/// Default Defender drift interval (minutes) used when no compiled policy exists yet (`DF-50`, `DF-65`).
pub const DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES: u16 = DRIFT_INTERVAL_BUILTIN_MINUTES as u16;

/// Milliseconds per drift-interval minute for `Q-50` two-missed-observation staleness (`2 * 1.1 * 60_000 = 132_000`).
pub const DEFENDER_STALE_MS_PER_DRIFT_MINUTE: u64 = 132_000;

/// Maximum positive clock skew allowed for `collected_at_ms` relative to `now_ms` and `received_at_ms` (`DF-65`):
/// exact `+300,000` ms is accepted; `+300,001` ms is `ambiguous_observation_time`.
pub const DEFENDER_FUTURE_SKEW_TOLERANCE_MS: i128 = 300_000;

/// Computes the exact `Q-50` / `DF-65` staleness threshold in milliseconds for one Defender drift interval.
///
/// Clamps out-of-range inputs defensively to `15..=60` minutes (`DF-50`).
#[must_use]
pub const fn defender_stale_after_ms(drift_interval_minutes: u16) -> u64 {
    let min = DRIFT_INTERVAL_MIN_MINUTES as u16;
    let max = DRIFT_INTERVAL_MAX_MINUTES as u16;
    let clamped = if drift_interval_minutes < min {
        min
    } else if drift_interval_minutes > max {
        max
    } else {
        drift_interval_minutes
    };
    (clamped as u64) * DEFENDER_STALE_MS_PER_DRIFT_MINUTE
}

/// Returns `true` when a `not_enforced` reason represents a blocking / undeclared / unrecognized deferral
/// (counting as `failing` under `DF-60` and `DF-65.2`), failing closed on `None`.
#[must_use]
pub fn is_blocking_not_enforced_reason(reason: Option<&str>) -> bool {
    !matches!(reason, Some("observation_only" | "server_opt_in" | "configuration_manager"))
}

/// Pre-aggregated summary of one Defender `policy.report`'s settings (`MT-127.1`, `DF-65`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyReportSummaryMetrics {
    /// Total settings in the report (`sum(df56_counts)`).
    pub settings_total: u32,
    /// Per-`DF-56`-state counts.
    pub df56_counts: Df56Counts,
    /// `true` iff any `not_enforced` setting has a blocking/missing/unrecognized reason (`DF-60`, `DF-65`).
    pub has_blocking_not_enforced: bool,
    /// `true` iff any `not_enforced` setting has reason `"observation_only"` (`DF-64`, `DF-65`).
    pub has_observation_only: bool,
    /// Sorted distinct `DF-39` authorities present on `managed_elsewhere` settings.
    pub owners: Vec<PolicyOwner>,
    /// Number of settings with `state NOT IN ('compliant', 'not_applicable')`.
    pub differing_count: u32,
}

/// Summarizes a `policy.report`'s setting map into exact pre-aggregated metrics stored on
/// `app.device_policy_reports` (`MT-127.1`).
#[must_use]
pub fn summarize_policy_report_settings(
    settings: &BTreeMap<String, PolicySettingReport>,
) -> PolicyReportSummaryMetrics {
    let mut out = PolicyReportSummaryMetrics::default();
    let mut owners = BTreeSet::new();

    for entry in settings.values() {
        out.settings_total = out.settings_total.saturating_add(1);
        match entry.state {
            ComplianceState::NotApplicable => out.df56_counts.not_applicable += 1,
            ComplianceState::NotEnforced => {
                out.df56_counts.not_enforced += 1;
                if entry.reason.as_deref() == Some("observation_only") {
                    out.has_observation_only = true;
                }
                if is_blocking_not_enforced_reason(entry.reason.as_deref()) {
                    out.has_blocking_not_enforced = true;
                }
            }
            ComplianceState::DefenderOff => out.df56_counts.defender_off += 1,
            ComplianceState::ManagedElsewhere => {
                out.df56_counts.managed_elsewhere += 1;
                if let Some(owner) = entry.owner {
                    owners.insert(owner);
                }
            }
            ComplianceState::NotAuditable => out.df56_counts.not_auditable += 1,
            ComplianceState::Error => out.df56_counts.error += 1,
            ComplianceState::Compliant => out.df56_counts.compliant += 1,
            ComplianceState::Repaired => out.df56_counts.repaired += 1,
            ComplianceState::Drift => out.df56_counts.drift += 1,
        }
        if !matches!(entry.state, ComplianceState::Compliant | ComplianceState::NotApplicable) {
            out.differing_count = out.differing_count.saturating_add(1);
        }
    }

    out.owners = owners.into_iter().collect();
    out
}

/// Stored Defender report snapshot supplied to [`classify_defender_device`] (`DF-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderReportSnapshot {
    /// Policy hash evaluated by this report (`None` for empty/corrupt-cache reports, `DF-55`).
    pub policy_sha256: Option<[u8; 32]>,
    /// Endpoint-reported observation timestamp in Unix milliseconds (signed to catch pre-epoch / negative values).
    pub collected_at_ms: i64,
    /// Server receipt timestamp in Unix milliseconds.
    pub received_at_ms: u64,
    /// Time source reported by the endpoint (`server_estimate` vs `device_wall_clock`).
    pub time_source: InventoryTimeSource,
    /// Whether the cycle began or settled without an uninterrupted active authenticated channel session (`Q-50`, `Q-264`, `DF-65`).
    pub collected_offline: bool,
    /// Total setting rows stored for this report (`sum(df56_counts)`).
    pub settings_total: u32,
    /// Per-`DF-56`-state counts for this report.
    pub df56_counts: Df56Counts,
    /// `true` iff any `not_enforced` row had a blocking/missing/unrecognized reason (`DF-60`, `DF-65`).
    pub has_blocking_not_enforced: bool,
    /// `true` iff any `not_enforced` row had reason `"observation_only"` (`DF-64`, `DF-65`).
    pub has_observation_only: bool,
}

/// Classification input for one device's Defender compliance at server wall clock `now_ms` (`DF-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderComplianceInput<'a> {
    /// Server wall-clock evaluation timestamp in Unix milliseconds.
    pub now_ms: u64,
    /// Current `compiled_policies.sha256` for this device, if compiled.
    pub compiled_policy_sha256: Option<[u8; 32]>,
    /// Effective `drift_interval_minutes` (`15..=60`, defaults to `30` when `None`).
    pub drift_interval_minutes: Option<u16>,
    /// Latest `device_policy_reports` snapshot for family `"defender"`, if any.
    pub report: Option<&'a DefenderReportSnapshot>,
}

/// Deterministic `DF-65` compliance classification output for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefenderComplianceClassification {
    /// Mutually exclusive six-bucket compliance status.
    pub status: ComplianceStatus,
    /// Present iff `status == ComplianceStatus::Stale`.
    pub stale_reason: Option<ComplianceStaleReason>,
    /// Present iff `status == ComplianceStatus::Unknown`.
    pub unknown_reason: Option<ComplianceUnknownReason>,
    /// Effective `drift_interval_minutes` used for freshness calculation (`15..=60`).
    pub drift_interval_minutes: u16,
    /// Exact `Q-50` staleness threshold in milliseconds.
    pub stale_after_ms: u64,
    /// Whether a report exists with `policy_sha256 == compiled_policy_sha256` (both non-null).
    pub policy_sha256_matches: bool,
}

/// Classifies one device's Defender compliance strictly according to `DF-65` and `Q-50`.
#[must_use]
pub fn classify_defender_device(input: &DefenderComplianceInput<'_>) -> DefenderComplianceClassification {
    let drift_interval_minutes = input
        .drift_interval_minutes
        .unwrap_or(DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES)
        .clamp(DRIFT_INTERVAL_MIN_MINUTES as u16, DRIFT_INTERVAL_MAX_MINUTES as u16);
    let stale_after_ms = defender_stale_after_ms(drift_interval_minutes);

    let Some(report) = input.report else {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Unknown,
            stale_reason: None,
            unknown_reason: Some(ComplianceUnknownReason::NeverReported),
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches: false,
        };
    };

    let policy_sha256_matches = matches!(
        (input.compiled_policy_sha256, report.policy_sha256),
        (Some(compiled), Some(reported)) if compiled == reported
    );

    if report.policy_sha256.is_none() || report.settings_total == 0 {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Unknown,
            stale_reason: None,
            unknown_reason: Some(ComplianceUnknownReason::NoPolicyApplied),
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches,
        };
    }

    // Rule 1: server receipt freshness (`DF-65.2`).
    if report.received_at_ms > input.now_ms || input.now_ms.saturating_sub(report.received_at_ms) >= stale_after_ms {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Stale,
            stale_reason: Some(ComplianceStaleReason::ReceiptExpired),
            unknown_reason: None,
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches,
        };
    }

    // Rule 2: observation time source & future skew ceiling (`Q-50`, `DF-65.2`).
    let now_i128 = i128::from(input.now_ms);
    let received_i128 = i128::from(report.received_at_ms);
    let collected_i128 = i128::from(report.collected_at_ms);
    if report.time_source != InventoryTimeSource::ServerEstimate
        || collected_i128 < 0
        || collected_i128 > now_i128 + DEFENDER_FUTURE_SKEW_TOLERANCE_MS
        || collected_i128 > received_i128 + DEFENDER_FUTURE_SKEW_TOLERANCE_MS
    {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Stale,
            stale_reason: Some(ComplianceStaleReason::AmbiguousObservationTime),
            unknown_reason: None,
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches,
        };
    }

    // Rule 3: known observation age (`Q-50` observation expiry; no underflow for allowed future skew).
    if collected_i128 <= now_i128 && (now_i128 - collected_i128) >= i128::from(stale_after_ms) {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Stale,
            stale_reason: Some(ComplianceStaleReason::ObservationExpired),
            unknown_reason: None,
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches,
        };
    }

    // Rule 4: offline-collected provenance (`Q-50`, `Q-264`, `DF-65.2`).
    if report.collected_offline {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Stale,
            stale_reason: Some(ComplianceStaleReason::OfflineBuffered),
            unknown_reason: None,
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches,
        };
    }

    // Rule 5: compiled policy match (fail closed when no compiled policy exists or hashes differ).
    if !policy_sha256_matches {
        return DefenderComplianceClassification {
            status: ComplianceStatus::Stale,
            stale_reason: Some(ComplianceStaleReason::PolicySuperseded),
            unknown_reason: None,
            drift_interval_minutes,
            stale_after_ms,
            policy_sha256_matches: false,
        };
    }

    // Fresh report: exhaustive 4-way rollup over `DF-56` counts (`DF-65.2`).
    let c = report.df56_counts;
    let status = if c.defender_off > 0
        || c.error > 0
        || c.not_auditable > 0
        || c.managed_elsewhere > 0
        || report.has_blocking_not_enforced
    {
        ComplianceStatus::Failing
    } else if c.drift > 0 || c.repaired > 0 {
        ComplianceStatus::Drifting
    } else if report.has_observation_only || c.compliant == 0 {
        ComplianceStatus::NotApplicable
    } else {
        ComplianceStatus::Compliant
    };

    DefenderComplianceClassification {
        status,
        stale_reason: None,
        unknown_reason: None,
        drift_interval_minutes,
        stale_after_ms,
        policy_sha256_matches: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;
    const H1: [u8; 32] = [0x11; 32];
    const H2: [u8; 32] = [0x22; 32];

    fn compliant_report(collected_ms: i64, received_ms: u64) -> DefenderReportSnapshot {
        DefenderReportSnapshot {
            policy_sha256: Some(H1),
            collected_at_ms: collected_ms,
            received_at_ms: received_ms,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings_total: 41,
            df56_counts: Df56Counts { compliant: 39, not_applicable: 2, ..Df56Counts::default() },
            has_blocking_not_enforced: false,
            has_observation_only: false,
        }
    }

    #[test]
    fn df_65_q_50_stale_thresholds_match_two_missed_observations_with_jitter() {
        assert_eq!(defender_stale_after_ms(15), 1_980_000); // 33 min
        assert_eq!(defender_stale_after_ms(30), 3_960_000); // 66 min
        assert_eq!(defender_stale_after_ms(60), 7_920_000); // 132 min
        assert_eq!(defender_stale_after_ms(0), 1_980_000); // clamped to 15
        assert_eq!(defender_stale_after_ms(99), 7_920_000); // clamped to 60
    }

    #[test]
    fn df_65_unknown_states_are_distinct_from_stale() {
        let none = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: None,
        });
        assert_eq!(none.status, ComplianceStatus::Unknown);
        assert_eq!(none.unknown_reason, Some(ComplianceUnknownReason::NeverReported));
        assert_eq!(none.stale_reason, None);

        let mut empty = compliant_report(T0 as i64, T0);
        empty.policy_sha256 = None;
        empty.settings_total = 0;
        let corrupt = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&empty),
        });
        assert_eq!(corrupt.status, ComplianceStatus::Unknown);
        assert_eq!(corrupt.unknown_reason, Some(ComplianceUnknownReason::NoPolicyApplied));
        assert_eq!(corrupt.stale_reason, None);
    }

    #[test]
    fn df_65_q_50_exact_freshness_boundaries_and_offline_buffered_reports() {
        let rep = compliant_report(T0 as i64, T0);
        let threshold = 3_960_000; // 30m -> 66m

        // 1 ms before threshold: compliant.
        let fresh = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + threshold - 1,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&rep),
        });
        assert_eq!(fresh.status, ComplianceStatus::Compliant);

        // Exact equality denies freshness -> stale (receipt_expired).
        let exact = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + threshold,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&rep),
        });
        assert_eq!(exact.status, ComplianceStatus::Stale);
        assert_eq!(exact.stale_reason, Some(ComplianceStaleReason::ReceiptExpired));

        // Server clock stepped behind receipt -> stale (receipt_expired).
        let backward = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 - 1,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&rep),
        });
        assert_eq!(backward.status, ComplianceStatus::Stale);
        assert_eq!(backward.stale_reason, Some(ComplianceStaleReason::ReceiptExpired));

        // Offline-buffered report uploaded 1 second ago, collected 66 min ago -> observation_expired.
        let buffered = compliant_report((T0 - threshold) as i64, T0 - 1_000);
        let offline = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&buffered),
        });
        assert_eq!(offline.status, ComplianceStatus::Stale);
        assert_eq!(offline.stale_reason, Some(ComplianceStaleReason::ObservationExpired));

        // DeviceWallClock -> ambiguous_observation_time.
        let mut wall = compliant_report(T0 as i64, T0);
        wall.time_source = InventoryTimeSource::DeviceWallClock;
        let ambig = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&wall),
        });
        assert_eq!(ambig.status, ComplianceStatus::Stale);
        assert_eq!(ambig.stale_reason, Some(ComplianceStaleReason::AmbiguousObservationTime));

        // Future skew: +300,000 ms allowed (no underflow), +300,001 ms stale.
        let skew_ok = compliant_report((T0 + 300_000) as i64, T0);
        let res_ok = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&skew_ok),
        });
        assert_eq!(res_ok.status, ComplianceStatus::Compliant);

        let skew_bad = compliant_report((T0 + 300_001) as i64, T0);
        let res_bad = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(30),
            report: Some(&skew_bad),
        });
        assert_eq!(res_bad.status, ComplianceStatus::Stale);
        assert_eq!(res_bad.stale_reason, Some(ComplianceStaleReason::AmbiguousObservationTime));

        // Policy hash superseded or missing compiled policy -> policy_superseded.
        let superseded = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: Some(H2),
            drift_interval_minutes: Some(30),
            report: Some(&rep),
        });
        assert_eq!(superseded.status, ComplianceStatus::Stale);
        assert_eq!(superseded.stale_reason, Some(ComplianceStaleReason::PolicySuperseded));
        assert!(!superseded.policy_sha256_matches);

        let no_compiled = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: None,
            drift_interval_minutes: None,
            report: Some(&rep),
        });
        assert_eq!(no_compiled.status, ComplianceStatus::Stale);
        assert_eq!(no_compiled.stale_reason, Some(ComplianceStaleReason::PolicySuperseded));
        assert_eq!(no_compiled.drift_interval_minutes, 30);
    }

    #[test]
    fn df_65_exhaustive_rollup_covers_all_df56_states_and_edge_cases() {
        let base = |counts: Df56Counts, blocking: bool, obs_only: bool| {
            let rep = DefenderReportSnapshot {
                policy_sha256: Some(H1),
                collected_at_ms: T0 as i64,
                received_at_ms: T0,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings_total: counts.total() as u32,
                df56_counts: counts,
                has_blocking_not_enforced: blocking,
                has_observation_only: obs_only,
            };
            classify_defender_device(&DefenderComplianceInput {
                now_ms: T0 + 1_000,
                compiled_policy_sha256: Some(H1),
                drift_interval_minutes: Some(30),
                report: Some(&rep),
            })
            .status
        };

        // Failing states.
        assert_eq!(
            base(Df56Counts { defender_off: 1, compliant: 30, ..Df56Counts::default() }, false, false),
            ComplianceStatus::Failing
        );
        assert_eq!(
            base(Df56Counts { error: 1, compliant: 30, ..Df56Counts::default() }, false, false),
            ComplianceStatus::Failing
        );
        assert_eq!(
            base(Df56Counts { not_auditable: 1, compliant: 30, ..Df56Counts::default() }, false, false),
            ComplianceStatus::Failing
        );
        assert_eq!(
            base(Df56Counts { managed_elsewhere: 1, compliant: 30, ..Df56Counts::default() }, false, false),
            ComplianceStatus::Failing
        );
        assert_eq!(
            base(Df56Counts { not_enforced: 35, compliant: 6, ..Df56Counts::default() }, true, false),
            ComplianceStatus::Failing
        );

        // Drifting states (`drift` and `repaired`).
        assert_eq!(
            base(Df56Counts { drift: 1, compliant: 30, ..Df56Counts::default() }, false, false),
            ComplianceStatus::Drifting
        );
        assert_eq!(
            base(Df56Counts { repaired: 1, compliant: 30, ..Df56Counts::default() }, false, false),
            ComplianceStatus::Drifting
        );

        // NotApplicable: all not_applicable, observation_only, or only not_applicable + non-blocking not_enforced.
        assert_eq!(
            base(Df56Counts { not_applicable: 41, ..Df56Counts::default() }, false, false),
            ComplianceStatus::NotApplicable
        );
        assert_eq!(
            base(Df56Counts { not_enforced: 35, compliant: 6, ..Df56Counts::default() }, false, true),
            ComplianceStatus::NotApplicable
        );
        assert_eq!(
            base(Df56Counts { not_applicable: 40, not_enforced: 1, ..Df56Counts::default() }, false, false),
            ComplianceStatus::NotApplicable
        );

        // Compliant: Windows Server with server_opt_in + compliant settings.
        assert_eq!(
            base(
                Df56Counts { compliant: 38, not_applicable: 2, not_enforced: 1, ..Df56Counts::default() },
                false,
                false
            ),
            ComplianceStatus::Compliant
        );
    }

    #[test]
    fn df_65_q_264_offline_buffered_precedence_and_unknown_preservation() {
        let threshold = 1_980_000; // 15m -> 33m

        // Fresh-aged synchronized report collected offline -> stale(offline_buffered), policy_sha256_matches = true.
        let mut offline_fresh = compliant_report((T0 - 60_000) as i64, T0);
        offline_fresh.collected_offline = true;
        let res = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(15),
            report: Some(&offline_fresh),
        });
        assert_eq!(res.status, ComplianceStatus::Stale);
        assert_eq!(res.stale_reason, Some(ComplianceStaleReason::OfflineBuffered));
        assert!(res.policy_sha256_matches);

        // Rule 4 (`offline_buffered`) beats Rule 5 (`policy_superseded`), preserving `policy_sha256_matches = false`.
        let res_superseded = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: Some(H2),
            drift_interval_minutes: Some(15),
            report: Some(&offline_fresh),
        });
        assert_eq!(res_superseded.status, ComplianceStatus::Stale);
        assert_eq!(res_superseded.stale_reason, Some(ComplianceStaleReason::OfflineBuffered));
        assert!(!res_superseded.policy_sha256_matches);

        // Rule 1 (`receipt_expired`) beats Rule 4 (`offline_buffered`).
        let res_receipt = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + threshold,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(15),
            report: Some(&offline_fresh),
        });
        assert_eq!(res_receipt.status, ComplianceStatus::Stale);
        assert_eq!(res_receipt.stale_reason, Some(ComplianceStaleReason::ReceiptExpired));

        // Rule 2 (`ambiguous_observation_time`) beats Rule 4 (`offline_buffered`).
        let mut offline_wall = offline_fresh.clone();
        offline_wall.time_source = InventoryTimeSource::DeviceWallClock;
        let res_wall = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(15),
            report: Some(&offline_wall),
        });
        assert_eq!(res_wall.status, ComplianceStatus::Stale);
        assert_eq!(res_wall.stale_reason, Some(ComplianceStaleReason::AmbiguousObservationTime));

        // Rule 3 (`observation_expired`) beats Rule 4 (`offline_buffered`).
        let mut offline_old = compliant_report((T0 - threshold) as i64, T0);
        offline_old.collected_offline = true;
        let res_old = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(15),
            report: Some(&offline_old),
        });
        assert_eq!(res_old.status, ComplianceStatus::Stale);
        assert_eq!(res_old.stale_reason, Some(ComplianceStaleReason::ObservationExpired));

        // Corrupt/empty report (`DF-55`) collected offline stays `unknown` (`no_policy_applied`), NOT `stale`.
        let mut offline_empty = offline_fresh.clone();
        offline_empty.policy_sha256 = None;
        offline_empty.settings_total = 0;
        let res_empty = classify_defender_device(&DefenderComplianceInput {
            now_ms: T0 + 1_000,
            compiled_policy_sha256: Some(H1),
            drift_interval_minutes: Some(15),
            report: Some(&offline_empty),
        });
        assert_eq!(res_empty.status, ComplianceStatus::Unknown);
        assert_eq!(res_empty.unknown_reason, Some(ComplianceUnknownReason::NoPolicyApplied));
        assert_eq!(res_empty.stale_reason, None);
    }
}
