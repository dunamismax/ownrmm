//! Policy persistence, compilation cascade loading, delivery/refusal tracking, and DF-56 compliance
//! report storage (`P2.4a`; `docs/spec/multi-tenancy.md`, `MT-49` to `MT-63`, `MT-86`, `MT-95`,
//! `MT-113` to `MT-115`; `docs/spec/protocol.md`, `PR-92` to `PR-96`, `PR-173` to `PR-177`).
//!
//! All queries are literal SQL compiled against PostgreSQL 18 via `sqlx`, scoped strictly by `tenant_id`
//! inside [`TenantTx`], and enforce `MT-114` row lock order through [`crate::authority::Held`].

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::alert::{AlertKind, alert_event_id};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{AgentInfo, PolicyAck, PolicyRefusal};
use ownrmm_proto::encoding::{Id, hex_encode};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::POLICY_BYTES;
use ownrmm_proto::policy::{
    DEFENDER_FAMILY, DRIFT_INTERVAL_BUILTIN_MINUTES, DRIFT_INTERVAL_MAX_MINUTES, DRIFT_INTERVAL_MIN_MINUTES,
};
use ownrmm_proto::policy_report::{ComplianceState, PolicyOwner, PolicyReport};

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::jobs::TakenRequests;
use crate::scope::TenantTx;
use crate::trust::{Row as TrustRow, StoredTrustReport};

/// Target slot for a tenant policy assignment (`MT-50`, `MT-51`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyTarget {
    /// Applies to every device in the tenant.
    Tenant,
    /// Applies to every device in one site of the tenant.
    Site(Id),
    /// Applies to every device in one ring (`canary`, `standard`, `critical`).
    Ring(DeviceRing),
    /// Applies to every device carrying one tag of the tenant.
    Tag(Id),
    /// Applies to one specific device of the tenant.
    Device(Id),
}

impl PolicyTarget {
    pub(crate) const fn level_str(&self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Site(_) => "site",
            Self::Ring(_) => "ring",
            Self::Tag(_) => "tag",
            Self::Device(_) => "device",
        }
    }
}

#[must_use]
pub fn ring_str(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

pub(crate) fn parse_ring(text: &str) -> Result<DeviceRing, Error> {
    match text {
        "canary" => Ok(DeviceRing::Canary),
        "standard" => Ok(DeviceRing::Standard),
        "critical" => Ok(DeviceRing::Critical),
        _ => Err(Error::new(ErrorKind::Invalid, "stored device ring is invalid")),
    }
}

fn refusal_str(reason: PolicyRefusal) -> &'static str {
    match reason {
        PolicyRefusal::HashMismatch => "hash_mismatch",
        // MT-282: `below_floor` persists `policy_refused_reason = 'invalid'` (details live in Commit 3 columns).
        PolicyRefusal::Invalid | PolicyRefusal::BelowFloor => "invalid",
        PolicyRefusal::UnsupportedSchema => "unsupported_schema",
    }
}

fn parse_refusal(text: &str) -> Result<PolicyRefusal, Error> {
    match text {
        "hash_mismatch" => Ok(PolicyRefusal::HashMismatch),
        "invalid" => Ok(PolicyRefusal::Invalid),
        "unsupported_schema" => Ok(PolicyRefusal::UnsupportedSchema),
        _ => Err(Error::new(ErrorKind::Invalid, "stored policy refusal reason is invalid")),
    }
}

pub(crate) fn parse_policy_schemas_json(text: &str) -> Result<BTreeMap<String, u16>, Error> {
    let val = json::parse(text.as_bytes(), 16 * 1024)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored policy_schemas is not valid JSON"))?;
    let Value::Object(map) = val else {
        return Err(Error::new(ErrorKind::Invalid, "stored policy_schemas is not an object"));
    };
    let mut out = BTreeMap::new();
    for (family, raw_major) in map {
        let Value::Int(major) = raw_major else {
            return Err(Error::new(ErrorKind::Invalid, "stored policy_schemas value is not an integer"));
        };
        let major_u16 = u16::try_from(major)
            .map_err(|_| Error::new(ErrorKind::Invalid, "stored policy_schemas major out of range"))?;
        if major_u16 == 0 {
            return Err(Error::new(ErrorKind::Invalid, "stored policy_schemas major is zero"));
        }
        out.insert(family, major_u16);
    }
    Ok(out)
}

fn encode_policy_schemas_json(schemas: &BTreeMap<String, u16>) -> Result<String, Error> {
    let mut map = BTreeMap::new();
    for (family, &major) in schemas {
        map.insert(family.clone(), Value::Int(i64::from(major)));
    }
    let bytes = json::to_canonical(&Value::Object(map));
    String::from_utf8(bytes).map_err(|_| Error::new(ErrorKind::Invalid, "policy_schemas JSON is not UTF-8"))
}

/// Extracts effective Defender `drift_interval_minutes` (`15..=60`, default `30`) from canonical compiled
/// policy JSON bytes (`MT-127.1`, `DF-50`). Falls back to `30` when `"defender"` is absent or non-JSON.
fn extract_drift_interval_minutes(document: &[u8]) -> i32 {
    let default_min = i32::try_from(DRIFT_INTERVAL_BUILTIN_MINUTES).unwrap_or(30);
    let Ok(Value::Object(root)) = json::parse(document, POLICY_BYTES) else {
        return default_min;
    };
    let Some(Value::Object(families)) = root.get("families") else {
        return default_min;
    };
    let Some(Value::Object(defender)) = families.get(DEFENDER_FAMILY) else {
        return default_min;
    };
    let Some(Value::Object(settings)) = defender.get("settings") else {
        return default_min;
    };
    let Some(Value::Object(entry)) = settings.get("drift_interval_minutes") else {
        return default_min;
    };
    let Some(Value::Int(raw)) = entry.get("value") else {
        return default_min;
    };
    let Ok(val) = u64::try_from(*raw) else {
        return default_min;
    };
    if (DRIFT_INTERVAL_MIN_MINUTES..=DRIFT_INTERVAL_MAX_MINUTES).contains(&val) {
        i32::try_from(val).unwrap_or(default_min)
    } else {
        default_min
    }
}

/// Stored row from `app.compiled_policies` (`MT-60` to `MT-62`, `PR-92`, `PR-95`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicyRow {
    /// Compiled policy row identifier.
    pub id: Id,
    /// Device identifier.
    pub device_id: Id,
    /// Per-device count of distinct stored policy documents (`>= 1`, outside hashed bytes).
    pub version: u64,
    /// SHA-256 of `document`.
    pub sha256: [u8; 32],
    /// Exact canonical compiled JSON bytes.
    pub document: Vec<u8>,
    /// Server-supported families omitted because the agent's `policy_schemas` did not support them (`PR-95`).
    pub unsupported_families: Vec<String>,
    /// Global policy version used during compilation (`MT-86`).
    pub global_policy_version: u64,
    /// Built-in defaults version used during compilation (`MT-86`).
    pub builtin_policy_version: u64,
    /// Server timestamp when this row was last compiled/refreshed.
    pub compiled_ms: u64,
}

/// Input to [`TenantTx::save_compiled_policy`].
#[derive(Debug, Clone)]
pub struct SaveCompiledPolicyInput<'a> {
    /// Row identifier used if inserting a new `compiled_policies` row.
    pub row_id: Id,
    /// Target device identifier (must already be locked at place 11).
    pub device_id: Id,
    /// SHA-256 of `document`.
    pub sha256: [u8; 32],
    /// Exact canonical compiled JSON bytes (`2..=262_144` bytes).
    pub document: &'a [u8],
    /// Families omitted as unsupported by the agent (`PR-95`).
    pub unsupported_families: &'a [String],
    /// Global policy version read during compilation.
    pub global_policy_version: u64,
    /// Built-in defaults version read during compilation.
    pub builtin_policy_version: u64,
    /// Server wall-clock timestamp (ms).
    pub compiled_ms: u64,
}

/// Result of [`TenantTx::save_compiled_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveCompiledPolicyOutcome {
    /// Stored per-device document version (`>= 1`).
    pub version: u64,
    /// `true` when this row was newly inserted or its `sha256` changed (`MT-62`, `PR-175`).
    pub hash_changed: bool,
}

/// Complete policy delivery & refusal state for one device (`PR-95`, `PR-175`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePolicyDeliveryState {
    /// Device identifier.
    pub device_id: Id,
    /// Whether the device is revoked.
    pub revoked: bool,
    /// Agent's latest announced `policy_schemas`.
    pub policy_schemas: BTreeMap<String, u16>,
    /// Agent's latest reported `policy_sha256`.
    pub reported_policy_sha256: Option<[u8; 32]>,
    /// Canonical `policy_hello_sha256` fingerprint of the latest `hello` (`PR-175`).
    pub policy_hello_sha256: Option<[u8; 32]>,
    /// Refused document hash, if any (`PR-95`).
    pub policy_refused_sha256: Option<[u8; 32]>,
    /// Refusal reason, if any (`PR-93`). For `below_floor`, `policy_refused_reason` is stored as `'invalid'`
    /// in SQL (`MT-282`) and mapped back to `PolicyRefusal::BelowFloor` when `policy_refused_settings` is non-null.
    pub policy_refused_reason: Option<PolicyRefusal>,
    /// `policy_hello_sha256` in force when the refusal was recorded (`PR-95`, `PR-175`).
    pub policy_refused_hello_sha256: Option<[u8; 32]>,
    /// Weakened setting names reported in a `below_floor` refusal (≤ 32 names, zero values; `MT-282`, `PR-273`).
    pub policy_refused_settings: Option<Vec<String>>,
    /// Total count of weakened settings in a `below_floor` refusal (`0` when refused before diff; `PR-273`).
    pub policy_refused_count: Option<u32>,
    /// Short refusal check name when a `below_floor` refusal occurred before diff (`PR-273`).
    pub policy_refused_check: Option<String>,
    /// Optional clock or member name on a `below_floor` refusal (zero values; `PR-273`).
    pub policy_refused_detail: Option<String>,
    /// Accepted tenant exceptions `signed_ms` last used when sending a `below_floor` policy (`MT-281` item 2).
    pub policy_refused_exceptions_signed_ms: Option<u64>,
    /// Statement ID last used when sending a `below_floor` policy (`MT-281` item 2).
    pub policy_refused_statement_id: Option<String>,
    /// Optional per-PC `ownrmm.v1.protection` `kind = "pc"` envelope JSON attached to this device (`MT-280`, `PF-14`).
    pub policy_statement: Option<String>,
    /// Statement ID of `policy_statement`, if attached.
    pub policy_statement_id: Option<String>,
    /// Lowercase hex SHA-256 of the compiled policy `policy_statement` targets, if attached.
    pub policy_statement_sha256: Option<String>,
    /// Device's current compiled policy, if any.
    pub compiled: Option<CompiledPolicyRow>,
}

/// Outcome of [`TenantTx::store_policy_statement`] (`MT-285` item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorePolicyStatementOutcome {
    /// Stored and bound to the device's current compiled policy SHA-256.
    Stored,
    /// No active (non-revoked, non-removed) device of this tenant has that identifier.
    DeviceNotFound,
    /// Device has no compiled policy or its compiled `sha256` does not match `policy_sha256`.
    PolicyMismatch,
}

/// Active device metadata for `GET /api/v1/tenants/{tenant_id}/protection-exceptions` (`MT-286`).
/// Never loads raw 256 KiB `compiled_policies.document` blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionDeviceState {
    /// Device identifier.
    pub device_id: Id,
    /// Last reported hostname (`None` before first `hello`).
    pub hostname: Option<String>,
    /// Current site identifier.
    pub site_id: Id,
    /// Current update ring.
    pub ring: DeviceRing,
    /// Agent's latest announced `policy_schemas`.
    pub policy_schemas: BTreeMap<String, u16>,
    /// Agent's latest reported `policy_sha256`, if any.
    pub reported_policy_sha256: Option<[u8; 32]>,
    /// Current `compiled_policies.sha256`, if compiled.
    pub compiled_sha256: Option<[u8; 32]>,
    /// Attached per-PC statement envelope JSON (only loaded when `reported_policy_sha256 IS NULL`).
    pub policy_statement: Option<String>,
    /// Attached per-PC statement ID, if any.
    pub policy_statement_id: Option<String>,
    /// Lowercase hex SHA-256 bound to `policy_statement`, if any.
    pub policy_statement_sha256: Option<String>,
    /// Device public key (32 bytes, only needed to verify `policy_statement.target`).
    pub public_key: Option<[u8; 32]>,
    /// Refused policy hash, if any.
    pub policy_refused_sha256: Option<[u8; 32]>,
    /// Refused setting names (`Some` identifies a `below_floor` refusal; `MT-282`).
    pub policy_refused_settings: Option<Vec<String>>,
    /// Total count of weakened settings reported on `below_floor`.
    pub policy_refused_count: Option<u32>,
    /// Short refusal check name on `below_floor`.
    pub policy_refused_check: Option<String>,
    /// Optional refusal detail on `below_floor`.
    pub policy_refused_detail: Option<String>,
    /// Defender settings currently raised above the policy (`PF-5`).
    pub policy_raised_settings: Option<Vec<String>>,
    /// Windows Update settings currently raised above the policy (`PF-5`).
    pub patch_raised_settings: Option<Vec<String>>,
    /// Latest `device_trust` report for `PF-22` classification.
    pub trust: Option<StoredTrustReport>,
}

/// Lightweight per-device hostname and trust report for policy/update-decision previews (`MT-287`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProtectionMeta {
    /// Device identifier.
    pub device_id: Id,
    /// Last reported hostname (`None` before first `hello`).
    pub hostname: Option<String>,
    /// Latest `device_trust` report for `PF-22` classification.
    pub trust: Option<StoredTrustReport>,
}

/// Outcome of [`TenantTx::record_hello_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordHelloPolicyOutcome {
    /// Device is revoked or missing; nothing was written.
    DeviceRevoked,
    /// `hello` policy metadata was persisted.
    Updated {
        /// `true` if `devices.policy_schemas` changed from its previously stored value.
        schemas_changed: bool,
        /// `true` if the caller should compile & persist `compiled_policies` (`PR-175` item 1).
        needs_compile: bool,
    },
}

/// Outcome of [`TenantTx::record_policy_ack`] (`PR-93`, `PR-94`, `PR-175`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordPolicyAckOutcome {
    /// Device is revoked or missing; nothing was written.
    DeviceRevoked,
    /// Device has no `compiled_policies` row yet (`PR-175` item 4 -> `error` `not_allowed`).
    NoCompiledPolicy,
    /// `ack.sha256` matched the current compiled policy and `accepted == true`.
    CurrentAccepted,
    /// `ack.sha256` matched the current compiled policy and `accepted == false`; refusal recorded.
    CurrentRefused,
    /// `ack.sha256` differed from the current compiled policy and `accepted == true`; `reported_policy_sha256` updated.
    StaleAccepted,
    /// `ack.sha256` differed from the current compiled policy and `accepted == false`; nothing written.
    StaleRefused,
}

/// Input to [`TenantTx::commit_policy_report`].
#[derive(Debug, Clone)]
pub struct CommitPolicyReportInput<'a> {
    /// Row identifier used if inserting a new `device_policy_reports` row.
    pub report_row_id: Id,
    /// Reporting device identifier.
    pub device_id: Id,
    /// Validated `policy.report` frame payload (`PR-173`).
    pub report: &'a PolicyReport,
    /// Row identifiers for inserted `app.compliance` rows (must equal `report.settings.len()`).
    pub compliance_row_ids: &'a [Id],
    /// Server receipt timestamp in milliseconds (`PR-176`).
    pub received_at_ms: u64,
}

/// Outcome of [`TenantTx::commit_policy_report`] (`PR-174`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitPolicyReportOutcome {
    /// Device is revoked or missing; nothing was written (`PR-110`).
    DeviceRevoked,
    /// Report was committed and `app.compliance` rows for `(device_id, family)` were atomically replaced.
    Accepted {
        /// Accepted sequence number.
        sequence: u64,
        /// Accepted report identifier.
        report_id: Id,
    },
    /// Identical `(family, sequence, report_id)` already committed; nothing written.
    Duplicate {
        /// Stored sequence number.
        sequence: u64,
        /// Stored report identifier.
        report_id: Id,
    },
    /// Sequence was older than stored (or equal sequence with different `report_id`); nothing written.
    Stale {
        /// Currently stored latest sequence number.
        accepted_sequence: u64,
        /// Currently stored latest report identifier.
        accepted_report_id: Id,
    },
}

/// Result of locking one claimed device for background recompilation (`MT-41`, `MT-86`, `MT-122`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecompileDeviceCheck {
    /// Device no longer exists in this tenant or has been revoked.
    RevokedOrMissing,
    /// `compiled_policies` already satisfies `>= platform_state.{global,builtin}_policy_version`.
    AlreadyCurrent {
        /// Whether `devices.policy_lease_until` is currently non-null and should be cleared.
        has_lease: bool,
        /// `platform_state.global_policy_version` observed under the device lock.
        global_policy_version: u64,
        /// `platform_state.builtin_policy_version` observed under the device lock.
        builtin_policy_version: u64,
    },
    /// Device requires recompilation against the current platform policy versions.
    Due {
        /// `platform_state.global_policy_version` observed under the device lock.
        global_policy_version: u64,
        /// `platform_state.builtin_policy_version` observed under the device lock.
        builtin_policy_version: u64,
    },
}

/// Structured detail for an `MT-55` / `PR-92` `policy_compile_limit` alert (`MT-123.1`, `PR-144`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyCompileLimitDetail {
    /// An effective set exceeded its family limit (`> 64` exclusions).
    SetLimitExceeded {
        /// Policy family name (e.g. `"defender"`).
        family: String,
        /// Effective set name (e.g. `"exclusion_paths"`).
        setting: String,
        /// Effective entry count produced.
        count: usize,
        /// Maximum permitted entries.
        limit: usize,
        /// Global policy version snapshot during failed compilation.
        global_policy_version: u64,
        /// Built-in defaults version snapshot during failed compilation.
        builtin_policy_version: u64,
    },
    /// Canonical compiled document exceeded `POLICY_BYTES` (`262,144` bytes).
    DocumentTooLarge {
        /// Maximum permitted document size in bytes.
        limit: usize,
        /// Global policy version snapshot during failed compilation.
        global_policy_version: u64,
        /// Built-in defaults version snapshot during failed compilation.
        builtin_policy_version: u64,
    },
}

impl PolicyCompileLimitDetail {
    fn to_canonical_json(&self) -> Result<String, Error> {
        let mut map = BTreeMap::new();
        match self {
            Self::SetLimitExceeded { family, setting, count, limit, global_policy_version, builtin_policy_version } => {
                map.insert("builtin_policy_version".to_owned(), Value::Int(convert::ms(*builtin_policy_version)?));
                map.insert("count".to_owned(), Value::Int(i64::try_from(*count).unwrap_or(i64::MAX)));
                map.insert("family".to_owned(), Value::Str(family.clone()));
                map.insert("global_policy_version".to_owned(), Value::Int(convert::ms(*global_policy_version)?));
                map.insert("kind".to_owned(), Value::Str("set_limit_exceeded".to_owned()));
                map.insert("limit".to_owned(), Value::Int(i64::try_from(*limit).unwrap_or(i64::MAX)));
                map.insert("setting".to_owned(), Value::Str(setting.clone()));
            }
            Self::DocumentTooLarge { limit, global_policy_version, builtin_policy_version } => {
                map.insert("builtin_policy_version".to_owned(), Value::Int(convert::ms(*builtin_policy_version)?));
                map.insert("global_policy_version".to_owned(), Value::Int(convert::ms(*global_policy_version)?));
                map.insert("kind".to_owned(), Value::Str("document_too_large".to_owned()));
                map.insert("limit".to_owned(), Value::Int(i64::try_from(*limit).unwrap_or(i64::MAX)));
            }
        }
        String::from_utf8(json::to_canonical(&Value::Object(map)))
            .map_err(|_| Error::new(ErrorKind::Invalid, "an alert detail is not UTF-8"))
    }
}

/// Stored row from `app.device_policy_reports` (`PR-173`, `MT-113`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPolicyReport {
    /// Row identifier.
    pub id: Id,
    /// Device identifier.
    pub device_id: Id,
    /// Policy family name.
    pub family: String,
    /// Agent-generated idempotency identifier.
    pub report_id: Id,
    /// Monotonic sequence number.
    pub sequence: u64,
    /// Reported family schema version (`"<major>.<minor>"`).
    pub schema_version: String,
    /// Compiled policy hash evaluated, if any.
    pub policy_sha256: Option<[u8; 32]>,
    /// Canonical JSON text of family observation metadata (`DF-57`).
    pub summary_json: String,
    /// Endpoint collection timestamp (ms).
    pub collected_at_ms: u64,
    /// Endpoint clock source (`server_estimate` or `device_wall_clock`).
    pub time_source: InventoryTimeSource,
    /// Whether the cycle began or settled without an uninterrupted active authenticated channel session (`PR-173`, `Q-264`).
    pub collected_offline: bool,
    /// Server receipt timestamp (ms).
    pub received_at_ms: u64,
}

/// Stored row from `app.compliance` (`DF-56`, `MT-113`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredComplianceSetting {
    /// Row identifier.
    pub id: Id,
    /// Device identifier.
    pub device_id: Id,
    /// Policy family name.
    pub family: String,
    /// Canonical setting name.
    pub setting: String,
    /// One of the nine `DF-56` compliance states.
    pub state: ComplianceState,
    /// Optional machine-readable reason.
    pub reason: Option<String>,
    /// Controlling authority (`Some` iff `state == ComplianceState::ManagedElsewhere`).
    pub owner: Option<PolicyOwner>,
    /// Optional canonical JSON text of desired setting value.
    pub desired_json: Option<String>,
    /// Optional canonical JSON text of actual/prior setting value.
    pub actual_json: Option<String>,
    /// Unmet dependency codes (`DF-18`, `DF-23`, `DF-27`).
    pub unmet_dependencies: Vec<String>,
    /// Compiled policy hash evaluated, if recorded.
    pub policy_sha256: Option<[u8; 32]>,
    /// Report sequence that produced this row, if recorded.
    pub report_sequence: Option<u64>,
    /// Endpoint collection timestamp (ms), if recorded.
    pub collected_at_ms: Option<u64>,
    /// Endpoint clock source, if recorded.
    pub time_source: Option<InventoryTimeSource>,
    /// Server receipt timestamp (ms).
    pub reported_at_ms: u64,
}

fn parse_settings_json_array(text: &str) -> Result<Vec<String>, Error> {
    let wrapped = format!("{{\"s\":{text}}}");
    let val = json::parse(wrapped.as_bytes(), 16 * 1024)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored setting names array is not valid JSON"))?;
    let Value::Object(mut map) = val else {
        return Err(Error::new(ErrorKind::Invalid, "stored setting names wrapper is not an object"));
    };
    let Some(Value::Array(items)) = map.remove("s") else {
        return Err(Error::new(ErrorKind::Invalid, "stored setting names value is not an array"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::Str(name) = item else {
            return Err(Error::new(ErrorKind::Invalid, "stored setting name is not a string"));
        };
        out.push(name);
    }
    Ok(out)
}

fn encode_settings_json_array(names: &[String]) -> Result<String, Error> {
    let arr = Value::Array(names.iter().cloned().map(Value::Str).collect());
    String::from_utf8(json::to_canonical(&arr))
        .map_err(|_| Error::new(ErrorKind::Invalid, "setting names JSON is not UTF-8"))
}

impl TenantTx {
    /// Creates a tenant policy row (`app.policies`) under an exclusive tenant lock (`MT-49`, `MT-114`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if place 13 (`Policy`) is out of order, [`ErrorKind::Unique`] on duplicate
    /// `(family, name)`, or a database error.
    pub async fn create_policy(
        &mut self,
        policy_id: &Id,
        family: &str,
        name: &str,
        document_json: &str,
        updated_by: &Id,
        now_ms: u64,
    ) -> Result<(), Error> {
        let policy_uuid = convert::uuid(policy_id)?;
        let actor_uuid = convert::uuid(updated_by)?;
        self.held.take(Place::Policy, policy_uuid, Hold::Exclusive)?;
        sqlx::query!(
            r#"INSERT INTO app.policies (id, tenant_id, family, name, version, document, updated_by, updated_at)
               VALUES ($1, $2, $3, $4, 1, $5::text::jsonb, $6, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond')"#,
            policy_uuid,
            self.tenant,
            family,
            name,
            document_json,
            actor_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Updates a tenant policy's document and increments its `version` (`MT-49`, `MT-114`). Returns the new
    /// version, or `None` if the policy does not exist in this tenant.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn update_policy_document(
        &mut self,
        policy_id: &Id,
        document_json: &str,
        updated_by: &Id,
        now_ms: u64,
    ) -> Result<Option<u64>, Error> {
        let policy_uuid = convert::uuid(policy_id)?;
        let actor_uuid = convert::uuid(updated_by)?;
        self.held.take(Place::Policy, policy_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"UPDATE app.policies
               SET version = version + 1,
                   document = $3::text::jsonb,
                   updated_by = $4,
                   updated_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
               WHERE tenant_id = $1 AND id = $2
               RETURNING version"#,
            self.tenant,
            policy_uuid,
            document_json,
            actor_uuid,
            convert::ms(now_ms)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|r| convert::unsigned(r.version)).transpose()
    }

    /// Assigns (or replaces the existing assignment for) one policy target slot (`MT-50`, `MT-51`, `MT-114`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn assign_policy(
        &mut self,
        assignment_id: &Id,
        policy_id: &Id,
        family: &str,
        target: &PolicyTarget,
        assigned_by: &Id,
        now_ms: u64,
    ) -> Result<(), Error> {
        let assign_uuid = convert::uuid(assignment_id)?;
        let policy_uuid = convert::uuid(policy_id)?;
        let actor_uuid = convert::uuid(assigned_by)?;
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::PolicyAssignment, assign_uuid, Hold::Exclusive)?;

        let level = target.level_str();
        let (site_id, ring, tag_id, device_id) = match target {
            PolicyTarget::Tenant => (None, None, None, None),
            PolicyTarget::Site(id) => (Some(convert::uuid(id)?), None, None, None),
            PolicyTarget::Ring(r) => (None, Some(ring_str(*r)), None, None),
            PolicyTarget::Tag(id) => (None, None, Some(convert::uuid(id)?), None),
            PolicyTarget::Device(id) => (None, None, None, Some(convert::uuid(id)?)),
        };

        // Remove any prior assignment on the exact same (tenant_id, family, level, target) slot so replacing
        // an assignment is atomic inside this transaction.
        sqlx::query!(
            r#"DELETE FROM app.policy_assignments
               WHERE tenant_id = $1
                 AND family = $2
                 AND level = $3
                 AND site_id IS NOT DISTINCT FROM $4
                 AND ring IS NOT DISTINCT FROM $5
                 AND tag_id IS NOT DISTINCT FROM $6
                 AND device_id IS NOT DISTINCT FROM $7"#,
            self.tenant,
            family,
            level,
            site_id,
            ring,
            tag_id,
            device_id,
        )
        .execute(&mut *self.tx)
        .await?;

        sqlx::query!(
            r#"INSERT INTO app.policy_assignments
                   (id, tenant_id, policy_id, family, level, site_id, ring, tag_id, device_id, assigned_by, assigned_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                       'epoch'::timestamptz + $11::bigint * interval '1 millisecond')"#,
            assign_uuid,
            self.tenant,
            policy_uuid,
            family,
            level,
            site_id,
            ring,
            tag_id,
            device_id,
            actor_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Locks all active (`revoked_at IS NULL`) devices matching `target` in ascending `id` order at place 11
    /// (`FOR NO KEY UPDATE`, `MT-95`, `MT-114`) and returns their identifiers.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn lock_active_devices_for_policy_target(&mut self, target: &PolicyTarget) -> Result<Vec<Id>, Error> {
        self.held.take_batch(Place::Device, Hold::Exclusive)?;
        let rows: Vec<sqlx::types::Uuid> = match target {
            PolicyTarget::Tenant => {
                sqlx::query_scalar!(
                    "SELECT id FROM app.devices
                     WHERE tenant_id = $1 AND revoked_at IS NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE",
                    self.tenant,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            PolicyTarget::Site(site_id) => {
                sqlx::query_scalar!(
                    "SELECT id FROM app.devices
                     WHERE tenant_id = $1 AND site_id = $2 AND revoked_at IS NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE",
                    self.tenant,
                    convert::uuid(site_id)?,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            PolicyTarget::Ring(ring) => {
                sqlx::query_scalar!(
                    "SELECT id FROM app.devices
                     WHERE tenant_id = $1 AND ring = $2 AND revoked_at IS NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE",
                    self.tenant,
                    ring_str(*ring),
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            PolicyTarget::Tag(tag_id) => {
                sqlx::query_scalar!(
                    "SELECT d.id
                     FROM app.devices AS d
                     JOIN app.device_tags AS dt ON dt.tenant_id = d.tenant_id AND dt.device_id = d.id
                     WHERE d.tenant_id = $1 AND dt.tag_id = $2 AND d.revoked_at IS NULL
                     ORDER BY d.id ASC
                     FOR NO KEY UPDATE OF d",
                    self.tenant,
                    convert::uuid(tag_id)?,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            PolicyTarget::Device(device_id) => {
                sqlx::query_scalar!(
                    "SELECT id FROM app.devices
                     WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE",
                    self.tenant,
                    convert::uuid(device_id)?,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
        };
        for &uuid in &rows {
            self.held.note_batch_row(Place::Device, uuid, Hold::Exclusive);
        }
        Ok(rows.into_iter().map(convert::id).collect())
    }

    /// Persists one device's compiled effective policy (`MT-62`, `PR-95`, `PR-175` item 2, `MT-114`).
    /// Preserves `version` when `sha256` is unchanged while still refreshing `global_policy_version`,
    /// `builtin_policy_version`, `unsupported_families`, `compiled_at`, and clearing `devices.policy_lease_until`.
    /// The caller holds the device's row exclusively at place 11 (`MT-95`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn save_compiled_policy(
        &mut self,
        input: &SaveCompiledPolicyInput<'_>,
    ) -> Result<SaveCompiledPolicyOutcome, Error> {
        let device_uuid = convert::uuid(&input.device_id)?;
        let row_uuid = convert::uuid(&input.row_id)?;
        self.held.require_exclusive(Place::Device, device_uuid)?;
        self.held.take(Place::CompiledPolicy, device_uuid, Hold::Exclusive)?;

        let existing = sqlx::query!(
            "SELECT version, sha256, global_policy_version, builtin_policy_version
             FROM app.compiled_policies
             WHERE tenant_id = $1 AND device_id = $2
             FOR NO KEY UPDATE",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let global_v = convert::ms(input.global_policy_version)?;
        let builtin_v = convert::ms(input.builtin_policy_version)?;
        let compiled_ms = convert::ms(input.compiled_ms)?;
        let drift_interval_minutes = extract_drift_interval_minutes(input.document);

        if let Some(row) = &existing {
            let existing_global_v = convert::unsigned(row.global_policy_version)?;
            let existing_builtin_v = convert::unsigned(row.builtin_policy_version)?;
            if input.global_policy_version < existing_global_v || input.builtin_policy_version < existing_builtin_v {
                return Err(Error::new(ErrorKind::Invalid, "compiled policy platform versions must not regress"));
            }
        }

        let outcome = match existing {
            None => {
                sqlx::query!(
                    r#"INSERT INTO app.compiled_policies
                           (id, tenant_id, device_id, version, sha256, document, unsupported_families,
                            global_policy_version, builtin_policy_version, compiled_at, drift_interval_minutes)
                       VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8,
                               'epoch'::timestamptz + $9::bigint * interval '1 millisecond', $10)"#,
                    row_uuid,
                    self.tenant,
                    device_uuid,
                    &input.sha256[..],
                    input.document,
                    input.unsupported_families,
                    global_v,
                    builtin_v,
                    compiled_ms,
                    drift_interval_minutes,
                )
                .execute(&mut *self.tx)
                .await?;
                SaveCompiledPolicyOutcome { version: 1, hash_changed: true }
            }
            Some(row) if row.sha256.as_slice() == input.sha256.as_slice() => {
                sqlx::query!(
                    r#"UPDATE app.compiled_policies
                       SET unsupported_families = $3,
                           global_policy_version = $4,
                           builtin_policy_version = $5,
                           compiled_at = 'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                           drift_interval_minutes = $7
                       WHERE tenant_id = $1 AND device_id = $2"#,
                    self.tenant,
                    device_uuid,
                    input.unsupported_families,
                    global_v,
                    builtin_v,
                    compiled_ms,
                    drift_interval_minutes,
                )
                .execute(&mut *self.tx)
                .await?;
                SaveCompiledPolicyOutcome { version: convert::unsigned(row.version)?, hash_changed: false }
            }
            Some(row) => {
                let next_version = convert::unsigned(row.version)?
                    .checked_add(1)
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "compiled policy version overflow"))?;
                sqlx::query!(
                    r#"UPDATE app.compiled_policies
                       SET version = $3,
                           sha256 = $4,
                           document = $5,
                           unsupported_families = $6,
                           global_policy_version = $7,
                           builtin_policy_version = $8,
                           compiled_at = 'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                           drift_interval_minutes = $10
                       WHERE tenant_id = $1 AND device_id = $2"#,
                    self.tenant,
                    device_uuid,
                    convert::ms(next_version)?,
                    &input.sha256[..],
                    input.document,
                    input.unsupported_families,
                    global_v,
                    builtin_v,
                    compiled_ms,
                    drift_interval_minutes,
                )
                .execute(&mut *self.tx)
                .await?;
                SaveCompiledPolicyOutcome { version: next_version, hash_changed: true }
            }
        };

        // Clear any pending recompile lease on the already-locked device row (`MT-86`, `PR-175` item 2).
        sqlx::query!(
            "UPDATE app.devices
             SET policy_lease_until = NULL
             WHERE tenant_id = $1 AND id = $2 AND policy_lease_until IS NOT NULL",
            self.tenant,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(outcome)
    }

    /// Says that a device's stored policy is not the one that it should have, although nothing newer could be compiled: the
    /// sweep and the next `hello` then try again, as after a change of the built-in values (`MT-122`, `MT-186`, item 8). The
    /// document stays, and the device keeps it. The caller holds the device's row exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn mark_policy_due(&mut self, device_id: &Id) -> Result<(), Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.require_exclusive(Place::Device, device_uuid)?;
        self.held.take(Place::CompiledPolicy, device_uuid, Hold::Exclusive)?;
        // The platform's version begins at 1.
        sqlx::query!(
            "UPDATE app.compiled_policies SET builtin_policy_version = 0 WHERE tenant_id = $1 AND device_id = $2",
            self.tenant,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Stores what a device said of itself and its agent in its `hello`, when some of it is another than before: the name
    /// (`PR-66`, `SI-31`), the version (`MT-180`), the target, and whether it announced `update.v1` (`MT-191`),
    /// `install-updates.v1` (`MT-195`) and `restart.v1` (`MT-260`). A name of no characters is none. The caller holds the device's row exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn record_hello_name(
        &mut self,
        device_id: &Id,
        hostname: &str,
        agent: &AgentInfo,
        speaks_updates: bool,
        takes: TakenRequests,
    ) -> Result<(), Error> {
        let device = convert::uuid(device_id)?;
        self.held.require_exclusive(Place::Device, device)?;
        sqlx::query!(
            "UPDATE app.devices
             SET hostname = nullif($3, ''), agent_version = $4, agent_target = nullif($5, ''), agent_updates = $6,
                 agent_installs = $7, agent_restarts = $8
             WHERE tenant_id = $1 AND id = $2
               AND (hostname, agent_version, agent_target, agent_updates, agent_installs, agent_restarts)
                   IS DISTINCT FROM (nullif($3, ''), $4::text, nullif($5, ''), $6::boolean, $7::boolean,
                                     $8::boolean)",
            self.tenant,
            device,
            hostname,
            agent.version.to_string(),
            agent.target,
            speaks_updates,
            takes.installs,
            takes.restarts,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Persists `hello.policy_schemas`, `hello.policy_sha256`, and `policy_hello_sha256` under the device's
    /// exclusive lock (`MT-114` item 1, `PR-175` item 1).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn record_hello_policy(
        &mut self,
        device_id: &Id,
        policy_schemas: &BTreeMap<String, u16>,
        reported_policy_sha256: Option<[u8; 32]>,
        hello_sha256: [u8; 32],
    ) -> Result<RecordHelloPolicyOutcome, Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let Some(dev) = sqlx::query!(
            r#"SELECT d.revoked_at IS NOT NULL AS "revoked!",
                      d.policy_schemas::text AS "policy_schemas_json!",
                      d.policy_refused_sha256,
                      (d.policy_lease_until IS NOT NULL AND d.policy_lease_until > now()) AS "lease_active!"
               FROM app.devices AS d
               WHERE d.tenant_id = $1 AND d.id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(RecordHelloPolicyOutcome::DeviceRevoked);
        };

        if dev.revoked {
            return Ok(RecordHelloPolicyOutcome::DeviceRevoked);
        }

        // Read `compiled_policies` in a fresh statement strictly after the lock wait on `app.devices` so
        // `READ COMMITTED` sees any compilation committed by the transaction we waited behind (`MT-114.3`).
        let compiled_current = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.compiled_policies AS c
                   CROSS JOIN app.platform_state AS s
                   WHERE c.tenant_id = $1
                     AND c.device_id = $2
                     AND s.singleton
                     AND c.global_policy_version >= s.global_policy_version
                     AND c.builtin_policy_version >= s.builtin_policy_version
               ) AS "compiled_current!""#,
            self.tenant,
            device_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let prev_schemas = parse_policy_schemas_json(&dev.policy_schemas_json)?;
        let schemas_changed = &prev_schemas != policy_schemas;
        let schemas_json = encode_policy_schemas_json(policy_schemas)?;

        let clear_refusal = match (reported_policy_sha256, dev.policy_refused_sha256.as_deref()) {
            (Some(reported), Some(refused)) => reported.as_slice() == refused,
            _ => false,
        };

        let reported_slice = reported_policy_sha256.as_ref().map(|b| &b[..]);
        if clear_refusal {
            sqlx::query!(
                "UPDATE app.devices
                 SET policy_schemas = $3::text::jsonb,
                     reported_policy_sha256 = $4,
                     policy_hello_sha256 = $5,
                     policy_refused_sha256 = NULL,
                     policy_refused_reason = NULL,
                     policy_refused_hello_sha256 = NULL,
                     policy_refused_settings = NULL,
                     policy_refused_count = NULL,
                     policy_refused_check = NULL,
                     policy_refused_detail = NULL,
                     policy_refused_exceptions_signed_ms = NULL,
                     policy_refused_statement_id = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                device_uuid,
                schemas_json,
                reported_slice,
                &hello_sha256[..],
            )
            .execute(&mut *self.tx)
            .await?;
        } else {
            sqlx::query!(
                "UPDATE app.devices
                 SET policy_schemas = $3::text::jsonb,
                     reported_policy_sha256 = $4,
                     policy_hello_sha256 = $5
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                device_uuid,
                schemas_json,
                reported_slice,
                &hello_sha256[..],
            )
            .execute(&mut *self.tx)
            .await?;
        }

        Ok(RecordHelloPolicyOutcome::Updated {
            schemas_changed,
            needs_compile: schemas_changed || (!compiled_current && !dev.lease_active),
        })
    }

    /// Locks one claimed device at place 11 (`FOR NO KEY UPDATE`) and checks whether its compiled policy is
    /// still behind `app.platform_state` (`MT-41`, `MT-86`, `MT-122.3`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or place 11 is out of order, or a database error.
    pub async fn lock_device_for_recompile(&mut self, device_id: &Id) -> Result<RecompileDeviceCheck, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let Some(dev) = sqlx::query!(
            r#"SELECT d.revoked_at IS NOT NULL AS "revoked!",
                      d.agent_removed_at IS NOT NULL AS "agent_removed!",
                      d.policy_lease_until IS NOT NULL AS "has_lease!"
               FROM app.devices AS d
               WHERE d.tenant_id = $1 AND d.id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(RecompileDeviceCheck::RevokedOrMissing);
        };

        if dev.revoked || dev.agent_removed {
            return Ok(RecompileDeviceCheck::RevokedOrMissing);
        }

        // Read `platform_state` and `compiled_policies` in a fresh statement strictly after waiting on
        // `app.devices` so `READ COMMITTED` observes any compilation committed ahead of us (`MT-122.3`).
        let row = sqlx::query!(
            r#"SELECT s.global_policy_version AS "global_policy_version!",
                      s.builtin_policy_version AS "builtin_policy_version!",
                      EXISTS (
                          SELECT 1 FROM app.compiled_policies AS c
                          WHERE c.tenant_id = $1
                            AND c.device_id = $2
                            AND c.global_policy_version >= s.global_policy_version
                            AND c.builtin_policy_version >= s.builtin_policy_version
                      ) AS "compiled_current!"
               FROM app.platform_state AS s
               WHERE s.singleton"#,
            self.tenant,
            device_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let global_policy_version = convert::unsigned(row.global_policy_version)?;
        let builtin_policy_version = convert::unsigned(row.builtin_policy_version)?;
        if row.compiled_current {
            Ok(RecompileDeviceCheck::AlreadyCurrent {
                has_lease: dev.has_lease,
                global_policy_version,
                builtin_policy_version,
            })
        } else {
            Ok(RecompileDeviceCheck::Due { global_policy_version, builtin_policy_version })
        }
    }

    /// Clears `devices.policy_lease_until` on an already-locked device (`MT-122.3`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the device is not held exclusively at place 11, or a database error.
    pub async fn clear_device_policy_lease(&mut self, device_id: &Id) -> Result<(), Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.require_exclusive(Place::Device, device_uuid)?;
        sqlx::query!(
            "UPDATE app.devices
             SET policy_lease_until = NULL
             WHERE tenant_id = $1 AND id = $2 AND policy_lease_until IS NOT NULL",
            self.tenant,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Sets `devices.policy_lease_until = now() + interval '5 minutes'` (database clock, `MT-93`) on an
    /// already-locked device after an `MT-55`/`PR-92` compilation overflow during `hello` (`MT-123.1`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the device is not held exclusively at place 11, or a database error.
    pub async fn set_device_policy_lease(&mut self, device_id: &Id) -> Result<(), Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.require_exclusive(Place::Device, device_uuid)?;
        sqlx::query!(
            "UPDATE app.devices
             SET policy_lease_until = now() + interval '5 minutes'
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Upserts one deduplicated high-severity `policy_compile_limit` alert when compiling a device hits
    /// `MT-55` (`> 64` exclusions) or `PR-92` (`> 262,144` bytes) (`MT-123.1`, `PR-144`).
    ///
    /// Returns `true` when a new open alert was inserted and `false` when an existing open alert was updated.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or `Place::Alert` is out of order, or a database error.
    pub async fn record_policy_compile_limit_alert(
        &mut self,
        alert_id: &Id,
        device_id: &Id,
        detail: &PolicyCompileLimitDetail,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Alert)?;
        let alert_uuid = convert::uuid(alert_id)?;
        let device_uuid = convert::uuid(device_id)?;
        let dedup_key = format!("policy_compile_limit:{device_id}");
        let detail_json = detail.to_canonical_json()?;
        let now = convert::ms(now_ms)?;
        let open_event_id = alert_event_id(&self.tenant_id, alert_id, 1);
        let open_event_uuid = convert::uuid(&open_event_id)?;

        let row = sqlx::query!(
            r#"INSERT INTO app.alerts
                   (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, detail,
                    occurrences, opened_at, last_seen_at, notify_due_at, last_event_seq, last_event_id)
               VALUES ($1, $2,
                       (SELECT d.site_id FROM app.devices AS d WHERE d.tenant_id = $2 AND d.id = $3),
                       $3, 'policy_compile_limit', 'high', $4, 'open',
                       'Policy compilation limit exceeded', $5::text::jsonb,
                       1,
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       1, $7)
               ON CONFLICT (tenant_id, dedup_key) WHERE state <> 'resolved'
               DO UPDATE SET
                   occurrences = CASE
                       WHEN app.alerts.occurrences < 2147483647 THEN app.alerts.occurrences + 1
                       ELSE 2147483647
                   END,
                   last_seen_at = EXCLUDED.last_seen_at,
                   detail = EXCLUDED.detail
               RETURNING id, (xmax = 0) AS "opened!""#,
            alert_uuid,
            self.tenant,
            device_uuid,
            dedup_key,
            detail_json,
            now,
            open_event_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        self.held.take(Place::Alert, row.id, Hold::Exclusive)?;
        if row.opened {
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, 1, 'opened', 'open', 'high', false, false,
                         'system', NULL, $4::text::jsonb,
                         'epoch'::timestamptz + $5::bigint * interval '1 millisecond', true)",
                open_event_uuid,
                self.tenant,
                row.id,
                detail_json,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            self.note_opened_alert(AlertKind::PolicyCompileLimit, Some(device_id), row.id, open_event_id, now_ms);
        }
        Ok(row.opened)
    }

    /// Resolves any open `policy_compile_limit` alert for one device after a successful Defender compile
    /// (`MT-123.2`, `AL-18`). Must run strictly after `Place::CompiledPolicy`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or `Place::Alert` is out of order, or a database error.
    pub async fn resolve_policy_compile_limit_alert(&mut self, device_id: &Id, now_ms: u64) -> Result<bool, Error> {
        self.resolve_direct_alert(&format!("policy_compile_limit:{device_id}"), now_ms).await
    }

    /// Resolves open `policy_compile_limit` alerts for a batch of devices in one ascending-ID ordered
    /// statement (`MT-123.2`, `MT-119`, `AL-18`). Must run strictly **after all** `Place::CompiledPolicy` upserts
    /// complete and before `TenantHead` (place 14).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or `Place::Alert` batch is out of order, or a
    /// database error.
    pub async fn resolve_policy_compile_limit_alerts(&mut self, device_ids: &[Id], now_ms: u64) -> Result<u64, Error> {
        if device_ids.is_empty() {
            return Ok(0);
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.take_batch(Place::Alert, Hold::Exclusive)?;
        let uuids: Vec<sqlx::types::Uuid> = device_ids.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let now = convert::ms(now_ms)?;
        let targets = sqlx::query!(
            "SELECT a.id, a.severity, a.last_event_seq
             FROM app.alerts AS a
             WHERE a.tenant_id = $1
               AND a.kind = 'policy_compile_limit'
               AND a.state <> 'resolved'
               AND a.device_id = ANY($2)
             ORDER BY a.id ASC
             FOR NO KEY UPDATE OF a",
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut updated = 0u64;
        for row in targets {
            let next_seq = convert::unsigned(row.last_event_seq)?.saturating_add(1);
            let alert_id = convert::id(row.id);
            let event_id = alert_event_id(&self.tenant_id, &alert_id, next_seq);
            let event_uuid = convert::uuid(&event_id)?;
            let next_seq_i64 = convert::ms(next_seq)?;
            sqlx::query!(
                "UPDATE app.alerts
                 SET state = 'resolved',
                     resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     resolved_reason = 'recovered',
                     flapping = false,
                     flapping_since = NULL,
                     observation_stale = false,
                     observation_stale_at = NULL,
                     notify_due_at = NULL,
                     lease_until = NULL,
                     last_event_seq = $4,
                     last_event_id = $5,
                     version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                row.id,
                now,
                next_seq_i64,
                event_uuid,
            )
            .execute(&mut *self.tx)
            .await?;
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, $4, 'recovered', 'resolved', $5, false, false,
                         'system', NULL, '{\"resolved_reason\":\"recovered\"}'::jsonb,
                         'epoch'::timestamptz + $6::bigint * interval '1 millisecond', false)",
                event_uuid,
                self.tenant,
                row.id,
                next_seq_i64,
                row.severity,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            updated = updated.saturating_add(1);
        }
        Ok(updated)
    }

    /// Updates `devices.reported_policy_sha256` from a `heartbeat` frame under the device's lock (`PR-95`,
    /// `PR-175` item 3, `MT-114` item 3) and returns the updated delivery state, or `None` if revoked/missing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn record_heartbeat_policy_sha256(
        &mut self,
        device_id: &Id,
        reported_policy_sha256: Option<[u8; 32]>,
    ) -> Result<Option<DevicePolicyDeliveryState>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let Some(dev) = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!",
                      reported_policy_sha256,
                      policy_refused_sha256
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        if dev.revoked {
            return Ok(None);
        }

        let current_reported = dev.reported_policy_sha256.as_deref().map(convert::bytes32).transpose()?;
        let clear_refusal = match (reported_policy_sha256, dev.policy_refused_sha256.as_deref()) {
            (Some(reported), Some(refused)) => reported.as_slice() == refused,
            _ => false,
        };
        if current_reported != reported_policy_sha256 || clear_refusal {
            let reported_slice = reported_policy_sha256.as_ref().map(|b| &b[..]);
            if clear_refusal {
                sqlx::query!(
                    "UPDATE app.devices
                     SET reported_policy_sha256 = $3,
                         policy_refused_sha256 = NULL,
                         policy_refused_reason = NULL,
                         policy_refused_hello_sha256 = NULL,
                         policy_refused_settings = NULL,
                         policy_refused_count = NULL,
                         policy_refused_check = NULL,
                         policy_refused_detail = NULL,
                         policy_refused_exceptions_signed_ms = NULL,
                         policy_refused_statement_id = NULL
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    device_uuid,
                    reported_slice,
                )
                .execute(&mut *self.tx)
                .await?;
            } else {
                sqlx::query!(
                    "UPDATE app.devices
                     SET reported_policy_sha256 = $3
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    device_uuid,
                    reported_slice,
                )
                .execute(&mut *self.tx)
                .await?;
            }
        }

        self.device_policy_delivery_state(device_id).await
    }

    /// Processes a `policy.ack` frame under the device's exclusive lock (`PR-93`, `PR-94`, `PR-95`, `PR-175`
    /// item 4, `MT-114` item 3).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] (if refusing before `hello` set `policy_hello_sha256`),
    /// or a database error.
    pub async fn record_policy_ack(
        &mut self,
        device_id: &Id,
        ack: &PolicyAck,
    ) -> Result<RecordPolicyAckOutcome, Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let Some(dev) = sqlx::query!(
            r#"SELECT d.revoked_at IS NOT NULL AS "revoked!",
                      d.policy_hello_sha256,
                      d.policy_refused_sha256
               FROM app.devices AS d
               WHERE d.tenant_id = $1 AND d.id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(RecordPolicyAckOutcome::DeviceRevoked);
        };

        if dev.revoked {
            return Ok(RecordPolicyAckOutcome::DeviceRevoked);
        }

        // Read `compiled_policies.sha256` in a fresh statement strictly after the lock wait on `app.devices`
        // so `READ COMMITTED` never compares against a stale pre-wait snapshot (`PR-175.4`, `MT-114.3`).
        let Some(compiled_sha256) = sqlx::query_scalar!(
            "SELECT sha256 FROM app.compiled_policies WHERE tenant_id = $1 AND device_id = $2",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(RecordPolicyAckOutcome::NoCompiledPolicy);
        };
        let ack_bytes = ack.sha256.0;
        let ack_hex = hex_encode(&ack_bytes);
        let is_current = compiled_sha256.as_slice() == ack_bytes.as_slice();

        match (is_current, ack.accepted) {
            (true, true) => {
                // MT-281 item 3 & PF-14: clear all refusal state and single-use policy_statement when sha256 matches.
                sqlx::query!(
                    "UPDATE app.devices
                     SET reported_policy_sha256 = $3,
                         policy_refused_sha256 = NULL,
                         policy_refused_reason = NULL,
                         policy_refused_hello_sha256 = NULL,
                         policy_refused_settings = NULL,
                         policy_refused_count = NULL,
                         policy_refused_check = NULL,
                         policy_refused_detail = NULL,
                         policy_refused_exceptions_signed_ms = NULL,
                         policy_refused_statement_id = NULL,
                         policy_statement = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement END,
                         policy_statement_id = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement_id END,
                         policy_statement_sha256 = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement_sha256 END
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    device_uuid,
                    &ack_bytes[..],
                    ack_hex,
                )
                .execute(&mut *self.tx)
                .await?;
                Ok(RecordPolicyAckOutcome::CurrentAccepted)
            }
            (true, false) => {
                let Some(hello_sha) = dev.policy_hello_sha256 else {
                    return Err(Error::new(
                        ErrorKind::Invalid,
                        "cannot record policy refusal before hello fingerprint is set",
                    ));
                };
                let Some(reason) = ack.reason else {
                    return Err(Error::new(ErrorKind::Invalid, "refused policy.ack missing reason"));
                };
                let (settings_json, count_i32, check_str, detail_str) = if reason == PolicyRefusal::BelowFloor {
                    let count = i32::try_from(ack.weakened_count.unwrap_or(0)).unwrap_or(i32::MAX);
                    (
                        Some(encode_settings_json_array(&ack.weakened_settings)?),
                        Some(count),
                        ack.check.as_deref(),
                        ack.detail.as_deref(),
                    )
                } else {
                    (None, None, None, None)
                };
                sqlx::query!(
                    "UPDATE app.devices
                     SET policy_refused_sha256 = $3,
                         policy_refused_reason = $4,
                         policy_refused_hello_sha256 = $5,
                         policy_refused_settings = $6::text::jsonb,
                         policy_refused_count = $7,
                         policy_refused_check = $8,
                         policy_refused_detail = $9
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    device_uuid,
                    &ack_bytes[..],
                    refusal_str(reason),
                    hello_sha.as_slice(),
                    settings_json,
                    count_i32,
                    check_str,
                    detail_str,
                )
                .execute(&mut *self.tx)
                .await?;
                Ok(RecordPolicyAckOutcome::CurrentRefused)
            }
            (false, true) => {
                let clear_matching_refusal = dev.policy_refused_sha256.as_deref() == Some(ack_bytes.as_slice());
                if clear_matching_refusal {
                    sqlx::query!(
                        "UPDATE app.devices
                         SET reported_policy_sha256 = $3,
                             policy_refused_sha256 = NULL,
                             policy_refused_reason = NULL,
                             policy_refused_hello_sha256 = NULL,
                             policy_refused_settings = NULL,
                             policy_refused_count = NULL,
                             policy_refused_check = NULL,
                             policy_refused_detail = NULL,
                             policy_refused_exceptions_signed_ms = NULL,
                             policy_refused_statement_id = NULL,
                             policy_statement = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement END,
                             policy_statement_id = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement_id END,
                             policy_statement_sha256 = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement_sha256 END
                         WHERE tenant_id = $1 AND id = $2",
                        self.tenant,
                        device_uuid,
                        &ack_bytes[..],
                        ack_hex,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                } else {
                    sqlx::query!(
                        "UPDATE app.devices
                         SET reported_policy_sha256 = $3,
                             policy_statement = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement END,
                             policy_statement_id = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement_id END,
                             policy_statement_sha256 = CASE WHEN policy_statement_sha256 = $4 THEN NULL ELSE policy_statement_sha256 END
                         WHERE tenant_id = $1 AND id = $2",
                        self.tenant,
                        device_uuid,
                        &ack_bytes[..],
                        ack_hex,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                }
                Ok(RecordPolicyAckOutcome::StaleAccepted)
            }
            (false, false) => Ok(RecordPolicyAckOutcome::StaleRefused),
        }
    }

    /// Stores a verified per-PC `ownrmm.v1.protection` `kind = "pc"` statement bound to `policy_sha256_hex`
    /// (`MT-280`, `MT-285` item 2, `PF-14`). Replaces any prior unused statement and clears
    /// `policy_refused_statement_id` when different so `MT-281` item 2 re-pushes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Check`], or a database error.
    pub async fn store_policy_statement(
        &mut self,
        device_id: &Id,
        policy_sha256_hex: &str,
        statement_id: &str,
        statement: &str,
    ) -> Result<StorePolicyStatementOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let Some(dev) = sqlx::query!(
            r#"SELECT (revoked_at IS NULL AND agent_removed_at IS NULL) AS "active!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(StorePolicyStatementOutcome::DeviceNotFound);
        };
        if !dev.active {
            return Ok(StorePolicyStatementOutcome::DeviceNotFound);
        }

        let Some(compiled_sha) = sqlx::query_scalar!(
            "SELECT sha256 FROM app.compiled_policies WHERE tenant_id = $1 AND device_id = $2",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(StorePolicyStatementOutcome::PolicyMismatch);
        };
        if hex_encode(&compiled_sha) != policy_sha256_hex {
            return Ok(StorePolicyStatementOutcome::PolicyMismatch);
        }

        sqlx::query!(
            "UPDATE app.devices
             SET policy_statement = $3,
                 policy_statement_id = $4,
                 policy_statement_sha256 = $5,
                 policy_refused_statement_id = CASE
                     WHEN policy_refused_statement_id IS DISTINCT FROM $4 THEN NULL
                     ELSE policy_refused_statement_id
                 END
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
            statement,
            statement_id,
            policy_sha256_hex,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(StorePolicyStatementOutcome::Stored)
    }

    /// Updates the `below_floor` re-push trackers on `app.devices` when sending an overridden `policy.set`
    /// (`MT-281` item 2), so a still-refused unchanged policy does not loop.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn note_below_floor_repush(
        &mut self,
        device_id: &Id,
        exceptions_signed_ms: Option<u64>,
        statement_id: Option<&str>,
    ) -> Result<(), Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let exc_ms = exceptions_signed_ms.map(convert::ms).transpose()?;
        sqlx::query!(
            "UPDATE app.devices
             SET policy_refused_exceptions_signed_ms = coalesce($3, policy_refused_exceptions_signed_ms),
                 policy_refused_statement_id = coalesce($4, policy_refused_statement_id)
             WHERE tenant_id = $1 AND id = $2
               AND policy_refused_settings IS NOT NULL",
            self.tenant,
            device_uuid,
            exc_ms,
            statement_id,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Reads one device's current policy delivery state and compiled policy row (lock-free read).
    ///
    /// # Errors
    ///
    /// A database or stored-data decoding error.
    pub async fn device_policy_delivery_state(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<DevicePolicyDeliveryState>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let Some(row) = sqlx::query!(
            r#"SELECT d.revoked_at IS NOT NULL AS "revoked!",
                      d.policy_schemas::text AS "policy_schemas_json!",
                      d.reported_policy_sha256,
                      d.policy_hello_sha256,
                      d.policy_refused_sha256,
                      d.policy_refused_reason,
                      d.policy_refused_hello_sha256,
                      d.policy_refused_settings::text AS "policy_refused_settings_json?",
                      d.policy_refused_count,
                      d.policy_refused_check,
                      d.policy_refused_detail,
                      d.policy_refused_exceptions_signed_ms,
                      d.policy_refused_statement_id,
                      d.policy_statement,
                      d.policy_statement_id,
                      d.policy_statement_sha256,
                      c.id AS "compiled_id?",
                      c.version AS "compiled_version?",
                      c.sha256 AS "compiled_sha256?",
                      c.document AS "compiled_document?",
                      c.unsupported_families AS "compiled_unsupported_families?",
                      c.global_policy_version AS "compiled_global_version?",
                      c.builtin_policy_version AS "compiled_builtin_version?",
                      (extract(epoch FROM c.compiled_at) * 1000)::bigint AS "compiled_ms?"
               FROM app.devices AS d
               LEFT JOIN app.compiled_policies AS c
                 ON c.tenant_id = d.tenant_id AND c.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        let compiled = match (
            row.compiled_id,
            row.compiled_version,
            row.compiled_sha256,
            row.compiled_document,
            row.compiled_unsupported_families,
            row.compiled_global_version,
            row.compiled_builtin_version,
            row.compiled_ms,
        ) {
            (Some(id), Some(ver), Some(sha), Some(doc), Some(unsup), Some(gv), Some(bv), Some(cms)) => {
                Some(CompiledPolicyRow {
                    id: convert::id(id),
                    device_id: device_id.clone(),
                    version: convert::unsigned(ver)?,
                    sha256: convert::bytes32(&sha)?,
                    document: doc,
                    unsupported_families: unsup,
                    global_policy_version: convert::unsigned(gv)?,
                    builtin_policy_version: convert::unsigned(bv)?,
                    compiled_ms: convert::unsigned(cms)?,
                })
            }
            _ => None,
        };

        let policy_refused_settings =
            row.policy_refused_settings_json.as_deref().map(parse_settings_json_array).transpose()?;
        // MT-282 item 1: `policy_refused_settings IS NOT NULL` identifies `below_floor` while keeping
        // `policy_refused_reason = 'invalid'` for rolling-upgrade compatibility with pre-0045 servers.
        let policy_refused_reason = match (
            row.policy_refused_reason.as_deref().map(parse_refusal).transpose()?,
            policy_refused_settings.is_some(),
        ) {
            (Some(PolicyRefusal::Invalid), true) => Some(PolicyRefusal::BelowFloor),
            (other, _) => other,
        };
        let policy_refused_count = row
            .policy_refused_count
            .map(|c| {
                u32::try_from(c).map_err(|_| Error::new(ErrorKind::Invalid, "stored policy_refused_count negative"))
            })
            .transpose()?;
        let policy_refused_exceptions_signed_ms =
            row.policy_refused_exceptions_signed_ms.map(convert::unsigned).transpose()?;

        Ok(Some(DevicePolicyDeliveryState {
            device_id: device_id.clone(),
            revoked: row.revoked,
            policy_schemas: parse_policy_schemas_json(&row.policy_schemas_json)?,
            reported_policy_sha256: row.reported_policy_sha256.as_deref().map(convert::bytes32).transpose()?,
            policy_hello_sha256: row.policy_hello_sha256.as_deref().map(convert::bytes32).transpose()?,
            policy_refused_sha256: row.policy_refused_sha256.as_deref().map(convert::bytes32).transpose()?,
            policy_refused_reason,
            policy_refused_hello_sha256: row
                .policy_refused_hello_sha256
                .as_deref()
                .map(convert::bytes32)
                .transpose()?,
            policy_refused_settings,
            policy_refused_count,
            policy_refused_check: row.policy_refused_check,
            policy_refused_detail: row.policy_refused_detail,
            policy_refused_exceptions_signed_ms,
            policy_refused_statement_id: row.policy_refused_statement_id,
            policy_statement: row.policy_statement,
            policy_statement_id: row.policy_statement_id,
            policy_statement_sha256: row.policy_statement_sha256,
            compiled,
        }))
    }

    /// Commits a validated `policy.report` atomically under the device's lock (`PR-173`, `PR-174`, `MT-113`,
    /// `MT-114` item 4).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] (if `compliance_row_ids.len() != settings.len()`), or
    /// a database error.
    pub async fn commit_policy_report(
        &mut self,
        input: &CommitPolicyReportInput<'_>,
    ) -> Result<CommitPolicyReportOutcome, Error> {
        if input.compliance_row_ids.len() != input.report.settings.len() {
            return Err(Error::new(ErrorKind::Invalid, "compliance_row_ids length must match report.settings"));
        }
        let device_uuid = convert::uuid(&input.device_id)?;
        let report_row_uuid = convert::uuid(&input.report_row_id)?;
        let report_uuid = convert::uuid(&input.report.report_id)?;

        // Place 11: device exclusive lock serializes all reports for this device (MT-114 item 4).
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let Some(dev) = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(CommitPolicyReportOutcome::DeviceRevoked);
        };
        if dev.revoked {
            return Ok(CommitPolicyReportOutcome::DeviceRevoked);
        }

        // Place 13: Compliance (device_policy_reports + compliance).
        self.held.take(Place::Compliance, device_uuid, Hold::Exclusive)?;

        let existing = sqlx::query!(
            "SELECT report_id, sequence
             FROM app.device_policy_reports
             WHERE tenant_id = $1 AND device_id = $2 AND family = $3
             FOR NO KEY UPDATE",
            self.tenant,
            device_uuid,
            input.report.family,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        if let Some(prev) = existing {
            let prev_seq = convert::unsigned(prev.sequence)?;
            let prev_id = convert::id(prev.report_id);
            if input.report.sequence == prev_seq && prev_id == input.report.report_id {
                return Ok(CommitPolicyReportOutcome::Duplicate { sequence: prev_seq, report_id: prev_id });
            }
            if input.report.sequence <= prev_seq {
                return Ok(CommitPolicyReportOutcome::Stale {
                    accepted_sequence: prev_seq,
                    accepted_report_id: prev_id,
                });
            }
        }

        let seq_i64 = convert::ms(input.report.sequence)?;
        let schema_str = input.report.schema_version.to_string();
        let policy_sha = input.report.policy_sha256.map(|h| h.0);
        let policy_sha_slice = policy_sha.as_ref().map(|b| &b[..]);
        let summary_json = match &input.report.defender {
            Some(obs) => obs
                .to_canonical_json()
                .map_err(|_| Error::new(ErrorKind::Invalid, "failed to encode Defender observation"))?,
            None => "{}".to_owned(),
        };
        let collected_ms = convert::ms(input.report.collected_at_ms)?;
        let time_source_str = input.report.time_source.as_str();
        let received_ms = convert::ms(input.received_at_ms)?;

        // Pre-aggregate DF-56 counts, deferral flags, authorities, and differing count atomically (`MT-127.1`).
        let mut settings_total: i32 = 0;
        let mut cnt_not_applicable: i32 = 0;
        let mut cnt_not_enforced: i32 = 0;
        let mut cnt_defender_off: i32 = 0;
        let mut cnt_managed_elsewhere: i32 = 0;
        let mut cnt_not_auditable: i32 = 0;
        let mut cnt_error: i32 = 0;
        let mut cnt_compliant: i32 = 0;
        let mut cnt_repaired: i32 = 0;
        let mut cnt_drift: i32 = 0;
        let mut has_blocking_not_enforced = false;
        let mut has_observation_only = false;
        let mut owner_set: BTreeSet<&'static str> = BTreeSet::new();
        let mut differing_count: i32 = 0;

        for setting in input.report.settings.values() {
            settings_total = settings_total.saturating_add(1);
            match setting.state {
                ComplianceState::NotApplicable => cnt_not_applicable += 1,
                ComplianceState::NotEnforced => {
                    cnt_not_enforced += 1;
                    match setting.reason.as_deref() {
                        Some("observation_only") => has_observation_only = true,
                        Some("server_opt_in" | "configuration_manager") => {}
                        _ => has_blocking_not_enforced = true,
                    }
                }
                ComplianceState::DefenderOff => cnt_defender_off += 1,
                ComplianceState::ManagedElsewhere => {
                    cnt_managed_elsewhere += 1;
                    if let Some(owner) = setting.owner {
                        owner_set.insert(owner.as_str());
                    }
                }
                ComplianceState::NotAuditable => cnt_not_auditable += 1,
                ComplianceState::Error => cnt_error += 1,
                ComplianceState::Compliant => cnt_compliant += 1,
                ComplianceState::Repaired => cnt_repaired += 1,
                ComplianceState::Drift => cnt_drift += 1,
            }
            if !matches!(setting.state, ComplianceState::Compliant | ComplianceState::NotApplicable) {
                differing_count = differing_count.saturating_add(1);
            }
        }
        let report_owners: Vec<String> = owner_set.into_iter().map(str::to_owned).collect();

        sqlx::query!(
            r#"INSERT INTO app.device_policy_reports
                   (id, tenant_id, device_id, family, report_id, sequence, schema_version, policy_sha256,
                    summary, collected_at, time_source, received_at,
                    settings_total, cnt_not_applicable, cnt_not_enforced, cnt_defender_off,
                    cnt_managed_elsewhere, cnt_not_auditable, cnt_error, cnt_compliant,
                    cnt_repaired, cnt_drift, has_blocking_not_enforced, has_observation_only,
                    owners, differing_count, collected_offline)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::jsonb,
                       timezone('UTC', 'epoch'::timestamp
                           + make_interval(days => ($10::bigint / 86400000)::integer)
                           + ($10::bigint % 86400000) * interval '1 millisecond'),
                       $11,
                       timezone('UTC', 'epoch'::timestamp
                           + make_interval(days => ($12::bigint / 86400000)::integer)
                           + ($12::bigint % 86400000) * interval '1 millisecond'),
                       $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27)
               ON CONFLICT (tenant_id, device_id, family) DO UPDATE
               SET report_id = EXCLUDED.report_id,
                   sequence = EXCLUDED.sequence,
                   schema_version = EXCLUDED.schema_version,
                   policy_sha256 = EXCLUDED.policy_sha256,
                   summary = EXCLUDED.summary,
                   collected_at = EXCLUDED.collected_at,
                   time_source = EXCLUDED.time_source,
                   received_at = EXCLUDED.received_at,
                   settings_total = EXCLUDED.settings_total,
                   cnt_not_applicable = EXCLUDED.cnt_not_applicable,
                   cnt_not_enforced = EXCLUDED.cnt_not_enforced,
                   cnt_defender_off = EXCLUDED.cnt_defender_off,
                   cnt_managed_elsewhere = EXCLUDED.cnt_managed_elsewhere,
                   cnt_not_auditable = EXCLUDED.cnt_not_auditable,
                   cnt_error = EXCLUDED.cnt_error,
                   cnt_compliant = EXCLUDED.cnt_compliant,
                   cnt_repaired = EXCLUDED.cnt_repaired,
                   cnt_drift = EXCLUDED.cnt_drift,
                   has_blocking_not_enforced = EXCLUDED.has_blocking_not_enforced,
                   has_observation_only = EXCLUDED.has_observation_only,
                   owners = EXCLUDED.owners,
                   differing_count = EXCLUDED.differing_count,
                   collected_offline = EXCLUDED.collected_offline"#,
            report_row_uuid,
            self.tenant,
            device_uuid,
            input.report.family,
            report_uuid,
            seq_i64,
            schema_str,
            policy_sha_slice,
            summary_json,
            collected_ms,
            time_source_str,
            received_ms,
            settings_total,
            cnt_not_applicable,
            cnt_not_enforced,
            cnt_defender_off,
            cnt_managed_elsewhere,
            cnt_not_auditable,
            cnt_error,
            cnt_compliant,
            cnt_repaired,
            cnt_drift,
            has_blocking_not_enforced,
            has_observation_only,
            &report_owners,
            differing_count,
            input.report.collected_offline,
        )
        .execute(&mut *self.tx)
        .await?;

        // Atomically replace all compliance rows for `(tenant_id, device_id, family)` so empty reports clear
        // stale green rows (PR-174, TM-52).
        sqlx::query!(
            "DELETE FROM app.compliance WHERE tenant_id = $1 AND device_id = $2 AND family = $3",
            self.tenant,
            device_uuid,
            input.report.family,
        )
        .execute(&mut *self.tx)
        .await?;

        if !input.report.settings.is_empty() {
            let count = input.report.settings.len();
            let mut ids = Vec::with_capacity(count);
            let mut settings = Vec::with_capacity(count);
            let mut states = Vec::with_capacity(count);
            let mut reasons: Vec<Option<String>> = Vec::with_capacity(count);
            let mut owners: Vec<Option<String>> = Vec::with_capacity(count);
            let mut desireds: Vec<Option<String>> = Vec::with_capacity(count);
            let mut actuals: Vec<Option<String>> = Vec::with_capacity(count);
            let mut unmet_deps = Vec::with_capacity(count);

            for (row_id, (setting_key, setting)) in input.compliance_row_ids.iter().zip(input.report.settings.iter()) {
                ids.push(convert::uuid(row_id)?);
                settings.push(setting_key.clone());
                states.push(setting.state.as_str().to_owned());
                reasons.push(setting.reason.clone());
                owners.push(setting.owner.map(|o| o.as_str().to_owned()));
                desireds.push(
                    setting
                        .desired
                        .as_ref()
                        .map(|v| {
                            String::from_utf8(json::to_canonical(v))
                                .map_err(|_| Error::new(ErrorKind::Invalid, "desired JSON not UTF-8"))
                        })
                        .transpose()?,
                );
                actuals.push(
                    setting
                        .actual
                        .as_ref()
                        .map(|v| {
                            String::from_utf8(json::to_canonical(v))
                                .map_err(|_| Error::new(ErrorKind::Invalid, "actual JSON not UTF-8"))
                        })
                        .transpose()?,
                );
                let deps_val = Value::Array(setting.unmet_dependencies.iter().cloned().map(Value::Str).collect());
                unmet_deps.push(
                    String::from_utf8(json::to_canonical(&deps_val))
                        .map_err(|_| Error::new(ErrorKind::Invalid, "unmet_dependencies JSON not UTF-8"))?,
                );
            }

            sqlx::query!(
                r#"INSERT INTO app.compliance
                       (id, tenant_id, device_id, family, setting, state, reason, owner, desired, actual,
                        unmet_dependencies, policy_sha256, report_sequence, collected_at, time_source, reported_at)
                   SELECT u.id, $1, $2, $3, u.setting, u.state, u.reason, u.owner,
                          u.desired::jsonb, u.actual::jsonb, u.unmet_deps::jsonb,
                          $4, $5,
                          timezone('UTC', 'epoch'::timestamp
                              + make_interval(days => ($6::bigint / 86400000)::integer)
                              + ($6::bigint % 86400000) * interval '1 millisecond'),
                          $7,
                          timezone('UTC', 'epoch'::timestamp
                              + make_interval(days => ($8::bigint / 86400000)::integer)
                              + ($8::bigint % 86400000) * interval '1 millisecond')
                   FROM unnest(
                       $9::uuid[], $10::text[], $11::text[], $12::text[], $13::text[],
                       $14::text[], $15::text[], $16::text[]
                   ) AS u(id, setting, state, reason, owner, desired, actual, unmet_deps)"#,
                self.tenant,
                device_uuid,
                input.report.family,
                policy_sha_slice,
                seq_i64,
                collected_ms,
                time_source_str,
                received_ms,
                &ids,
                &settings,
                &states,
                &reasons as &[Option<String>],
                &owners as &[Option<String>],
                &desireds as &[Option<String>],
                &actuals as &[Option<String>],
                &unmet_deps,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        // Persist `raised_settings` onto `app.devices` (already locked exclusively at place 11; `MT-282` item 2, `PR-275`).
        let raised_json: Option<String> = if input.report.raised_settings.is_empty() {
            None
        } else {
            Some(encode_settings_json_array(&input.report.raised_settings)?)
        };
        sqlx::query!(
            "UPDATE app.devices SET policy_raised_settings = $3::text::jsonb WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
            raised_json,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(CommitPolicyReportOutcome::Accepted {
            sequence: input.report.sequence,
            report_id: input.report.report_id.clone(),
        })
    }

    /// Reads the latest committed `device_policy_reports` row for `(device_id, family)` (`PR-173`, `MT-113`).
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn device_policy_report(
        &mut self,
        device_id: &Id,
        family: &str,
    ) -> Result<Option<StoredPolicyReport>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let Some(row) = sqlx::query!(
            r#"SELECT id,
                      report_id,
                      sequence,
                      schema_version,
                      policy_sha256,
                      summary::text AS "summary_json!",
                      (extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms!",
                      time_source,
                      collected_offline,
                      (extract(epoch FROM received_at) * 1000)::bigint AS "received_at_ms!"
               FROM app.device_policy_reports
               WHERE tenant_id = $1 AND device_id = $2 AND family = $3"#,
            self.tenant,
            device_uuid,
            family,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        let time_source = InventoryTimeSource::parse(&row.time_source)
            .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored time_source is invalid"))?;
        Ok(Some(StoredPolicyReport {
            id: convert::id(row.id),
            device_id: device_id.clone(),
            family: family.to_owned(),
            report_id: convert::id(row.report_id),
            sequence: convert::unsigned(row.sequence)?,
            schema_version: row.schema_version,
            policy_sha256: row.policy_sha256.as_deref().map(convert::bytes32).transpose()?,
            summary_json: row.summary_json,
            collected_at_ms: convert::unsigned(row.collected_at_ms)?,
            time_source,
            collected_offline: row.collected_offline,
            received_at_ms: convert::unsigned(row.received_at_ms)?,
        }))
    }

    /// Reads all stored `app.compliance` rows for `(device_id, family)` ordered by `setting ASC` (`DF-56`,
    /// `MT-113`).
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn device_compliance(
        &mut self,
        device_id: &Id,
        family: &str,
    ) -> Result<Vec<StoredComplianceSetting>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let rows = sqlx::query!(
            r#"SELECT id,
                      setting,
                      state,
                      reason,
                      owner,
                      desired::text AS "desired_json?",
                      actual::text AS "actual_json?",
                      unmet_dependencies::text AS "unmet_deps_json!",
                      policy_sha256,
                      report_sequence,
                      (extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms?",
                      time_source,
                      (extract(epoch FROM reported_at) * 1000)::bigint AS "reported_at_ms!"
               FROM app.compliance
               WHERE tenant_id = $1 AND device_id = $2 AND family = $3
               ORDER BY setting ASC"#,
            self.tenant,
            device_uuid,
            family,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let state = ComplianceState::parse(&row.state)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored compliance state is invalid"))?;
            let owner = row
                .owner
                .as_deref()
                .map(|o| PolicyOwner::parse(o).ok_or_else(|| Error::new(ErrorKind::Invalid, "stored owner is invalid")))
                .transpose()?;
            let deps_val = json::parse(format!("{{\"d\":{}}}", row.unmet_deps_json).as_bytes(), 16 * 1024)
                .map_err(|_| Error::new(ErrorKind::Invalid, "stored unmet_dependencies is invalid JSON"))?;
            let mut unmet_dependencies = Vec::new();
            if let Value::Object(mut obj) = deps_val
                && let Some(Value::Array(items)) = obj.remove("d")
            {
                for item in items {
                    if let Value::Str(dep) = item {
                        unmet_dependencies.push(dep);
                    } else {
                        return Err(Error::new(ErrorKind::Invalid, "stored unmet_dependency is not a string"));
                    }
                }
            }
            let time_source = row
                .time_source
                .as_deref()
                .map(|t| {
                    InventoryTimeSource::parse(t)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored time_source is invalid"))
                })
                .transpose()?;
            out.push(StoredComplianceSetting {
                id: convert::id(row.id),
                device_id: device_id.clone(),
                family: family.to_owned(),
                setting: row.setting,
                state,
                reason: row.reason,
                owner,
                desired_json: row.desired_json,
                actual_json: row.actual_json,
                unmet_dependencies,
                policy_sha256: row.policy_sha256.as_deref().map(convert::bytes32).transpose()?,
                report_sequence: row.report_sequence.map(convert::unsigned).transpose()?,
                collected_at_ms: row.collected_at_ms.map(convert::unsigned).transpose()?,
                time_source,
                reported_at_ms: convert::unsigned(row.reported_at_ms)?,
            });
        }
        Ok(out)
    }

    /// Reads protection-floor state for every active (non-revoked, non-removed) device in the tenant, ordered by
    /// `device_id ASC`, without loading raw `compiled_policies.document` blobs (`MT-286` item 2).
    ///
    /// # Errors
    ///
    /// A database or stored-data decoding error.
    pub async fn protection_device_states(&mut self) -> Result<Vec<ProtectionDeviceState>, Error> {
        let rows = sqlx::query!(
            r#"SELECT d.id,
                      d.hostname,
                      d.site_id,
                      d.ring,
                      d.policy_schemas::text AS "policy_schemas_json!",
                      d.reported_policy_sha256,
                      c.sha256 AS "compiled_sha256?",
                      CASE WHEN d.reported_policy_sha256 IS NULL THEN d.policy_statement ELSE NULL END AS "policy_statement?",
                      d.policy_statement_id,
                      d.policy_statement_sha256,
                      dk.public_key AS "public_key?",
                      d.policy_refused_sha256,
                      d.policy_refused_settings::text AS "policy_refused_settings_json?",
                      d.policy_refused_count,
                      d.policy_refused_check,
                      d.policy_refused_detail,
                      d.policy_raised_settings::text AS "policy_raised_settings_json?",
                      d.patch_raised_settings::text AS "patch_raised_settings_json?",
                      t.state AS "trust_state?",
                      t.anchor_tenant_id AS "trust_anchor_tenant_id?",
                      t.root_key AS "trust_root_key?",
                      t.list_serial AS "trust_list_serial?",
                      t.list_expires_ms AS "trust_list_expires_ms?",
                      t.mark_ms AS "trust_mark_ms?",
                      t.enforces AS "trust_enforces?",
                      t.change_serial AS "trust_change_serial?",
                      round(extract(epoch FROM t.reported_at) * 1000)::bigint AS "trust_reported_ms?"
               FROM app.devices AS d
               LEFT JOIN app.compiled_policies AS c
                 ON c.tenant_id = d.tenant_id AND c.device_id = d.id
               LEFT JOIN app.device_keys AS dk
                 ON dk.tenant_id = d.tenant_id AND dk.device_id = d.id
               LEFT JOIN app.device_trust AS t
                 ON t.tenant_id = d.tenant_id AND t.device_id = d.id
               WHERE d.tenant_id = $1
                 AND d.revoked_at IS NULL
                 AND d.agent_removed_at IS NULL
               ORDER BY d.id ASC"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let trust = match (row.trust_state, row.trust_reported_ms) {
                (Some(state), Some(reported_ms)) => Some(
                    TrustRow {
                        state,
                        anchor_tenant_id: row.trust_anchor_tenant_id,
                        root_key: row.trust_root_key,
                        list_serial: row.trust_list_serial,
                        list_expires_ms: row.trust_list_expires_ms,
                        mark_ms: row.trust_mark_ms,
                        enforces: row.trust_enforces,
                        change_serial: row.trust_change_serial,
                        reported_ms,
                    }
                    .read()?,
                ),
                _ => None,
            };
            let policy_refused_count = row
                .policy_refused_count
                .map(|c| {
                    u32::try_from(c).map_err(|_| Error::new(ErrorKind::Invalid, "stored policy_refused_count negative"))
                })
                .transpose()?;
            out.push(ProtectionDeviceState {
                device_id: convert::id(row.id),
                hostname: row.hostname,
                site_id: convert::id(row.site_id),
                ring: parse_ring(&row.ring)?,
                policy_schemas: parse_policy_schemas_json(&row.policy_schemas_json)?,
                reported_policy_sha256: row.reported_policy_sha256.as_deref().map(convert::bytes32).transpose()?,
                compiled_sha256: row.compiled_sha256.as_deref().map(convert::bytes32).transpose()?,
                policy_statement: row.policy_statement,
                policy_statement_id: row.policy_statement_id,
                policy_statement_sha256: row.policy_statement_sha256,
                public_key: row.public_key.as_deref().map(convert::bytes32).transpose()?,
                policy_refused_sha256: row.policy_refused_sha256.as_deref().map(convert::bytes32).transpose()?,
                policy_refused_settings: row
                    .policy_refused_settings_json
                    .as_deref()
                    .map(parse_settings_json_array)
                    .transpose()?,
                policy_refused_count,
                policy_refused_check: row.policy_refused_check,
                policy_refused_detail: row.policy_refused_detail,
                policy_raised_settings: row
                    .policy_raised_settings_json
                    .as_deref()
                    .map(parse_settings_json_array)
                    .transpose()?,
                patch_raised_settings: row
                    .patch_raised_settings_json
                    .as_deref()
                    .map(parse_settings_json_array)
                    .transpose()?,
                trust,
            });
        }
        Ok(out)
    }

    /// Reads hostname and latest `device_trust` report for a batch of active devices in this tenant (`MT-287`).
    ///
    /// # Errors
    ///
    /// A database or stored-data decoding error.
    pub async fn device_protection_meta(
        &mut self,
        device_ids: &[Id],
    ) -> Result<BTreeMap<Id, DeviceProtectionMeta>, Error> {
        if device_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let uuids: Vec<sqlx::types::Uuid> = device_ids.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT d.id,
                      d.hostname,
                      t.state AS "trust_state?",
                      t.anchor_tenant_id AS "trust_anchor_tenant_id?",
                      t.root_key AS "trust_root_key?",
                      t.list_serial AS "trust_list_serial?",
                      t.list_expires_ms AS "trust_list_expires_ms?",
                      t.mark_ms AS "trust_mark_ms?",
                      t.enforces AS "trust_enforces?",
                      t.change_serial AS "trust_change_serial?",
                      round(extract(epoch FROM t.reported_at) * 1000)::bigint AS "trust_reported_ms?"
               FROM app.devices AS d
               LEFT JOIN app.device_trust AS t
                 ON t.tenant_id = d.tenant_id AND t.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = ANY($2)"#,
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = BTreeMap::new();
        for row in rows {
            let device_id = convert::id(row.id);
            let trust = match (row.trust_state, row.trust_reported_ms) {
                (Some(state), Some(reported_ms)) => Some(
                    TrustRow {
                        state,
                        anchor_tenant_id: row.trust_anchor_tenant_id,
                        root_key: row.trust_root_key,
                        list_serial: row.trust_list_serial,
                        list_expires_ms: row.trust_list_expires_ms,
                        mark_ms: row.trust_mark_ms,
                        enforces: row.trust_enforces,
                        change_serial: row.trust_change_serial,
                        reported_ms,
                    }
                    .read()?,
                ),
                _ => None,
            };
            out.insert(device_id.clone(), DeviceProtectionMeta { device_id, hostname: row.hostname, trust });
        }
        Ok(out)
    }
}
