//! Devices of a tenant: `/api/v1/tenants/{tenant_id}/devices` (`P1.3f` revocation; `P1.3` listing and
//! detail; PR-110, PR-111, PR-160, MT-100 to MT-106).
//!
//! Revoking a device sits behind `Action::RevokeDevice` (`super_admin` and `tenant_admin`, always requiring
//! fresh step-up, D-14 / MT-71). In one transaction it marks the device revoked, clears `connected`, ends all
//! unfinished jobs as `revoked` (erasing sealed secrets and leases), and writes one `device.revoke` entry in
//! the tenant's audit chain (or no entry if already revoked, MT-72). Immediately after commit it signals
//! [`crate::registry::ChannelRegistry::revoke_device`] so any live or superseded WebSocket connection closes
//! at once with `4403` (PR-110, PR-160).

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{AuditRecord, DeviceDetail, Hold, RevokedDevice};
use ownrmm_proto::api::{DeviceInfo, DeviceRing, EmptyRequest, SMALL_REQUEST_BYTES};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::channel::Capability;
use ownrmm_proto::encoding::{Id, hex_encode};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::FRAME_BYTES_TO_SERVER;

use crate::access::Granted;
use crate::authz::Facts;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// The name of the path parameter that names a device.
pub const DEVICE_PARAMETER: &str = "device_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The device a route's path names. A malformed identifier is `404 not_found`, matching an unknown or
/// foreign-tenant device (MT-65, MT-102).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn parse_ring(ring: &str) -> Result<DeviceRing, Refusal> {
    match ring {
        "canary" => Ok(DeviceRing::Canary),
        "standard" => Ok(DeviceRing::Standard),
        "critical" => Ok(DeviceRing::Critical),
        _ => Err(Refusal::Internal),
    }
}

pub(crate) fn device_info(detail: DeviceDetail) -> Result<DeviceInfo, Refusal> {
    let ring = parse_ring(&detail.summary.ring)?;
    let capabilities: BTreeMap<String, Capability> =
        json::decode(detail.capabilities_json.as_bytes(), FRAME_BYTES_TO_SERVER).map_err(|_| Refusal::Internal)?;
    let reported_policy_sha256 = detail.reported_policy_sha256.map(|bytes| hex_encode(&bytes));
    Ok(DeviceInfo {
        id: detail.summary.id,
        site_id: detail.summary.site,
        hostname: detail.summary.hostname,
        os_family: detail.summary.os_family,
        os_version: detail.summary.os_version,
        arch: detail.summary.arch,
        agent_version: detail.summary.agent_version,
        ring,
        connected: detail.summary.connected,
        enrolled_ms: detail.summary.enrolled_ms,
        last_seen_ms: detail.summary.last_seen_ms,
        revoked_ms: detail.summary.revoked_ms,
        enrollment_token_id: detail.enrollment_token,
        capabilities,
        reported_policy_sha256,
        last_protocol_version: detail.last_protocol_version,
    })
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/revoke`: permanently revokes a device, ends its
/// unfinished jobs as `revoked` (erasing sealed secrets), writes `device.revoke` on first revocation, and
/// closes any live or superseded agent channel at once with `4403` (PR-110, PR-111, PR-160, MT-71, MT-100,
/// MT-102, MT-105, MT-106).
pub async fn revoke(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_revoke(&state.0, granted, &parameters, request_body).await)
}

async fn try_revoke(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let detail = match change.tx.revoke_device(&device_id, now_ms).await.map_err(failed)? {
        RevokedDevice::Revoked { device, jobs_revoked } => {
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "device.revoke".to_owned(),
                target: Some(("device".to_owned(), Some(device.summary.id.clone()))),
                detail: BTreeMap::from([
                    ("jobs_revoked".to_owned(), Value::Int(i64::try_from(jobs_revoked).unwrap_or(i64::MAX))),
                    ("site_id".to_owned(), Value::Str(device.summary.site.as_str().to_owned())),
                ]),
            });
            device
        }
        RevokedDevice::AlreadyRevoked(device) => device,
        RevokedDevice::NotFound => return Err(Refusal::NotFound),
    };
    let channels = state.channels.clone();
    let close_tenant = tenant_id.clone();
    let close_device = detail.summary.id.clone();
    // Run channel closure inside the commit task immediately on COMMIT so an operator disconnect mid-commit
    // can never leave a revoked device's live or superseded channel open (PR-110, PR-160, TM-6, MT-102).
    change
        .commit_then(state, move || {
            let _ = channels.revoke_device(&close_tenant, &close_device);
        })
        .await?;
    let info = device_info(detail)?;
    Ok(respond::body(StatusCode::OK, &info))
}

#[cfg(test)]
mod tests {
    use ownrmm_db::DeviceSummaryRow;
    use ownrmm_proto::encoding::{Arch, OsFamily};

    use super::*;

    fn sample_detail(ring: &str, capabilities_json: &str, policy_sha256: Option<[u8; 32]>) -> DeviceDetail {
        DeviceDetail {
            summary: DeviceSummaryRow {
                id: Id::from_bytes([1; 16]),
                site: Id::from_bytes([2; 16]),
                hostname: Some("lab-win11".to_owned()),
                os_family: Some(OsFamily::Windows),
                os_version: Some("24H2".to_owned()),
                arch: Some(Arch::X86_64),
                agent_version: Some("0.1.0".to_owned()),
                ring: ring.to_owned(),
                connected: false,
                enrolled_ms: 1_700_000_000_000,
                last_seen_ms: Some(1_700_000_060_000),
                revoked_ms: Some(1_700_000_120_000),
            },
            enrollment_token: Some(Id::from_bytes([3; 16])),
            capabilities_json: capabilities_json.to_owned(),
            reported_policy_sha256: policy_sha256,
            last_protocol_version: Some(1),
        }
    }

    #[test]
    fn parse_ring_accepts_only_known_rings() {
        assert_eq!(parse_ring("canary"), Ok(DeviceRing::Canary));
        assert_eq!(parse_ring("standard"), Ok(DeviceRing::Standard));
        assert_eq!(parse_ring("critical"), Ok(DeviceRing::Critical));
        assert_eq!(parse_ring("other"), Err(Refusal::Internal));
    }

    #[test]
    fn device_info_converts_capabilities_policy_hash_rings_and_rejects_malformed_json() {
        let caps = r#"{"conpty":{"available":true,"value":"10.0.26100"},"tpm":{"available":false,"detail":"absent"}}"#;
        let policy_hash = [0xab; 32];
        let info = device_info(sample_detail("canary", caps, Some(policy_hash))).expect("DeviceInfo");
        assert_eq!(info.ring, DeviceRing::Canary);
        assert!(!info.connected);
        assert_eq!(info.revoked_ms, Some(1_700_000_120_000));
        assert_eq!(info.reported_policy_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(info.capabilities.len(), 2);
        assert_eq!(
            info.capabilities.get("conpty"),
            Some(&Capability { available: true, value: Some("10.0.26100".to_owned()), detail: None })
        );
        assert_eq!(
            info.capabilities.get("tpm"),
            Some(&Capability { available: false, value: None, detail: Some("absent".to_owned()) })
        );

        let critical = device_info(sample_detail("critical", "{}", None)).expect("critical");
        assert_eq!(critical.ring, DeviceRing::Critical);
        assert!(critical.capabilities.is_empty());
        assert_eq!(critical.reported_policy_sha256, None);

        assert_eq!(device_info(sample_detail("standard", "not-json", None)), Err(Refusal::Internal));
        assert_eq!(device_info(sample_detail("unknown", "{}", None)), Err(Refusal::Internal));
    }
}
