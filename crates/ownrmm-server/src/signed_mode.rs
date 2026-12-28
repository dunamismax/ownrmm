//! What each PC says about signed-script mode, and how it is counted (`docs/spec/multi-tenancy.md`, `MT-165`;
//! `docs/spec/signed-intent.md`, `SI-38`).
//!
//! Everything here is a PC's own word about itself, set beside what the server knows. It decides what an operator is
//! shown and which list is sent, and never what a PC may be sent to run.

use axum::Extension;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{StoredTrustReport, TenantSigning};
use ownrmm_proto::api::{DeviceSignedModeInfo, TenantSignedModeInfo};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{Containment, Reported, containment};
use ownrmm_proto::sign::{KeyFamily, PublicKey};

use crate::access::Granted;
use crate::authz::Facts;
use crate::devices::DEVICE_PARAMETER;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::trust_changes::change_info;

/// What a tenant has stored that a PC's report is set beside.
struct Beside {
    tenant: Id,
    root: Option<PublicKey>,
    serial: Option<u64>,
}

impl Beside {
    fn new(tenant: Id, signing: Option<&TenantSigning>) -> Self {
        let root = signing.and_then(|signing| PublicKey::from_bytes(KeyFamily::TenantRoot, &signing.root_key).ok());
        Self { tenant, serial: root.as_ref().and(signing).map(|signing| signing.serial), root }
    }

    fn state(&self, stored: Option<&StoredTrustReport>, now_ms: u64) -> Containment {
        let reported = stored.map_or(Reported::Nothing, |stored| stored.report.reported());
        containment(&self.tenant, self.root.as_ref(), reported, now_ms)
    }

    /// Whether the list that the PC holds is the tenant's newest. `None` when it holds none, or none of this root key.
    fn newest(&self, stored: Option<&StoredTrustReport>) -> Option<bool> {
        let anchor = stored?.report.anchor.as_ref()?;
        let own = anchor.tenant_id == self.tenant && anchor.root.0 == self.root.as_ref()?.to_bytes();
        let held = anchor.list_serial.filter(|_| own)?;
        self.serial.map(|newest| held >= newest)
    }

    /// Whether a PC reports enforcing the protection floor under this tenant's current root key (`PF-22`, `MT-286`).
    fn enforces_protection(&self, stored: Option<&StoredTrustReport>, now_ms: u64) -> bool {
        self.state(stored, now_ms) == Containment::Contained
            && stored
                .and_then(|stored| stored.report.anchor.as_ref())
                .is_some_and(|anchor| anchor.enforces.iter().any(|name| name == "protection"))
    }
}

/// Whether a PC's latest trust report satisfies `PF-22` (`Containment::Contained` and enforcing `"protection"`).
pub(crate) fn enforces_protection(
    tenant: &Id,
    signing: Option<&TenantSigning>,
    stored: Option<&StoredTrustReport>,
    now_ms: u64,
) -> bool {
    Beside::new(tenant.clone(), signing).enforces_protection(stored, now_ms)
}

/// Whether a PC may be sent the tenant's list (`PR-201`): unless its last report shows that it has it, that it is not in
/// the mode, or that it trusts another root key or tenant.
pub(crate) fn wants_list(tenant: &Id, signing: &TenantSigning, stored: Option<&StoredTrustReport>) -> bool {
    let Some(stored) = stored else { return true };
    match stored.report.reported() {
        Reported::Nothing => true,
        Reported::NoAnchor | Reported::NoRecord => false,
        Reported::Anchor(anchor) => {
            anchor.tenant_id == *tenant
                && anchor.root.0 == signing.root_key
                && anchor.list_serial.is_none_or(|held| held < signing.serial)
        }
    }
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_none_or(str::is_empty) { Ok(()) } else { Err(Refusal::BadRequest) }
}

/// `GET /api/v1/tenants/{tenant_id}/signed-mode`: how many PCs are in each state (`MT-165`, item 4).
pub async fn tenant(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let reports = reading.tx.trust_reports().await.map_err(failed)?;
    drop(reading);

    let beside = Beside::new(tenant, settings.as_ref().and_then(|settings| settings.signing.as_ref()));
    let now_ms = state.wall.now_ms();
    let mut info = TenantSignedModeInfo::default();
    for stored in &reports {
        let count = match beside.state(stored.as_ref(), now_ms) {
            Containment::Unknown => &mut info.unknown,
            Containment::NotInMode => &mut info.not_in_mode,
            Containment::NeedsRepair => &mut info.needs_repair,
            Containment::OtherAnchor => &mut info.other_anchor,
            Containment::NotEnforcing => &mut info.not_enforcing,
            Containment::NoKeyList => &mut info.no_key_list,
            Containment::Contained => &mut info.contained,
        };
        *count = count.saturating_add(1);
        if beside.newest(stored.as_ref()) == Some(false) {
            info.older_list = info.older_list.saturating_add(1);
        }
        if beside.enforces_protection(stored.as_ref(), now_ms) {
            info.protection_enforced = info.protection_enforced.saturating_add(1);
        }
    }
    Ok(respond::body(StatusCode::OK, &info))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/signed-mode`: what one PC says (`MT-165`, item 4).
pub async fn device(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_device(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_device(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let device_id = parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let detail = reading.tx.device_detail(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let stored = reading.tx.device_trust_report(&device_id).await.map_err(failed)?;
    let change = reading.tx.device_trust_change(&device_id).await.map_err(failed)?;
    drop(reading);

    let now_ms = state.wall.now_ms();
    let signing = settings.as_ref().and_then(|settings| settings.signing.as_ref());
    let beside = Beside::new(tenant.clone(), signing);
    let stored = stored.as_ref();
    let named = (device_id, detail.summary.hostname.unwrap_or_default(), None);
    let anchor = stored.and_then(|stored| stored.report.anchor.as_ref());
    Ok(respond::body(
        StatusCode::OK,
        &DeviceSignedModeInfo {
            state: beside.state(stored, now_ms),
            enforces_protection: beside.enforces_protection(stored, now_ms),
            reported_ms: stored.map(|stored| stored.reported_at_ms),
            list_serial: anchor.and_then(|anchor| anchor.list_serial),
            list_expires_ms: anchor.and_then(|anchor| anchor.list_expires_ms),
            newest_list: beside.newest(stored),
            mark_ms: anchor.map(|anchor| anchor.mark_ms),
            change: change.map(|change| change_info(&tenant, signing, named, change, stored, now_ms)),
        },
    ))
}
