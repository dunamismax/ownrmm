//! Every route the server has, in two tables: one for each listener (D-16).
//!
//! A route exists because it is in [`agent_routes`] or [`operator_routes`], and for no other reason: each
//! listener's router is built from its table and from nothing else. The tests read the same tables, so a
//! route added here is at once among those that are asked for on the other listener and must answer `404`
//! there (TM-12).
//!
//! The agent origin has `/v1/agent/*` and nothing else (PR-7); the operator API has `/healthz` and, from
//! `P1.2`, `/api/*`. A unit test holds both tables to that.

use std::fmt;

use axum::handler::Handler;
use axum::http::Method;
use axum::middleware::from_fn;
use axum::routing::{MethodFilter, MethodRouter, on};

use crate::access::{Access, gate};
use crate::authz::Action;
use crate::state::AppState;
use crate::{
    account, alert_routes, alerts, audit_log, backups, channel, compliance, devices, enroll, enrollment_tokens,
    exports, fleet, health, installs, inventory, jobs, library, operators, patch_compliance, policy_api, protection,
    releases, remote_access, restarts, rollouts, rules, setup, signature_withdrawals, signed_mode, signin, signing,
    signing_rules, sites, stream, tenants, terminal_policy, terminal_route, trust_changes, update_decisions,
    update_views,
};

/// The methods a route may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verb {
    /// Reads. Also answers `HEAD`.
    Get,
    /// Creates, or does.
    Post,
    /// Replaces.
    Put,
    /// Changes.
    Patch,
    /// Removes.
    Delete,
}

impl Verb {
    /// The HTTP method.
    #[must_use]
    pub fn method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Patch => Method::PATCH,
            Self::Delete => Method::DELETE,
        }
    }

    fn filter(self) -> MethodFilter {
        match self {
            Self::Get => MethodFilter::GET,
            Self::Post => MethodFilter::POST,
            Self::Put => MethodFilter::PUT,
            Self::Patch => MethodFilter::PATCH,
            Self::Delete => MethodFilter::DELETE,
        }
    }
}

/// One route: a method, a path template, what it asks of its caller, and what answers it.
pub struct Route {
    /// The method.
    pub verb: Verb,
    /// The path, in axum's template form: `/api/v1/tenants/{tenant_id}`.
    pub path: &'static str,
    /// What the route asks of whoever calls it (MT-64). The gate that enforces it is part of the route.
    pub access: Access,
    pub(crate) handler: MethodRouter<AppState>,
}

impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route")
            .field("verb", &self.verb)
            .field("path", &self.path)
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

/// A route. The handler is registered for `verb` and for no other method, so a table's row cannot say one
/// method while the router serves another, and behind the gate for `access`, so a row cannot name one
/// permission while the handler is reached under another.
pub(crate) fn route<H, T>(verb: Verb, path: &'static str, access: Access, handler: H) -> Route
where
    H: Handler<T, AppState>,
    T: 'static,
{
    let gated = on(verb.filter(), handler).layer(from_fn(move |request, next| gate(access, request, next)));
    Route { verb, path, access, handler: gated }
}

/// The agent API's routes (MT-101, PR-162): enrollment (`P1.3d`), the channel (`P1.3e`) and release downloads (`P4.5s`).
#[must_use]
pub fn agent_routes() -> Vec<Route> {
    vec![
        route(Verb::Post, "/v1/agent/enroll", Access::Open, enroll::enroll),
        route(Verb::Get, "/v1/agent/channel", Access::Open, channel::upgrade),
        route(Verb::Get, "/v1/agent/releases/{sha256}", Access::Open, releases::download),
    ]
}

/// The operator API's routes.
#[must_use]
pub fn operator_routes() -> Vec<Route> {
    use Access::{Open, Session};
    let action = Access::Action;
    vec![
        route(Verb::Get, "/healthz", Open, health::healthz),
        // Signing in, and the operator's own session.
        route(Verb::Post, "/api/v1/session", Open, signin::sign_in),
        route(Verb::Post, "/api/v1/session/passkey/options", Open, signin::passkey_options),
        route(Verb::Post, "/api/v1/session/passkey", Open, signin::passkey_sign_in),
        route(Verb::Get, "/api/v1/session", Session, signin::show),
        route(Verb::Delete, "/api/v1/session", Session, signin::sign_out),
        route(Verb::Post, "/api/v1/session/activity", Session, signin::activity),
        route(Verb::Post, "/api/v1/session/step-up", Session, signin::step_up),
        route(Verb::Post, "/api/v1/session/step-up/passkey/options", Session, signin::step_up_passkey_options),
        route(Verb::Post, "/api/v1/session/step-up/passkey", Session, signin::step_up_passkey),
        // The operator's own credentials and factors (OA-36 to OA-40, OA-70).
        route(Verb::Get, "/api/v1/account/factors", Session, account::factors),
        route(Verb::Put, "/api/v1/account/password", action(Action::ChangeOwnCredentials), account::change_password),
        route(
            Verb::Post,
            "/api/v1/account/passkeys/options",
            action(Action::ChangeOwnCredentials),
            account::passkey_options,
        ),
        route(Verb::Post, "/api/v1/account/passkeys", action(Action::ChangeOwnCredentials), account::passkey),
        route(
            Verb::Post,
            "/api/v1/account/passkeys/confirm",
            action(Action::ChangeOwnCredentials),
            account::passkey_confirm,
        ),
        route(
            Verb::Delete,
            "/api/v1/account/passkeys/{passkey_id}",
            action(Action::ChangeOwnCredentials),
            account::remove_passkey,
        ),
        route(Verb::Post, "/api/v1/account/totp", action(Action::ChangeOwnCredentials), account::totp_begin),
        route(Verb::Put, "/api/v1/account/totp", action(Action::ChangeOwnCredentials), account::totp_confirm),
        // Operators, as a `super_admin` sees and manages them (OA-70). Seeing them is a row of its own, which
        // asks for no step-up (OA-24, OA-76).
        route(Verb::Get, "/api/v1/operators", action(Action::SeeOperators), operators::list),
        route(Verb::Post, "/api/v1/operators", action(Action::ManageOperators), operators::create),
        route(Verb::Get, "/api/v1/operators/{operator_id}", action(Action::SeeOperators), operators::show),
        route(Verb::Put, "/api/v1/operators/{operator_id}", action(Action::ManageOperators), operators::change),
        route(
            Verb::Post,
            "/api/v1/operators/{operator_id}/setup-token",
            action(Action::ManageOperators),
            operators::issue_setup_token,
        ),
        // Setting one's own credentials with a setup token, which is these routes' authentication (OA-29).
        route(Verb::Post, "/api/v1/setup/passkey/options", Open, setup::passkey_options),
        route(Verb::Post, "/api/v1/setup/passkey", Open, setup::passkey),
        route(Verb::Post, "/api/v1/setup/passkey/confirm", Open, setup::passkey_confirm),
        route(Verb::Post, "/api/v1/setup/password", Open, setup::password),
        route(Verb::Post, "/api/v1/setup/password/confirm", Open, setup::password_confirm),
        // The signing tool on an operator's own PC. The code it carries is these routes' authentication (MT-164, MT-288).
        route(Verb::Post, "/api/v1/signing/open", Open, signing::open),
        route(Verb::Post, "/api/v1/signing/submit", Open, signing::submit),
        route(Verb::Post, "/api/v1/signing/submit-rule", Open, signing_rules::submit),
        route(Verb::Post, "/api/v1/signing/submit-protection", Open, protection::submit_protection),
        route(Verb::Post, "/api/v1/signing/withdraw", Open, signature_withdrawals::store_by_code),
        // Tenants, sites, enrollment tokens and who may open them (MT-100).
        route(Verb::Get, "/api/v1/tenants", action(Action::ReadAcrossTenants), tenants::list),
        route(Verb::Post, "/api/v1/tenants", action(Action::CreateTenant), tenants::create),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}", action(Action::SeeDevices), tenants::show),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/archive", action(Action::ArchiveTenant), tenants::archive),
        route(Verb::Put, "/api/v1/tenants/{tenant_id}/roles", action(Action::ManageTenantRoles), tenants::set_role),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/sites", action(Action::SeeDevices), sites::list),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/sites", action(Action::ManageTenantObjects), sites::create),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/sites/{site_id}", action(Action::SeeDevices), sites::show),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/sites/{site_id}",
            action(Action::ManageTenantObjects),
            sites::rename,
        ),
        route(
            Verb::Delete,
            "/api/v1/tenants/{tenant_id}/sites/{site_id}",
            action(Action::ManageTenantObjects),
            sites::delete,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/enrollment-tokens",
            action(Action::ManageEnrollmentTokens),
            enrollment_tokens::list,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/enrollment-tokens",
            action(Action::ManageEnrollmentTokens),
            enrollment_tokens::create,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}",
            action(Action::ManageEnrollmentTokens),
            enrollment_tokens::show,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}/revoke",
            action(Action::ManageEnrollmentTokens),
            enrollment_tokens::revoke,
        ),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/devices", action(Action::SeeDevices), devices::list),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}", action(Action::SeeDevices), devices::show),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/revoke",
            action(Action::RevokeDevice),
            devices::revoke,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall",
            action(Action::UninstallAgent),
            devices::uninstall,
        ),
        // The interactive terminal (RT-43, MT-159), and who may open one (MT-162).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/terminal",
            action(Action::OpenTerminal),
            terminal_route::open,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/terminal-policy",
            action(Action::SeeDevices),
            terminal_policy::show,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/terminal-policy",
            action(Action::ChangeTenantSettings),
            terminal_policy::change,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/uninstall-history",
            action(Action::SeeDevices),
            devices::uninstall_history,
        ),
        // Policies, assignments, preview, tags and device placement (MT-63, MT-116 to MT-120).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/policies",
            action(Action::SeePolicies),
            policy_api::list_policies,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/policies",
            action(Action::EditPolicy),
            policy_api::create_policy,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/policies/preview",
            action(Action::EditPolicy),
            policy_api::preview_policy_change,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/policies/{policy_id}",
            action(Action::SeePolicies),
            policy_api::show_policy,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/policies/{policy_id}",
            action(Action::EditPolicy),
            policy_api::update_policy,
        ),
        route(
            Verb::Delete,
            "/api/v1/tenants/{tenant_id}/policies/{policy_id}",
            action(Action::EditPolicy),
            policy_api::delete_policy,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/policy-assignments",
            action(Action::SeePolicies),
            policy_api::list_assignments,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/policy-assignments",
            action(Action::EditPolicy),
            policy_api::assign_policy,
        ),
        route(
            Verb::Delete,
            "/api/v1/tenants/{tenant_id}/policy-assignments/{assignment_id}",
            action(Action::EditPolicy),
            policy_api::delete_assignment,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy",
            action(Action::SeePolicies),
            policy_api::show_device_policy,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/placement",
            action(Action::SeePolicies),
            policy_api::show_device_placement,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/placement",
            action(Action::PlaceDevice),
            policy_api::update_device_placement,
        ),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/tags", action(Action::SeeDevices), policy_api::list_tags),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/tags",
            action(Action::ManageTenantObjects),
            policy_api::create_tag,
        ),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/tags/{tag_id}", action(Action::SeeDevices), policy_api::show_tag),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/tags/{tag_id}",
            action(Action::ManageTenantObjects),
            policy_api::update_tag,
        ),
        route(
            Verb::Delete,
            "/api/v1/tenants/{tenant_id}/tags/{tag_id}",
            action(Action::ManageTenantObjects),
            policy_api::delete_tag,
        ),
        // Global policy routes (MT-63, MT-116, MT-119): super_admin alone; step-up conditional on weakening.
        route(
            Verb::Get,
            "/api/v1/policies/global/{family}",
            action(Action::EditGlobalLibraryAndPolicy),
            policy_api::show_global_policy,
        ),
        route(
            Verb::Post,
            "/api/v1/policies/global/{family}/preview",
            action(Action::EditGlobalLibraryAndPolicy),
            policy_api::preview_global_policy,
        ),
        route(
            Verb::Put,
            "/api/v1/policies/global/{family}",
            action(Action::EditGlobalLibraryAndPolicy),
            policy_api::update_global_policy,
        ),
        // Decisions on Windows updates, exceptions, and what devices were offered (MT-183, MT-188).
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/updates", action(Action::SeeDevices), update_views::tenant),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/updates/hold", action(Action::SeeDevices), update_views::holds),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/updates/agents",
            action(Action::SeeDevices),
            update_views::agents,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/updates",
            action(Action::SeeDevices),
            update_views::device,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/updates/install",
            action(Action::DecideUpdate),
            installs::install,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/restart",
            action(Action::RequestReboot),
            restarts::restart,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/update-decisions",
            action(Action::SeeDevices),
            update_decisions::list,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/update-decisions/preview",
            action(Action::DecideUpdate),
            update_decisions::preview,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/update-decisions",
            action(Action::DecideUpdate),
            update_decisions::decide,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/update-decisions/{decision_id}/withdraw",
            action(Action::DecideUpdate),
            update_decisions::withdraw,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/update-exceptions",
            action(Action::SeeDevices),
            update_decisions::list_exceptions,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/update-exceptions",
            action(Action::DecideUpdate),
            update_decisions::create_exception,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/patch-targets",
            action(Action::SeeDevices),
            update_decisions::get_patch_targets,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/patch-targets",
            action(Action::ChangeTenantSettings),
            update_decisions::set_patch_targets,
        ),
        route(
            Verb::Get,
            "/api/v1/update-decisions/global",
            action(Action::EditGlobalLibraryAndPolicy),
            update_decisions::list_global,
        ),
        route(
            Verb::Post,
            "/api/v1/update-decisions/global/preview",
            action(Action::EditGlobalLibraryAndPolicy),
            update_decisions::preview_global,
        ),
        route(
            Verb::Post,
            "/api/v1/update-decisions/global",
            action(Action::EditGlobalLibraryAndPolicy),
            update_decisions::decide_global,
        ),
        route(
            Verb::Post,
            "/api/v1/update-decisions/global/{decision_id}/withdraw",
            action(Action::EditGlobalLibraryAndPolicy),
            update_decisions::withdraw_global,
        ),
        // The rollouts of the agent's releases (MT-193, MT-194, UP-32 to UP-41).
        route(Verb::Get, "/api/v1/agent-releases", action(Action::RollOutAgent), rollouts::releases),
        route(Verb::Get, "/api/v1/agent-rollouts", action(Action::RollOutAgent), rollouts::list),
        route(Verb::Post, "/api/v1/agent-rollouts/preview", action(Action::RollOutAgent), rollouts::preview),
        route(Verb::Post, "/api/v1/agent-rollouts", action(Action::RollOutAgent), rollouts::start),
        route(Verb::Get, "/api/v1/agent-rollouts/{rollout_id}", action(Action::RollOutAgent), rollouts::detail),
        route(
            Verb::Get,
            "/api/v1/agent-rollouts/{rollout_id}/targets",
            action(Action::RollOutAgent),
            rollouts::targets,
        ),
        route(Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/pause", action(Action::RollOutAgent), rollouts::pause),
        route(Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/resume", action(Action::RollOutAgent), rollouts::resume),
        route(Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/end", action(Action::RollOutAgent), rollouts::end),
        route(
            Verb::Post,
            "/api/v1/agent-rollouts/{rollout_id}/set-aside",
            action(Action::RollOutAgent),
            rollouts::set_aside,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/agent-update",
            action(Action::SeeDevices),
            rollouts::of_device,
        ),
        // Endpoint inventory and tenant-scoped software search (MT-107 to MT-110, IN-1 to IN-15).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory",
            action(Action::SeeDevices),
            inventory::device,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}",
            action(Action::SeeDevices),
            inventory::section,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}/history",
            action(Action::SeeDevices),
            inventory::history,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/inventory/software",
            action(Action::SeeDevices),
            inventory::software_search,
        ),
        // Tenant script library (MT-70, MT-71, PR-150).
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/scripts", action(Action::ReadScriptText), library::list),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/scripts", action(Action::EditTenantLibrary), library::create),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/scripts/{script_id}",
            action(Action::ReadScriptText),
            library::show,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions",
            action(Action::ReadScriptText),
            library::list_versions,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions",
            action(Action::EditTenantLibrary),
            library::create_version,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}",
            action(Action::ReadScriptText),
            library::show_version,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}/approval",
            action(Action::EditTenantLibrary),
            library::set_approval,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/scripts/{script_id}/archive",
            action(Action::EditTenantLibrary),
            library::archive,
        ),
        // Global script library (MT-45, MT-70, MT-71, MT-95, MT-99, PR-150).
        // Reads resolve the operator's effective `ReadScriptText` role atomically on a `PlatformTx`
        // snapshot; edits and approval require `super_admin` + fresh step-up (`EditGlobalLibraryAndPolicy`).
        route(Verb::Get, "/api/v1/scripts", Session, library::global_list),
        route(Verb::Post, "/api/v1/scripts", action(Action::EditGlobalLibraryAndPolicy), library::global_create),
        route(Verb::Get, "/api/v1/scripts/{script_id}", Session, library::global_show),
        route(Verb::Get, "/api/v1/scripts/{script_id}/versions", Session, library::global_list_versions),
        route(
            Verb::Post,
            "/api/v1/scripts/{script_id}/versions",
            action(Action::EditGlobalLibraryAndPolicy),
            library::global_create_version,
        ),
        route(Verb::Get, "/api/v1/scripts/{script_id}/versions/{version_id}", Session, library::global_show_version),
        route(
            Verb::Put,
            "/api/v1/scripts/{script_id}/versions/{version_id}/approval",
            action(Action::EditGlobalLibraryAndPolicy),
            library::global_set_approval,
        ),
        route(
            Verb::Post,
            "/api/v1/scripts/{script_id}/archive",
            action(Action::EditGlobalLibraryAndPolicy),
            library::global_archive,
        ),
        // Rules: schedules, enrollment scripts and triggered remediations (MT-155).
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/rules", action(Action::SeeJobs), rules::list),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/rules", action(Action::EditSchedule), rules::create),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/rules/{rule_id}", action(Action::SeeJobs), rules::show),
        route(Verb::Put, "/api/v1/tenants/{tenant_id}/rules/{rule_id}", action(Action::EditSchedule), rules::save),
        route(Verb::Delete, "/api/v1/tenants/{tenant_id}/rules/{rule_id}", action(Action::EditSchedule), rules::delete),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/rules/{rule_id}/enable",
            action(Action::EditSchedule),
            rules::enable,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/rules/{rule_id}/disable",
            action(Action::EditSchedule),
            rules::disable,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/rules/{rule_id}/signing-requests",
            action(Action::EditSchedule),
            signing_rules::prepare,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/rules/{rule_id}/sign",
            action(Action::EditSchedule),
            signing_rules::sign,
        ),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/rules/{rule_id}/runs", action(Action::SeeJobs), rules::runs),
        // Tenant jobs (MT-70, MT-71, MT-91, MT-99, PR-69 to PR-90, PR-135, PR-144, PR-150, PR-153 to PR-158).
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/jobs", action(Action::SeeJobs), jobs::list),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/jobs", action(Action::RunApprovedScript), jobs::run_library),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/jobs/ad-hoc", action(Action::RunAdHocScript), jobs::run_ad_hoc),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/jobs/{job_id}", action(Action::SeeJobs), jobs::show),
        // Runs that wait for an operator's signatures, and who may sign (MT-163, MT-164).
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/signing-requests",
            action(Action::RunApprovedScript),
            signing::prepare,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/signing-requests/ad-hoc",
            action(Action::RunAdHocScript),
            signing::prepare_ad_hoc,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}",
            action(Action::RunApprovedScript),
            signing::show_request,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}/run",
            action(Action::RunApprovedScript),
            signing::run,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}/cancel",
            action(Action::RunApprovedScript),
            signing::cancel,
        ),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/signing", action(Action::SeeDevices), signing::show_keys),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/signing",
            action(Action::ChangeTenantSettings),
            signing::store_keys,
        ),
        // What each PC says about signed-script mode (MT-165).
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/signed-mode", action(Action::SeeDevices), signed_mode::tenant),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/signed-mode",
            action(Action::ChangeTenantSettings),
            signing::require,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/signed-mode",
            action(Action::SeeDevices),
            signed_mode::device,
        ),
        // Protection floor status, signed exceptions, per-PC policy statements, and signing requests (`MT-285`, `MT-286`, `MT-288`).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/protection-exceptions",
            action(Action::SeePolicies),
            protection::show_status,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/protection-exceptions",
            action(Action::ChangeTenantSettings),
            protection::put_exceptions,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests",
            action(Action::ChangeTenantSettings),
            protection::prepare_exceptions,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests/{request_id}/apply",
            action(Action::ChangeTenantSettings),
            protection::apply_exceptions,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement",
            action(Action::EditPolicy),
            protection::post_policy_statement,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests",
            action(Action::EditPolicy),
            protection::prepare_policy_statement,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests/{request_id}/apply",
            action(Action::EditPolicy),
            protection::apply_policy_statement,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests",
            action(Action::UninstallAgent),
            protection::prepare_remove_agent,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests/{request_id}/apply",
            action(Action::UninstallAgent),
            protection::apply_remove_agent,
        ),
        // Trust changes that a root holder signed (MT-174, MT-175).
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/trust-changes", action(Action::SeeDevices), trust_changes::list),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/trust-changes/pcs",
            action(Action::SeeDevices),
            trust_changes::pcs,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/trust-changes",
            action(Action::ChangeTenantSettings),
            trust_changes::store,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/trust-changes/{device_id}/cancel",
            action(Action::ChangeTenantSettings),
            trust_changes::cancel,
        ),
        // What operators took back (MT-177).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/signature-withdrawals",
            action(Action::CancelJob),
            signature_withdrawals::list,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/signature-withdrawals/statements",
            action(Action::CancelJob),
            signature_withdrawals::statements,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/signature-withdrawals",
            action(Action::CancelJob),
            signature_withdrawals::store,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/signature-withdrawals/code",
            action(Action::CancelJob),
            signature_withdrawals::make_code,
        ),
        route(Verb::Post, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/cancel", action(Action::CancelJob), jobs::cancel),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/jobs/{job_id}/output",
            action(Action::ReadJobOutput),
            jobs::output,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream",
            action(Action::ReadJobOutput),
            stream::job_output_stream,
        ),
        // Fleet view across active tenants (MT-44, MT-100: super_admin uses x_sa_devices; others merge
        // sequentially over assigned active tenants under SeeDevices).
        route(Verb::Get, "/api/v1/fleet/devices", Session, fleet::devices),
        // Defender compliance matrix & per-device compliance detail (DF-56, DF-65, MT-127 to MT-129).
        route(Verb::Get, "/api/v1/fleet/compliance/defender", Session, compliance::fleet_defender),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/compliance/defender",
            action(Action::SeeDevices),
            compliance::tenant_defender,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/compliance",
            action(Action::SeeDevices),
            compliance::device_defender,
        ),
        // Patch compliance rollups, device drilldown, pending reboots, and per-device history (MT-293 to MT-297).
        route(Verb::Get, "/api/v1/patch-compliance/summary", Session, patch_compliance::fleet_summary),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/patch-compliance/summary",
            action(Action::SeeDevices),
            patch_compliance::tenant_summary,
        ),
        route(Verb::Get, "/api/v1/patch-compliance/devices", Session, patch_compliance::fleet_devices),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/patch-compliance/devices",
            action(Action::SeeDevices),
            patch_compliance::tenant_devices,
        ),
        route(Verb::Get, "/api/v1/patch-compliance/pending-reboots", Session, patch_compliance::fleet_pending_reboots),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/patch-compliance/pending-reboots",
            action(Action::SeeDevices),
            patch_compliance::tenant_pending_reboots,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/patch-history",
            action(Action::SeeDevices),
            patch_compliance::device_history,
        ),
        // Frozen-scope CSV & PDF exports (MT-298 to MT-303, WU-109, TM-36, IN-12, IN-13).
        route(Verb::Get, "/api/v1/patch-compliance/export", Session, exports::fleet_patch_compliance),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/patch-compliance/export",
            action(Action::ExportReports),
            exports::tenant_patch_compliance,
        ),
        route(Verb::Get, "/api/v1/fleet/compliance/defender/export", Session, exports::fleet_defender_compliance),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/compliance/defender/export",
            action(Action::ExportReports),
            exports::tenant_defender_compliance,
        ),
        route(Verb::Get, "/api/v1/fleet/inventory/export", Session, exports::fleet_inventory),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/inventory/export",
            action(Action::ExportReports),
            exports::tenant_inventory,
        ),
        // Duplicati backup monitoring, device detail, fleet/tenant overviews, and settings (BK-18 to BK-28, AL-47, MT-304 to MT-309).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/backup",
            action(Action::SeeDevices),
            backups::device,
        ),
        route(Verb::Get, "/api/v1/backups/summary", Session, backups::fleet_summary),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/backups/summary",
            action(Action::SeeDevices),
            backups::tenant_summary,
        ),
        route(Verb::Get, "/api/v1/backups/devices", Session, backups::fleet_devices),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/backups/devices",
            action(Action::SeeDevices),
            backups::tenant_devices,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/backups/settings",
            action(Action::SeeDevices),
            backups::get_settings,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/backups/settings",
            action(Action::ManageTenantObjects),
            backups::put_settings,
        ),
        // Incident tracking & operator alert routes (AL-9, AL-19, AL-20, MT-131, MT-133, MT-134).
        route(Verb::Get, "/api/v1/fleet/alerts", Session, alerts::fleet_list),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/alerts", action(Action::SeeDevices), alerts::tenant_list),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}", action(Action::SeeDevices), alerts::show),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/members",
            action(Action::SeeDevices),
            alerts::members,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge",
            action(Action::AcknowledgeAlert),
            alerts::acknowledge,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries",
            action(Action::SeeDevices),
            alerts::deliveries,
        ),
        // Tenant alert routes & synchronous test-send (AL-31 to AL-35, MT-138).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/alert-routes",
            action(Action::ManageTenantObjects),
            alert_routes::list,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/alert-routes",
            action(Action::ManageTenantObjects),
            alert_routes::create,
        ),
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}",
            action(Action::ManageTenantObjects),
            alert_routes::show,
        ),
        route(
            Verb::Patch,
            "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}",
            action(Action::ManageTenantObjects),
            alert_routes::update,
        ),
        route(
            Verb::Delete,
            "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}",
            action(Action::ManageTenantObjects),
            alert_routes::delete,
        ),
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test",
            action(Action::ManageTenantObjects),
            alert_routes::test_send,
        ),
        // Tenant remote-access allowlist and RustDesk relay policy (MT-143 to MT-145, AL-43, AL-44, D-19).
        route(
            Verb::Get,
            "/api/v1/tenants/{tenant_id}/remote-access-policy",
            action(Action::SeeDevices),
            remote_access::show,
        ),
        route(
            Verb::Put,
            "/api/v1/tenants/{tenant_id}/remote-access-policy",
            action(Action::ChangeTenantSettings),
            remote_access::update,
        ),
        // Audited RustDesk connect launch request (`MT-273` to `MT-275`, `P4.1b`).
        route(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/rustdesk/connect",
            action(Action::StartRustDesk),
            remote_access::connect,
        ),
        // The audit chains.
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/audit", action(Action::ReadTenantAudit), audit_log::tenant),
        route(Verb::Get, "/api/v1/audit", action(Action::ReadAcrossTenants), audit_log::platform),
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn tm_12_the_two_tables_share_no_route_and_each_keeps_to_its_own_paths() {
        let agent: Vec<_> = agent_routes().iter().map(|route| (route.verb, route.path)).collect();
        let operator: Vec<_> = operator_routes().iter().map(|route| (route.verb, route.path)).collect();

        // PR-7: everything under the agent origin is under `/v1/agent/`.
        for (_, path) in &agent {
            assert!(path.starts_with("/v1/agent/"), "{path} is not an agent path");
        }
        // The operator API is `/healthz` and `/api/`, and never anything an agent could be routed to.
        for (_, path) in &operator {
            assert!(*path == "/healthz" || path.starts_with("/api/"), "{path} is not an operator path");
            assert!(!path.starts_with("/v1/agent"), "{path} is an agent path on the operator listener");
        }
        // No path is in both tables, under any method.
        let agent_paths: BTreeSet<_> = agent.iter().map(|(_, path)| *path).collect();
        let operator_paths: BTreeSet<_> = operator.iter().map(|(_, path)| *path).collect();
        assert!(agent_paths.is_disjoint(&operator_paths));
        // No row is repeated: axum would refuse to build the router, when the server starts.
        for table in [&agent, &operator] {
            let unique: BTreeSet<_> = table.iter().collect();
            assert_eq!(unique.len(), table.len(), "a route is listed twice");
        }
        assert!(operator.contains(&(Verb::Get, "/healthz")));
    }

    #[test]
    fn mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant() {
        use crate::access::TENANT_PARAMETER;
        use crate::authz::Section;

        /// Every open route of the operator API, and nothing else is open (OA-70, OA-87, MT-164, MT-288).
        const OPEN: [(Verb, &str); 14] = [
            (Verb::Get, "/healthz"),
            (Verb::Post, "/api/v1/session"),
            (Verb::Post, "/api/v1/session/passkey/options"),
            (Verb::Post, "/api/v1/session/passkey"),
            (Verb::Post, "/api/v1/setup/passkey/options"),
            (Verb::Post, "/api/v1/setup/passkey"),
            (Verb::Post, "/api/v1/setup/passkey/confirm"),
            (Verb::Post, "/api/v1/setup/password"),
            (Verb::Post, "/api/v1/setup/password/confirm"),
            (Verb::Post, "/api/v1/signing/open"),
            (Verb::Post, "/api/v1/signing/submit"),
            (Verb::Post, "/api/v1/signing/submit-rule"),
            (Verb::Post, "/api/v1/signing/submit-protection"),
            (Verb::Post, "/api/v1/signing/withdraw"),
        ];
        let open: Vec<_> = operator_routes()
            .iter()
            .filter(|route| route.access == Access::Open)
            .map(|route| (route.verb, route.path))
            .collect();
        assert_eq!(open, OPEN, "the open routes are exactly OA-70's, in the table's order");

        // An agent authenticates as a device, in its route's own way: no agent route asks for an operator,
        // and the agent allowlist is exact (MT-101, PR-162).
        const AGENT_OPEN: [(Verb, &str); 3] = [
            (Verb::Post, "/v1/agent/enroll"),
            (Verb::Get, "/v1/agent/channel"),
            (Verb::Get, "/v1/agent/releases/{sha256}"),
        ];
        let agent = agent_routes();
        assert!(agent.iter().all(|route| route.access == Access::Open));
        let agent_listed: Vec<_> = agent.iter().map(|route| (route.verb, route.path)).collect();
        assert_eq!(agent_listed, AGENT_OPEN, "agent routes must match MT-101 / PR-162 allowlist exactly");
        let tenant_segment = format!("/{{{TENANT_PARAMETER}}}");
        for route in operator_routes() {
            let names_a_tenant = route.path.contains(&tenant_segment);
            match route.access {
                // The only routes that need no session: the health check, the sign-in itself, the five a setup
                // token authenticates (OA-70, MT-98), and the four of the signing tool (MT-164, MT-169, MT-211).
                // The list is exact.
                Access::Open => assert!(OPEN.contains(&(route.verb, route.path)), "{route:?} is open"),
                Access::Session => assert!(
                    route.path.starts_with("/api/v1/session")
                        || route.path == "/api/v1/account/factors"
                        || route.path == "/api/v1/fleet/devices"
                        || (route.verb == Verb::Get && route.path == "/api/v1/fleet/compliance/defender")
                        || (route.verb == Verb::Get && route.path == "/api/v1/fleet/alerts")
                        || (route.verb == Verb::Get
                            && matches!(
                                route.path,
                                "/api/v1/patch-compliance/summary"
                                    | "/api/v1/patch-compliance/devices"
                                    | "/api/v1/patch-compliance/pending-reboots"
                                    | "/api/v1/patch-compliance/export"
                                    | "/api/v1/fleet/compliance/defender/export"
                                    | "/api/v1/fleet/inventory/export"
                                    | "/api/v1/backups/summary"
                                    | "/api/v1/backups/devices"
                            ))
                        || (route.verb == Verb::Get
                            && (route.path == "/api/v1/scripts" || route.path.starts_with("/api/v1/scripts/"))),
                    "{route:?}"
                ),
                // A row of the tenant's part of the table acts in the tenant its path names, and a row of the
                // platform's part or of the operator's own account names none, with the sole exception of
                // `Action::ArchiveTenant` (MT-100: a platform action that names `{tenant_id}` so the gate checks
                // `super_admin` + step-up before `{tenant_id}` is consulted).
                Access::Action(action) => {
                    let expects_tenant = action.section() == Section::Tenant || action == Action::ArchiveTenant;
                    assert_eq!(expects_tenant, names_a_tenant, "{route:?}");
                }
            }
            if names_a_tenant {
                assert!(matches!(route.access, Access::Action(_)), "{route:?} names a tenant and checks no role");
            }
            // A route about operators is the row's that sees them when it reads, and the row's that manages
            // them when it changes anything (OA-76).
            if route.path.starts_with("/api/v1/operators") {
                let row = if route.verb == Verb::Get { Action::SeeOperators } else { Action::ManageOperators };
                assert_eq!(route.access, Access::Action(row), "{route:?}");
            }
            // An operator's own account routes: seeing factors needs a session alone (OA-36); every change
            // is the own-credentials row (OA-70).
            if route.path.starts_with("/api/v1/account/") {
                let expected = if route.verb == Verb::Get && route.path == "/api/v1/account/factors" {
                    Access::Session
                } else {
                    Access::Action(Action::ChangeOwnCredentials)
                };
                assert_eq!(route.access, expected, "{route:?}");
            }
            // Global script library routes: reads resolve effective `ReadScriptText` role under `Session`;
            // every write is behind `EditGlobalLibraryAndPolicy` (MT-70, MT-71).
            if route.path == "/api/v1/scripts" || route.path.starts_with("/api/v1/scripts/") {
                let expected = if route.verb == Verb::Get {
                    Access::Session
                } else {
                    Access::Action(Action::EditGlobalLibraryAndPolicy)
                };
                assert_eq!(route.access, expected, "{route:?}");
            }
            // Global policy routes are all behind `EditGlobalLibraryAndPolicy` (MT-116), and so are the decisions on updates
            // for every tenant (MT-183).
            if route.path.starts_with("/api/v1/policies/global/") || route.path.starts_with("/api/v1/update-decisions/")
            {
                assert_eq!(route.access, Access::Action(Action::EditGlobalLibraryAndPolicy), "{route:?}");
            }
        }
    }

    #[test]
    fn every_verb_is_its_own_method() {
        let verbs = [Verb::Get, Verb::Post, Verb::Put, Verb::Patch, Verb::Delete];
        let methods: BTreeSet<_> = verbs.iter().map(|verb| verb.method().to_string()).collect();
        assert_eq!(methods.len(), verbs.len());
        for verb in verbs {
            assert_eq!(verb.filter(), MethodFilter::try_from(verb.method()).expect("a filter"));
        }
    }
}
