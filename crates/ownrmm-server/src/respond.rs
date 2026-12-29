//! The server's refusals, in each listener's own shape.
//!
//! Under the agent origin every error body is `{"error": "<code>"}` (`docs/spec/protocol.md`, PR-39), written
//! by `ownrmm-proto`. The operator API's is [`ownrmm_proto::api::ApiError`]: a code and a sentence for the
//! operator. Neither ever says anything about the server's state, another tenant or the request that was
//! refused.

use std::borrow::Cow;

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use axum::response::Response;
use ownrmm_proto::api::ApiError;
use ownrmm_proto::enroll::ErrorBody;

use crate::state::Listener;

/// Why a frozen-scope export was refused as too large (`MT-299` item 2, `WU-109`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportLimitDetail {
    /// Detail row count exceeded the format's row ceiling (`100,000` CSV / `5,000` PDF).
    Rows {
        /// Exact detail row count in scope.
        count: usize,
        /// Format ceiling that was exceeded.
        limit: usize,
        /// `true` for PDF, `false` for CSV.
        is_pdf: bool,
    },
    /// Serialized output or Defender differing-settings count exceeded the 64 MiB size ceiling.
    Bytes,
}

/// Why a rule was not saved (`MT-155`, item 5): each reason has its own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProblem {
    /// `rule_name`.
    Name,
    /// `rule_limits`.
    Limits,
    /// `rule_schedule`.
    Schedule,
    /// `rule_alert_kind`.
    AlertKind,
    /// `rule_target`.
    Target,
    /// `rule_parameters`.
    Parameters,
    /// `rule_secret_parameter`.
    SecretParameter,
    /// `rule_version_not_found`.
    VersionNotFound,
    /// `rule_offer_too_large`.
    OfferTooLarge,
    /// `rule_version_not_approved`.
    VersionNotApproved,
    /// `rule_script_archived`.
    ScriptArchived,
    /// `rule_name_taken`.
    NameTaken,
    /// `rule_limit_reached`.
    LimitReached,
    /// `rule_changed`.
    Changed,
    /// `rule_needs_signature`: the tenant requires one, and none that is good covers the rule (`MT-170`, item 1).
    NeedsSignature,
    /// `rule_signed_later`: an earlier signature has a later time, so every PC would refuse this one (`MT-169`, item 4).
    SignedLater,
    /// `rule_signing_targets`: no device can be named, or more than one signature names (`MT-169`, item 1).
    SigningTargets,
}

impl RuleProblem {
    fn status(self) -> StatusCode {
        match self {
            Self::Name
            | Self::Limits
            | Self::Schedule
            | Self::AlertKind
            | Self::Target
            | Self::Parameters
            | Self::SecretParameter
            | Self::VersionNotFound
            | Self::OfferTooLarge => StatusCode::BAD_REQUEST,
            Self::VersionNotApproved
            | Self::ScriptArchived
            | Self::NameTaken
            | Self::LimitReached
            | Self::Changed
            | Self::NeedsSignature
            | Self::SignedLater
            | Self::SigningTargets => StatusCode::CONFLICT,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Name => "rule_name",
            Self::Limits => "rule_limits",
            Self::Schedule => "rule_schedule",
            Self::AlertKind => "rule_alert_kind",
            Self::Target => "rule_target",
            Self::Parameters => "rule_parameters",
            Self::SecretParameter => "rule_secret_parameter",
            Self::VersionNotFound => "rule_version_not_found",
            Self::OfferTooLarge => "rule_offer_too_large",
            Self::VersionNotApproved => "rule_version_not_approved",
            Self::ScriptArchived => "rule_script_archived",
            Self::NameTaken => "rule_name_taken",
            Self::LimitReached => "rule_limit_reached",
            Self::Changed => "rule_changed",
            Self::NeedsSignature => "rule_needs_signature",
            Self::SignedLater => "rule_signed_later",
            Self::SigningTargets => "rule_signing_targets",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Name => "Give the rule a name of at most 128 bytes, without spaces around it.",
            Self::Limits => "One of the rule's limits is out of its range.",
            Self::Schedule => "Choose at least one day, a time of day and a time zone the server knows.",
            Self::AlertKind => "A rule cannot answer alerts of this kind.",
            Self::Target => "That target does not exist here, has been removed, or does not go with this trigger.",
            Self::Parameters => "The parameters are not what the script declares, or are too large.",
            Self::SecretParameter => "This script takes a secret, and a rule cannot keep one.",
            Self::VersionNotFound => "There is no such version of a script here.",
            Self::OfferTooLarge => "The script and its parameters are too large to send to a device.",
            Self::VersionNotApproved => "This version of the script is not approved for technicians.",
            Self::ScriptArchived => "This script is archived.",
            Self::NameTaken => "Another rule has this name.",
            Self::LimitReached => "This tenant has as many rules as it may have.",
            Self::Changed => "This rule was changed since you opened it.",
            Self::NeedsSignature => {
                "This tenant runs signed scripts only. Save the rule switched off, and then sign it."
            }
            Self::SignedLater => {
                "This rule has a signature with a later time. Compare the clocks of the PCs that signed it, and sign again."
            }
            Self::SigningTargets => {
                "A rule is signed for 1 to 1,000 PCs that have connected before, or for the whole tenant."
            }
        }
    }
}

/// Why something about signing was refused (`MT-163`, `MT-164`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningProblem {
    /// `signing_no_key_list`: the tenant has no list of operators' keys that is in force.
    NoKeyList,
    /// `signing_key_unknown`: the key is not on the tenant's list.
    KeyUnknown,
    /// `signing_mismatch`: a signature does not fit what this request is.
    Mismatch,
    /// `signing_clock`: the signer's clock is ahead of the server's.
    Clock,
    /// `signing_secret`: a secret is not one that the script takes, or is too large.
    Secret,
    /// `signing_stale`: something changed since it was prepared, or it has ended.
    Stale,
    /// `signing_not_signed`: the request still waits for its signatures.
    NotSigned,
    /// `signing_list_file`: the file is no key list for this tenant.
    ListFile,
    /// `signing_list_old`: the server has this list or a newer one.
    ListOld,
    /// `signing_root_differs`: the list is under another root key.
    RootDiffers,
    /// `trust_changes_file`: the file holds no trust changes for this tenant (`MT-174`).
    ChangesFile,
    /// `trust_changes_time`: they have ended, or were signed by a clock that is ahead.
    ChangesTime,
    /// `trust_changes_root_first`: the tenant's list is not one of the new root key.
    NewRootFirst,
    /// `trust_changes_too_many`: the PCs do not fit in one file.
    TooManyPcs,
    /// `withdrawals_file`: the file holds no withdrawals for this tenant (`MT-177`).
    WithdrawalsFile,
    /// `withdrawals_time`: they were signed by a clock that is ahead.
    WithdrawalsTime,
    /// `withdrawals_full`: the tenant has as many as the server keeps.
    WithdrawalsFull,
    /// `signature_required`: the tenant requires a signature, and this run has none (`MT-166`, item 4).
    Required,
}

impl SigningProblem {
    fn status(self) -> StatusCode {
        match self {
            Self::KeyUnknown
            | Self::Mismatch
            | Self::Clock
            | Self::Secret
            | Self::ListFile
            | Self::ChangesFile
            | Self::ChangesTime
            | Self::WithdrawalsFile
            | Self::WithdrawalsTime => StatusCode::BAD_REQUEST,
            Self::NoKeyList
            | Self::Stale
            | Self::NotSigned
            | Self::ListOld
            | Self::RootDiffers
            | Self::NewRootFirst
            | Self::TooManyPcs
            | Self::WithdrawalsFull
            | Self::Required => StatusCode::CONFLICT,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::NoKeyList => "signing_no_key_list",
            Self::KeyUnknown => "signing_key_unknown",
            Self::Mismatch => "signing_mismatch",
            Self::Clock => "signing_clock",
            Self::Secret => "signing_secret",
            Self::Stale => "signing_stale",
            Self::NotSigned => "signing_not_signed",
            Self::ListFile => "signing_list_file",
            Self::ListOld => "signing_list_old",
            Self::RootDiffers => "signing_root_differs",
            Self::ChangesFile => "trust_changes_file",
            Self::ChangesTime => "trust_changes_time",
            Self::NewRootFirst => "trust_changes_root_first",
            Self::TooManyPcs => "trust_changes_too_many",
            Self::WithdrawalsFile => "withdrawals_file",
            Self::WithdrawalsTime => "withdrawals_time",
            Self::WithdrawalsFull => "withdrawals_full",
            Self::Required => "signature_required",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::NoKeyList => "This tenant has no list of signing keys that is good now.",
            Self::KeyUnknown => "That key is not on this tenant's list of signing keys.",
            Self::Mismatch => "The signatures do not fit this request.",
            Self::Clock => "The signing PC's clock is ahead of the server's.",
            Self::Secret => "A secret parameter is not what the script takes.",
            Self::Stale => "Something changed since this was signed, or it has ended. Prepare and sign it again.",
            Self::NotSigned => "This request is not signed yet.",
            Self::ListFile => "This file is not a list of signing keys for this tenant, or the list has ended.",
            Self::ListOld => "The server already has this list or a newer one.",
            Self::RootDiffers => "This list was signed by another root key than the one stored for this tenant.",
            Self::ChangesFile => "This file holds no trust changes for this tenant.",
            Self::ChangesTime => "These changes have ended, or the clock of the PC that signed them is ahead.",
            Self::NewRootFirst => {
                "Upload the new root key's list of signing keys first. Without it these PCs would run nothing."
            }
            Self::TooManyPcs => "This tenant has too many PCs in signed-script mode for one file.",
            Self::WithdrawalsFile => "This file takes back no signature of this tenant.",
            Self::WithdrawalsTime => "The clock of the PC that signed this file is ahead of the server's.",
            Self::WithdrawalsFull => "The server keeps no more withdrawals for this tenant until some of them end.",
            Self::Required => "This tenant requires an operator's signature on every script.",
        }
    }
}

/// Why a decision on a Windows update or an exception was not taken (`MT-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateProblem {
    /// `update_reason`: the reason is not one (`WU-59`).
    Reason,
    /// `update_limit`: the limit does not fit the key, or stands beside a hold or a decline (`WU-62`).
    Limit,
    /// `update_not_reported`: no active device it is for reports exactly this limit (`WU-121`, `WU-122`).
    NotReported,
    /// `update_decisions_full`: there is no room for another decision (`WU-97`, `WU-126`).
    Full,
    /// `update_policy_full`: some device would get more decisions than its policy has room for (`WU-126`).
    NoRoom,
    /// `update_exceptions_full` (`MT-187`).
    ExceptionsFull,
    /// `install_unsupported`: the agent of the device does not install updates by name (`MT-197`).
    InstallUnsupported,
    /// `install_refused`: the device would refuse one of the names (`WU-141`, `WU-145`).
    InstallRefused,
    /// `restart_unsupported`: the agent of the device does not restart by request (`MT-261`).
    RestartUnsupported,
    /// `restart_open`: a request to restart this device is open already.
    RestartOpen,
    /// `restart_refused`: the device would refuse it. Its updates say why (`MT-264`).
    RestartRefused,
}

/// What is wrong with a request about a rollout of the agent (`MT-193`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutProblem {
    /// `rollout_reason`: the reason is not one.
    Reason,
    /// `rollout_open`: another one runs or is paused (`UP-32`, item 1).
    Open,
    /// `rollout_no_release`: the store has no such version, or this server can serve none.
    NoRelease,
    /// `rollout_no_canary`: no PC of the ring `canary` could prove the version (`UP-32`, item 5).
    NoCanary,
}

impl RolloutProblem {
    fn status(self) -> StatusCode {
        match self {
            Self::Reason => StatusCode::BAD_REQUEST,
            Self::Open | Self::NoRelease | Self::NoCanary => StatusCode::CONFLICT,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Reason => "rollout_reason",
            Self::Open => "rollout_open",
            Self::NoRelease => "rollout_no_release",
            Self::NoCanary => "rollout_no_canary",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Reason => "Give a reason of 1 to 500 characters on one line.",
            Self::Open => "Another rollout is open. End it first.",
            Self::NoRelease => "This server does not hold that version of the agent.",
            Self::NoCanary => "No PC in the canary ring can prove this version. Put one there first.",
        }
    }
}

impl UpdateProblem {
    fn status(self) -> StatusCode {
        match self {
            Self::Reason | Self::Limit => StatusCode::BAD_REQUEST,
            Self::NotReported
            | Self::Full
            | Self::NoRoom
            | Self::ExceptionsFull
            | Self::InstallUnsupported
            | Self::InstallRefused
            | Self::RestartUnsupported
            | Self::RestartOpen
            | Self::RestartRefused => StatusCode::CONFLICT,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Reason => "update_reason",
            Self::Limit => "update_limit",
            Self::NotReported => "update_not_reported",
            Self::Full => "update_decisions_full",
            Self::NoRoom => "update_policy_full",
            Self::ExceptionsFull => "update_exceptions_full",
            Self::InstallUnsupported => "install_unsupported",
            Self::InstallRefused => "install_refused",
            Self::RestartUnsupported => "restart_unsupported",
            Self::RestartOpen => "restart_open",
            Self::RestartRefused => "restart_refused",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Reason => "Give a reason of 1 to 500 characters on one line.",
            Self::Limit => "This limit does not go with this decision.",
            Self::NotReported => "No PC that this is for reports this update with this limit. Look at a fresh preview.",
            Self::Full => "There are too many decisions already. Withdraw some first.",
            Self::NoRoom => "Some PC would get more decisions than its policy has room for. Withdraw some first.",
            Self::ExceptionsFull => "This tenant has too many exceptions already.",
            Self::InstallUnsupported => "The agent on this PC does not install updates by name.",
            Self::InstallRefused => "This PC would refuse one of these updates. Look at its updates again.",
            Self::RestartUnsupported => "The agent on this PC does not restart it on request.",
            Self::RestartOpen => "A restart of this PC was asked for already. Cancel it first.",
            Self::RestartRefused => "This PC would refuse a restart now. Its page says why.",
        }
    }
}

/// A refusal the server itself makes, before or instead of a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The request did not come through the reverse proxy (TM-48).
    Forbidden,
    /// The proxy sent no usable client address, or the request is malformed.
    BadRequest,
    /// The client address is over a rate limit (TM-13).
    RateLimited {
        /// Seconds until it may try again.
        retry_after_s: u64,
    },
    /// An unsafe method without the operator origin in `Origin` (TM-27).
    OriginRefused,
    /// The body is larger than the listener or the route allows.
    TooLarge,
    /// The body did not all arrive within the time a body is given.
    Timeout,
    /// No such route on this listener, or nothing there that this operator may know of (MT-65).
    NotFound,
    /// The route exists and does not take this method.
    MethodNotAllowed,
    /// No session, or one that has ended: the operator must sign in.
    Unauthenticated,
    /// A sign-in that did not succeed. One answer for every reason (TM-25).
    SignInFailed,
    /// The operator's role may not do this (MT-64).
    PermissionDenied,
    /// The action needs a proof of a second factor made in the last five minutes by this session (MT-67).
    StepUpRequired,
    /// A proof of a second factor that was not accepted.
    StepUpFailed,
    /// A setup token that is not good. One answer for every reason (OA-28).
    SetupRefused,
    /// A WebAuthn response that was not accepted. One answer for every reason (OA-69).
    PasskeyRefused,
    /// An enrollment that the token or key did not allow. One answer for every reason (PR-39, PR-159).
    EnrollmentRefused,
    /// The request is well formed and cannot be carried out as things stand.
    Conflict,
    /// The alert was already acknowledged (`AL-9`).
    AlertAlreadyAcknowledged,
    /// The alert was already resolved (`AL-9`).
    AlertAlreadyResolved,
    /// The device is already revoked (`MT-141.1`).
    DeviceRevoked,
    /// The device's agent has already been confirmed removed (`MT-141.1`).
    DeviceAlreadyRemoved,
    /// A job cannot target a device whose agent has been confirmed removed (`MT-140.3`).
    DeviceAgentRemoved,
    /// RustDesk is not installed, not registered, or has no canonical client ID for this device (`MT-274`).
    RustDeskUnavailable,
    /// The device's RustDesk client ID changed since the operator viewed it (`MT-274`).
    RustDeskIdChanged,
    /// A rule was not saved (`MT-155`).
    Rule(RuleProblem),
    /// Something about signing was refused (`MT-163`, `MT-164`).
    Signing(SigningProblem),
    /// `400` or `409`: a decision on a Windows update or an exception that the server does not take, with its own code.
    Update(UpdateProblem),
    /// A request about a rollout of the agent (`MT-193`).
    Rollout(RolloutProblem),
    /// Frozen-scope export exceeded its row or byte ceiling (`MT-299` item 2, `WU-109`).
    ExportTooLarge(ExportLimitDetail),
    /// Something the server depends on did not answer.
    Unavailable,
    /// The server failed. The log says how; the answer does not.
    Internal,
}

impl Refusal {
    /// The HTTP status.
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::Forbidden
            | Self::OriginRefused
            | Self::PermissionDenied
            | Self::StepUpRequired
            | Self::StepUpFailed
            | Self::EnrollmentRefused => StatusCode::FORBIDDEN,
            Self::Unauthenticated | Self::SignInFailed | Self::SetupRefused => StatusCode::UNAUTHORIZED,
            Self::Conflict
            | Self::AlertAlreadyAcknowledged
            | Self::AlertAlreadyResolved
            | Self::DeviceRevoked
            | Self::DeviceAlreadyRemoved
            | Self::DeviceAgentRemoved
            | Self::RustDeskUnavailable
            | Self::RustDeskIdChanged
            | Self::ExportTooLarge(_) => StatusCode::CONFLICT,
            Self::Rule(problem) => problem.status(),
            Self::Signing(problem) => problem.status(),
            Self::Update(problem) => problem.status(),
            Self::Rollout(problem) => problem.status(),
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::BadRequest | Self::PasskeyRefused => StatusCode::BAD_REQUEST,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        }
    }

    /// The stable code in the body.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::BadRequest => ErrorBody::BAD_REQUEST,
            Self::RateLimited { .. } => "rate_limited",
            Self::OriginRefused => "origin_refused",
            Self::TooLarge => "too_large",
            Self::Timeout => "timeout",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Unauthenticated => "unauthenticated",
            Self::SignInFailed => "sign_in_failed",
            Self::PermissionDenied => "permission_denied",
            Self::StepUpRequired => "step_up_required",
            Self::StepUpFailed => "step_up_failed",
            Self::SetupRefused => "setup_refused",
            Self::PasskeyRefused => "passkey_refused",
            Self::EnrollmentRefused => ErrorBody::ENROLLMENT_REFUSED,
            Self::Conflict => "conflict",
            Self::AlertAlreadyAcknowledged => "alert_already_acknowledged",
            Self::AlertAlreadyResolved => "alert_already_resolved",
            Self::DeviceRevoked => "device_revoked",
            Self::DeviceAlreadyRemoved => "device_already_removed",
            Self::DeviceAgentRemoved => "device_agent_removed",
            Self::RustDeskUnavailable => "rustdesk_unavailable",
            Self::RustDeskIdChanged => "rustdesk_id_changed",
            Self::Rule(problem) => problem.code(),
            Self::Signing(problem) => problem.code(),
            Self::Update(problem) => problem.code(),
            Self::Rollout(problem) => problem.code(),
            Self::ExportTooLarge(_) => "export_too_large",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }

    fn message(self) -> Cow<'static, str> {
        match self {
            Self::Forbidden => Cow::Borrowed("This request was not accepted."),
            Self::BadRequest => Cow::Borrowed("This request could not be read."),
            Self::RateLimited { .. } => Cow::Borrowed("Too many requests. Try again shortly."),
            Self::OriginRefused => Cow::Borrowed("This request did not come from the console."),
            Self::TooLarge => Cow::Borrowed("This request is too large."),
            Self::Timeout => Cow::Borrowed("This request took too long to arrive."),
            Self::NotFound => Cow::Borrowed("There is nothing here."),
            Self::MethodNotAllowed => Cow::Borrowed("This cannot be done here."),
            Self::Unauthenticated => Cow::Borrowed("Sign in to continue."),
            Self::SignInFailed => Cow::Borrowed("The e-mail address, password or code is not right."),
            Self::PermissionDenied => Cow::Borrowed("Your role does not allow this."),
            Self::StepUpRequired => Cow::Borrowed("Confirm it is you to continue."),
            Self::StepUpFailed => Cow::Borrowed("That code was not accepted."),
            Self::SetupRefused => Cow::Borrowed("That setup token cannot be used. Ask for a new one."),
            Self::PasskeyRefused => Cow::Borrowed("That passkey was not accepted."),
            Self::EnrollmentRefused => Cow::Borrowed("Enrollment was refused."),
            Self::Conflict => Cow::Borrowed("This cannot be done as things stand."),
            Self::AlertAlreadyAcknowledged => Cow::Borrowed("This alert is already acknowledged."),
            Self::AlertAlreadyResolved => Cow::Borrowed("This alert is already resolved."),
            Self::DeviceRevoked => Cow::Borrowed("This device has been revoked."),
            Self::DeviceAlreadyRemoved => Cow::Borrowed("This device's agent has already been removed."),
            Self::DeviceAgentRemoved => Cow::Borrowed("This device's agent has been removed."),
            Self::RustDeskUnavailable => Cow::Borrowed("RustDesk is not available for this device right now."),
            Self::RustDeskIdChanged => {
                Cow::Borrowed("This device's RustDesk ID changed. Review the updated details and try again.")
            }
            Self::Rule(problem) => Cow::Borrowed(problem.message()),
            Self::Signing(problem) => Cow::Borrowed(problem.message()),
            Self::Update(problem) => Cow::Borrowed(problem.message()),
            Self::Rollout(problem) => Cow::Borrowed(problem.message()),
            Self::ExportTooLarge(ExportLimitDetail::Rows { count, limit, is_pdf }) => {
                let kind = if is_pdf { "PDF" } else { "CSV" };
                Cow::Owned(format!(
                    "This export has {count} rows, which exceeds the {limit}-row {kind} limit. Narrow the scope and try again."
                ))
            }
            Self::ExportTooLarge(ExportLimitDetail::Bytes) => {
                Cow::Borrowed("This export exceeds the 64 MiB size limit. Narrow the scope and try again.")
            }
            Self::Unavailable => Cow::Borrowed("The server cannot do this right now. Try again shortly."),
            Self::Internal => Cow::Borrowed("The server failed to do this."),
        }
    }

    /// The response, in the shape of the listener it is sent on.
    #[must_use]
    pub fn response(self, listener: Listener) -> Response {
        let body = match listener {
            Listener::Agent => ErrorBody { error: self.code().to_owned(), supported: None }.encode().ok(),
            Listener::Operator => {
                serde_json::to_vec(&ApiError { error: self.code().to_owned(), message: self.message().into_owned() })
                    .ok()
            }
        };
        let mut response = json(self.status(), body);
        if let Self::RateLimited { retry_after_s } = self {
            response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(retry_after_s));
        }
        response
    }
}

/// A handler's answer with a body: `status` and the value as JSON.
pub(crate) fn body<T: serde::Serialize>(status: StatusCode, value: &T) -> Response {
    json(status, serde_json::to_vec(value).ok())
}

/// A handler's answer with nothing to say: `204`.
pub(crate) fn no_content() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    response
}

/// Reads a request's body, up to `limit` bytes, as one message of type `T`. The bytes go through
/// `ownrmm-proto`'s parser and through no other (AGENTS.md section 8).
///
/// # Errors
///
/// [`Refusal::TooLarge`] for a body over the limit, and [`Refusal::BadRequest`] for one that is not a `T`.
pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(request_body: Body, limit: usize) -> Result<T, Refusal> {
    let bytes = crate::guard::read_body(request_body, limit).await?;
    ownrmm_proto::json::decode(&bytes, limit).map_err(|_| Refusal::BadRequest)
}

/// A JSON response. `None` is a body that could not be written, which no value this server builds produces:
/// the status still goes out, with an empty object.
#[must_use]
pub fn json(status: StatusCode, body: Option<Vec<u8>>) -> Response {
    let mut response = Response::new(Body::from(body.unwrap_or_else(|| b"{}".to_vec())));
    *response.status_mut() = status;
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Refusal; 56] = [
        Refusal::ExportTooLarge(ExportLimitDetail::Rows { count: 5_001, limit: 5_000, is_pdf: true }),
        Refusal::Update(UpdateProblem::Reason),
        Refusal::Update(UpdateProblem::Limit),
        Refusal::Update(UpdateProblem::NotReported),
        Refusal::Update(UpdateProblem::Full),
        Refusal::Update(UpdateProblem::NoRoom),
        Refusal::Update(UpdateProblem::ExceptionsFull),
        Refusal::Update(UpdateProblem::InstallUnsupported),
        Refusal::Update(UpdateProblem::InstallRefused),
        Refusal::Rollout(RolloutProblem::Reason),
        Refusal::Rollout(RolloutProblem::Open),
        Refusal::Rollout(RolloutProblem::NoRelease),
        Refusal::Rollout(RolloutProblem::NoCanary),
        Refusal::Forbidden,
        Refusal::BadRequest,
        Refusal::RateLimited { retry_after_s: 17 },
        Refusal::OriginRefused,
        Refusal::TooLarge,
        Refusal::Timeout,
        Refusal::NotFound,
        Refusal::MethodNotAllowed,
        Refusal::Unauthenticated,
        Refusal::SignInFailed,
        Refusal::PermissionDenied,
        Refusal::StepUpRequired,
        Refusal::StepUpFailed,
        Refusal::SetupRefused,
        Refusal::PasskeyRefused,
        Refusal::EnrollmentRefused,
        Refusal::Conflict,
        Refusal::AlertAlreadyAcknowledged,
        Refusal::AlertAlreadyResolved,
        Refusal::DeviceRevoked,
        Refusal::DeviceAlreadyRemoved,
        Refusal::DeviceAgentRemoved,
        Refusal::RustDeskUnavailable,
        Refusal::RustDeskIdChanged,
        Refusal::Rule(RuleProblem::Name),
        Refusal::Rule(RuleProblem::Limits),
        Refusal::Rule(RuleProblem::Schedule),
        Refusal::Rule(RuleProblem::AlertKind),
        Refusal::Rule(RuleProblem::Target),
        Refusal::Rule(RuleProblem::Parameters),
        Refusal::Rule(RuleProblem::SecretParameter),
        Refusal::Rule(RuleProblem::VersionNotFound),
        Refusal::Rule(RuleProblem::OfferTooLarge),
        Refusal::Rule(RuleProblem::VersionNotApproved),
        Refusal::Rule(RuleProblem::ScriptArchived),
        Refusal::Rule(RuleProblem::NameTaken),
        Refusal::Rule(RuleProblem::LimitReached),
        Refusal::Rule(RuleProblem::Changed),
        Refusal::Rule(RuleProblem::NeedsSignature),
        Refusal::Rule(RuleProblem::SignedLater),
        Refusal::Rule(RuleProblem::SigningTargets),
        Refusal::Unavailable,
        Refusal::Internal,
    ];

    #[test]
    fn every_refusal_has_its_own_code() {
        let codes: std::collections::BTreeSet<_> = ALL.iter().map(|refusal| refusal.code()).collect();
        assert_eq!(codes.len(), ALL.len());
        // A missing session is 401 and a missing permission is 403: the console sends an operator to sign in
        // for the first and never for the second.
        assert_eq!(Refusal::Unauthenticated.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(Refusal::StepUpRequired.status(), StatusCode::FORBIDDEN);
        assert_eq!(Refusal::PermissionDenied.status(), StatusCode::FORBIDDEN);
        // OA-72: a refused setup token is 401, as a missing session is, and a refused passkey is 400.
        assert_eq!(
            (Refusal::SetupRefused.status(), Refusal::SetupRefused.code()),
            (StatusCode::UNAUTHORIZED, "setup_refused")
        );
        assert_eq!(
            (Refusal::PasskeyRefused.status(), Refusal::PasskeyRefused.code()),
            (StatusCode::BAD_REQUEST, "passkey_refused")
        );
        // PR-39: every token- or key-dependent enrollment refusal is 403 `enrollment_refused`.
        assert_eq!(
            (Refusal::EnrollmentRefused.status(), Refusal::EnrollmentRefused.code()),
            (StatusCode::FORBIDDEN, "enrollment_refused")
        );
    }

    async fn body_of(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 4096).await.expect("a body").to_vec()
    }

    #[test]
    fn pr_39_every_refusal_under_the_agent_origin_is_an_error_body_the_agent_can_read() {
        ownrmm_db::testing::run(async {
            for refusal in ALL {
                let response = refusal.response(Listener::Agent);
                assert_eq!(response.status(), refusal.status());
                assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
                let body = body_of(response).await;
                let read = ErrorBody::decode(&body).expect("an agent reads it");
                assert_eq!(read, ErrorBody { error: refusal.code().to_owned(), supported: None });
            }
        });
    }

    #[test]
    fn every_refusal_on_the_operator_api_is_an_api_error() {
        ownrmm_db::testing::run(async {
            for refusal in ALL {
                let response = refusal.response(Listener::Operator);
                assert_eq!(response.status(), refusal.status());
                let body = body_of(response).await;
                let read: ApiError = serde_json::from_slice(&body).expect("the console reads it");
                assert_eq!(read.error, refusal.code());
                assert!(!read.message.is_empty());
            }
        });
    }

    #[test]
    fn a_rate_limit_says_when_to_come_back() {
        for listener in [Listener::Agent, Listener::Operator] {
            let response = Refusal::RateLimited { retry_after_s: 17 }.response(listener);
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()[RETRY_AFTER], "17");
            assert!(Refusal::NotFound.response(listener).headers().get(RETRY_AFTER).is_none());
        }
    }
}
