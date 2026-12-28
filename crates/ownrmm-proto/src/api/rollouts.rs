//! The operator API of the rollouts of the agent's releases (`docs/spec/multi-tenancy.md`, `MT-193`, `MT-194`;
//! `docs/spec/self-update.md`, `UP-32` to `UP-41`).

use serde::{Deserialize, Serialize};

use super::DeviceRing;
use crate::channel::UpdateState;
use crate::encoding::Id;

/// The longest waiting time of a rollout, in hours (`UP-33`).
pub const ROLLOUT_WAITING_HOURS_MAX: u32 = 168;

macro_rules! declared {
    ($($kind:ident),+ $(,)?) => {
        /// The declaration of each type here, for `web/src/lib/api/types.ts`.
        #[cfg(any(test, feature = "typescript"))]
        pub(super) fn declarations(config: &ts_rs::Config) -> Vec<String> {
            use ts_rs::TS as _;
            vec![$($kind::decl(config)),+]
        }
    };
}

declared!(
    AgentReleaseInfo,
    AgentReleasesResponse,
    AgentRolloutState,
    RolloutTargetState,
    RolloutPassedOver,
    PreviewAgentRolloutRequest,
    AgentRolloutReachRing,
    AgentRolloutPassedOver,
    AgentRolloutBegins,
    AgentRolloutPreviewResponse,
    StartAgentRolloutRequest,
    AgentRolloutInfo,
    AgentRolloutStartedResponse,
    AgentRolloutCount,
    AgentRolloutRing,
    AgentRolloutResponse,
    AgentRolloutTargetInfo,
    AgentRolloutAsidePc,
    SetAgentRolloutAsideRequest,
    AgentUpdateOutcomeInfo,
    DeviceRolloutInfo,
    DeviceAgentUpdateResponse,
);

/// A version of the agent that the server holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentReleaseInfo {
    /// The version.
    pub version: String,
    /// The target triples that it has a program for.
    pub targets: Vec<String>,
    /// The lowest version that can take it. A PC below it needs a release in between.
    pub min_version: String,
}

/// The releases that the server holds (`PR-210`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentReleasesResponse {
    /// Whether this server can hand releases out at all: it has a store and holds a release key.
    pub can_serve: bool,
    /// The highest version first.
    pub releases: Vec<AgentReleaseInfo>,
}

/// The state of a rollout (`UP-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AgentRolloutState {
    /// It offers the version.
    Running,
    /// A person holds it.
    Paused,
    /// Every PC has passed or needs nothing more.
    Finished,
    /// A person ended it.
    Ended,
}

/// The state of a PC in a rollout (`UP-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RolloutTargetState {
    /// It has no offer.
    Waiting,
    /// It has one.
    Offered,
    /// It runs the version.
    Installed,
    /// The update ended before the new program could start.
    Failed,
    /// It refused the release.
    Refused,
    /// Nothing was heard for 8 hours.
    Missing,
    /// It went back to the old version.
    RolledBack,
    /// It had the version and has a lower one now.
    WentBack,
    /// The version can never be offered to it.
    PassedOver,
}

/// Why a PC is passed over (`UP-32`, item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RolloutPassedOver {
    /// It runs a higher version.
    Newer,
    /// A lower release has to come first.
    TooOld,
    /// There is no program for its processor.
    NoProgram,
    /// Its agent cannot update itself: its package has to be installed by hand.
    ByHand,
}

/// Asks how many PCs a version would reach (`MT-193`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PreviewAgentRolloutRequest {
    /// The version.
    pub version: String,
}

/// The PCs of one ring that a rollout is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutReachRing {
    /// The ring.
    pub ring: DeviceRing,
    /// Those that will be offered the version.
    pub waiting: u64,
    /// Those that run it already.
    pub installed: u64,
    /// Those that rolled back from it before. They stop the rollout until somebody sets them aside.
    pub rolled_back: u64,
}

/// The PCs that a rollout passes over for one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutPassedOver {
    /// The reason.
    pub reason: RolloutPassedOver,
    /// How many.
    pub pcs: u64,
}

/// On how many PCs of a rollout a policy for Windows updates begins to count, if the version can install updates (`UP-44`).
/// PCs whose agent acts on such a policy already are not among them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutBegins {
    /// They begin to install in their maintenance windows.
    pub install: u64,
    /// They begin to restart by their policy.
    pub restart: u64,
    /// Nobody can say it of these.
    pub not_known: u64,
}

/// What a rollout of a version would reach now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutPreviewResponse {
    /// `canary`, `standard` and `critical`.
    pub rings: Vec<AgentRolloutReachRing>,
    /// Those passed over. A reason without a PC is left out.
    pub passed_over: Vec<AgentRolloutPassedOver>,
    /// Whether there is a PC in `canary` that could prove the version. Without one it does not start.
    pub has_canary: bool,
    /// What the policies of these PCs begin with, once their agent acts on them (`UP-44`). `null` in the answer to a start.
    pub begins: Option<AgentRolloutBegins>,
}

/// Starts a rollout (`UP-32`). It needs a fresh proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct StartAgentRolloutRequest {
    /// The version.
    pub version: String,
    /// How many hours a PC has to be seen on the version before it has passed: 0 to 168.
    pub waiting_hours: u32,
    /// Why: 1 to 500 characters on one line.
    pub reason: String,
}

/// A rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutInfo {
    /// Its identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The version.
    pub version: String,
    /// Its state.
    pub state: AgentRolloutState,
    /// How many hours a PC has to be seen on the version.
    pub waiting_hours: u32,
    /// Why it was started.
    pub reason: String,
    /// Who started it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub started_by: Id,
    /// When.
    pub started_ms: u64,
    /// Who changed its state last, or `null` for the server itself, and if nobody has.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub changed_by: Option<Id>,
    /// When that was, or when it started.
    pub changed_ms: u64,
}

/// A rollout that began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutStartedResponse {
    /// The rollout.
    pub rollout: AgentRolloutInfo,
    /// The PCs that were written down.
    pub reach: AgentRolloutPreviewResponse,
}

/// Some PCs of a ring that are alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutCount {
    /// Their state.
    pub state: RolloutTargetState,
    /// Whether they have passed (`UP-33`). An `installed` PC that has not was not seen for long enough.
    pub has_passed: bool,
    /// Whether somebody set them aside.
    pub is_set_aside: bool,
    /// How many.
    pub pcs: u64,
}

/// A ring of a rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutRing {
    /// The ring.
    pub ring: DeviceRing,
    /// When it opened, or `null` while it is closed.
    pub opened_ms: Option<u64>,
    /// Its PCs, those passed over among them.
    pub counts: Vec<AgentRolloutCount>,
    /// How many of them hold the next ring up.
    pub blocking: u64,
}

/// A rollout with its numbers, over every tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutResponse {
    /// The rollout.
    pub rollout: AgentRolloutInfo,
    /// `canary`, `standard` and `critical`.
    pub rings: Vec<AgentRolloutRing>,
    /// Whether offers are stopped by a rollback: includes a version-level stop after a matched connection rollback or a
    /// pause under a stopped higher version, even if every PC of this rollout was set aside or another rollout caused
    /// the stop (`UP-32`, `UP-36`, `MT-193`).
    pub is_stopped: bool,
    /// Whether a PC of `canary` has passed. Until then no other ring opens.
    pub is_proven: bool,
    /// Whether the store lacks a program of this rollout at the moment, so that some PCs are offered nothing.
    pub is_program_missing: bool,
}

/// A PC of a rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentRolloutTargetInfo {
    /// Its tenant.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// The tenant's name.
    pub tenant_name: String,
    /// The PC.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Its name.
    pub hostname: Option<String>,
    /// The version that runs there.
    pub agent_version: Option<String>,
    /// When it was seen last.
    pub last_seen_ms: Option<u64>,
    /// Its ring when the rollout started.
    pub ring: DeviceRing,
    /// Its state.
    pub state: RolloutTargetState,
    /// The reason of that state.
    pub reason: Option<String>,
    /// How many offers it had, of three.
    pub offers: u32,
    /// When its last try began.
    pub offered_ms: Option<u64>,
    /// Since when it runs the version.
    pub installed_ms: Option<u64>,
    /// Whether it has passed.
    pub has_passed: bool,
    /// Whether it was revoked, lost its agent, or belongs to an archived tenant.
    pub is_gone: bool,
    /// Whether it holds the next ring up.
    pub is_blocking: bool,
    /// Who set it aside, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub aside_by: Option<Id>,
    /// When.
    pub aside_ms: Option<u64>,
    /// Why.
    pub aside_reason: Option<String>,
}

/// A PC to set aside, as the operator saw it (`UP-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct AgentRolloutAsidePc {
    /// Its tenant.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// The PC.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// The state that the operator saw.
    pub state: RolloutTargetState,
    /// And its reason, or `null`. The member must be there.
    #[serde(deserialize_with = "super::present")]
    pub state_reason: Option<String>,
}

/// Sets PCs aside, so that they hold nothing up. It needs a fresh proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetAgentRolloutAsideRequest {
    /// 1 to 100 PCs, each once. All of them are set aside, or none.
    pub pcs: Vec<AgentRolloutAsidePc>,
    /// Why: 1 to 500 characters on one line.
    pub reason: String,
}

/// How a PC's last update ended, in its own words (`MT-179`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AgentUpdateOutcomeInfo {
    /// `installed`, `failed` or `rolled_back`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "\"installed\" | \"failed\" | \"rolled_back\""))]
    pub state: UpdateState,
    /// The version that it was about.
    pub version: String,
    /// The reason.
    pub reason: Option<String>,
    /// When the server first heard of it.
    pub reported_ms: u64,
}

/// A PC's place in the last rollout that has it, and nothing of any other PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceRolloutInfo {
    /// The version.
    pub version: String,
    /// The state of the rollout.
    pub rollout_state: AgentRolloutState,
    /// The PC's ring when it started.
    pub ring: DeviceRing,
    /// The PC's state.
    pub state: RolloutTargetState,
    /// The reason of that state.
    pub reason: Option<String>,
    /// How many offers it had, of three.
    pub offers: u32,
}

/// What the server knows of the agent's own updates on one PC (`MT-194`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceAgentUpdateResponse {
    /// The version that runs.
    pub agent_version: Option<String>,
    /// Whether the agent cannot update itself, so that its package has to be installed by hand (`PR-209`). `null` until it
    /// has connected to a server that asks.
    pub needs_package: Option<bool>,
    /// How its last update ended.
    pub outcome: Option<AgentUpdateOutcomeInfo>,
    /// The highest version that it rolled back from. Nothing up to this one is offered to it again: the cure is a higher
    /// release (`UP-27`).
    pub barred_version: Option<String>,
    /// Its place in the last rollout that has it.
    pub rollout: Option<DeviceRolloutInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn up_35_a_request_names_the_state_and_its_reason() {
        let id = "0f0f0f0f-0000-4000-8000-00000000000a";
        let read = |pc: &str| {
            let text = format!(r#"{{"pcs":[{{"tenant_id":"{id}","device_id":"{id}",{pc}}}],"reason":"why"}}"#);
            json::decode::<SetAgentRolloutAsideRequest>(text.as_bytes(), 4_096)
        };
        let one = read(r#""state":"failed","state_reason":"download""#).expect("a request");
        assert_eq!(one.pcs[0].state, RolloutTargetState::Failed);
        assert_eq!(one.pcs[0].state_reason.as_deref(), Some("download"));
        assert!(read(r#""state":"waiting","state_reason":null"#).is_ok());
        for bad in [
            r#""state":"waiting""#,
            r#""state":"stale","state_reason":null"#,
            r#""state":"waiting","state_reason":null,"x":1"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_type_is_declared_once() {
        let config = ts_rs::Config::new().with_large_int("number");
        let all = declarations(&config);
        assert_eq!(all.len(), 22);
        assert!(all.iter().all(|one| !one.contains("bigint")));
        assert!(all.iter().any(|one| one.contains("state_reason: string | null")));
    }
}
