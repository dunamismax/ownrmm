//! The limits of `docs/spec/protocol.md`, section 16, as numbers both sides compile in.

use serde::{Deserialize, Serialize};

use crate::encoding::require;
use crate::error::DecodeError;

/// 1 KiB.
pub const KIB: usize = 1024;

/// Enrollment request body.
pub const ENROLL_REQUEST_BYTES: usize = 8 * KIB;
/// An enrollment response, and any error body, as the agent reads it (PR-131).
pub const ENROLL_RESPONSE_BYTES: usize = 4 * KIB;
/// The one frame each side sends before `welcome` (PR-43).
pub const HANDSHAKE_FRAME_BYTES: usize = 4 * KIB;
/// A frame from an agent to the server.
pub const FRAME_BYTES_TO_SERVER: usize = 256 * KIB;
/// A frame from the server to an agent.
pub const FRAME_BYTES_TO_AGENT: usize = 1024 * KIB;
/// Frames a second an agent may send, sustained.
pub const FRAMES_PER_SECOND_TO_SERVER: u64 = 20;
/// A `hello` frame.
pub const HELLO_BYTES: usize = 16 * KIB;
/// A `heartbeat` frame.
pub const HEARTBEAT_BYTES: usize = 4 * KIB;
/// Accepted jobs an agent holds that are not final (PR-76).
pub const JOBS_HELD: u64 = 4;
/// Jobs an agent runs at once (PR-76).
pub const JOBS_RUNNING: u64 = 2;
/// Journal entries on the agent (PR-73).
pub const JOURNAL_ENTRIES: usize = 4096;
/// One piece of output (PR-86).
pub const OUTPUT_PIECE_BYTES: usize = 16_384;
/// Output an agent has sent and the server has not acknowledged, for one job (PR-88).
pub const OUTPUT_WINDOW_BYTES: u64 = 65_536;
/// Output kept for one job (Q-11).
pub const OUTPUT_CAP_BYTES: u64 = 262_144;
/// A script's text (PR-71).
pub const SCRIPT_BODY_BYTES: usize = 262_144;
/// A script's standard input (PR-71).
pub const SCRIPT_STDIN_BYTES: usize = 65_536;
/// A compiled policy document (PR-92).
pub const POLICY_BYTES: usize = 262_144;
/// A release manifest's payload (PR-97).
pub const MANIFEST_PAYLOAD_BYTES: usize = 4 * KIB;
/// A release file (PR-97).
pub const RELEASE_FILE_BYTES: u64 = 67_108_864;
/// The longest life of a job, in milliseconds: 30 days (PR-70, PR-146).
pub const JOB_LIFE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// What the agent's estimate of the server's time may lag by when it judges the life an offer has left, in
/// milliseconds: 60 seconds (PR-74, PR-146). A job given the whole 30 days and offered at once has, by an
/// estimate that is a little behind, a little more than 30 days left.
pub const JOB_LIFE_LAG_MS: u64 = 60_000;
/// How long an answer to a `job.start_request` is good for, in milliseconds, from when the request was
/// sent: 30 seconds (PR-153). After it the agent asks again and uses no answer to the older request.
pub const START_ANSWER_MS: u64 = 30_000;

/// `welcome.limits` (PR-140): the limits a server applies, each optional because a server may omit one and
/// an agent ignores a name it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Limits {
    /// The largest frame the agent may send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_bytes_to_server: Option<u64>,
    /// The largest frame the server will send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_bytes_to_agent: Option<u64>,
    /// Frames a second the agent may send, sustained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_per_second_to_server: Option<u64>,
    /// The largest `hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_bytes: Option<u64>,
    /// The largest `heartbeat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_bytes: Option<u64>,
    /// Accepted jobs the agent may hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs_held: Option<u64>,
    /// Jobs the agent may run at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs_running: Option<u64>,
    /// The largest piece of output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_piece_bytes: Option<u64>,
    /// Output the agent may have sent and not had acknowledged, for one job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_window_bytes: Option<u64>,
    /// Output kept for one job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_cap_bytes: Option<u64>,
    /// The largest compiled policy document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bytes: Option<u64>,
}

/// The limits in force on one connection: for each name, the smaller of the built-in value and the server's
/// (PR-140).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// The largest frame the agent may send.
    pub frame_bytes_to_server: u64,
    /// The largest frame the server will send.
    pub frame_bytes_to_agent: u64,
    /// Frames a second the agent may send, sustained.
    pub frames_per_second_to_server: u64,
    /// The largest `hello`.
    pub hello_bytes: u64,
    /// The largest `heartbeat`.
    pub heartbeat_bytes: u64,
    /// Accepted jobs the agent may hold.
    pub jobs_held: u64,
    /// Jobs the agent may run at once.
    pub jobs_running: u64,
    /// The largest piece of output.
    pub output_piece_bytes: u64,
    /// Output the agent may have sent and not had acknowledged, for one job.
    pub output_window_bytes: u64,
    /// Output kept for one job.
    pub output_cap_bytes: u64,
    /// The largest compiled policy document.
    pub policy_bytes: u64,
}

impl Limits {
    /// The defaults of section 16, as a server states them.
    #[must_use]
    pub const fn defaults() -> Self {
        let built_in = EffectiveLimits::BUILT_IN;
        Self {
            frame_bytes_to_server: Some(built_in.frame_bytes_to_server),
            frame_bytes_to_agent: Some(built_in.frame_bytes_to_agent),
            frames_per_second_to_server: Some(built_in.frames_per_second_to_server),
            hello_bytes: Some(built_in.hello_bytes),
            heartbeat_bytes: Some(built_in.heartbeat_bytes),
            jobs_held: Some(built_in.jobs_held),
            jobs_running: Some(built_in.jobs_running),
            output_piece_bytes: Some(built_in.output_piece_bytes),
            output_window_bytes: Some(built_in.output_window_bytes),
            output_cap_bytes: Some(built_in.output_cap_bytes),
            policy_bytes: Some(built_in.policy_bytes),
        }
    }

    /// What an agent applies: the smaller of its built-in value and the server's, for each name. Nothing a
    /// server sends raises a limit above what the agent has built in.
    #[must_use]
    pub fn effective(&self) -> EffectiveLimits {
        let built_in = EffectiveLimits::BUILT_IN;
        let lower = |stated: Option<u64>, built_in: u64| stated.map_or(built_in, |value| value.min(built_in));
        EffectiveLimits {
            frame_bytes_to_server: lower(self.frame_bytes_to_server, built_in.frame_bytes_to_server),
            frame_bytes_to_agent: lower(self.frame_bytes_to_agent, built_in.frame_bytes_to_agent),
            frames_per_second_to_server: lower(self.frames_per_second_to_server, built_in.frames_per_second_to_server),
            hello_bytes: lower(self.hello_bytes, built_in.hello_bytes),
            heartbeat_bytes: lower(self.heartbeat_bytes, built_in.heartbeat_bytes),
            jobs_held: lower(self.jobs_held, built_in.jobs_held),
            jobs_running: lower(self.jobs_running, built_in.jobs_running),
            output_piece_bytes: lower(self.output_piece_bytes, built_in.output_piece_bytes),
            output_window_bytes: lower(self.output_window_bytes, built_in.output_window_bytes),
            output_cap_bytes: lower(self.output_cap_bytes, built_in.output_cap_bytes),
            policy_bytes: lower(self.policy_bytes, built_in.policy_bytes),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        // A limit of zero frames or zero bytes would make the connection unusable; a server never states one.
        let stated = [
            self.frame_bytes_to_server,
            self.frame_bytes_to_agent,
            self.frames_per_second_to_server,
            self.hello_bytes,
            self.heartbeat_bytes,
            self.jobs_held,
            self.jobs_running,
            self.output_piece_bytes,
            self.output_window_bytes,
            self.policy_bytes,
        ];
        require(stated.iter().all(|limit| *limit != Some(0)))
    }
}

impl EffectiveLimits {
    /// The values of section 16. An agent treats them as maxima.
    pub const BUILT_IN: Self = Self {
        frame_bytes_to_server: FRAME_BYTES_TO_SERVER as u64,
        frame_bytes_to_agent: FRAME_BYTES_TO_AGENT as u64,
        frames_per_second_to_server: FRAMES_PER_SECOND_TO_SERVER,
        hello_bytes: HELLO_BYTES as u64,
        heartbeat_bytes: HEARTBEAT_BYTES as u64,
        jobs_held: JOBS_HELD,
        jobs_running: JOBS_RUNNING,
        output_piece_bytes: OUTPUT_PIECE_BYTES as u64,
        output_window_bytes: OUTPUT_WINDOW_BYTES,
        output_cap_bytes: OUTPUT_CAP_BYTES,
        policy_bytes: POLICY_BYTES as u64,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_140_an_agent_takes_the_smaller_value_and_is_never_raised_above_its_own() {
        assert_eq!(Limits::defaults().effective(), EffectiveLimits::BUILT_IN);
        assert_eq!(Limits::default().effective(), EffectiveLimits::BUILT_IN);
        let greedy = Limits {
            jobs_running: Some(1_000),
            output_cap_bytes: Some(u64::MAX),
            frame_bytes_to_agent: Some(1 << 40),
            ..Limits::default()
        };
        assert_eq!(greedy.effective(), EffectiveLimits::BUILT_IN);
        let strict = Limits { jobs_running: Some(1), output_cap_bytes: Some(0), ..Limits::default() };
        assert_eq!(strict.effective().jobs_running, 1);
        assert_eq!(strict.effective().output_cap_bytes, 0);
        assert_eq!(strict.effective().jobs_held, JOBS_HELD);
    }
}
