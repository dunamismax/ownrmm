//! Authenticated agent uninstall reporting and remote uninstall receipt engine (`P2.6f`, `PR-182` to
//! `PR-186`, `AL-42`).
//!
//! Pure operating-system-independent logic: every clock read, random draw, transport I/O call, and OS
//! uninstall hook goes through [`crate::os::AgentDriver`] and [`crate::agent::ChannelSession`].

use std::time::Duration;

use ownrmm_proto::channel::{AgentFrame, Framed, SeqCheck, ServerFrame, close, decode_server_frame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::uninstall::{
    AgentUninstallReport, DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallAckStatus, UninstallActorReport,
    UninstallMechanism, UninstallRejectReason, UninstallSource,
};

use crate::agent::{ChannelEvent, ChannelSession, send_agent_frame};
use crate::clock::{RandomSource, ServerTimeEstimator};
use crate::os::{AgentDriver, LogEvent};
use crate::retry::ConnectionEnding;
use crate::store::StoreError;
use crate::trust::UninstallLeave;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// Minimum allowed receipt wait timeout in milliseconds (`1 s`).
pub const MIN_UNINSTALL_RECEIPT_TIMEOUT_MS: u64 = 1_000;

/// Maximum allowed receipt wait timeout in milliseconds (`30 s`).
pub const MAX_UNINSTALL_RECEIPT_TIMEOUT_MS: u64 = 30_000;

/// Parameters for delivering an authenticated local `agent.uninstall_report` (`PR-184`, `PR-185`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUninstallRequest {
    /// Unique identifier for this uninstall attempt, kept unchanged across retries (`PR-184`, `AL-4.3`).
    pub report_id: Id,
    /// Uninstaller mechanism that initiated local removal (`Cli`, `Script`, `Msi`, `Unknown`).
    pub mechanism: UninstallMechanism,
    /// Endpoint-captured actor identity (`UninstallActorReport::unknown()` when unavailable).
    pub actor: UninstallActorReport,
    /// Optional wall-clock timestamp (Unix ms) recorded when the local uninstaller began.
    ///
    /// When a synchronized [`ServerTimeEstimator`] is available, `PR-53` server time (`ServerEstimate`)
    /// is preferred; otherwise `collected_at_ms` (or `driver.wall_clock()`) is sent with `DeviceWallClock`.
    pub collected_at_ms: Option<u64>,
    /// Bounded monotonic wait for `agent.uninstall_ack` (`PR-185.7`, default `10_000` ms).
    pub receipt_timeout_ms: u64,
}

impl LocalUninstallRequest {
    /// Creates a local uninstall request with the protocol default 10-second receipt timeout (`PR-185.7`).
    #[must_use]
    pub const fn new(report_id: Id, mechanism: UninstallMechanism, actor: UninstallActorReport) -> Self {
        Self {
            report_id,
            mechanism,
            actor,
            collected_at_ms: None,
            receipt_timeout_ms: DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS,
        }
    }
}

/// Outcome of triggering OS-level detached agent removal after a confirmed `agent.uninstall` (`PR-183`, `PR-185`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalUninstallAction {
    /// OS-level detached service and file removal was started cleanly.
    Initiated,
    /// Driver does not perform OS self-removal (e.g., unprivileged simulated runs).
    NotSupported,
    /// Starting detached OS removal failed with a secret-free diagnostic message.
    Failed(String),
}

/// Secret-free classification of why `agent.uninstall_ack` was not received (`PR-185.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallMissingReceiptReason {
    /// Opening or authenticating the channel failed (offline, TLS failure, `4401`, `4403`, etc.).
    ConnectFailed(ConnectionEnding),
    /// Sending `hello` or `agent.uninstall_report` failed.
    SendFailed,
    /// Peer closed the WebSocket before answering `agent.uninstall_ack` (e.g. `1001` transient DB error).
    ClosedBeforeAck(Option<u16>),
    /// Server answered the report frame with a protocol `error` frame.
    ServerError,
    /// Protocol violation on incoming frame while awaiting `agent.uninstall_ack`.
    ProtocolError,
    /// Bounded monotonic receipt deadline elapsed without a matching `agent.uninstall_ack`.
    TimedOut,
    /// Local shutdown interrupted waiting for a remote-uninstall receipt.
    ShutdownRequested,
}

/// Outcome of attempting to deliver an authenticated `agent.uninstall_report` (`PR-182` to `PR-185`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallReportOutcome {
    /// Server durably persisted or recognized the report (`accepted`, `duplicate`, or `already_removed`)
    /// and the channel closed cleanly (`1000` Normal Closure).
    Confirmed {
        /// Confirmed `report_id`.
        report_id: Id,
        /// Confirmation status from `agent.uninstall_ack`.
        status: UninstallAckStatus,
        /// Server confirmation timestamp in Unix milliseconds.
        confirmed_at_ms: u64,
    },
    /// Server explicitly rejected the report (`archived_tenant` or `unknown_request`); nothing persisted.
    Rejected {
        /// Rejected `report_id`.
        report_id: Id,
        /// Structured rejection reason from `agent.uninstall_ack`.
        reason: UninstallRejectReason,
    },
    /// Connected server did not announce `uninstall.v1`; skipped report cleanly (`PR-182.4`, `PR-149`).
    UnsupportedByServer,
    /// Device is not enrolled or has no matching active device key; nothing to report.
    NotEnrolled,
    /// Channel failed, closed early, or timed out before receiving a matching `agent.uninstall_ack` (`PR-185.7`).
    MissingReceipt {
        /// Attempted `report_id`.
        report_id: Id,
        /// Secret-free reason receipt was missing.
        reason: UninstallMissingReceiptReason,
    },
}

/// In-memory retry state kept across reconnects if `agent.uninstall_ack` was lost in transit after a
/// remote `agent.uninstall` (`PR-184`, `PR-185.7`, `PR-186.3`, `SI-62`, `SI-117`).
#[derive(Debug)]
pub(crate) struct PendingRemoteUninstall {
    pub(crate) request_id: Id,
    pub(crate) report_id: Id,
    /// Whether the report has left, so that the server may count the agent as removed already (`SI-62`).
    pub(crate) report_sent: bool,
    /// Linear capability token minted before `agent.uninstall_report` left the wire while `allows_unsigned()`
    /// was `true` (`SI-62`, `SI-117`). Consumed once on `Confirmed` and dropped on any non-confirmed outcome.
    pub(crate) leave: Option<UninstallLeave>,
}

/// Generates a random RFC 4122 version-4 UUID `report_id` from `rng` (`PR-16`, `PR-184`).
///
/// # Errors
///
/// Returns [`StoreError::Random`] if `rng` fails.
pub fn generate_report_id(rng: &dyn RandomSource) -> Result<Id, StoreError> {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes).map_err(|_| StoreError::Random)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Id::from_bytes(bytes))
}

/// Computes `collected_at_ms` and `time_source` for an `agent.uninstall_report` (`PR-53`, `PR-184`, `PR-186`).
#[must_use]
pub(crate) fn uninstall_timestamp(
    time_estimator: &ServerTimeEstimator,
    driver: &dyn AgentDriver,
    fallback_wall_ms: Option<u64>,
) -> (u64, InventoryTimeSource) {
    let mono_now = driver.mono_clock().now_ms();
    if let Some(est_ms) = time_estimator.estimate_ms(mono_now) {
        (est_ms.min(MAX_INT_U64), InventoryTimeSource::ServerEstimate)
    } else {
        let wall_ms = fallback_wall_ms.unwrap_or_else(|| driver.wall_clock().unix_ms());
        (wall_ms.min(MAX_INT_U64), InventoryTimeSource::DeviceWallClock)
    }
}

/// Parameters controlling [`send_report_and_wait_ack`].
pub(crate) struct SendUninstallReportArgs {
    pub(crate) report_id: Id,
    pub(crate) source: UninstallSource,
    pub(crate) request_id: Option<Id>,
    pub(crate) mechanism: UninstallMechanism,
    pub(crate) actor: UninstallActorReport,
    pub(crate) fallback_wall_ms: Option<u64>,
    pub(crate) receipt_timeout_ms: u64,
    pub(crate) poll_slice_ms: u64,
    /// When `true` (remote uninstall), honor `driver.is_shutdown_requested()` immediately; when `false`
    /// (local uninstall triggered during SCM `SERVICE_CONTROL_STOP`), wait out the bounded receipt timeout.
    pub(crate) stop_on_shutdown: bool,
}

/// Sends `agent.uninstall_report` over an already-authenticated, `uninstall.v1`-negotiated channel and waits
/// up to `args.receipt_timeout_ms` on `driver.mono_clock()` for the matching `agent.uninstall_ack` (`PR-184`,
/// `PR-185`).
pub(crate) fn send_report_and_wait_ack(
    driver: &mut dyn AgentDriver,
    session: &mut dyn ChannelSession,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    recv_seq: &mut SeqCheck,
    time_estimator: &ServerTimeEstimator,
    args: SendUninstallReportArgs,
) -> UninstallReportOutcome {
    let (collected_at_ms, time_source) = uninstall_timestamp(time_estimator, driver, args.fallback_wall_ms);
    let actor = if args.actor.validate().is_ok() { args.actor } else { UninstallActorReport::unknown() };
    let report = AgentUninstallReport {
        report_id: args.report_id.clone(),
        source: args.source,
        request_id: args.request_id,
        mechanism: args.mechanism,
        actor,
        collected_at_ms,
        time_source,
    };

    let report_seq = *send_seq;
    if send_agent_frame(
        session,
        limits,
        send_seq,
        None,
        AgentFrame::AgentUninstallReport(Box::new(report)),
        driver.rng(),
    )
    .is_err()
    {
        driver
            .log()
            .record(LogEvent::UninstallReceiptMissing { report_id: args.report_id.clone(), source: args.source });
        return UninstallReportOutcome::MissingReceipt {
            report_id: args.report_id,
            reason: UninstallMissingReceiptReason::SendFailed,
        };
    }

    driver.log().record(LogEvent::UninstallReportSent {
        report_id: args.report_id.clone(),
        source: args.source,
        mechanism: args.mechanism,
    });

    let start_mono = driver.mono_clock().now_ms();
    let deadline_mono = start_mono.saturating_add(args.receipt_timeout_ms.max(1));
    let slice_cap = args.poll_slice_ms.max(1);

    loop {
        if args.stop_on_shutdown && driver.is_shutdown_requested() {
            let _ = session.send_close(close::GOING_AWAY, "going away", driver.rng());
            driver
                .log()
                .record(LogEvent::UninstallReceiptMissing { report_id: args.report_id.clone(), source: args.source });
            return UninstallReportOutcome::MissingReceipt {
                report_id: args.report_id,
                reason: UninstallMissingReceiptReason::ShutdownRequested,
            };
        }

        let mono_now = driver.mono_clock().now_ms();
        if mono_now >= deadline_mono {
            let _ = session.send_close(close::GOING_AWAY, "uninstall receipt timeout", driver.rng());
            driver
                .log()
                .record(LogEvent::UninstallReceiptMissing { report_id: args.report_id.clone(), source: args.source });
            return UninstallReportOutcome::MissingReceipt {
                report_id: args.report_id,
                reason: UninstallMissingReceiptReason::TimedOut,
            };
        }

        let wait_ms = deadline_mono.saturating_sub(mono_now).min(slice_cap).max(1);
        match session.recv_timeout(Duration::from_millis(wait_ms), driver.rng()) {
            Ok(ChannelEvent::Timeout) => {}
            Ok(ChannelEvent::Closed { code, .. }) => {
                driver.log().record(LogEvent::UninstallReceiptMissing {
                    report_id: args.report_id.clone(),
                    source: args.source,
                });
                return UninstallReportOutcome::MissingReceipt {
                    report_id: args.report_id,
                    reason: UninstallMissingReceiptReason::ClosedBeforeAck(code),
                };
            }
            Err(err) => {
                driver.log().record(LogEvent::UninstallReceiptMissing {
                    report_id: args.report_id.clone(),
                    source: args.source,
                });
                return UninstallReportOutcome::MissingReceipt {
                    report_id: args.report_id,
                    reason: UninstallMissingReceiptReason::ConnectFailed(err.to_connection_ending()),
                };
            }
            Ok(ChannelEvent::Text(raw)) => {
                let framed: Framed<ServerFrame> = match decode_server_frame(&raw, limits) {
                    Ok(f) => f,
                    Err(_) => {
                        let _ = session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                        driver.log().record(LogEvent::UninstallReceiptMissing {
                            report_id: args.report_id.clone(),
                            source: args.source,
                        });
                        return UninstallReportOutcome::MissingReceipt {
                            report_id: args.report_id,
                            reason: UninstallMissingReceiptReason::ProtocolError,
                        };
                    }
                };
                if recv_seq.accept(framed.seq).is_err() {
                    let _ = session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                    driver.log().record(LogEvent::UninstallReceiptMissing {
                        report_id: args.report_id.clone(),
                        source: args.source,
                    });
                    return UninstallReportOutcome::MissingReceipt {
                        report_id: args.report_id,
                        reason: UninstallMissingReceiptReason::ProtocolError,
                    };
                }

                match framed.frame {
                    ServerFrame::AgentUninstallAck(ack)
                        if framed.re == Some(report_seq) && ack.report_id == args.report_id =>
                    {
                        match ack.status {
                            UninstallAckStatus::Accepted
                            | UninstallAckStatus::Duplicate
                            | UninstallAckStatus::AlreadyRemoved => {
                                let confirmed_at_ms = ack.confirmed_at_ms.unwrap_or(0);
                                driver.log().record(LogEvent::UninstallReceiptReceived {
                                    report_id: args.report_id.clone(),
                                    status: ack.status,
                                    confirmed_at_ms,
                                });
                                let _ = session.send_close(close::NORMAL, "uninstall confirmed", driver.rng());
                                return UninstallReportOutcome::Confirmed {
                                    report_id: args.report_id,
                                    status: ack.status,
                                    confirmed_at_ms,
                                };
                            }
                            UninstallAckStatus::Rejected => {
                                let reason = ack.reason.unwrap_or(UninstallRejectReason::UnknownRequest);
                                driver.log().record(LogEvent::UninstallReportRejected {
                                    report_id: args.report_id.clone(),
                                    reason,
                                });
                                return UninstallReportOutcome::Rejected { report_id: args.report_id, reason };
                            }
                        }
                    }
                    ServerFrame::Error(err) if framed.re == Some(report_seq) => {
                        driver.log().record(LogEvent::ServerError { code: err.code, re: framed.re });
                        driver.log().record(LogEvent::UninstallReceiptMissing {
                            report_id: args.report_id.clone(),
                            source: args.source,
                        });
                        return UninstallReportOutcome::MissingReceipt {
                            report_id: args.report_id,
                            reason: UninstallMissingReceiptReason::ServerError,
                        };
                    }
                    // Ignore unrelated frames that crossed on the wire (e.g., an in-flight heartbeat.ack,
                    // policy.set, or a mismatched ack) while waiting for the matching receipt.
                    _ => {}
                }
            }
        }
    }
}
