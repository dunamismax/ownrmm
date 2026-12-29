//! Unit, fault-injection, and real-socket tests for `ownrmm-agent-core` (`P1.5b` transport/clock/retry,
//! `P1.5c` agent loop, OS traits, simulated driver, atomic offline cache, and bounded result spool, and
//! `P1.5d` durable job journal, parameter custody, and `PR-153`/`PR-154` start-grant engine).

mod antivirus_handover;
mod antivirus_ownership;
mod backup;

mod cache_and_loop;
mod defender_enforce;
mod defender_enforce_asr;
mod defender_enforce_exclusions;
mod defender_integration;
mod defender_observe;
mod event_log_delivery;
mod hostile_server_proof;
mod install_jobs;
mod inventory_delivery;
mod journal_and_grant;
mod notice;
mod offline_policy;
mod patch;
mod patch_hold;
mod patch_plan;
mod patch_request;
mod patch_work;
mod pki;
mod policy_thread;
mod protection_floor;
mod real_server;
mod remote_access_delivery;
mod restart;
mod signed_jobs;
mod signed_matrix;
mod signed_rules;
mod terminal_session;
mod transport;
mod trust;
mod uninstall;
mod update;
mod update_hostile;
mod update_recovery;
