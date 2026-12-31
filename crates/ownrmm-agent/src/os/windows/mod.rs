//! Windows operating-system backend (`P1.6c`, `P1.6d`, `P1.6e`, `P1.6g`): SCM service lifecycle,
//! ACL/reparse-point custody enforcement, DPAPI device private key protection, sleep-counting monotonic
//! clock, Session 0 Job Object script runner, native `hardware` + `os` + `network` + `accounts` +
//! `software` + `services` + `readiness` inventory collectors, and handle/listening-port inspection.

pub mod acl;
pub mod backup;
mod boot_id;
pub mod defender;
mod deleting;
pub mod dpapi;
pub mod driver;
pub mod event_log;
pub mod handle;
pub mod hold;
pub mod inspect;
pub(crate) mod install_msi;
pub mod inventory;
pub mod inventory_net_accounts;
pub mod inventory_readiness;
pub mod inventory_software_services;
mod local_clock;
pub mod msi;
mod notice;
mod notice_window;
pub mod own_folder;
pub mod process;
pub mod recovery;
pub mod registry;
pub mod remote_access;
pub mod removal_mark;
pub mod rustdesk;
mod rustdesk_ask;
pub mod service;
pub mod state_value;
pub mod storage;
pub mod terminal;
pub mod trust;
pub mod uninstall;
pub mod update;
pub mod verify_inventory;
pub mod wmi;
pub mod wua;

pub use notice_window::run as run_notice;
pub use terminal::run_host as run_terminal_host;
#[cfg(feature = "windows-updates")]
mod restarting;
#[cfg(feature = "windows-updates")]
mod wua_work;

#[cfg(test)]
mod tests;
