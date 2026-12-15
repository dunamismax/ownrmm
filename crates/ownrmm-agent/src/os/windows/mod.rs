//! Windows operating-system backend (`P1.6c`): SCM service lifecycle, ACL/reparse-point custody enforcement,
//! DPAPI device private key protection, sleep-counting monotonic clock, and handle/listening-port inspection.

pub mod acl;
pub mod dpapi;
pub mod driver;
pub mod handle;
pub mod inspect;
pub mod service;
pub mod storage;

#[cfg(test)]
mod tests;
