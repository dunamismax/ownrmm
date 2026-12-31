//! Local MSI entry only (PK-39–44). There is no server command or job-engine dispatch for this.
mod client;
mod evidence;
mod files;
mod observation;

use super::{handle::secure_zero, process::windows_system_directory};
use crate::os::{
    DEFAULT_WINDOWS_STATE_DIR,
    install_msi::{BUSY_PAUSE, Options, RETRY_LIMIT, Report, Verdict, retry},
    msi_setup::MAX_ENROLL_INPUT_BYTES,
};
use evidence::Evidence;
use files::{Input, Package, Pending};
use observation::Boundary;
use std::time::Instant;

const ROOT: &str = DEFAULT_WINDOWS_STATE_DIR;
const PROGRAM: &str = r"C:\Program Files\OwnRMM";
const PACKAGE: &str = "ownrmm-agent-x64.msi";

#[derive(PartialEq, Eq)]
struct Secret(Vec<u8>);
impl Drop for Secret {
    fn drop(&mut self) {
        secure_zero(&mut self.0);
    }
}

pub(in crate::os) fn run(options: Option<Options>) -> std::process::ExitCode {
    use std::io::Write;
    let (options, package, bytes, pending) = match prepare(options) {
        Ok(ready) => ready,
        Err(report) => return report.emit().0,
    };
    let report = deploy(&options, &package, &bytes);
    drop(bytes);
    // A lost result leaves the reservation in place. Delivery beyond the local streams still requires the
    // independent dispatch record (PK-42). A late failure clearing the marker is a separate stop.
    let (code, delivered) = report.emit();
    if delivered
        && !report.uncertain
        && report.category != "reconcile"
        && (report.cleanup || report.category == "preflight")
        && !pending.clear()
    {
        let _ = std::io::stderr().write_all(b"Reservation remains. Stop and reconcile setup.\n");
    }
    code
}

fn prepare(options: Option<Options>) -> Result<(Options, Package, Secret, Pending), Report> {
    let token = client::take_token();
    let Some(options) = options else { return Err(Report::refuse("arguments")) };
    if !client::permitted() {
        return Err(Report::refuse("platform"));
    }
    let Some(mut bytes) = token else { return Err(Report::refuse("input")) };
    let trust = options.trust.to_string();
    if trust.len() + bytes.0.len() + 2 > MAX_ENROLL_INPUT_BYTES {
        return Err(Report::refuse("input"));
    }
    bytes.0.push(b'\n');
    bytes.0.extend_from_slice(trust.as_bytes());
    bytes.0.push(b'\n');

    if !windows_system_directory().is_ok_and(|sys| sys.to_ascii_lowercase().starts_with(r"c:\")) {
        return Err(Report::refuse("platform"));
    }
    let Some(package) = Package::verify(options.digest) else { return Err(Report::refuse("package")) };
    let Some(pending) = Pending::begin() else { return Err(Report::refuse("reconcile")) };
    Ok((options, package, bytes, pending))
}

fn deploy(options: &Options, package: &Package, bytes: &Secret) -> Report {
    let Some(before) = Evidence::read(options) else { return Report::refuse("preflight") };
    if !files::clear() {
        return Report::refuse("preflight");
    }
    let Some(input) = Input::new(bytes) else {
        return Report { cleanup: files::clear(), ..Report::refuse("publication") };
    };
    let mut report = Report::refuse("preflight");
    let start = Instant::now();
    let mut boundary = None;
    loop {
        if !package.intact() || !input.intact() || Evidence::read(options).as_ref() != Some(&before) {
            report.category = "reconcile";
            break;
        }
        if report.msi.is_some() && start.elapsed() >= RETRY_LIMIT {
            break;
        }
        boundary = Boundary::capture();
        match client::run(package, options, start, report.msi.is_some()) {
            client::ResultCode::NotStarted => {
                report.category = "launch";
                break;
            }
            client::ResultCode::Uncertain(result) => {
                report.msi = result;
                report.uncertain = true;
                report.category = "reconcile";
                return report;
            }
            client::ResultCode::Complete(code) => {
                report.msi = Some(code);
                report.category = "msi";
                if !retry(code, start.elapsed()) {
                    break;
                }
                std::thread::sleep(BUSY_PAUSE);
            }
        }
    }
    let after = Evidence::read(options);
    if report.installed() {
        if after.as_ref().is_some_and(|a| before.succeeded(a, package.agent)) && package.intact() {
            report.cleanup = input.clean();
            report.verdict = boundary.map_or(Verdict::Unknown, |b| b.wait());
            if !Evidence::read(options).is_some_and(|a| before.succeeded(&a, package.agent)) || !package.intact() {
                report.verdict = Verdict::Unknown;
                report.category = "reconcile";
            }
        } else {
            // PK-14. A remaining trust line may be erased only when that trust is in force.
            report.cleanup = files::clear();
            report.category = "reconcile";
        }
    } else {
        report.cleanup = input.clean();
        // Even matching snapshots cannot prove every rollback exception (e.g. a deferred rename).
        // Preserve the machine hold for independent reconciliation after any failed transaction.
        if after.as_ref() != Some(&before) || report.msi.is_some_and(|code| code != 1618) {
            report.category = "reconcile";
        }
    }
    report
}
