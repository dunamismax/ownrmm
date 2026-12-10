//! The OwnRMM operator tool: bootstrap, enrollment tokens, the offline release signer and the audit verifier.
//!
//! Today it has one command, `audit verify`. The others arrive with the steps that need them (`P1.2`, `P4.5`).

use std::process::ExitCode;

use ownrmm_db::maintenance::{ChainProblem, ChainReport, verify_audit_chains_blocking};
use ownrmm_proto::audit::{AuditChain, ChainError};
use ownrmm_proto::encoding::hex_encode;

/// The variable that holds the migration role's connection string. It is a secret, so it is read from the
/// environment and never from the command line, where every local account could read it.
const URL_VARIABLE: &str = "OWNRMM_MIGRATION_DATABASE_URL";

const USAGE: &str = "usage: ownrmm-cli audit verify

  audit verify   Verify every audit chain end to end: the platform's and each tenant's.
                 Reads the migration role's connection string from OWNRMM_MIGRATION_DATABASE_URL
                 and only reads the database, in one READ ONLY transaction.
                 Exits 0 if every chain verifies, 1 if any does not, 2 if it could not run.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["audit", "verify"] => audit_verify(),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn audit_verify() -> ExitCode {
    let Ok(url) = std::env::var(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    match verify_audit_chains_blocking(&url) {
        Ok(reports) => {
            let (text, intact) = render(&reports);
            print!("{text}");
            if intact { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Err(error) => {
            // The error never carries the connection string or the database's own message.
            eprintln!("ownrmm-cli: the audit chains could not be read: {error}");
            ExitCode::from(2)
        }
    }
}

fn describe(problem: ChainProblem) -> String {
    match problem {
        ChainProblem::Chain(ChainError::Sequence { expected, found }) => {
            format!("position {expected} is missing: found {found} (an entry was removed, added or reordered)")
        }
        ChainProblem::Chain(ChainError::Link { seq }) => {
            format!("entry {seq} does not follow the entry before it")
        }
        ChainProblem::Chain(ChainError::Hash { seq }) => format!("entry {seq} was edited: its hash does not match"),
        ChainProblem::Chain(ChainError::Entry { seq }) => format!("entry {seq} is not an entry of this chain"),
        ChainProblem::Unreadable { after_seq } => format!("the entry after {after_seq} cannot be read"),
        ChainProblem::Head => {
            "the recorded head disagrees with the entries: the newest were removed, or the head was changed".to_owned()
        }
    }
}

/// One line for each chain, and whether every chain verified. The head's hash is printed so that it can be
/// compared with the copy anchored off the host (Q-17).
fn render(reports: &[ChainReport]) -> (String, bool) {
    let mut text = String::new();
    let mut intact = true;
    for report in reports {
        let chain = match &report.chain {
            AuditChain::Platform => "platform".to_owned(),
            AuditChain::Tenant(tenant) => format!("tenant {tenant}"),
        };
        let head = hex_encode(&report.head);
        match report.problem {
            None => text.push_str(&format!("ok      {chain}  entries={}  head={head}\n", report.entries)),
            Some(problem) => {
                intact = false;
                text.push_str(&format!(
                    "BROKEN  {chain}  verified={}  head={head}  {}\n",
                    report.entries,
                    describe(problem)
                ));
            }
        }
    }
    let broken = reports.iter().filter(|report| report.problem.is_some()).count();
    text.push_str(&format!("{} chains, {broken} broken\n", reports.len()));
    (text, intact)
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::encoding::Id;

    use super::*;

    fn report(chain: AuditChain, entries: u64, problem: Option<ChainProblem>) -> ChainReport {
        ChainReport { chain, entries, head: [0xab; 32], problem }
    }

    #[test]
    fn every_chain_gets_a_line_and_one_broken_chain_fails_the_run() {
        let tenant = AuditChain::Tenant(Id::from_bytes([7; 16]));
        let (text, intact) = render(&[report(AuditChain::Platform, 3, None), report(tenant.clone(), 12, None)]);
        assert!(intact);
        let head = "ab".repeat(32);
        assert_eq!(
            text,
            format!(
                "ok      platform  entries=3  head={head}\n\
                 ok      tenant 07070707-0707-0707-0707-070707070707  entries=12  head={head}\n\
                 2 chains, 0 broken\n"
            )
        );

        let edited = Some(ChainProblem::Chain(ChainError::Hash { seq: 5 }));
        let (text, intact) = render(&[report(AuditChain::Platform, 3, None), report(tenant, 4, edited)]);
        assert!(!intact);
        assert!(text.contains("BROKEN  tenant 07070707-0707-0707-0707-070707070707  verified=4"), "{text}");
        assert!(text.contains("entry 5 was edited"), "{text}");
        assert!(text.ends_with("2 chains, 1 broken\n"), "{text}");
    }

    #[test]
    fn every_problem_is_described() {
        for (problem, words) in [
            (ChainProblem::Chain(ChainError::Sequence { expected: 3, found: 4 }), "position 3 is missing"),
            (ChainProblem::Chain(ChainError::Link { seq: 2 }), "entry 2 does not follow"),
            (ChainProblem::Chain(ChainError::Hash { seq: 9 }), "entry 9 was edited"),
            (ChainProblem::Chain(ChainError::Entry { seq: 1 }), "entry 1 is not an entry of this chain"),
            (ChainProblem::Unreadable { after_seq: 4 }, "the entry after 4 cannot be read"),
            (ChainProblem::Head, "the recorded head disagrees"),
        ] {
            assert!(describe(problem).contains(words), "{problem:?}");
        }
    }

    #[test]
    fn no_chain_at_all_is_not_a_failure() {
        assert_eq!(render(&[]), ("0 chains, 0 broken\n".to_owned(), true));
    }
}
