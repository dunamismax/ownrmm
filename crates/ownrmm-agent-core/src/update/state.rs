//! What a candidate says about itself in its self-check (`UP-9`): what it knows, and which files of the state folder it cannot
//! read. It only reads. `AgentStore::open` and its neighbours clean up and write, so nothing here calls them.

use std::collections::BTreeMap;
use std::thread;
use std::time::Duration;

use ownrmm_proto::encoding::Id;
use ownrmm_proto::update::{KNOWS_FLOOR, KNOWS_MODE, SelfCheckNeeds};

use super::record::read_record;
use crate::inventory::can_read_inventory;
use crate::journal::{can_read_journal, can_read_params};
use crate::os::{AgentDriver, PolicyCacheCustody, Storage, StorageError};
use crate::patch::{can_read_patch_state, journal::can_read_patch_journal};
use crate::policy_engine::{can_read_defender_state, can_read_policy_reports};
use crate::store::{StoreError, can_read_identity, can_read_output, can_read_policy, can_read_results};
use crate::trust::{TRUST_RECORD_PATH, TrustRecord, TrustText};

/// How often a file is read again that changed or was held open meanwhile, and how long it is left alone before that. The
/// running agent goes on writing.
const TRIES: u32 = 4;
const PAUSE: Duration = Duration::from_millis(100);

/// The names of the files that a candidate can say it cannot read. The last two are the operating system's part to look at.
pub const FILES: [&str; 14] = [
    "identity",
    "policy",
    "journal",
    "results",
    "jobs",
    "inventory",
    "defender_state",
    "policy_reports",
    "patch_state",
    "patch_journal",
    "trust",
    "update_record",
    "configuration",
    "key",
];

/// The names of what this version knows and a PC can need.
#[must_use]
pub fn knows() -> Vec<String> {
    vec![KNOWS_MODE.to_owned(), KNOWS_FLOOR.to_owned()]
}

/// What this PC needs a candidate to know: signed-script mode if there is a trust record or a trust text (`SI-10`),
/// and the protection floor if `trust.cache` carries a floor or cannot be read (`UP-9`, `PF-9`). In doubt it needs both.
pub(crate) fn needs(driver: &dyn AgentDriver) -> SelfCheckNeeds {
    let record_exists = !matches!(driver.storage().read_file(TRUST_RECORD_PATH, 0), Err(StorageError::NotFound));
    let text = matches!(driver.trust_text(), TrustText::Line(_));
    let floor = match TrustRecord::read(driver.storage(), 0) {
        Ok(Some(record)) => record.protection_floor().is_some(),
        Ok(None) => false,
        Err(_) => true,
    };
    SelfCheckNeeds { mode: record_exists || text || floor, floor }
}

/// Whether something can be read within a few tries. Another program, or the running agent, may only have held it open.
pub fn can_read_within(mut read: impl FnMut() -> bool) -> bool {
    for left in (0..TRIES).rev() {
        if read() {
            return true;
        }
        if left > 0 {
            thread::sleep(PAUSE);
        }
    }
    false
}

/// The state files that are there and that this program cannot read, each by a fixed name.
///
/// `custody` is where the policy lies on a system that keeps it apart, `schemas` the policies that this program enforces.
#[must_use]
pub fn unreadable_state(
    storage: &dyn Storage,
    custody: Option<&dyn PolicyCacheCustody>,
    schemas: &BTreeMap<String, u16>,
) -> Vec<String> {
    type Check<'a> = (&'static str, Box<dyn FnMut() -> Result<(), StoreError> + 'a>);
    let checks: Vec<Check<'_>> = vec![
        ("identity", Box::new(|| can_read_identity(storage))),
        ("policy", Box::new(|| can_read_policy(storage, custody, schemas))),
        ("journal", Box::new(|| can_read_journal(storage))),
        ("results", Box::new(|| can_read_results(storage))),
        ("jobs", Box::new(|| can_read_jobs(storage))),
        ("inventory", Box::new(|| can_read_inventory(storage))),
        ("defender_state", Box::new(|| can_read_defender_state(storage))),
        ("policy_reports", Box::new(|| can_read_policy_reports(storage))),
        ("patch_state", Box::new(|| can_read_patch_state(storage))),
        ("patch_journal", Box::new(|| can_read_patch_journal(storage))),
        ("trust", Box::new(|| TrustRecord::read(storage, 0).map(|_| ()))),
        ("update_record", Box::new(|| read_record(storage).map(|_| ()))),
    ];
    let cannot = |(name, mut check): Check<'_>| (!can_read_within(|| check().is_ok())).then(|| name.to_owned());
    checks.into_iter().filter_map(cannot).collect()
}

fn can_read_jobs(storage: &dyn Storage) -> Result<(), StoreError> {
    let jobs = match storage.list_dir("jobs") {
        Ok(jobs) => jobs,
        Err(StorageError::NotFound) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for job_id in jobs.iter().filter_map(|name| Id::parse(name).ok()) {
        can_read_params(storage, &job_id)?;
        can_read_output(storage, &job_id)?;
    }
    Ok(())
}
