//! Maintenance across tenants as the owner: run by the instance's administrator on the server through
//! `ownrmm-cli`, never by the running server (MT-22). Read-only checks (verifying audit chains, synchronized
//! dump snapshots, anchor comparisons and sealing-key checks) run in one `REPEATABLE READ READ ONLY`
//! transaction; pre-reopen restore quarantine, host withdrawals and retention reconciliation (MT-111, PR-148,
//! Q-56, TM-53) run as the migration role becoming the owner before listeners reopen.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use ownrmm_proto::alert::alert_event_id;
use ownrmm_proto::audit::{AuditActor, AuditChain, ChainError, ChainVerifier};
use ownrmm_proto::encoding::{Id, sha256};
use ownrmm_proto::json::Value;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::types::Uuid;
use sqlx::{Connection, Postgres, Transaction};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::audit::{self, AuditRecord, ChainHead, Row};
use crate::convert;
use crate::credentials::{Sealed, SealedPlace, SealingKeys};
use crate::cross_tenant;
use crate::error::{Error, ErrorKind};
use crate::migrate::become_owner;
use crate::platform::normalize_email;
use crate::recovery::{AnchorFreshnessError, AuditAnchor};
use crate::terminals::{TerminalEndReason, TerminalEnding, end_open_of};

/// How many entries a verifier reads at a time.
const PAGE: i64 = 1000;

/// What is wrong with a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainProblem {
    /// An entry was edited, removed, added or reordered (MT-91).
    Chain(ChainError),
    /// An entry's columns could not be read back into an entry at all.
    Unreadable {
        /// The position the verifier had reached.
        after_seq: u64,
    },
    /// The entries verify, and the row that records the chain's head disagrees with them, or is missing.
    Head,
}

/// What a verifier found for one chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// The chain: a tenant's, or the platform's.
    pub chain: AuditChain,
    /// How many entries verified, from the first, before any problem.
    pub entries: u64,
    /// The hash of the last entry that verified: what an anchor is compared with (Q-17).
    pub head: [u8; 32],
    /// `None` for a chain that verifies end to end.
    pub problem: Option<ChainProblem>,
}

/// How an [`AuditAnchor`] is compared against a database's verified chains (TM-33, TM-53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorCheckMode {
    /// Every chain in the database must match the anchor 1:1 (identical chain set, entry count and head hash).
    /// Used immediately after restoring a dump before quarantine writes new entries.
    Exact,
    /// Every chain present in the anchor must exist in the database, verify end to end, have at least as many
    /// entries as the anchor, and have the exact anchored hash at `anchor.entries`. Used when releasing
    /// quarantine after `restore quarantine-db` and host withdrawals appended new audit entries.
    PrefixExtension,
}

/// One disagreement between a database and an [`AuditAnchor`] (TM-33, R-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorMismatch {
    /// A chain present in the anchor is absent from the database.
    MissingChain(AuditChain),
    /// A chain exists in the database that was not in the anchor (`Exact` and `PrefixExtension` modes).
    UnexpectedChain(AuditChain),
    /// The chain's entry count disagrees with the anchor (not equal in `Exact`, or behind in `PrefixExtension`).
    EntryCount {
        /// Which chain.
        chain: AuditChain,
        /// Anchored entry count.
        expected: u64,
        /// Observed entry count in the database.
        found: u64,
    },
    /// The hash at the anchored sequence disagrees with the anchor (rewritten or diverged history, R-10).
    HashMismatch {
        /// Which chain.
        chain: AuditChain,
        /// Sequence number compared.
        seq: u64,
    },
}

/// Result of verifying every audit chain and comparing against an [`AuditAnchor`] in one snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorVerificationReport {
    /// End-to-end verification report for every chain in the database.
    pub reports: Vec<ChainReport>,
    /// Disagreements with the anchor (empty when everything matches).
    pub mismatches: Vec<AnchorMismatch>,
}

impl AnchorVerificationReport {
    /// `true` when every chain verifies intact and zero anchor mismatches occurred.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.reports.iter().all(|report| report.problem.is_none()) && self.mismatches.is_empty()
    }
}

/// Whether `snapshot_id` matches PostgreSQL's exported snapshot identifier format (`<hex>-<hex>-<digits>`).
#[must_use]
pub fn is_valid_pg_snapshot_id(snapshot_id: &str) -> bool {
    if snapshot_id.is_empty() || snapshot_id.len() > 128 {
        return false;
    }
    let mut parts = snapshot_id.split('-');
    let (Some(a), Some(b), Some(c), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    (1..=64).contains(&a.len())
        && a.bytes().all(|byte| byte.is_ascii_hexdigit())
        && (1..=64).contains(&b.len())
        && b.bytes().all(|byte| byte.is_ascii_hexdigit())
        && (1..=20).contains(&c.len())
        && c.bytes().all(|byte| byte.is_ascii_digit())
}

async fn tenant_page(tx: &mut PgConnection, tenant: Uuid, after_seq: i64) -> Result<Vec<Row>, Error> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT seq, time_ms, actor_kind, actor_id, action, target_kind, target_id,
                  detail::text AS "detail!", prev_hash, entry_hash
           FROM app.audit_events
           WHERE tenant_id = $1 AND seq > $2
           ORDER BY seq
           LIMIT $3"#,
        tenant,
        after_seq,
        PAGE,
    )
    .fetch_all(&mut *tx)
    .await?)
}

async fn platform_page(tx: &mut PgConnection, after_seq: i64) -> Result<Vec<Row>, Error> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT seq, time_ms, actor_kind, actor_id, action, target_kind, target_id,
                  detail::text AS "detail!", prev_hash, entry_hash
           FROM app.platform_audit_events
           WHERE seq > $1
           ORDER BY seq
           LIMIT $2"#,
        after_seq,
        PAGE,
    )
    .fetch_all(&mut *tx)
    .await?)
}

/// Verifies one chain, a page at a time, and compares it with its recorded head. When `capture_seq` is
/// `Some(seq)` with `seq > 0`, also records the verified `entry_hash` observed at `seq`.
async fn verify_one(
    tx: &mut PgConnection,
    chain: AuditChain,
    tenant: Option<Uuid>,
    recorded: Option<(i64, Vec<u8>)>,
    capture_seq: Option<u64>,
) -> Result<(ChainReport, Option<[u8; 32]>), Error> {
    let mut verifier = ChainVerifier::new(chain.clone());
    let mut problem = None;
    let mut captured_hash = if capture_seq == Some(0) { Some([0u8; 32]) } else { None };
    // Rows are read by position, so a removed entry shows as a gap and an added one as a repeat.
    let mut after_seq = 0i64;
    'pages: loop {
        let page = match tenant {
            Some(tenant) => tenant_page(tx, tenant, after_seq).await?,
            None => platform_page(tx, after_seq).await?,
        };
        let Some(last) = page.last() else {
            break;
        };
        after_seq = last.seq;
        for row in page {
            let Ok(stored) = audit::stored(&chain, row) else {
                problem = Some(ChainProblem::Unreadable { after_seq: verifier.finish().0 });
                break 'pages;
            };
            if let Err(error) = verifier.push(&stored) {
                problem = Some(ChainProblem::Chain(error));
                break 'pages;
            }
            if capture_seq == Some(stored.entry.seq) {
                captured_hash = Some(stored.entry_hash);
            }
        }
    }
    let (entries, head) = verifier.finish();
    if problem.is_none() {
        let agrees = recorded
            .is_some_and(|(seq, hash)| u64::try_from(seq).is_ok_and(|seq| seq == entries) && hash.as_slice() == head);
        if !agrees {
            problem = Some(ChainProblem::Head);
        }
    }
    Ok((ChainReport { chain, entries, head, problem }, captured_hash))
}

fn chain_key(chain: &AuditChain) -> Option<Id> {
    match chain {
        AuditChain::Platform => None,
        AuditChain::Tenant(id) => Some(id.clone()),
    }
}

async fn verify_all_in_tx(
    tx: &mut PgConnection,
    capture_seqs: &BTreeMap<Option<Id>, u64>,
) -> Result<(Vec<ChainReport>, BTreeMap<Option<Id>, [u8; 32]>), Error> {
    let mut reports = Vec::new();
    let mut captured = BTreeMap::new();

    let platform = sqlx::query!("SELECT seq, head_hash FROM app.platform_audit_chain_head")
        .fetch_optional(&mut *tx)
        .await?
        .map(|row| (row.seq, row.head_hash));
    let (report, hash) = verify_one(tx, AuditChain::Platform, None, platform, capture_seqs.get(&None).copied()).await?;
    if let Some(hash) = hash {
        captured.insert(None, hash);
    }
    reports.push(report);

    let tenants = sqlx::query!(
        r#"SELECT t.id, h.seq AS "seq?", h.head_hash AS "head_hash?"
           FROM app.tenants AS t
           LEFT JOIN app.audit_chain_heads AS h ON h.tenant_id = t.id
           ORDER BY t.id"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for tenant in tenants {
        let recorded = tenant.seq.zip(tenant.head_hash);
        let tenant_id = convert::id(tenant.id);
        let key = Some(tenant_id.clone());
        let chain = AuditChain::Tenant(tenant_id);
        let (report, hash) = verify_one(tx, chain, Some(tenant.id), recorded, capture_seqs.get(&key).copied()).await?;
        if let Some(hash) = hash {
            captured.insert(key, hash);
        }
        reports.push(report);
    }
    Ok((reports, captured))
}

fn compare_against_anchor(
    reports: &[ChainReport],
    captured: &BTreeMap<Option<Id>, [u8; 32]>,
    anchor: &AuditAnchor,
    mode: AnchorCheckMode,
) -> Vec<AnchorMismatch> {
    let mut mismatches = Vec::new();
    let by_chain: BTreeMap<Option<Id>, &ChainReport> = reports.iter().map(|r| (chain_key(&r.chain), r)).collect();
    let anchor_map: BTreeMap<Option<Id>, (u64, [u8; 32])> =
        anchor.chains.iter().map(|c| (chain_key(&c.chain), (c.entries, c.head))).collect();

    for anchored in &anchor.chains {
        let key = chain_key(&anchored.chain);
        let Some(report) = by_chain.get(&key) else {
            mismatches.push(AnchorMismatch::MissingChain(anchored.chain.clone()));
            continue;
        };
        if report.problem.is_some() {
            // Chain verification itself already failed; still report entry/hash mismatches if clear.
            continue;
        }
        match mode {
            AnchorCheckMode::Exact => {
                if report.entries != anchored.entries {
                    mismatches.push(AnchorMismatch::EntryCount {
                        chain: anchored.chain.clone(),
                        expected: anchored.entries,
                        found: report.entries,
                    });
                } else if report.head != anchored.head {
                    mismatches
                        .push(AnchorMismatch::HashMismatch { chain: anchored.chain.clone(), seq: anchored.entries });
                }
            }
            AnchorCheckMode::PrefixExtension => {
                if report.entries < anchored.entries {
                    mismatches.push(AnchorMismatch::EntryCount {
                        chain: anchored.chain.clone(),
                        expected: anchored.entries,
                        found: report.entries,
                    });
                } else {
                    let observed_at_anchor = captured.get(&key).copied();
                    if observed_at_anchor != Some(anchored.head) {
                        mismatches.push(AnchorMismatch::HashMismatch {
                            chain: anchored.chain.clone(),
                            seq: anchored.entries,
                        });
                    }
                }
            }
        }
    }

    // No offline restore command creates a tenant; flag any unexpected chain in both Exact and PrefixExtension modes.
    for report in reports {
        if !anchor_map.contains_key(&chain_key(&report.chain)) {
            mismatches.push(AnchorMismatch::UnexpectedChain(report.chain.clone()));
        }
    }

    mismatches
}

/// Verifies every audit chain end to end: the platform's first, then each tenant's by identifier, archived
/// tenants included. Any edited, removed, added or reordered entry is reported for its chain (MT-79, R-10).
///
/// `url` is the migration role's connection string. The function becomes the owner, which row-level security
/// does not bind (MT-32), and does all its reading in one `READ ONLY` transaction at one snapshot (MT-22).
///
/// A chain that verifies here was not rewritten in part. A whole chain rewritten consistently by someone who
/// holds the owner role verifies too: that is what anchoring the head off the host is for (Q-17, `P6.3`).
///
/// # Errors
///
/// A database error. A broken chain is a report, not an error.
pub async fn verify_audit_chains(url: &str) -> Result<Vec<ChainReport>, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    verify_audit_chains_with(options).await
}

pub(crate) async fn verify_audit_chains_with(options: PgConnectOptions) -> Result<Vec<ChainReport>, Error> {
    verify_audit_chains_at_snapshot_with(options, None).await
}

/// Verifies every audit chain at a synchronized PostgreSQL snapshot exported by `pg_export_snapshot()`
/// (TM-33, Q-17, `P1.9b`).
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `snapshot_id` is not a valid PostgreSQL snapshot identifier, or a database
/// error.
pub async fn verify_audit_chains_at_snapshot(url: &str, snapshot_id: &str) -> Result<Vec<ChainReport>, Error> {
    if !is_valid_pg_snapshot_id(snapshot_id) {
        return Err(Error::new(ErrorKind::Invalid, "the snapshot identifier is not valid"));
    }
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    verify_audit_chains_at_snapshot_with(options, Some(snapshot_id)).await
}

async fn verify_audit_chains_at_snapshot_with(
    options: PgConnectOptions,
    snapshot_id: Option<&str>,
) -> Result<Vec<ChainReport>, Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
    if let Some(id) = snapshot_id {
        if !is_valid_pg_snapshot_id(id) {
            return Err(Error::new(ErrorKind::Invalid, "the snapshot identifier is not valid"));
        }
        // `SET TRANSACTION SNAPSHOT` is a PostgreSQL utility statement that accepts only a string literal;
        // `is_valid_pg_snapshot_id` restricts `id` strictly to `[0-9A-Fa-f-]+`.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET TRANSACTION SNAPSHOT '{id}'"))).execute(&mut *tx).await?;
    }
    let (reports, _) = verify_all_in_tx(&mut tx, &BTreeMap::new()).await?;
    tx.rollback().await?;
    connection.close().await?;
    Ok(reports)
}

/// [`verify_audit_chains`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`verify_audit_chains`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn verify_audit_chains_blocking(url: &str) -> Result<Vec<ChainReport>, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(verify_audit_chains(url))
}

/// [`verify_audit_chains_at_snapshot`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`verify_audit_chains_at_snapshot`] returns, and [`ErrorKind::Unavailable`] if no runtime could be
/// started.
pub fn verify_audit_chains_at_snapshot_blocking(url: &str, snapshot_id: &str) -> Result<Vec<ChainReport>, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(verify_audit_chains_at_snapshot(url, snapshot_id))
}

/// Verifies every audit chain end to end and compares the result against an independent [`AuditAnchor`] in
/// one `REPEATABLE READ READ ONLY` transaction (TM-33, TM-53, R-10).
///
/// # Errors
///
/// A database error. Broken chains and anchor mismatches are reported inside [`AnchorVerificationReport`].
pub async fn verify_audit_chains_against_anchor(
    url: &str,
    anchor: &AuditAnchor,
    mode: AnchorCheckMode,
) -> Result<AnchorVerificationReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    verify_audit_chains_against_anchor_with(options, anchor, mode).await
}

pub(crate) async fn verify_audit_chains_against_anchor_with(
    options: PgConnectOptions,
    anchor: &AuditAnchor,
    mode: AnchorCheckMode,
) -> Result<AnchorVerificationReport, Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
    let report = verify_audit_chains_against_anchor_in_tx(&mut tx, anchor, mode).await?;
    tx.rollback().await?;
    connection.close().await?;
    Ok(report)
}

async fn verify_audit_chains_against_anchor_in_tx(
    tx: &mut PgConnection,
    anchor: &AuditAnchor,
    mode: AnchorCheckMode,
) -> Result<AnchorVerificationReport, Error> {
    let capture_seqs: BTreeMap<Option<Id>, u64> =
        anchor.chains.iter().map(|c| (chain_key(&c.chain), c.entries)).collect();
    let (reports, captured) = verify_all_in_tx(tx, &capture_seqs).await?;
    let mismatches = compare_against_anchor(&reports, &captured, anchor, mode);
    Ok(AnchorVerificationReport { reports, mismatches })
}

/// [`verify_audit_chains_against_anchor`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`verify_audit_chains_against_anchor`] returns, and [`ErrorKind::Unavailable`] if no runtime could be
/// started.
pub fn verify_audit_chains_against_anchor_blocking(
    url: &str,
    anchor: &AuditAnchor,
    mode: AnchorCheckMode,
) -> Result<AnchorVerificationReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(verify_audit_chains_against_anchor(url, anchor, mode))
}

/// An open `REPEATABLE READ READ ONLY` transaction holding an exported PostgreSQL snapshot
/// (`pg_export_snapshot()`) so that `pg_dump --snapshot=<id>` and audit-chain verification read the exact
/// same point-in-time snapshot even while concurrent writes commit (TM-33, Q-17, `P1.9b`).
pub struct SnapshotSession {
    // Dropped before `connection` so sqlx's transaction does not outlive its connection; we keep `connection`
    // directly with explicit BEGIN/ROLLBACK so no self-referential lifetime is needed.
    connection: PgConnection,
    snapshot_id: String,
    database_name: String,
}

impl std::fmt::Debug for SnapshotSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotSession")
            .field("snapshot_id", &self.snapshot_id)
            .field("database_name", &self.database_name)
            .finish_non_exhaustive()
    }
}

impl SnapshotSession {
    /// Opens a `REPEATABLE READ READ ONLY` transaction as `<db>_owner` and exports its snapshot.
    ///
    /// # Errors
    ///
    /// A database error if connecting, becoming owner, or exporting the snapshot fails.
    pub async fn open(url: &str) -> Result<Self, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
        Self::open_with(options).await
    }

    pub(crate) async fn open_with(options: PgConnectOptions) -> Result<Self, Error> {
        let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli-snapshot")).await?;
        become_owner(&mut connection).await?;
        let database_name =
            sqlx::query_scalar!(r#"SELECT current_database()::text AS "db!""#).fetch_one(&mut connection).await?;
        sqlx::query!("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut connection).await?;
        // Disable idle-in-transaction timeout for this read-only snapshot transaction so a large
        // `pg_dump --snapshot=<id>` cannot be aborted by the host's 30 s role timeout (MT-23).
        if let Err(error) =
            sqlx::query!("SET LOCAL idle_in_transaction_session_timeout = '0'").execute(&mut connection).await
        {
            let _ = sqlx::query!("ROLLBACK").execute(&mut connection).await;
            let _ = connection.close().await;
            return Err(error.into());
        }
        let snapshot_id = match sqlx::query_scalar!(r#"SELECT pg_catalog.pg_export_snapshot() AS "id!""#)
            .fetch_one(&mut connection)
            .await
        {
            Ok(id) => id,
            Err(error) => {
                let _ = sqlx::query!("ROLLBACK").execute(&mut connection).await;
                let _ = connection.close().await;
                return Err(error.into());
            }
        };
        Ok(Self { connection, snapshot_id, database_name })
    }

    /// The PostgreSQL snapshot identifier to pass to `pg_dump --snapshot=<id>`.
    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    /// The connected database's name (the owner role is `<database_name>_owner`, MT-18).
    #[must_use]
    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    /// Verifies every audit chain inside this exact exported snapshot.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn verify_audit_chains(&mut self) -> Result<Vec<ChainReport>, Error> {
        let (reports, _) = verify_all_in_tx(&mut self.connection, &BTreeMap::new()).await?;
        Ok(reports)
    }

    /// Ends the read-only snapshot transaction and closes the connection.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn close(mut self) -> Result<(), Error> {
        let rollback = sqlx::query!("ROLLBACK").execute(&mut self.connection).await;
        let close = self.connection.close().await;
        rollback?;
        close?;
        Ok(())
    }
}

/// Opens a [`SnapshotSession`], verifies every audit chain inside that snapshot, runs `on_snapshot` while
/// the snapshot remains open (e.g., to invoke `pg_dump --snapshot=<id>`), and closes the session cleanly.
///
/// # Errors
///
/// A database error or the error returned by `on_snapshot`.
pub fn with_snapshot_blocking<T, E>(
    url: &str,
    on_snapshot: impl FnOnce(&str, &str, &[ChainReport]) -> Result<T, E>,
) -> Result<Result<T, E>, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?;
    runtime.block_on(async {
        let mut session = SnapshotSession::open(url).await?;
        let reports = match session.verify_audit_chains().await {
            Ok(reports) => reports,
            Err(error) => {
                let _ = session.close().await;
                return Err(error);
            }
        };
        let outcome = on_snapshot(session.snapshot_id(), session.database_name(), &reports);
        let _ = session.close().await;
        Ok(outcome)
    })
}

/// One row whose sealed column failed verification (Q-48, R-13, TM-34). Never carries any plaintext or key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedColumnFailure {
    /// `table.column` name (e.g. `operator_totp.seed_sealed`).
    pub column: &'static str,
    /// Primary-key identifier of the failing row.
    pub row_id: Id,
    /// Key version stored beside the ciphertext.
    pub key_version: i32,
    /// `true` when `OWNRMM_SEALING_KEYS` did not contain `key_version`; `false` when authentication failed.
    pub missing_key: bool,
}

/// Target row specification for synthetic sealed-value verification (`MT-321`, `TM-34`, `Q-48`).
#[derive(Clone)]
pub struct SyntheticSealedCheck {
    /// Sealed column to inspect.
    pub place: SealedPlace,
    /// Row primary-key identifier (`operator_id` for `operator_totp`, `id` otherwise).
    pub row_id: Id,
    /// Expected SHA-256 digest of the decrypted plaintext (held in `Zeroizing`, never printed).
    pub expected_sha256: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for SyntheticSealedCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyntheticSealedCheck")
            .field("place", &self.place)
            .field("row_id", &self.row_id)
            .field("expected_sha256", &"<redacted>")
            .finish()
    }
}

/// Outcome of verifying one synthetic sealed target row (`MT-321`). Never carries any plaintext or digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticCheckOutcome {
    /// Target `(column, row_id)` was not found (or its sealed column was `NULL`).
    NotFound,
    /// Target row opened cleanly and its plaintext SHA-256 matched in constant time.
    Matched {
        /// Sealing key version that decrypted the row.
        key_version: i32,
    },
    /// Target row was present in the database, but failed key lookup or AEAD decryption.
    FailedOpen {
        /// Sealing key version recorded beside the ciphertext.
        key_version: i32,
        /// `true` if `OWNRMM_SEALING_KEYS` lacked `key_version`; `false` on AEAD failure.
        missing_key: bool,
    },
    /// Target row opened cleanly, but its decrypted plaintext SHA-256 did not match the expected digest.
    DigestMismatch {
        /// Sealing key version that decrypted the row.
        key_version: i32,
    },
}

/// Summary of verifying every sealed column in the database against `OWNRMM_SEALING_KEYS` (Q-48, R-13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedColumnsReport {
    /// Count of sealed rows checked per `table.column`.
    pub checked: BTreeMap<&'static str, u64>,
    /// Rows that failed to open (empty when all rows opened cleanly).
    pub failures: Vec<SealedColumnFailure>,
    /// Optional targeted synthetic row check outcome (`MT-321`).
    pub synthetic_check: Option<SyntheticCheckOutcome>,
}

impl SealedColumnsReport {
    /// Total number of sealed rows checked across all columns.
    #[must_use]
    pub fn total_checked(&self) -> u64 {
        self.checked.values().copied().sum()
    }

    /// `true` when every checked sealed row opened cleanly and any requested synthetic row check matched.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty() && matches!(self.synthetic_check, None | Some(SyntheticCheckOutcome::Matched { .. }))
    }
}

fn open_sealed_row(
    keys: &SealingKeys,
    place: SealedPlace,
    row_id: Uuid,
    bytes: Vec<u8>,
    key_version: i32,
) -> Result<Zeroizing<Vec<u8>>, SealedColumnFailure> {
    let id = convert::id(row_id);
    let Ok(version) = u32::try_from(key_version) else {
        return Err(SealedColumnFailure { column: place.column_name(), row_id: id, key_version, missing_key: true });
    };
    if !keys.has_version(version) {
        return Err(SealedColumnFailure { column: place.column_name(), row_id: id, key_version, missing_key: true });
    }
    let sealed = Sealed { key_version: version, bytes };
    keys.open(place, &id, &sealed).map(Zeroizing::new).map_err(|_| SealedColumnFailure {
        column: place.column_name(),
        row_id: id,
        key_version,
        missing_key: false,
    })
}

struct SealedVerifyState<'a> {
    failures: Vec<SealedColumnFailure>,
    synthetic_target: Option<&'a SyntheticSealedCheck>,
    synthetic_outcome: Option<SyntheticCheckOutcome>,
}

impl SealedVerifyState<'_> {
    fn check_row(&mut self, keys: &SealingKeys, place: SealedPlace, row_id: Uuid, bytes: Vec<u8>, key_version: i32) {
        let is_target =
            self.synthetic_target.is_some_and(|target| target.place == place && target.row_id == convert::id(row_id));
        // Wrap decrypted plaintext in Zeroizing and drop immediately: verification confirms key availability and
        // AEAD integrity (and optional constant-time synthetic digest match) only (`TM-34`, `MT-310`, `MT-321`).
        match open_sealed_row(keys, place, row_id, bytes, key_version) {
            Ok(plaintext) => {
                if is_target && let Some(target) = self.synthetic_target {
                    let actual_digest = Zeroizing::new(sha256(&plaintext));
                    let matched = bool::from(actual_digest.as_slice().ct_eq(target.expected_sha256.as_slice()));
                    drop(actual_digest);
                    self.synthetic_outcome = Some(if matched {
                        SyntheticCheckOutcome::Matched { key_version }
                    } else {
                        SyntheticCheckOutcome::DigestMismatch { key_version }
                    });
                }
                drop(plaintext);
            }
            Err(failure) => {
                if is_target {
                    self.synthetic_outcome =
                        Some(SyntheticCheckOutcome::FailedOpen { key_version, missing_key: failure.missing_key });
                }
                self.failures.push(failure);
            }
        }
    }
}

fn zeroed_sealed_counts() -> BTreeMap<&'static str, u64> {
    SealedPlace::ALL.iter().map(|place| (place.column_name(), 0u64)).collect()
}

async fn verify_sealed_columns_in_tx(
    tx: &mut PgConnection,
    keys: &SealingKeys,
    synthetic_target: Option<&SyntheticSealedCheck>,
) -> Result<SealedColumnsReport, Error> {
    let mut checked = zeroed_sealed_counts();
    let mut state = SealedVerifyState {
        failures: Vec::new(),
        synthetic_target,
        synthetic_outcome: synthetic_target.map(|_| SyntheticCheckOutcome::NotFound),
    };

    // 1. operator_totp.seed_sealed
    let mut after: Option<Uuid> = None;
    loop {
        let rows = sqlx::query!(
            "SELECT operator_id, seed_sealed, seed_key_version
             FROM app.operator_totp
             WHERE ($1::uuid IS NULL OR operator_id > $1)
             ORDER BY operator_id
             LIMIT $2",
            after,
            PAGE,
        )
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = Some(last.operator_id);
        let count = checked.entry(SealedPlace::OperatorTotpSeed.column_name()).or_insert(0);
        for row in rows {
            *count = count.saturating_add(1);
            state.check_row(
                keys,
                SealedPlace::OperatorTotpSeed,
                row.operator_id,
                row.seed_sealed,
                row.seed_key_version,
            );
        }
    }

    // 2. ceremonies.pending_seed_sealed
    after = None;
    loop {
        let rows = sqlx::query!(
            r#"SELECT id,
                      pending_seed_sealed AS "pending_seed_sealed!",
                      pending_seed_key_version AS "pending_seed_key_version!"
               FROM app.ceremonies
               WHERE pending_seed_sealed IS NOT NULL
                 AND ($1::uuid IS NULL OR id > $1)
               ORDER BY id
               LIMIT $2"#,
            after,
            PAGE,
        )
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = Some(last.id);
        let count = checked.entry(SealedPlace::CeremonyPendingSeed.column_name()).or_insert(0);
        for row in rows {
            *count = count.saturating_add(1);
            state.check_row(
                keys,
                SealedPlace::CeremonyPendingSeed,
                row.id,
                row.pending_seed_sealed,
                row.pending_seed_key_version,
            );
        }
    }

    // 3. jobs.secret_env_sealed
    after = None;
    loop {
        let rows = sqlx::query!(
            r#"SELECT id,
                      secret_env_sealed AS "secret_env_sealed!",
                      secret_key_version AS "secret_key_version!"
               FROM app.jobs
               WHERE secret_env_sealed IS NOT NULL
                 AND ($1::uuid IS NULL OR id > $1)
               ORDER BY id
               LIMIT $2"#,
            after,
            PAGE,
        )
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = Some(last.id);
        let count = checked.entry(SealedPlace::JobSecretEnv.column_name()).or_insert(0);
        for row in rows {
            *count = count.saturating_add(1);
            state.check_row(keys, SealedPlace::JobSecretEnv, row.id, row.secret_env_sealed, row.secret_key_version);
        }
    }

    // 4. alert_routes.secret_sealed
    after = None;
    loop {
        let rows = sqlx::query!(
            r#"SELECT id,
                      secret_sealed AS "secret_sealed!",
                      secret_key_version AS "secret_key_version!"
               FROM app.alert_routes
               WHERE secret_sealed IS NOT NULL
                 AND ($1::uuid IS NULL OR id > $1)
               ORDER BY id
               LIMIT $2"#,
            after,
            PAGE,
        )
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = Some(last.id);
        let count = checked.entry(SealedPlace::AlertRouteSecret.column_name()).or_insert(0);
        for row in rows {
            *count = count.saturating_add(1);
            state.check_row(keys, SealedPlace::AlertRouteSecret, row.id, row.secret_sealed, row.secret_key_version);
        }
    }

    // 5. jobs.statement_salt_sealed, under the version that the job's secrets name.
    after = None;
    loop {
        let rows = sqlx::query!(
            r#"SELECT id,
                      statement_salt_sealed AS "statement_salt_sealed!",
                      secret_key_version AS "secret_key_version!"
               FROM app.jobs
               WHERE statement_salt_sealed IS NOT NULL
                 AND ($1::uuid IS NULL OR id > $1)
               ORDER BY id
               LIMIT $2"#,
            after,
            PAGE,
        )
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = Some(last.id);
        let count = checked.entry(SealedPlace::JobStatementSalt.column_name()).or_insert(0);
        for row in rows {
            *count = count.saturating_add(1);
            state.check_row(
                keys,
                SealedPlace::JobStatementSalt,
                row.id,
                row.statement_salt_sealed,
                row.secret_key_version,
            );
        }
    }

    Ok(SealedColumnsReport { checked, failures: state.failures, synthetic_check: state.synthetic_outcome })
}

/// Verifies that every non-null sealed column across the entire database opens cleanly under `keys`, without
/// returning or logging any plaintext secret (Q-48, R-13, TM-34, TM-53).
///
/// # Errors
///
/// A database error. Rows that fail decryption or lack their key version are returned in
/// [`SealedColumnsReport::failures`].
pub async fn verify_sealed_columns(url: &str, keys: &SealingKeys) -> Result<SealedColumnsReport, Error> {
    verify_sealed_columns_checked(url, keys, None).await
}

/// Like [`verify_sealed_columns`], with an optional targeted synthetic row SHA-256 check (`MT-321`).
///
/// # Errors
///
/// A database error. Failures are returned in [`SealedColumnsReport`].
pub async fn verify_sealed_columns_checked(
    url: &str,
    keys: &SealingKeys,
    synthetic_target: Option<&SyntheticSealedCheck>,
) -> Result<SealedColumnsReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    verify_sealed_columns_checked_with(options, keys, synthetic_target).await
}

#[cfg(test)]
pub(crate) async fn verify_sealed_columns_with(
    options: PgConnectOptions,
    keys: &SealingKeys,
) -> Result<SealedColumnsReport, Error> {
    verify_sealed_columns_checked_with(options, keys, None).await
}

pub(crate) async fn verify_sealed_columns_checked_with(
    options: PgConnectOptions,
    keys: &SealingKeys,
    synthetic_target: Option<&SyntheticSealedCheck>,
) -> Result<SealedColumnsReport, Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
    let report = verify_sealed_columns_in_tx(&mut tx, keys, synthetic_target).await?;
    tx.rollback().await?;
    connection.close().await?;
    Ok(report)
}

/// [`verify_sealed_columns`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`verify_sealed_columns`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn verify_sealed_columns_blocking(url: &str, keys: &SealingKeys) -> Result<SealedColumnsReport, Error> {
    verify_sealed_columns_checked_blocking(url, keys, None)
}

/// [`verify_sealed_columns_checked`] for `ownrmm-cli` (`MT-321`).
///
/// # Errors
///
/// What [`verify_sealed_columns_checked`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn verify_sealed_columns_checked_blocking(
    url: &str,
    keys: &SealingKeys,
    synthetic_target: Option<&SyntheticSealedCheck>,
) -> Result<SealedColumnsReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(verify_sealed_columns_checked(url, keys, synthetic_target))
}

/// Default batch size for [`reseal_sealed_columns`] (`MT-311`).
pub const DEFAULT_RESEAL_BATCH_SIZE: u32 = 100;

/// Maximum batch size for [`reseal_sealed_columns`] (`MT-311`).
pub const MAX_RESEAL_BATCH_SIZE: u32 = 1_000;

/// Per-column distribution of sealing key versions across schema `app` (`MT-310`, `MT-312`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealingStatusReport {
    /// For every column in [`SealedPlace::ALL`], counts of non-null sealed rows grouped by `key_version`.
    pub columns: BTreeMap<&'static str, BTreeMap<i32, u64>>,
}

impl SealingStatusReport {
    /// Total non-null sealed values across all columns in [`SealedPlace::ALL`].
    #[must_use]
    pub fn total_rows(&self) -> u64 {
        self.columns.values().flat_map(|by_ver| by_ver.values().copied()).sum()
    }

    /// Columns that currently hold at least one row sealed under `version`.
    #[must_use]
    pub fn rows_for_version(&self, version: i32) -> BTreeMap<&'static str, u64> {
        let mut out = BTreeMap::new();
        for (&column, by_ver) in &self.columns {
            if let Some(&count) = by_ver.get(&version)
                && count > 0
            {
                out.insert(column, count);
            }
        }
        out
    }

    /// Columns that currently hold at least one row whose key version differs from `target_version`.
    #[must_use]
    pub fn rows_not_on_version(&self, target_version: i32) -> BTreeMap<&'static str, u64> {
        let mut out = zeroed_sealed_counts();
        for (&column, by_ver) in &self.columns {
            let count: u64 = by_ver.iter().filter(|&(&ver, _)| ver != target_version).map(|(_, &n)| n).sum();
            out.insert(column, count);
        }
        out
    }
}

async fn sealing_key_status_in_tx(tx: &mut PgConnection) -> Result<SealingStatusReport, Error> {
    let mut columns: BTreeMap<&'static str, BTreeMap<i32, u64>> =
        SealedPlace::ALL.iter().map(|place| (place.column_name(), BTreeMap::new())).collect();

    let totp = sqlx::query!(
        r#"SELECT seed_key_version AS "version!", count(*) AS "count!"
           FROM app.operator_totp
           GROUP BY seed_key_version
           ORDER BY seed_key_version"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in totp {
        let entry = columns.entry(SealedPlace::OperatorTotpSeed.column_name()).or_default();
        entry.insert(row.version, convert::unsigned(row.count)?);
    }

    let ceremonies = sqlx::query!(
        r#"SELECT pending_seed_key_version AS "version!", count(*) AS "count!"
           FROM app.ceremonies
           WHERE pending_seed_sealed IS NOT NULL
           GROUP BY pending_seed_key_version
           ORDER BY pending_seed_key_version"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in ceremonies {
        let entry = columns.entry(SealedPlace::CeremonyPendingSeed.column_name()).or_default();
        entry.insert(row.version, convert::unsigned(row.count)?);
    }

    let jobs_env = sqlx::query!(
        r#"SELECT secret_key_version AS "version!", count(*) AS "count!"
           FROM app.jobs
           WHERE secret_env_sealed IS NOT NULL
           GROUP BY secret_key_version
           ORDER BY secret_key_version"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in jobs_env {
        let entry = columns.entry(SealedPlace::JobSecretEnv.column_name()).or_default();
        entry.insert(row.version, convert::unsigned(row.count)?);
    }

    let jobs_salt = sqlx::query!(
        r#"SELECT secret_key_version AS "version!", count(*) AS "count!"
           FROM app.jobs
           WHERE statement_salt_sealed IS NOT NULL
           GROUP BY secret_key_version
           ORDER BY secret_key_version"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in jobs_salt {
        let entry = columns.entry(SealedPlace::JobStatementSalt.column_name()).or_default();
        entry.insert(row.version, convert::unsigned(row.count)?);
    }

    let routes = sqlx::query!(
        r#"SELECT secret_key_version AS "version!", count(*) AS "count!"
           FROM app.alert_routes
           WHERE secret_sealed IS NOT NULL
           GROUP BY secret_key_version
           ORDER BY secret_key_version"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in routes {
        let entry = columns.entry(SealedPlace::AlertRouteSecret.column_name()).or_default();
        entry.insert(row.version, convert::unsigned(row.count)?);
    }

    Ok(SealingStatusReport { columns })
}

/// Reports per-column sealing key version counts across every column in [`SealedPlace::ALL`] in one
/// `REPEATABLE READ READ ONLY` transaction (`MT-310`, `MT-312`).
///
/// # Errors
///
/// A database error.
pub async fn sealing_key_status(url: &str) -> Result<SealingStatusReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    sealing_key_status_with(options).await
}

pub(crate) async fn sealing_key_status_with(options: PgConnectOptions) -> Result<SealingStatusReport, Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
    let report = sealing_key_status_in_tx(&mut tx).await?;
    tx.rollback().await?;
    connection.close().await?;
    Ok(report)
}

/// [`sealing_key_status`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`sealing_key_status`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn sealing_key_status_blocking(url: &str) -> Result<SealingStatusReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(sealing_key_status(url))
}

/// Result of checking whether a sealing key version can safely be removed from live `OWNRMM_SEALING_KEYS`
/// (`MT-312`, `TM-34`, `TM-53`, `R-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetireCheckReport {
    /// Key version evaluated for retirement.
    pub version: u32,
    /// `true` when `version` is currently the active (highest) key in `OWNRMM_SEALING_KEYS`.
    pub is_active_key: bool,
    /// `true` when removing `version` leaves zero keys in `OWNRMM_SEALING_KEYS`.
    pub would_leave_no_keys: bool,
    /// Non-empty columns still holding rows sealed under `version`.
    pub blocking_rows: BTreeMap<&'static str, u64>,
    /// Full verification across all five sealed columns under `keys.without_version(version)` when non-empty.
    pub verification_without_key: Option<SealedColumnsReport>,
}

impl RetireCheckReport {
    /// `true` iff `version` is not active, removing it leaves at least one key, zero rows across all five
    /// sealed columns reference `version`, and every non-null sealed row opens without `version`.
    #[must_use]
    pub fn can_retire(&self) -> bool {
        !self.is_active_key
            && !self.would_leave_no_keys
            && self.blocking_rows.is_empty()
            && self.verification_without_key.as_ref().is_some_and(SealedColumnsReport::is_ok)
    }
}

/// Checks in one `REPEATABLE READ READ ONLY` transaction whether `version` can be retired from live
/// `OWNRMM_SEALING_KEYS` (`MT-312`). Refuses if `version` is active, leaves zero keys, is still referenced
/// by any row in any of the five sealed columns, or if any sealed row fails to open without `version`.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `version == 0` or exceeds `i32::MAX`, or a database error.
pub async fn check_sealing_key_retire(url: &str, keys: &SealingKeys, version: u32) -> Result<RetireCheckReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    check_sealing_key_retire_with(options, keys, version).await
}

pub(crate) async fn check_sealing_key_retire_with(
    options: PgConnectOptions,
    keys: &SealingKeys,
    version: u32,
) -> Result<RetireCheckReport, Error> {
    let version_i32 = i32::try_from(version)
        .ok()
        .filter(|&v| v >= 1)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "sealing key version must be between 1 and 999999999"))?;
    let is_active_key = version == keys.current_version();
    let reduced = keys.without_version(version);
    let would_leave_no_keys = reduced.is_none();

    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;

    let status = sealing_key_status_in_tx(&mut tx).await?;
    let blocking_rows = status.rows_for_version(version_i32);
    let verification_without_key = match &reduced {
        Some(reduced_keys) => Some(verify_sealed_columns_in_tx(&mut tx, reduced_keys, None).await?),
        None => None,
    };

    tx.rollback().await?;
    connection.close().await?;

    Ok(RetireCheckReport { version, is_active_key, would_leave_no_keys, blocking_rows, verification_without_key })
}

/// [`check_sealing_key_retire`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`check_sealing_key_retire`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn check_sealing_key_retire_blocking(
    url: &str,
    keys: &SealingKeys,
    version: u32,
) -> Result<RetireCheckReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(check_sealing_key_retire(url, keys, version))
}

/// Options controlling one online, interruptible resealing run (`MT-311`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResealOptions {
    /// Maximum rows locked and updated per short transaction (`1..=1,000`, default `100`).
    pub batch_size: u32,
    /// Optional cap on total table rows updated in this run (`>= 1` when `Some`).
    pub max_rows: Option<u64>,
}

impl Default for ResealOptions {
    fn default() -> Self {
        Self { batch_size: DEFAULT_RESEAL_BATCH_SIZE, max_rows: None }
    }
}

/// Summary of an online sealing-key rotation run (`MT-311`, `TM-34`). Never carries secrets or key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResealReport {
    /// Active key version targeted by this run (`SealingKeys::current_version()`).
    pub target_version: u32,
    /// Total table rows updated across `operator_totp`, `ceremonies`, `jobs`, and `alert_routes`.
    pub rows_resealed: u64,
    /// Per-column count of sealed values re-encrypted (all five [`SealedPlace::ALL`] columns).
    pub columns_resealed: BTreeMap<&'static str, u64>,
    /// Number of committed non-empty batch transactions.
    pub batches: u64,
    /// Remaining rows whose key version still differs from `target_version`, per column.
    pub remaining_by_column: BTreeMap<&'static str, u64>,
    /// Rows that failed key lookup or AEAD opening (left completely untouched).
    pub failures: Vec<SealedColumnFailure>,
}

impl ResealReport {
    /// `true` when any column still holds rows whose key version differs from `target_version`.
    #[must_use]
    pub fn has_remaining(&self) -> bool {
        self.remaining_by_column.values().any(|&count| count > 0)
    }

    /// `true` when zero failures occurred and zero rows remain on non-target key versions.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.failures.is_empty() && !self.has_remaining()
    }
}

fn next_batch_limit(batch_size: u32, max_rows: Option<u64>, rows_resealed: u64) -> i64 {
    let base = i64::from(batch_size);
    match max_rows {
        None => base,
        Some(limit) => {
            let rem = limit.saturating_sub(rows_resealed);
            i64::try_from(rem).unwrap_or(i64::MAX).min(base)
        }
    }
}

const RESEAL_RETRY_BACKOFFS: [Duration; 3] =
    [Duration::from_millis(100), Duration::from_millis(250), Duration::from_millis(500)];

/// Online, interruptible, resumable sealing-key rotation across all five sealed columns in [`SealedPlace::ALL`]
/// (`MT-310`, `MT-311`, `MT-95`, `TM-34`).
///
/// Each batch commits in its own short transaction (`SET LOCAL lock_timeout = '5s'`, `FOR NO KEY UPDATE SKIP
/// LOCKED`), decrypts into `Zeroizing<Vec<u8>>`, re-seals under `keys.current_version()` with fresh 24-byte
/// nonces from `next_nonce`, updates `jobs.secret_env_sealed` and `jobs.statement_salt_sealed` atomically in
/// one `UPDATE`, and appends one `sealing.reseal` platform audit entry in a final short transaction when
/// `rows_resealed > 0`.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] for invalid `options`, [`ErrorKind::Unavailable`] for a bad URL, or a database /
/// nonce-generation error. Per-row decryption/missing-key failures are recorded in [`ResealReport::failures`].
pub async fn reseal_sealed_columns(
    url: &str,
    keys: &SealingKeys,
    options: ResealOptions,
    now_ms: u64,
    next_nonce: impl FnMut() -> Option<[u8; 24]>,
) -> Result<ResealReport, Error> {
    let connect = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    reseal_sealed_columns_with(connect, keys, options, now_ms, next_nonce).await
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn reseal_sealed_columns_with(
    connect: PgConnectOptions,
    keys: &SealingKeys,
    options: ResealOptions,
    now_ms: u64,
    mut next_nonce: impl FnMut() -> Option<[u8; 24]>,
) -> Result<ResealReport, Error> {
    if !(1..=MAX_RESEAL_BATCH_SIZE).contains(&options.batch_size) {
        return Err(Error::new(ErrorKind::Invalid, "reseal batch size must be between 1 and 1000"));
    }
    if options.max_rows == Some(0) {
        return Err(Error::new(ErrorKind::Invalid, "reseal max rows must be at least 1"));
    }
    let target_version = keys.current_version();
    let target_i32 = i32::try_from(target_version)
        .ok()
        .filter(|&v| v >= 1)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "active sealing key version is invalid"))?;

    let mut connection = PgConnection::connect_with(&connect.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;

    let mut rows_resealed = 0u64;
    let mut batches = 0u64;
    let mut columns_resealed = zeroed_sealed_counts();
    let mut failures = Vec::new();
    let mut failed_rows: BTreeSet<(u8, Uuid)> = BTreeSet::new();

    for pass in 0..=RESEAL_RETRY_BACKOFFS.len() {
        // 1. app.operator_totp (seed_sealed, seed_key_version)
        let mut after: Option<Uuid> = None;
        loop {
            let limit = next_batch_limit(options.batch_size, options.max_rows, rows_resealed);
            if limit <= 0 {
                break;
            }
            let mut tx = connection.begin().await?;
            sqlx::query!("SET LOCAL lock_timeout = '5s'").execute(&mut *tx).await?;
            let rows = sqlx::query!(
                "SELECT operator_id, seed_sealed, seed_key_version
                 FROM app.operator_totp
                 WHERE seed_key_version <> $1
                   AND ($2::uuid IS NULL OR operator_id > $2)
                 ORDER BY operator_id
                 LIMIT $3
                 FOR NO KEY UPDATE SKIP LOCKED",
                target_i32,
                after,
                limit,
            )
            .fetch_all(&mut *tx)
            .await?;
            let Some(last) = rows.last() else {
                tx.rollback().await?;
                break;
            };
            after = Some(last.operator_id);
            let mut batch_updated = 0u64;
            for row in rows {
                if failed_rows.contains(&(0, row.operator_id)) {
                    continue;
                }
                let id = convert::id(row.operator_id);
                let plaintext = match open_sealed_row(
                    keys,
                    SealedPlace::OperatorTotpSeed,
                    row.operator_id,
                    row.seed_sealed.clone(),
                    row.seed_key_version,
                ) {
                    Ok(pt) => pt,
                    Err(failure) => {
                        failed_rows.insert((0, row.operator_id));
                        failures.push(failure);
                        continue;
                    }
                };
                let nonce =
                    next_nonce().ok_or_else(|| Error::new(ErrorKind::Unavailable, "random source unavailable"))?;
                let resealed = keys
                    .seal(SealedPlace::OperatorTotpSeed, &id, nonce, &plaintext)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "sealed value could not be re-encrypted"))?;
                drop(plaintext);
                let done = sqlx::query!(
                    "UPDATE app.operator_totp
                     SET seed_sealed = $1, seed_key_version = $2
                     WHERE operator_id = $3
                       AND seed_key_version = $4
                       AND seed_sealed = $5",
                    resealed.bytes,
                    target_i32,
                    row.operator_id,
                    row.seed_key_version,
                    row.seed_sealed,
                )
                .execute(&mut *tx)
                .await?;
                if done.rows_affected() == 1 {
                    batch_updated = batch_updated.saturating_add(1);
                    rows_resealed = rows_resealed.saturating_add(1);
                    let entry = columns_resealed.entry(SealedPlace::OperatorTotpSeed.column_name()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
            if batch_updated > 0 {
                tx.commit().await?;
                batches = batches.saturating_add(1);
            } else {
                tx.rollback().await?;
            }
        }

        // 2. app.ceremonies (pending_seed_sealed, pending_seed_key_version)
        after = None;
        loop {
            let limit = next_batch_limit(options.batch_size, options.max_rows, rows_resealed);
            if limit <= 0 {
                break;
            }
            let mut tx = connection.begin().await?;
            sqlx::query!("SET LOCAL lock_timeout = '5s'").execute(&mut *tx).await?;
            let rows = sqlx::query!(
                r#"SELECT id,
                          pending_seed_sealed AS "pending_seed_sealed!",
                          pending_seed_key_version AS "pending_seed_key_version!"
                   FROM app.ceremonies
                   WHERE pending_seed_sealed IS NOT NULL
                     AND pending_seed_key_version <> $1
                     AND ($2::uuid IS NULL OR id > $2)
                   ORDER BY id
                   LIMIT $3
                   FOR NO KEY UPDATE SKIP LOCKED"#,
                target_i32,
                after,
                limit,
            )
            .fetch_all(&mut *tx)
            .await?;
            let Some(last) = rows.last() else {
                tx.rollback().await?;
                break;
            };
            after = Some(last.id);
            let mut batch_updated = 0u64;
            for row in rows {
                if failed_rows.contains(&(1, row.id)) {
                    continue;
                }
                let id = convert::id(row.id);
                let plaintext = match open_sealed_row(
                    keys,
                    SealedPlace::CeremonyPendingSeed,
                    row.id,
                    row.pending_seed_sealed.clone(),
                    row.pending_seed_key_version,
                ) {
                    Ok(pt) => pt,
                    Err(failure) => {
                        failed_rows.insert((1, row.id));
                        failures.push(failure);
                        continue;
                    }
                };
                let nonce =
                    next_nonce().ok_or_else(|| Error::new(ErrorKind::Unavailable, "random source unavailable"))?;
                let resealed = keys
                    .seal(SealedPlace::CeremonyPendingSeed, &id, nonce, &plaintext)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "sealed value could not be re-encrypted"))?;
                drop(plaintext);
                let done = sqlx::query!(
                    "UPDATE app.ceremonies
                     SET pending_seed_sealed = $1, pending_seed_key_version = $2
                     WHERE id = $3
                       AND pending_seed_key_version = $4
                       AND pending_seed_sealed = $5",
                    resealed.bytes,
                    target_i32,
                    row.id,
                    row.pending_seed_key_version,
                    row.pending_seed_sealed,
                )
                .execute(&mut *tx)
                .await?;
                if done.rows_affected() == 1 {
                    batch_updated = batch_updated.saturating_add(1);
                    rows_resealed = rows_resealed.saturating_add(1);
                    let entry = columns_resealed.entry(SealedPlace::CeremonyPendingSeed.column_name()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
            if batch_updated > 0 {
                tx.commit().await?;
                batches = batches.saturating_add(1);
            } else {
                tx.rollback().await?;
            }
        }

        // 3. app.jobs (secret_env_sealed + optional statement_salt_sealed, sharing secret_key_version atomically)
        after = None;
        loop {
            let limit = next_batch_limit(options.batch_size, options.max_rows, rows_resealed);
            if limit <= 0 {
                break;
            }
            let mut tx = connection.begin().await?;
            sqlx::query!("SET LOCAL lock_timeout = '5s'").execute(&mut *tx).await?;
            let rows = sqlx::query!(
                r#"SELECT id,
                          tenant_id,
                          secret_env_sealed AS "secret_env_sealed!",
                          statement_salt_sealed,
                          secret_key_version AS "secret_key_version!"
                   FROM app.jobs
                   WHERE secret_env_sealed IS NOT NULL
                     AND secret_key_version <> $1
                     AND ($2::uuid IS NULL OR id > $2)
                   ORDER BY id
                   LIMIT $3
                   FOR NO KEY UPDATE SKIP LOCKED"#,
                target_i32,
                after,
                limit,
            )
            .fetch_all(&mut *tx)
            .await?;
            let Some(last) = rows.last() else {
                tx.rollback().await?;
                break;
            };
            after = Some(last.id);
            let mut batch_updated = 0u64;
            for row in rows {
                if failed_rows.contains(&(2, row.id)) {
                    continue;
                }
                let id = convert::id(row.id);
                // Open BOTH columns before issuing any UPDATE so a corrupt salt or corrupt env leaves the row
                // completely untouched and records every failing column (`MT-311`).
                let env_pt = open_sealed_row(
                    keys,
                    SealedPlace::JobSecretEnv,
                    row.id,
                    row.secret_env_sealed.clone(),
                    row.secret_key_version,
                );
                let salt_pt = row.statement_salt_sealed.as_ref().map(|salt_bytes| {
                    open_sealed_row(
                        keys,
                        SealedPlace::JobStatementSalt,
                        row.id,
                        salt_bytes.clone(),
                        row.secret_key_version,
                    )
                });
                let (env_plain, salt_plain) = match (env_pt, salt_pt) {
                    (Ok(env_plain), None) => (env_plain, None),
                    (Ok(env_plain), Some(Ok(salt_plain))) => (env_plain, Some(salt_plain)),
                    (env_res, salt_res) => {
                        failed_rows.insert((2, row.id));
                        if let Err(failure) = env_res {
                            failures.push(failure);
                        }
                        if let Some(Err(failure)) = salt_res {
                            failures.push(failure);
                        }
                        continue;
                    }
                };
                let env_nonce =
                    next_nonce().ok_or_else(|| Error::new(ErrorKind::Unavailable, "random source unavailable"))?;
                let resealed_env = keys
                    .seal(SealedPlace::JobSecretEnv, &id, env_nonce, &env_plain)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "sealed value could not be re-encrypted"))?;
                drop(env_plain);
                let resealed_salt = match salt_plain {
                    Some(salt_plain) => {
                        let salt_nonce = next_nonce()
                            .ok_or_else(|| Error::new(ErrorKind::Unavailable, "random source unavailable"))?;
                        let sealed = keys
                            .seal(SealedPlace::JobStatementSalt, &id, salt_nonce, &salt_plain)
                            .map_err(|_| Error::new(ErrorKind::Invalid, "sealed value could not be re-encrypted"))?;
                        drop(salt_plain);
                        Some(sealed.bytes)
                    }
                    None => None,
                };
                let has_salt = resealed_salt.is_some();
                let done = sqlx::query!(
                    "UPDATE app.jobs
                     SET secret_env_sealed = $1,
                         statement_salt_sealed = $2,
                         secret_key_version = $3
                     WHERE tenant_id = $4
                       AND id = $5
                       AND secret_key_version = $6
                       AND secret_env_sealed = $7
                       AND statement_salt_sealed IS NOT DISTINCT FROM $8",
                    resealed_env.bytes,
                    resealed_salt.as_deref(),
                    target_i32,
                    row.tenant_id,
                    row.id,
                    row.secret_key_version,
                    row.secret_env_sealed,
                    row.statement_salt_sealed.as_deref(),
                )
                .execute(&mut *tx)
                .await?;
                if done.rows_affected() == 1 {
                    batch_updated = batch_updated.saturating_add(1);
                    rows_resealed = rows_resealed.saturating_add(1);
                    let env_entry = columns_resealed.entry(SealedPlace::JobSecretEnv.column_name()).or_insert(0);
                    *env_entry = env_entry.saturating_add(1);
                    if has_salt {
                        let salt_entry =
                            columns_resealed.entry(SealedPlace::JobStatementSalt.column_name()).or_insert(0);
                        *salt_entry = salt_entry.saturating_add(1);
                    }
                }
            }
            if batch_updated > 0 {
                tx.commit().await?;
                batches = batches.saturating_add(1);
            } else {
                tx.rollback().await?;
            }
        }

        // 4. app.alert_routes (secret_sealed, secret_key_version; leaves route_revision & updated_at untouched)
        after = None;
        loop {
            let limit = next_batch_limit(options.batch_size, options.max_rows, rows_resealed);
            if limit <= 0 {
                break;
            }
            let mut tx = connection.begin().await?;
            sqlx::query!("SET LOCAL lock_timeout = '5s'").execute(&mut *tx).await?;
            let rows = sqlx::query!(
                r#"SELECT id,
                          tenant_id,
                          secret_sealed AS "secret_sealed!",
                          secret_key_version AS "secret_key_version!"
                   FROM app.alert_routes
                   WHERE secret_sealed IS NOT NULL
                     AND secret_key_version <> $1
                     AND ($2::uuid IS NULL OR id > $2)
                   ORDER BY id
                   LIMIT $3
                   FOR NO KEY UPDATE SKIP LOCKED"#,
                target_i32,
                after,
                limit,
            )
            .fetch_all(&mut *tx)
            .await?;
            let Some(last) = rows.last() else {
                tx.rollback().await?;
                break;
            };
            after = Some(last.id);
            let mut batch_updated = 0u64;
            for row in rows {
                if failed_rows.contains(&(3, row.id)) {
                    continue;
                }
                let id = convert::id(row.id);
                let plaintext = match open_sealed_row(
                    keys,
                    SealedPlace::AlertRouteSecret,
                    row.id,
                    row.secret_sealed.clone(),
                    row.secret_key_version,
                ) {
                    Ok(pt) => pt,
                    Err(failure) => {
                        failed_rows.insert((3, row.id));
                        failures.push(failure);
                        continue;
                    }
                };
                let nonce =
                    next_nonce().ok_or_else(|| Error::new(ErrorKind::Unavailable, "random source unavailable"))?;
                let resealed = keys
                    .seal(SealedPlace::AlertRouteSecret, &id, nonce, &plaintext)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "sealed value could not be re-encrypted"))?;
                drop(plaintext);
                let done = sqlx::query!(
                    "UPDATE app.alert_routes
                     SET secret_sealed = $1, secret_key_version = $2
                     WHERE tenant_id = $3
                       AND id = $4
                       AND secret_key_version = $5
                       AND secret_sealed = $6",
                    resealed.bytes,
                    target_i32,
                    row.tenant_id,
                    row.id,
                    row.secret_key_version,
                    row.secret_sealed,
                )
                .execute(&mut *tx)
                .await?;
                if done.rows_affected() == 1 {
                    batch_updated = batch_updated.saturating_add(1);
                    rows_resealed = rows_resealed.saturating_add(1);
                    let entry = columns_resealed.entry(SealedPlace::AlertRouteSecret.column_name()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
            if batch_updated > 0 {
                tx.commit().await?;
                batches = batches.saturating_add(1);
            } else {
                tx.rollback().await?;
            }
        }

        if options.max_rows.is_some() {
            break;
        }

        // Check whether any retryable (non-failed) rows still have key_version <> target_i32.
        let mut probe_tx = connection.begin().await?;
        sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *probe_tx).await?;
        let status = sealing_key_status_in_tx(&mut probe_tx).await?;
        probe_tx.rollback().await?;
        let remaining = status.rows_not_on_version(target_i32);
        let failed_by_table = |idx: u8| failed_rows.iter().filter(|&&(t, _)| t == idx).count() as u64;
        let retryable = remaining.get(SealedPlace::OperatorTotpSeed.column_name()).copied().unwrap_or(0)
            > failed_by_table(0)
            || remaining.get(SealedPlace::CeremonyPendingSeed.column_name()).copied().unwrap_or(0) > failed_by_table(1)
            || remaining.get(SealedPlace::JobSecretEnv.column_name()).copied().unwrap_or(0) > failed_by_table(2)
            || remaining.get(SealedPlace::AlertRouteSecret.column_name()).copied().unwrap_or(0) > failed_by_table(3);
        if !retryable {
            break;
        }
        if let Some(&delay) = RESEAL_RETRY_BACKOFFS.get(pass) {
            tokio::time::sleep(delay).await;
        }
    }

    // Append one summary `sealing.reseal` platform audit entry in a separate short transaction whenever at
    // least one table row was updated (`MT-311` item 4).
    if rows_resealed > 0 {
        let mut audit_tx = connection.begin().await?;
        sqlx::query!("SET LOCAL lock_timeout = '5s'").execute(&mut *audit_tx).await?;
        let mut detail = BTreeMap::from([
            ("rows_resealed".to_owned(), Value::Int(convert::ms(rows_resealed)?)),
            ("target_version".to_owned(), Value::Int(i64::from(target_version))),
        ]);
        for (&column, &count) in &columns_resealed {
            detail.insert(column.to_owned(), Value::Int(convert::ms(count)?));
        }
        let record = AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::System,
            action: "sealing.reseal".to_owned(),
            target: None,
            detail,
        };
        audit::append_platform(&mut audit_tx, &[record]).await?;
        audit_tx.commit().await?;
    }

    let mut read_tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *read_tx).await?;
    let final_status = sealing_key_status_in_tx(&mut read_tx).await?;
    read_tx.rollback().await?;
    connection.close().await?;

    Ok(ResealReport {
        target_version,
        rows_resealed,
        columns_resealed,
        batches,
        remaining_by_column: final_status.rows_not_on_version(target_i32),
        failures,
    })
}

/// [`reseal_sealed_columns`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`reseal_sealed_columns`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn reseal_sealed_columns_blocking(
    url: &str,
    keys: &SealingKeys,
    options: ResealOptions,
    now_ms: u64,
    next_nonce: impl FnMut() -> Option<[u8; 24]>,
) -> Result<ResealReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(reseal_sealed_columns(url, keys, options, now_ms, next_nonce))
}

/// [`crate::migrate`] for a caller with no async runtime of its own.
///
/// # Errors
///
/// What [`crate::migrate`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn migrate_blocking(url: &str) -> Result<(), Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(crate::migrate(url))
}

/// Summary of a maintenance job-output retention run (MT-22, MT-84, MT-97, MT-111, Q-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputRetentionReport {
    /// Partitions created or dropped by `app.x_roll_partitions()`.
    pub partitions_changed: u32,
    /// Total expired `job_output` rows deleted across all batches (active and archived tenants).
    pub rows_deleted: u64,
    /// Number of non-zero purge batches executed.
    pub batches: u32,
}

/// Runs job-output retention as the migration role (becoming the owner): rolls monthly partitions first so
/// whole expired months drop in O(1), then drains expired boundary rows in bounded batches of at most
/// `batch_limit` (clamped to `1..=OUTPUT_PURGE_BATCH`) until none remain (MT-84, MT-97, MT-111, Q-11).
///
/// Intended for pre-reopen restore reconciliation (TM-53) before operator and agent access is reopened,
/// preserving `jobs.output_sha256` and both audit chains.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `batch_limit == 0`, [`ErrorKind::Unavailable`] for a bad URL, or a database
/// error.
pub async fn purge_expired_job_output(url: &str, batch_limit: u32) -> Result<OutputRetentionReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    purge_expired_job_output_with(options, batch_limit).await
}

pub(crate) async fn purge_expired_job_output_with(
    options: PgConnectOptions,
    batch_limit: u32,
) -> Result<OutputRetentionReport, Error> {
    if batch_limit == 0 {
        return Err(Error::new(ErrorKind::Invalid, "a purge batch limit must be at least 1"));
    }
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let report = purge_expired_job_output_on_conn(&mut connection, batch_limit).await?;
    connection.close().await?;
    Ok(report)
}

async fn purge_expired_job_output_on_conn(
    connection: &mut PgConnection,
    batch_limit: u32,
) -> Result<OutputRetentionReport, Error> {
    let partitions_changed = cross_tenant::roll_partitions_on(connection).await?;

    let mut rows_deleted = 0u64;
    let mut batches = 0u32;
    loop {
        let deleted = cross_tenant::purge_expired_job_output_on(connection, batch_limit).await?;
        if deleted == 0 {
            break;
        }
        rows_deleted = rows_deleted.saturating_add(deleted);
        batches = batches.saturating_add(1);
    }

    Ok(OutputRetentionReport { partitions_changed, rows_deleted, batches })
}

/// [`purge_expired_job_output`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`purge_expired_job_output`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn purge_expired_job_output_blocking(url: &str, batch_limit: u32) -> Result<OutputRetentionReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(purge_expired_job_output(url, batch_limit))
}

/// Summary of a restored-database unfinished-job quarantine run (PR-139, PR-148, Q-56, TM-53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreQuarantineReport {
    /// Number of tenants that had at least one unfinished job ended as `lost`.
    pub tenants_affected: u64,
    /// Total unfinished jobs ended as `lost` across all tenants, with all sealed secrets erased.
    pub jobs_lost: u64,
}

/// Ends every terminal that a restored database calls open, with an entry in each tenant's chain (`MT-160`, item 5).
async fn end_restored_terminals_in_tx(tx: &mut Transaction<'_, Postgres>, now_ms: u64) -> Result<u64, Error> {
    let ending =
        TerminalEnding { reason: TerminalEndReason::ServerRestart, detail: None, exit_code: None, ended_ms: now_ms };
    let tenants =
        sqlx::query_scalar!("SELECT DISTINCT tenant_id FROM app.terminals WHERE ended_at IS NULL ORDER BY tenant_id")
            .fetch_all(&mut **tx)
            .await?;
    let mut count = 0_u64;
    for tenant in tenants {
        let entries = end_open_of(tx, tenant, &ending, now_ms).await?;
        count = count.saturating_add(entries.len() as u64);
        audit::append_tenant(tx, tenant, &convert::id(tenant), &entries).await?;
    }
    Ok(count)
}

async fn quarantine_restored_jobs_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    now: i64,
    now_ms: u64,
) -> Result<RestoreQuarantineReport, Error> {
    let tenants =
        sqlx::query_scalar!("SELECT id FROM app.tenants ORDER BY id FOR NO KEY UPDATE").fetch_all(&mut **tx).await?;

    let mut tenants_affected = 0u64;
    let mut jobs_lost = 0u64;
    for tenant in tenants {
        // Leave `cancel_resolved_at` untouched (matching `TenantTx::quarantine_restored_jobs`, PR-156) so any
        // job cancelled before the backup still delivers its owed `job.cancel` when the agent reconnects.
        let ended = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT j.id
                 FROM app.jobs AS j
                 WHERE j.tenant_id = $1
                   AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
                 ORDER BY j.id
                 FOR NO KEY UPDATE OF j
             )
             UPDATE app.jobs AS j
             SET state = 'lost',
                 finished_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 restore_lost_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 restore_reconcile_needed = true,
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL
             FROM targets
             WHERE j.tenant_id = $1 AND j.id = targets.id",
            tenant,
            now,
        )
        .execute(&mut **tx)
        .await?
        .rows_affected();

        if ended > 0 {
            let tenant_id = convert::id(tenant);
            let record = AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::System,
                action: "job.restore_quarantined".to_owned(),
                target: Some(("tenant".to_owned(), Some(tenant_id.clone()))),
                detail: BTreeMap::from([("jobs_lost".to_owned(), Value::Int(convert::ms(ended)?))]),
            };
            audit::append_tenant(tx, tenant, &tenant_id, &[record]).await?;
            tenants_affected = tenants_affected.saturating_add(1);
            jobs_lost = jobs_lost.saturating_add(ended);
        }
    }
    Ok(RestoreQuarantineReport { tenants_affected, jobs_lost })
}

/// Ends every unfinished job (`queued`, `sent`, `acknowledged`, `granted`, `running`) across every tenant in
/// a restored database as `lost`, erases every `secret_env_sealed`, marks each ended job for reminder
/// reconciliation, and appends one `job.restore_quarantined` audit entry to each affected tenant's chain
/// (MT-22, PR-139, PR-148, Q-56, TM-53).
///
/// Runs as the migration role (becoming the owner) before agent or operator listeners reopen.
///
/// # Errors
///
/// [`ErrorKind::Unavailable`] for a bad URL, [`ErrorKind::Audit`] if a tenant's audit chain head is missing,
/// or a database error.
pub async fn quarantine_restored_jobs(url: &str, now_ms: u64) -> Result<RestoreQuarantineReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    quarantine_restored_jobs_with(options, now_ms).await
}

pub(crate) async fn quarantine_restored_jobs_with(
    options: PgConnectOptions,
    now_ms: u64,
) -> Result<RestoreQuarantineReport, Error> {
    let now = convert::ms(now_ms)?;
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    let report = quarantine_restored_jobs_in_tx(&mut tx, now, now_ms).await?;
    tx.commit().await?;
    connection.close().await?;
    Ok(report)
}

/// [`quarantine_restored_jobs`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`quarantine_restored_jobs`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn quarantine_restored_jobs_blocking(url: &str, now_ms: u64) -> Result<RestoreQuarantineReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(quarantine_restored_jobs(url, now_ms))
}

/// Summary of full TM-53 database sanitization on a restored database (`ownrmm-cli restore quarantine-db`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreDatabaseReport {
    /// Active operator sessions voided (`app.sessions.revoked_at` set).
    pub sessions_voided: u64,
    /// Open ceremonies invalidated (`app.ceremonies.consumed_at` set).
    pub ceremonies_voided: u64,
    /// Unspent, unreplaced setup tokens invalidated (`app.operator_setup_tokens.replaced_at` set).
    pub setup_tokens_voided: u64,
    /// Number of tenants whose unfinished jobs were ended as `lost`.
    pub tenants_with_lost_jobs: u64,
    /// Total unfinished jobs ended as `lost` with all `secret_env_sealed` values erased.
    pub jobs_lost: u64,
    /// Trust changes that waited for a PC, deleted (`MT-173`, item 3).
    pub trust_changes_dropped: u64,
    /// Signed rules that were enabled, disabled with their signatures kept (`MT-176`, item 5).
    pub signed_rules_disabled: u64,
    /// Rollouts of the agent paused (`UP-41`).
    pub rollouts_paused: u64,
    /// Terminals that were open in the backup, ended (`MT-160`, item 5).
    pub terminals_ended: u64,
    /// Pending `device_uninstall_requests` quarantined and/or signed statements cleared (`TM-53`, `MT-284`, `MT-322`, `Q-280`).
    pub uninstall_requests_quarantined: u64,
    /// Per-PC `devices.policy_statement*` columns cleared (`TM-53`, `MT-284`, `MT-322`).
    pub device_policy_statements_cleared: u64,
    /// Partitions created or dropped by retention reconciliation.
    pub partitions_changed: u32,
    /// Expired `job_output` rows purged by retention reconciliation.
    pub expired_output_rows_deleted: u64,
    /// Expired (> 400 days) patch evidence, outcomes, exceptions and decision-history rows purged (`WU-108`, `MT-292`).
    pub expired_patch_evidence_rows_deleted: u64,
    /// Stale auth rows (`ceremonies` > 24 h, `sessions` / `sa_view_uses` / `operator_setup_tokens` > 30 d) purged (`MT-313`, `MT-314`).
    pub stale_auth_rows_deleted: u64,
}

/// Sanitizes a restored database before listeners reopen (TM-53, PR-148, Q-56, MT-111):
///
/// 1. Voids every active operator session (`app.sessions.revoked_at = now`).
/// 2. Ends every open ceremony (`app.ceremonies.consumed_at = now`) and live setup token
///    (`app.operator_setup_tokens.replaced_at = now`).
/// 3. Ends every unfinished job (`queued`, `sent`, `acknowledged`, `granted`, `running`) across every tenant as
///    `lost`, erases every `jobs.secret_env_sealed`, and appends `job.restore_quarantined` to each affected
///    tenant's audit chain.
///    Deletes every trust change that still waits for its PC (`MT-173`, item 3).
///    Ends every interactive terminal that the backup calls open, with one `terminal.close` each (`MT-160`, item 5).
/// 4. Appends one `restore.quarantined` entry to the platform audit chain when any row was sanitized.
/// 5. Reconciles monthly partitions and purges expired `job_output` rows (`MT-111`).
///
/// Idempotent: running a second time changes zero rows and writes zero additional audit entries.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `output_batch_limit == 0`, [`ErrorKind::Unavailable`] for a bad URL, or a
/// database error.
pub async fn restore_quarantine_db(
    url: &str,
    now_ms: u64,
    output_batch_limit: u32,
) -> Result<RestoreDatabaseReport, Error> {
    if output_batch_limit == 0 {
        return Err(Error::new(ErrorKind::Invalid, "a purge batch limit must be at least 1"));
    }
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    restore_quarantine_db_with(options, now_ms, output_batch_limit).await
}

pub(crate) async fn restore_quarantine_db_with(
    options: PgConnectOptions,
    now_ms: u64,
    output_batch_limit: u32,
) -> Result<RestoreDatabaseReport, Error> {
    let now = convert::ms(now_ms)?;
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;

    // Lock platform_state first (place 1) to serialize against any host-side maintenance.
    sqlx::query!("SELECT singleton FROM app.platform_state WHERE singleton FOR NO KEY UPDATE")
        .fetch_one(&mut *tx)
        .await?;

    let sessions_voided = sqlx::query!(
        "UPDATE app.sessions
         SET revoked_at = 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
         WHERE revoked_at IS NULL",
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let ceremonies_voided = sqlx::query!(
        "UPDATE app.ceremonies
         SET consumed_at = 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
         WHERE consumed_at IS NULL",
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let setup_tokens_voided = sqlx::query!(
        "UPDATE app.operator_setup_tokens
         SET replaced_at = 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
         WHERE spent_at IS NULL AND replaced_at IS NULL",
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let jobs = quarantine_restored_jobs_in_tx(&mut tx, now, now_ms).await?;

    // MT-173, item 3: somebody may have taken one of them back since the backup, and a `leave` cannot be undone.
    let trust_changes_dropped =
        sqlx::query!("DELETE FROM app.device_trust_changes WHERE statement IS NOT NULL").execute(&mut *tx).await?;
    let trust_changes_dropped = trust_changes_dropped.rows_affected();

    // MT-176, item 5: somebody may have taken a rule's signature back since. Nobody can say so before the server is open,
    // and a PC outside the mode would run the rule.
    let signed_rules_disabled = sqlx::query!(
        "UPDATE app.rules
         SET enabled = false, next_due_at = NULL, lease_until = NULL, revision = revision + 1,
             updated_at = 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
         WHERE enabled AND signed_at IS NOT NULL",
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    // MT-160, item 5: whoever had one open when the backup was made has lost it long ago. As with the jobs above, these rows come
    // after chains that are locked already, which MT-95 allows nobody else: here every tenant's row is held exclusively.
    let terminals_ended = end_restored_terminals_in_tx(&mut tx, now_ms).await?;

    // UP-41: somebody may have ended it since, and PCs may have gone back from its version.
    let rollouts_paused = sqlx::query!(
        "UPDATE app.agent_rollouts
         SET state = 'paused', changed_by = NULL,
             changed_at = 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
         WHERE state = 'running'",
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    // TM-53, MT-284, MT-322, Q-280: quarantine pending remote uninstall requests and clear signed statements
    // (a post-backup withdrawal may have taken back `remove_agent`, which cannot be undone once executed).
    let uninstall_requests_quarantined = sqlx::query!(
        "UPDATE app.device_uninstall_requests
         SET status = CASE WHEN status = 'pending' THEN 'restore_quarantined' ELSE status END,
             resolved_at = CASE
                 WHEN status = 'pending' THEN 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
                 ELSE resolved_at
             END,
             statement = NULL
         WHERE status = 'pending' OR statement IS NOT NULL",
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    // TM-53, MT-284, MT-322: clear unused per-PC protection-floor exception statements before listeners reopen.
    let device_policy_statements_cleared = sqlx::query!(
        "UPDATE app.devices
         SET policy_statement = NULL,
             policy_statement_id = NULL,
             policy_statement_sha256 = NULL
         WHERE policy_statement IS NOT NULL
            OR policy_statement_id IS NOT NULL
            OR policy_statement_sha256 IS NOT NULL"
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if sessions_voided > 0
        || ceremonies_voided > 0
        || setup_tokens_voided > 0
        || jobs.jobs_lost > 0
        || trust_changes_dropped > 0
        || signed_rules_disabled > 0
        || rollouts_paused > 0
        || terminals_ended > 0
        || uninstall_requests_quarantined > 0
        || device_policy_statements_cleared > 0
    {
        let record = AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::System,
            action: "restore.quarantined".to_owned(),
            target: None,
            detail: BTreeMap::from([
                ("ceremonies_voided".to_owned(), Value::Int(convert::ms(ceremonies_voided)?)),
                (
                    "device_policy_statements_cleared".to_owned(),
                    Value::Int(convert::ms(device_policy_statements_cleared)?),
                ),
                ("jobs_lost".to_owned(), Value::Int(convert::ms(jobs.jobs_lost)?)),
                ("rollouts_paused".to_owned(), Value::Int(convert::ms(rollouts_paused)?)),
                ("sessions_voided".to_owned(), Value::Int(convert::ms(sessions_voided)?)),
                ("setup_tokens_voided".to_owned(), Value::Int(convert::ms(setup_tokens_voided)?)),
                ("signed_rules_disabled".to_owned(), Value::Int(convert::ms(signed_rules_disabled)?)),
                ("tenants_with_lost_jobs".to_owned(), Value::Int(convert::ms(jobs.tenants_affected)?)),
                ("terminals_ended".to_owned(), Value::Int(convert::ms(terminals_ended)?)),
                ("trust_changes_dropped".to_owned(), Value::Int(convert::ms(trust_changes_dropped)?)),
                ("uninstall_requests_quarantined".to_owned(), Value::Int(convert::ms(uninstall_requests_quarantined)?)),
            ]),
        };
        audit::append_platform(&mut tx, &[record]).await?;
    }

    tx.commit().await?;

    let retention = purge_expired_job_output_on_conn(&mut connection, output_batch_limit).await?;
    let mut expired_patch_evidence_rows_deleted = 0u64;
    loop {
        let deleted = cross_tenant::purge_expired_patch_evidence_on(&mut connection, output_batch_limit).await?;
        expired_patch_evidence_rows_deleted = expired_patch_evidence_rows_deleted.saturating_add(deleted);
        if deleted == 0 {
            break;
        }
    }
    let mut stale_auth_rows_deleted = 0u64;
    loop {
        let purged =
            cross_tenant::purge_stale_auth_data_on(&mut connection, cross_tenant::STALE_AUTH_PURGE_BATCH).await?;
        let total = purged.total_deleted();
        stale_auth_rows_deleted = stale_auth_rows_deleted.saturating_add(total);
        if total == 0 {
            break;
        }
    }
    connection.close().await?;

    Ok(RestoreDatabaseReport {
        sessions_voided,
        ceremonies_voided,
        setup_tokens_voided,
        tenants_with_lost_jobs: jobs.tenants_affected,
        jobs_lost: jobs.jobs_lost,
        trust_changes_dropped,
        signed_rules_disabled,
        rollouts_paused,
        terminals_ended,
        uninstall_requests_quarantined,
        device_policy_statements_cleared,
        partitions_changed: retention.partitions_changed,
        expired_output_rows_deleted: retention.rows_deleted,
        expired_patch_evidence_rows_deleted,
        stale_auth_rows_deleted,
    })
}

/// [`restore_quarantine_db`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`restore_quarantine_db`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn restore_quarantine_db_blocking(
    url: &str,
    now_ms: u64,
    output_batch_limit: u32,
) -> Result<RestoreDatabaseReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(restore_quarantine_db(url, now_ms, output_batch_limit))
}

/// Outcome of a host-side device revocation during offline restore reconciliation (TM-53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDeviceRevoke {
    /// Device was newly revoked; `jobs_revoked` unfinished jobs were ended as `revoked`.
    Revoked {
        /// Unfinished jobs ended as `revoked`.
        jobs_revoked: u64,
    },
    /// Device was already revoked; no audit entry written.
    AlreadyRevoked,
    /// Tenant or device was not found.
    NotFound,
}

/// Revokes a device directly on the host while the server is offline in quarantine, so post-backup
/// revocations from the change record are applied before listeners reopen (TM-53, section 6 item 12).
///
/// # Errors
///
/// [`ErrorKind::Unavailable`] for a bad URL, or a database error.
pub async fn restore_revoke_device(
    url: &str,
    tenant_id: &Id,
    device_id: &Id,
    now_ms: u64,
) -> Result<HostDeviceRevoke, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    restore_revoke_device_with(options, tenant_id, device_id, now_ms).await
}

pub(crate) async fn restore_revoke_device_with(
    options: PgConnectOptions,
    tenant_id: &Id,
    device_id: &Id,
    now_ms: u64,
) -> Result<HostDeviceRevoke, Error> {
    let tenant_uuid = convert::uuid(tenant_id)?;
    let device_uuid = convert::uuid(device_id)?;
    let now = convert::ms(now_ms)?;

    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;

    let tenant_exists = sqlx::query_scalar!("SELECT id FROM app.tenants WHERE id = $1 FOR NO KEY UPDATE", tenant_uuid)
        .fetch_optional(&mut *tx)
        .await?;
    if tenant_exists.is_none() {
        tx.rollback().await?;
        connection.close().await?;
        return Ok(HostDeviceRevoke::NotFound);
    }

    let device = sqlx::query!(
        r#"SELECT site_id, revoked_at IS NOT NULL AS "revoked!"
           FROM app.devices
           WHERE tenant_id = $1 AND id = $2
           FOR NO KEY UPDATE"#,
        tenant_uuid,
        device_uuid,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(device) = device else {
        tx.rollback().await?;
        connection.close().await?;
        return Ok(HostDeviceRevoke::NotFound);
    };
    if device.revoked {
        tx.rollback().await?;
        connection.close().await?;
        return Ok(HostDeviceRevoke::AlreadyRevoked);
    }

    sqlx::query!(
        "UPDATE app.devices
         SET revoked_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
             connected = false
         WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL",
        tenant_uuid,
        device_uuid,
        now,
    )
    .execute(&mut *tx)
    .await?;

    let jobs_revoked = sqlx::query!(
        "WITH targets AS MATERIALIZED (
             SELECT j.id
             FROM app.jobs AS j
             WHERE j.tenant_id = $1 AND j.device_id = $2
               AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
             ORDER BY j.id
             FOR NO KEY UPDATE OF j
         )
         UPDATE app.jobs AS j
         SET state = 'revoked',
             finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
             secret_env_sealed = NULL,
             secret_key_version = NULL,
             lease_until = NULL,
             cancel_resolved_at = CASE
                 WHEN j.cancelled_at IS NOT NULL THEN coalesce(j.cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                 ELSE NULL
             END,
             restore_reconcile_needed = false
         FROM targets
         WHERE j.tenant_id = $1 AND j.id = targets.id",
        tenant_uuid,
        device_uuid,
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    // Also clear any pending post-restore reminder flag on already-quarantined jobs of this revoked device.
    sqlx::query!(
        "UPDATE app.jobs
         SET restore_reconcile_needed = false
         WHERE tenant_id = $1 AND device_id = $2 AND restore_reconcile_needed",
        tenant_uuid,
        device_uuid,
    )
    .execute(&mut *tx)
    .await?;

    // Parity with `TenantTx::revoke_device` (`MT-140.4`): resolve pending remote uninstall requests and clear
    // any attached `remove_agent` statement.
    sqlx::query!(
        "WITH targets AS MATERIALIZED (
             SELECT r.id
             FROM app.device_uninstall_requests AS r
             WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.status = 'pending'
             ORDER BY r.id ASC
             FOR NO KEY UPDATE OF r
         )
         UPDATE app.device_uninstall_requests AS r
         SET status = 'device_revoked',
             resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
             statement = NULL
         FROM targets
         WHERE r.tenant_id = $1 AND r.id = targets.id",
        tenant_uuid,
        device_uuid,
        now,
    )
    .execute(&mut *tx)
    .await?;

    // Parity with `TenantTx::revoke_device` (`MT-131.4`, `AL-17.2`): clear site offline lease on
    // `{device.site_id} ∪ active member sites`, reset monitor states, resolve open device alerts with
    // `alert_events`, and close active `site_offline_members`.
    sqlx::query!(
        "WITH targets AS MATERIALIZED (
             SELECT s.id
             FROM app.sites AS s
             WHERE s.tenant_id = $1
               AND (
                   s.id = $2
                   OR EXISTS (
                       SELECT 1
                       FROM app.site_offline_members AS m
                       WHERE m.tenant_id = $1 AND m.device_id = $3
                         AND m.site_id = s.id AND m.recovered_at IS NULL
                   )
               )
             ORDER BY s.id ASC
             FOR NO KEY UPDATE OF s
         )
         UPDATE app.sites AS s
         SET site_offline_lease_until = NULL
         FROM targets
         WHERE s.tenant_id = $1 AND s.id = targets.id",
        tenant_uuid,
        device.site_id,
        device_uuid,
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "WITH targets AS MATERIALIZED (
             SELECT m.id
             FROM app.monitor_states AS m
             WHERE m.tenant_id = $1 AND m.device_id = $2
             ORDER BY m.id ASC
             FOR NO KEY UPDATE OF m
         )
         UPDATE app.monitor_states AS m
         SET phase = 'healthy',
             alert_id = NULL,
             last_resolved_alert_id = COALESCE(m.alert_id, m.last_resolved_alert_id),
             last_resolved_at = CASE
                 WHEN m.alert_id IS NOT NULL THEN 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 ELSE m.last_resolved_at
             END,
             last_resolved_reason = CASE
                 WHEN m.alert_id IS NOT NULL THEN 'device_revoked'
                 ELSE m.last_resolved_reason
             END,
             consecutive_fail = 0,
             first_fail_at = NULL,
             consecutive_ok = 0,
             first_ok_at = NULL,
             flapping = false,
             flapping_since = NULL,
             flap_stable_since = NULL,
             stale_due_at = NULL,
             lease_until = NULL,
             updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
         FROM targets
         WHERE m.tenant_id = $1 AND m.id = targets.id",
        tenant_uuid,
        device_uuid,
        now,
    )
    .execute(&mut *tx)
    .await?;

    let open_alerts = sqlx::query!(
        r#"SELECT a.id, a.severity, a.last_event_seq
           FROM app.alerts AS a
           WHERE a.tenant_id = $1 AND a.device_id = $2 AND a.state <> 'resolved'
           ORDER BY a.id ASC
           FOR NO KEY UPDATE OF a"#,
        tenant_uuid,
        device_uuid,
    )
    .fetch_all(&mut *tx)
    .await?;
    for alert in open_alerts {
        let next_seq = convert::unsigned(alert.last_event_seq)?.saturating_add(1);
        let alert_id = convert::id(alert.id);
        let event_id = alert_event_id(tenant_id, &alert_id, next_seq);
        let event_uuid = convert::uuid(&event_id)?;
        let next_seq_i64 = convert::ms(next_seq)?;
        sqlx::query!(
            "UPDATE app.alerts
             SET state = 'resolved',
                 resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 resolved_reason = 'device_revoked',
                 flapping = false,
                 flapping_since = NULL,
                 observation_stale = false,
                 observation_stale_at = NULL,
                 notify_due_at = NULL,
                 lease_until = NULL,
                 last_event_seq = $4,
                 last_event_id = $5,
                 version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
             WHERE tenant_id = $1 AND id = $2",
            tenant_uuid,
            alert.id,
            now,
            next_seq_i64,
            event_uuid,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO app.alert_events
                 (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                  actor_kind, actor_id, detail, occurred_at, notify_eligible)
             VALUES ($1, $2, $3, $4, 'resolved', 'resolved', $5, false, false,
                     'system', NULL, '{\"resolved_reason\":\"device_revoked\"}'::jsonb,
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond', false)",
            event_uuid,
            tenant_uuid,
            alert.id,
            next_seq_i64,
            alert.severity,
            now,
        )
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query!(
        "WITH targets AS MATERIALIZED (
             SELECT m.id
             FROM app.site_offline_members AS m
             WHERE m.tenant_id = $1 AND m.device_id = $2 AND m.recovered_at IS NULL
             ORDER BY m.id ASC
             FOR NO KEY UPDATE OF m
         )
         UPDATE app.site_offline_members AS m
         SET recovered_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
         FROM targets
         WHERE m.tenant_id = $1 AND m.id = targets.id",
        tenant_uuid,
        device_uuid,
        now,
    )
    .execute(&mut *tx)
    .await?;

    let record = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::System,
        action: "device.revoke".to_owned(),
        target: Some(("device".to_owned(), Some(device_id.clone()))),
        detail: BTreeMap::from([
            ("jobs_revoked".to_owned(), Value::Int(convert::ms(jobs_revoked)?)),
            ("source".to_owned(), Value::Str("restore".to_owned())),
        ]),
    };
    audit::append_tenant(&mut tx, tenant_uuid, tenant_id, &[record]).await?;

    tx.commit().await?;
    connection.close().await?;
    Ok(HostDeviceRevoke::Revoked { jobs_revoked })
}

/// [`restore_revoke_device`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`restore_revoke_device`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn restore_revoke_device_blocking(
    url: &str,
    tenant_id: &Id,
    device_id: &Id,
    now_ms: u64,
) -> Result<HostDeviceRevoke, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(restore_revoke_device(url, tenant_id, device_id, now_ms))
}

/// Outcome of a host-side operator disable during offline restore reconciliation (TM-53).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOperatorDisable {
    /// Operator was newly disabled; all sessions and live setup tokens were ended.
    Disabled {
        /// Operator identifier.
        operator: Id,
        /// Active sessions ended.
        sessions_ended: u64,
    },
    /// Operator was already disabled; no audit entry written.
    AlreadyDisabled {
        /// Operator identifier.
        operator: Id,
    },
    /// No operator has that email address.
    NotFound,
}

/// Disables an operator directly on the host while the server is offline in quarantine, so post-backup
/// operator withdrawals from the change record are applied before listeners reopen (TM-53, section 6 item 12).
///
/// # Errors
///
/// [`ErrorKind::Invalid`] for an invalid email address, [`ErrorKind::Unavailable`] for a bad URL, or a
/// database error.
pub async fn restore_disable_operator(url: &str, email: &str, now_ms: u64) -> Result<HostOperatorDisable, Error> {
    let Some(email) = normalize_email(email) else {
        return Err(Error::new(ErrorKind::Invalid, "the e-mail address is not valid"));
    };
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    restore_disable_operator_with(options, &email, now_ms).await
}

pub(crate) async fn restore_disable_operator_with(
    options: PgConnectOptions,
    email: &str,
    now_ms: u64,
) -> Result<HostOperatorDisable, Error> {
    let now = convert::ms(now_ms)?;
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;

    sqlx::query!("SELECT singleton FROM app.platform_state WHERE singleton FOR NO KEY UPDATE")
        .fetch_one(&mut *tx)
        .await?;

    let row = sqlx::query!(
        r#"SELECT id, disabled_at IS NOT NULL AS "disabled!"
           FROM app.operators
           WHERE email = $1
           FOR NO KEY UPDATE"#,
        email,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        connection.close().await?;
        return Ok(HostOperatorDisable::NotFound);
    };
    let operator = convert::id(row.id);
    if row.disabled {
        tx.rollback().await?;
        connection.close().await?;
        return Ok(HostOperatorDisable::AlreadyDisabled { operator });
    }

    sqlx::query!(
        "UPDATE app.operators
         SET disabled_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
         WHERE id = $1 AND disabled_at IS NULL",
        row.id,
        now,
    )
    .execute(&mut *tx)
    .await?;

    let sessions_ended = sqlx::query!(
        "UPDATE app.sessions
         SET revoked_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
         WHERE operator_id = $1 AND revoked_at IS NULL",
        row.id,
        now,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    sqlx::query!(
        "UPDATE app.operator_setup_tokens
         SET replaced_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
         WHERE operator_id = $1 AND spent_at IS NULL AND replaced_at IS NULL",
        row.id,
        now,
    )
    .execute(&mut *tx)
    .await?;

    let record = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::System,
        action: "operator.disable".to_owned(),
        target: Some(("operator".to_owned(), Some(operator.clone()))),
        detail: BTreeMap::from([
            ("sessions_ended".to_owned(), Value::Int(convert::ms(sessions_ended)?)),
            ("source".to_owned(), Value::Str("restore".to_owned())),
        ]),
    };
    audit::append_platform(&mut tx, &[record]).await?;

    tx.commit().await?;
    connection.close().await?;
    Ok(HostOperatorDisable::Disabled { operator, sessions_ended })
}

/// [`restore_disable_operator`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`restore_disable_operator`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn restore_disable_operator_blocking(url: &str, email: &str, now_ms: u64) -> Result<HostOperatorDisable, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(restore_disable_operator(url, email, now_ms))
}

/// Pre-release mechanical checks of a restored database (TM-53, TM-33, UP-41, Q-48, Q-56, MT-320, MT-322).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReadinessReport {
    /// End-to-end audit verification (plus optional anchor prefix-extension mismatches).
    pub audit: AnchorVerificationReport,
    /// Optional anchor freshness/skew failure when `--max-anchor-age-secs` was enforced (`MT-320`).
    pub anchor_freshness: Option<AnchorFreshnessError>,
    /// Sealing-key verification across all five sealed columns in [`SealedPlace::ALL`].
    pub sealed: SealedColumnsReport,
    /// Unrevoked operator sessions remaining in `app.sessions` (must be 0).
    pub active_sessions: u64,
    /// Unconsumed ceremonies remaining in `app.ceremonies` (must be 0).
    pub open_ceremonies: u64,
    /// Unspent, unreplaced setup tokens remaining in `app.operator_setup_tokens` (must be 0; `MT-322`).
    pub live_setup_tokens: u64,
    /// Unfinished jobs remaining in `app.jobs` (must be 0).
    pub unfinished_jobs: u64,
    /// Non-null `jobs.secret_env_sealed` values remaining (must be 0).
    pub sealed_job_secrets: u64,
    /// Trust changes that still wait for a PC (must be 0; `MT-173`, item 3).
    pub waiting_trust_changes: u64,
    /// Signed rules that are still enabled (must be 0; `MT-176`, item 5).
    pub enabled_signed_rules: u64,
    /// Agent rollouts still in `running` state (must be 0; `UP-41`, `MT-322`).
    pub running_rollouts: u64,
    /// Terminals that the database calls open (must be 0; `MT-160`, item 5).
    pub open_terminals: u64,
    /// Pending `device_uninstall_requests` or non-null uninstall statements remaining (must be 0; `MT-284`, `MT-322`, `Q-280`).
    pub pending_uninstall_requests: u64,
    /// Non-null `devices.policy_statement*` rows remaining (must be 0; `MT-284`, `MT-322`).
    pub device_policy_statements: u64,
}

impl RestoreReadinessReport {
    /// `true` iff every mechanical TM-53 gate is satisfied.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.audit.is_ok()
            && self.anchor_freshness.is_none()
            && self.sealed.is_ok()
            && self.active_sessions == 0
            && self.open_ceremonies == 0
            && self.live_setup_tokens == 0
            && self.unfinished_jobs == 0
            && self.sealed_job_secrets == 0
            && self.waiting_trust_changes == 0
            && self.enabled_signed_rules == 0
            && self.running_rollouts == 0
            && self.open_terminals == 0
            && self.pending_uninstall_requests == 0
            && self.device_policy_statements == 0
    }
}

/// Outcome of [`release_restore_quarantine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreReleaseResult {
    /// One or more TM-53 gates failed; nothing was written and quarantine MUST remain armed.
    Blocked(RestoreReadinessReport),
    /// Every TM-53 gate passed and `restore.quarantine_released` was committed to the platform audit chain.
    Released {
        /// New head of the platform audit chain to record in `audit-watermark.json`.
        platform_head: ChainHead,
        /// The readiness checks that passed.
        readiness: RestoreReadinessReport,
    },
}

/// The rows that keep a restored server closed, in the order of [`RestoreReadinessReport`].
async fn count_quarantine_blockers(tx: &mut PgConnection) -> Result<[u64; 11], Error> {
    let active_sessions =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.sessions WHERE revoked_at IS NULL"#)
            .fetch_one(&mut *tx)
            .await?;
    let open_ceremonies =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.ceremonies WHERE consumed_at IS NULL"#)
            .fetch_one(&mut *tx)
            .await?;
    let live_setup_tokens = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!"
           FROM app.operator_setup_tokens
           WHERE spent_at IS NULL AND replaced_at IS NULL"#
    )
    .fetch_one(&mut *tx)
    .await?;
    let unfinished_jobs = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!"
           FROM app.jobs
           WHERE state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')"#
    )
    .fetch_one(&mut *tx)
    .await?;
    let sealed_job_secrets =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.jobs WHERE secret_env_sealed IS NOT NULL"#)
            .fetch_one(&mut *tx)
            .await?;
    let waiting_trust_changes =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.device_trust_changes WHERE statement IS NOT NULL"#)
            .fetch_one(&mut *tx)
            .await?;
    let enabled_signed_rules =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.rules WHERE enabled AND signed_at IS NOT NULL"#)
            .fetch_one(&mut *tx)
            .await?;
    let running_rollouts =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.agent_rollouts WHERE state = 'running'"#)
            .fetch_one(&mut *tx)
            .await?;
    let open_terminals =
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.terminals WHERE ended_at IS NULL"#)
            .fetch_one(&mut *tx)
            .await?;
    let pending_uninstall_requests = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!"
           FROM app.device_uninstall_requests
           WHERE status = 'pending' OR statement IS NOT NULL"#
    )
    .fetch_one(&mut *tx)
    .await?;
    let device_policy_statements = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!"
           FROM app.devices
           WHERE policy_statement IS NOT NULL
              OR policy_statement_id IS NOT NULL
              OR policy_statement_sha256 IS NOT NULL"#
    )
    .fetch_one(&mut *tx)
    .await?;
    Ok([
        convert::unsigned(active_sessions)?,
        convert::unsigned(open_ceremonies)?,
        convert::unsigned(live_setup_tokens)?,
        convert::unsigned(unfinished_jobs)?,
        convert::unsigned(sealed_job_secrets)?,
        convert::unsigned(waiting_trust_changes)?,
        convert::unsigned(enabled_signed_rules)?,
        convert::unsigned(running_rollouts)?,
        convert::unsigned(open_terminals)?,
        convert::unsigned(pending_uninstall_requests)?,
        convert::unsigned(device_policy_statements)?,
    ])
}

/// Mechanically checks all TM-53 release gates (intact audit chains, optional anchor prefix-extension match,
/// sealing-key verification across all sealed columns, 0 active sessions, 0 open ceremonies, 0 live setup
/// tokens, 0 unfinished jobs, 0 sealed job secrets, 0 waiting trust changes, 0 enabled signed rules, 0
/// running rollouts, 0 open terminals). Only when every gate passes does it append `restore.quarantine_released`
/// to the platform audit chain and return the new [`ChainHead`] for `audit-watermark.json`.
///
/// # Errors
///
/// A database error. Failed gates return `Ok(RestoreReleaseResult::Blocked(_))`.
pub async fn release_restore_quarantine(
    url: &str,
    keys: &SealingKeys,
    anchor: Option<&AuditAnchor>,
    now_ms: u64,
) -> Result<RestoreReleaseResult, Error> {
    release_restore_quarantine_with_age(url, keys, anchor, None, now_ms).await
}

/// Like [`release_restore_quarantine`], additionally enforcing [`AuditAnchor::check_freshness`] when both
/// `anchor` and `max_anchor_age_secs` are supplied (`MT-320`).
///
/// # Errors
///
/// A database error. Failed gates (including stale or future-skewed anchors) return
/// `Ok(RestoreReleaseResult::Blocked(_))`.
pub async fn release_restore_quarantine_with_age(
    url: &str,
    keys: &SealingKeys,
    anchor: Option<&AuditAnchor>,
    max_anchor_age_secs: Option<u64>,
    now_ms: u64,
) -> Result<RestoreReleaseResult, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    release_restore_quarantine_with_options(options, keys, anchor, max_anchor_age_secs, now_ms).await
}

#[cfg(test)]
pub(crate) async fn release_restore_quarantine_with(
    options: PgConnectOptions,
    keys: &SealingKeys,
    anchor: Option<&AuditAnchor>,
    now_ms: u64,
) -> Result<RestoreReleaseResult, Error> {
    release_restore_quarantine_with_options(options, keys, anchor, None, now_ms).await
}

pub(crate) async fn release_restore_quarantine_with_options(
    options: PgConnectOptions,
    keys: &SealingKeys,
    anchor: Option<&AuditAnchor>,
    max_anchor_age_secs: Option<u64>,
    now_ms: u64,
) -> Result<RestoreReleaseResult, Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;

    let anchor_freshness = match (anchor, max_anchor_age_secs) {
        (Some(anchor), Some(max_age)) => anchor.check_freshness(now_ms, max_age).err(),
        _ => None,
    };

    // Phase 1: complete read-only verification in one consistent snapshot.
    let mut read_tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *read_tx).await?;

    let audit = match anchor {
        Some(anchor) => {
            verify_audit_chains_against_anchor_in_tx(&mut read_tx, anchor, AnchorCheckMode::PrefixExtension).await?
        }
        None => {
            let (reports, _) = verify_all_in_tx(&mut read_tx, &BTreeMap::new()).await?;
            AnchorVerificationReport { reports, mismatches: Vec::new() }
        }
    };
    let sealed = verify_sealed_columns_in_tx(&mut read_tx, keys, None).await?;
    let [
        active_sessions,
        open_ceremonies,
        live_setup_tokens,
        unfinished_jobs,
        sealed_job_secrets,
        waiting_trust_changes,
        enabled_signed_rules,
        running_rollouts,
        open_terminals,
        pending_uninstall_requests,
        device_policy_statements,
    ] = count_quarantine_blockers(&mut read_tx).await?;
    read_tx.rollback().await?;

    let mut readiness = RestoreReadinessReport {
        audit,
        anchor_freshness,
        sealed,
        active_sessions,
        open_ceremonies,
        live_setup_tokens,
        unfinished_jobs,
        sealed_job_secrets,
        waiting_trust_changes,
        enabled_signed_rules,
        running_rollouts,
        open_terminals,
        pending_uninstall_requests,
        device_policy_statements,
    };
    if !readiness.is_ready() {
        connection.close().await?;
        return Ok(RestoreReleaseResult::Blocked(readiness));
    }

    // Phase 2: lock platform_state, re-check zero blockers, and record release.
    let mut write_tx = connection.begin().await?;
    sqlx::query!("SELECT singleton FROM app.platform_state WHERE singleton FOR NO KEY UPDATE")
        .fetch_one(&mut *write_tx)
        .await?;
    let counts = count_quarantine_blockers(&mut write_tx).await?;
    if counts.iter().any(|count| *count > 0) {
        let [
            active_now,
            ceremonies_now,
            setup_tokens_now,
            unfinished_now,
            secrets_now,
            changes_now,
            rules_now,
            rollouts_now,
            terminals_now,
            uninstalls_now,
            policy_stmts_now,
        ] = counts;
        write_tx.rollback().await?;
        connection.close().await?;
        readiness.active_sessions = active_now;
        readiness.open_ceremonies = ceremonies_now;
        readiness.live_setup_tokens = setup_tokens_now;
        readiness.unfinished_jobs = unfinished_now;
        readiness.sealed_job_secrets = secrets_now;
        readiness.waiting_trust_changes = changes_now;
        readiness.enabled_signed_rules = rules_now;
        readiness.running_rollouts = rollouts_now;
        readiness.open_terminals = terminals_now;
        readiness.pending_uninstall_requests = uninstalls_now;
        readiness.device_policy_statements = policy_stmts_now;
        return Ok(RestoreReleaseResult::Blocked(readiness));
    }

    let record = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::System,
        action: "restore.quarantine_released".to_owned(),
        target: None,
        detail: BTreeMap::from([
            ("anchor_verified".to_owned(), Value::Bool(anchor.is_some())),
            ("chains_verified".to_owned(), Value::Int(convert::ms(readiness.audit.reports.len() as u64)?)),
            ("sealed_rows_verified".to_owned(), Value::Int(convert::ms(readiness.sealed.total_checked())?)),
        ]),
    };
    audit::append_platform(&mut write_tx, &[record]).await?;

    let head_row =
        sqlx::query!("SELECT seq, head_hash FROM app.platform_audit_chain_head").fetch_one(&mut *write_tx).await?;
    let platform_head =
        ChainHead { seq: convert::unsigned(head_row.seq)?, hash: convert::bytes32(&head_row.head_hash)? };

    write_tx.commit().await?;
    connection.close().await?;
    Ok(RestoreReleaseResult::Released { platform_head, readiness })
}

/// [`release_restore_quarantine`] for `ownrmm-cli`.
///
/// # Errors
///
/// What [`release_restore_quarantine`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn release_restore_quarantine_blocking(
    url: &str,
    keys: &SealingKeys,
    anchor: Option<&AuditAnchor>,
    now_ms: u64,
) -> Result<RestoreReleaseResult, Error> {
    release_restore_quarantine_with_age_blocking(url, keys, anchor, None, now_ms)
}

/// [`release_restore_quarantine_with_age`] for `ownrmm-cli` (`MT-320`).
///
/// # Errors
///
/// What [`release_restore_quarantine_with_age`] returns, and [`ErrorKind::Unavailable`] if no runtime could be
/// started.
pub fn release_restore_quarantine_with_age_blocking(
    url: &str,
    keys: &SealingKeys,
    anchor: Option<&AuditAnchor>,
    max_anchor_age_secs: Option<u64>,
    now_ms: u64,
) -> Result<RestoreReleaseResult, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(release_restore_quarantine_with_age(url, keys, anchor, max_anchor_age_secs, now_ms))
}
