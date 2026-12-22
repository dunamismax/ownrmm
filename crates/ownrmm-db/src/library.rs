//! Global and tenant script libraries: scripts, immutable versions, technician approval, and Place-13
//! version locking when jobs are created (MT-70, MT-95, MT-99).

use std::fmt;

use ownrmm_proto::encoding::{Id, OsFamily, sha256};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{OUTPUT_CAP_BYTES, SCRIPT_BODY_BYTES};
use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::authority::{Held, Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::jobs::{interpreter_name, parse_interpreter};
use crate::platform::PlatformTx;
use crate::scope::TenantTx;
use crate::withdrawal::{TRIES, WithdrawnJobs};

/// Default page size for listing library scripts.
pub const SCRIPTS_PAGE: u32 = 100;

/// Default page size for listing versions of one library script (bounded so response size stays capped).
pub const SCRIPT_VERSIONS_PAGE: u32 = 20;

/// Metadata of one script in either the global or a tenant's library (MT-70).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRecord {
    /// Script identifier.
    pub id: Id,
    /// Unique name within its library.
    pub name: String,
    /// Human description.
    pub description: String,
    /// Author operator.
    pub created_by: Id,
    /// Creation time (ms).
    pub created_ms: u64,
    /// Archive time (ms), if archived.
    pub archived_ms: Option<u64>,
}

/// One immutable version of a script in either the global or a tenant's library (MT-70, MT-99).
///
/// `Debug` omits `body` (showing only `body_bytes` and `body_sha256`).
#[derive(Clone, PartialEq, Eq)]
pub struct ScriptVersionRecord {
    /// Version identifier.
    pub id: Id,
    /// Parent script identifier.
    pub script_id: Id,
    /// Monotonic version number starting at 1.
    pub version: u32,
    /// Interpreter.
    pub interpreter: Interpreter,
    /// Script body.
    pub body: String,
    /// SHA-256 of `body`.
    pub body_sha256: [u8; 32],
    /// Declared typed parameter definitions (JSON array).
    pub parameters: Vec<Value>,
    /// Allowed operating-system families.
    pub os_families: Vec<OsFamily>,
    /// Default timeout in seconds (1..=86,400).
    pub timeout_s: u32,
    /// Default output cap in bytes (0..=262,144).
    pub output_cap_bytes: u32,
    /// Whether technicians may read and run this version (MT-70, MT-99).
    pub approved_for_technicians: bool,
    /// Operator who approved this version, if approved.
    pub approved_by: Option<Id>,
    /// When this version was approved (ms), if approved.
    pub approved_ms: Option<u64>,
    /// Author operator.
    pub created_by: Id,
    /// Creation time (ms).
    pub created_ms: u64,
    /// Archive time (ms) of the parent script, if archived.
    pub script_archived_ms: Option<u64>,
}

impl fmt::Debug for ScriptVersionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptVersionRecord")
            .field("id", &self.id)
            .field("script_id", &self.script_id)
            .field("version", &self.version)
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("approved_for_technicians", &self.approved_for_technicians)
            .finish_non_exhaustive()
    }
}

/// A new library script header to create alongside its initial version 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScript {
    /// Script identifier.
    pub id: Id,
    /// Script name (1..=128 bytes, trimmed, no control characters).
    pub name: String,
    /// Script description (0..=2048 bytes, no NUL).
    pub description: String,
    /// Author operator.
    pub created_by: Id,
    /// Creation time (ms).
    pub created_ms: u64,
}

/// A new immutable version of a library script. Every new version starts unapproved (`MT-70`).
#[derive(Clone, PartialEq, Eq)]
pub struct NewScriptVersion {
    /// Version identifier.
    pub id: Id,
    /// Interpreter.
    pub interpreter: Interpreter,
    /// Script body (at most 262,144 bytes, no NUL).
    pub body: String,
    /// Parameter definitions (JSON array).
    pub parameters: Vec<Value>,
    /// Operating-system families allowed to run this version.
    pub os_families: Vec<OsFamily>,
    /// Timeout in seconds (1..=86,400).
    pub timeout_s: u32,
    /// Output cap in bytes (0..=262,144).
    pub output_cap_bytes: u32,
    /// Author operator.
    pub created_by: Id,
    /// Creation time (ms).
    pub created_ms: u64,
}

impl fmt::Debug for NewScriptVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewScriptVersion")
            .field("id", &self.id)
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("parameters", &self.parameters.len())
            .field("os_families", &self.os_families)
            .field("timeout_s", &self.timeout_s)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .finish_non_exhaustive()
    }
}

/// Outcome of approving or withdrawing technician approval on a script version (MT-70, MT-99).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalChange {
    /// The updated version record.
    pub version: ScriptVersionRecord,
    /// `true` if `approved_for_technicians` actually changed (MT-72: no-op writes no audit entry).
    pub changed: bool,
    /// What a withdrawal did to the jobs that waited (MT-99). An approval cancels none.
    pub jobs: WithdrawnJobs,
}

/// Outcome of [`PlatformTx::set_global_script_version_approval_for_script`] and
/// [`TenantTx::set_tenant_script_version_approval_for_script`] (`MT-70`, `MT-72`, `MT-95`, `MT-99`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptApprovalResult {
    /// No version with this identifier belongs to the named script (in this tenant).
    NotFound,
    /// Approving (`approved = true`) was refused because the parent script is archived.
    ScriptArchived,
    /// Approval state read and updated if changed.
    Applied(Box<ApprovalChange>),
}

fn validate_script(script: &NewScript) -> Result<(), Error> {
    let valid_name = !script.name.is_empty()
        && script.name.len() <= 128
        && script.name.trim() == script.name
        && !script.name.chars().any(char::is_control);
    if !valid_name {
        return Err(Error::new(
            ErrorKind::Invalid,
            "a script name is empty, untrimmed, too long, or holds control chars",
        ));
    }
    if script.description.len() > 2048 || script.description.contains('\0') {
        return Err(Error::new(ErrorKind::Invalid, "a script description exceeds 2048 bytes or holds a NUL"));
    }
    Ok(())
}

const fn os_family_name(os: OsFamily) -> &'static str {
    match os {
        OsFamily::Windows => "windows",
        OsFamily::Macos => "macos",
        OsFamily::Linux => "linux",
    }
}

fn parse_os_family(text: &str) -> Result<OsFamily, Error> {
    match text {
        "windows" => Ok(OsFamily::Windows),
        "macos" => Ok(OsFamily::Macos),
        "linux" => Ok(OsFamily::Linux),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored os_family is not known")),
    }
}

struct ValidatedVersion {
    params_json: String,
    os_names: Vec<String>,
    body_sha256: [u8; 32],
    timeout_s: i32,
    output_cap_bytes: i32,
}

fn validate_version(version: &NewScriptVersion) -> Result<ValidatedVersion, Error> {
    if version.body.len() > SCRIPT_BODY_BYTES || version.body.contains('\0') {
        return Err(Error::new(ErrorKind::Invalid, "a script version body is too large or holds a NUL"));
    }
    if !(1..=86_400).contains(&version.timeout_s) {
        return Err(Error::new(ErrorKind::Check, "a script version timeout is out of range"));
    }
    if u64::from(version.output_cap_bytes) > OUTPUT_CAP_BYTES {
        return Err(Error::new(ErrorKind::Check, "a script version output cap is out of range"));
    }
    let params_json = String::from_utf8(json::to_canonical(&Value::Array(version.parameters.clone())))
        .map_err(|_| Error::new(ErrorKind::Invalid, "script version parameters are not UTF-8"))?;
    if params_json.len() > 262_144 {
        return Err(Error::new(ErrorKind::Invalid, "script version parameters exceed 262,144 bytes"));
    }
    let mut os_names = Vec::with_capacity(version.os_families.len());
    for &os in &version.os_families {
        let name = os_family_name(os).to_owned();
        if !os_names.contains(&name) {
            os_names.push(name);
        }
    }
    let body_sha256 = sha256(version.body.as_bytes());
    let timeout_s =
        i32::try_from(version.timeout_s).map_err(|_| Error::new(ErrorKind::Invalid, "a timeout is out of range"))?;
    let output_cap_bytes = i32::try_from(version.output_cap_bytes)
        .map_err(|_| Error::new(ErrorKind::Invalid, "an output cap is out of range"))?;
    Ok(ValidatedVersion { params_json, os_names, body_sha256, timeout_s, output_cap_bytes })
}

fn parse_parameters_json(text: &str) -> Result<Vec<Value>, Error> {
    let wrapped = format!("{{\"v\":{text}}}");
    // Stored canonical JSON is capped at 262,144 bytes, but PostgreSQL's `jsonb::text` inserts spaces after
    // every `:` and `,`; allow 512 KiB (matching `parse_env_json`) so formatted `jsonb::text` always parses.
    let parsed = json::parse(wrapped.as_bytes(), 524_288)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored script parameters are not valid JSON"))?;
    let Value::Object(mut members) = parsed else {
        return Err(Error::new(ErrorKind::Invalid, "stored script parameters wrapper is not an object"));
    };
    let Some(Value::Array(items)) = members.remove("v") else {
        return Err(Error::new(ErrorKind::Invalid, "stored script parameters are not a JSON array"));
    };
    Ok(items)
}

struct VersionRow {
    id: Uuid,
    script_id: Uuid,
    version: i32,
    interpreter: String,
    body: String,
    body_sha256: Vec<u8>,
    parameters_json: String,
    os_families: Vec<String>,
    timeout_s: i32,
    output_cap_bytes: i32,
    approved_for_technicians: bool,
    approved_by: Option<Uuid>,
    approved_ms: Option<i64>,
    created_by: Uuid,
    created_ms: i64,
    script_archived_ms: Option<i64>,
}

fn build_version_record(row: VersionRow) -> Result<ScriptVersionRecord, Error> {
    let body_sha256 = <[u8; 32]>::try_from(row.body_sha256)
        .map_err(|_| Error::new(ErrorKind::Invalid, "body_sha256 is not 32 bytes"))?;
    let os_families = row.os_families.iter().map(|s| parse_os_family(s)).collect::<Result<Vec<_>, _>>()?;
    Ok(ScriptVersionRecord {
        id: convert::id(row.id),
        script_id: convert::id(row.script_id),
        version: u32::try_from(row.version).map_err(|_| Error::new(ErrorKind::Invalid, "negative script version"))?,
        interpreter: parse_interpreter(&row.interpreter)?,
        body: row.body,
        body_sha256,
        parameters: parse_parameters_json(&row.parameters_json)?,
        os_families,
        timeout_s: u32::try_from(row.timeout_s).map_err(|_| Error::new(ErrorKind::Invalid, "negative timeout"))?,
        output_cap_bytes: u32::try_from(row.output_cap_bytes)
            .map_err(|_| Error::new(ErrorKind::Invalid, "negative output cap"))?,
        approved_for_technicians: row.approved_for_technicians,
        approved_by: row.approved_by.map(convert::id),
        approved_ms: row.approved_ms.map(convert::unsigned).transpose()?,
        created_by: convert::id(row.created_by),
        created_ms: convert::unsigned(row.created_ms)?,
        script_archived_ms: row.script_archived_ms.map(convert::unsigned).transpose()?,
    })
}

// --------------------------------------------------------------------------------------------- Global library

/// Locks one version of a tenant's library exclusively at place 13 and reads it (MT-95, MT-99).
pub(crate) async fn lock_tenant_version(
    connection: &mut PgConnection,
    held: &mut Held,
    tenant: Uuid,
    version: Uuid,
) -> Result<Option<ScriptVersionRecord>, Error> {
    held.take(Place::TenantScriptVersion, version, Hold::Exclusive)?;
    let row = sqlx::query_as!(
        VersionRow,
        r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                  v.parameters::text AS "parameters_json!", v.os_families,
                  v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                  (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                  v.created_by,
                  (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
           FROM app.tenant_script_versions AS v
           JOIN app.tenant_scripts AS s ON s.tenant_id = v.tenant_id AND s.id = v.script_id
           WHERE v.tenant_id = $1 AND v.id = $2
           FOR NO KEY UPDATE OF v"#,
        tenant,
        version,
    )
    .fetch_optional(connection)
    .await?;
    row.map(build_version_record).transpose()
}

/// Locks one version of the global library exclusively at place 13 and reads it (MT-95, MT-99).
pub(crate) async fn lock_global_version(
    connection: &mut PgConnection,
    held: &mut Held,
    version: Uuid,
) -> Result<Option<ScriptVersionRecord>, Error> {
    held.take(Place::GlobalScriptVersion, version, Hold::Exclusive)?;
    let row = sqlx::query_as!(
        VersionRow,
        r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                  v.parameters::text AS "parameters_json!", v.os_families,
                  v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                  (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                  v.created_by,
                  (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
           FROM app.global_script_versions AS v
           JOIN app.global_scripts AS s ON s.id = v.script_id
           WHERE v.id = $1
           FOR NO KEY UPDATE OF v"#,
        version,
    )
    .fetch_optional(connection)
    .await?;
    row.map(build_version_record).transpose()
}

impl PlatformTx {
    /// Creates a new global script and its unapproved version 1 (MT-70, MT-95 place 13).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Unique`] on duplicate name, [`ErrorKind::Invalid`], or a
    /// database error.
    pub async fn create_global_script(
        &mut self,
        script: &NewScript,
        first_version: &NewScriptVersion,
    ) -> Result<(ScriptRecord, ScriptVersionRecord), Error> {
        validate_script(script)?;
        let ValidatedVersion { params_json, os_names, body_sha256, timeout_s, output_cap_bytes } =
            validate_version(first_version)?;
        let script_uuid = convert::uuid(&script.id)?;
        let version_uuid = convert::uuid(&first_version.id)?;
        self.held.take(Place::GlobalScript, script_uuid, Hold::Exclusive)?;

        let script_created_by = convert::uuid(&script.created_by)?;
        let script_created = convert::ms(script.created_ms)?;
        sqlx::query!(
            "INSERT INTO app.global_scripts (id, name, description, created_by, created_at)
             VALUES ($1, $2, $3, $4, 'epoch'::timestamptz + $5::bigint * interval '1 millisecond')",
            script_uuid,
            script.name,
            script.description,
            script_created_by,
            script_created,
        )
        .execute(&mut *self.tx)
        .await?;

        let ver_created_by = convert::uuid(&first_version.created_by)?;
        let ver_created = convert::ms(first_version.created_ms)?;
        sqlx::query!(
            "INSERT INTO app.global_script_versions
                 (id, script_id, version, interpreter, body, body_sha256, parameters, os_families,
                  timeout_s, output_cap_bytes, approved_for_technicians, created_by, created_at)
             VALUES ($1, $2, 1, $3, $4, $5, $6::text::jsonb, $7, $8, $9, false, $10,
                     'epoch'::timestamptz + $11::bigint * interval '1 millisecond')",
            version_uuid,
            script_uuid,
            interpreter_name(first_version.interpreter),
            first_version.body,
            &body_sha256[..],
            params_json,
            &os_names[..],
            timeout_s,
            output_cap_bytes,
            ver_created_by,
            ver_created,
        )
        .execute(&mut *self.tx)
        .await?;

        let script_rec = ScriptRecord {
            id: script.id.clone(),
            name: script.name.clone(),
            description: script.description.clone(),
            created_by: script.created_by.clone(),
            created_ms: script.created_ms,
            archived_ms: None,
        };
        let version_rec = ScriptVersionRecord {
            id: first_version.id.clone(),
            script_id: script.id.clone(),
            version: 1,
            interpreter: first_version.interpreter,
            body: first_version.body.clone(),
            body_sha256,
            parameters: first_version.parameters.clone(),
            os_families: os_names.iter().map(|s| parse_os_family(s)).collect::<Result<Vec<_>, _>>()?,
            timeout_s: first_version.timeout_s,
            output_cap_bytes: first_version.output_cap_bytes,
            approved_for_technicians: false,
            approved_by: None,
            approved_ms: None,
            created_by: first_version.created_by.clone(),
            created_ms: first_version.created_ms,
            script_archived_ms: None,
        };
        Ok((script_rec, version_rec))
    }

    /// Creates a new unapproved version of an existing active global script, serializing version numbering
    /// under `Place::GlobalScript` (MT-70, MT-95 place 13). Returns `None` if the script does not exist or is
    /// archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn create_global_script_version(
        &mut self,
        script_id: &Id,
        version: &NewScriptVersion,
    ) -> Result<Option<ScriptVersionRecord>, Error> {
        let ValidatedVersion { params_json, os_names, body_sha256, timeout_s, output_cap_bytes } =
            validate_version(version)?;
        let script_uuid = convert::uuid(script_id)?;
        let version_uuid = convert::uuid(&version.id)?;
        self.held.take(Place::GlobalScript, script_uuid, Hold::Exclusive)?;

        let parent = sqlx::query!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.global_scripts
               WHERE id = $1
               FOR NO KEY UPDATE"#,
            script_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if parent.is_none_or(|p| p.archived) {
            return Ok(None);
        }

        let next_version = sqlx::query_scalar!(
            r#"SELECT (coalesce(max(version), 0) + 1)::integer AS "next!"
               FROM app.global_script_versions
               WHERE script_id = $1"#,
            script_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let ver_created_by = convert::uuid(&version.created_by)?;
        let ver_created = convert::ms(version.created_ms)?;
        sqlx::query!(
            "INSERT INTO app.global_script_versions
                 (id, script_id, version, interpreter, body, body_sha256, parameters, os_families,
                  timeout_s, output_cap_bytes, approved_for_technicians, created_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::text::jsonb, $8, $9, $10, false, $11,
                     'epoch'::timestamptz + $12::bigint * interval '1 millisecond')",
            version_uuid,
            script_uuid,
            next_version,
            interpreter_name(version.interpreter),
            version.body,
            &body_sha256[..],
            params_json,
            &os_names[..],
            timeout_s,
            output_cap_bytes,
            ver_created_by,
            ver_created,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(Some(ScriptVersionRecord {
            id: version.id.clone(),
            script_id: script_id.clone(),
            version: u32::try_from(next_version)
                .map_err(|_| Error::new(ErrorKind::Invalid, "negative next script version"))?,
            interpreter: version.interpreter,
            body: version.body.clone(),
            body_sha256,
            parameters: version.parameters.clone(),
            os_families: os_names.iter().map(|s| parse_os_family(s)).collect::<Result<Vec<_>, _>>()?,
            timeout_s: version.timeout_s,
            output_cap_bytes: version.output_cap_bytes,
            approved_for_technicians: false,
            approved_by: None,
            approved_ms: None,
            created_by: version.created_by.clone(),
            created_ms: version.created_ms,
            script_archived_ms: None,
        }))
    }

    /// Approves or withdraws technician approval on a global script version under `Place::GlobalScriptVersion`
    /// (MT-70, MT-95 place 13, MT-99). Serializes directly against job creation locking the same row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn set_global_script_version_approval(
        &mut self,
        version_id: &Id,
        approved: bool,
        actor: &Id,
        now_ms: u64,
    ) -> Result<Option<ApprovalChange>, Error> {
        if !approved {
            return self.withdraw_global_script_version(version_id, actor, now_ms, TRIES).await;
        }
        let version_uuid = convert::uuid(version_id)?;
        let actor_uuid = convert::uuid(actor)?;
        self.held.take(Place::GlobalScriptVersion, version_uuid, Hold::Exclusive)?;

        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.global_script_versions AS v
               JOIN app.global_scripts AS s ON s.id = v.script_id
               WHERE v.id = $1
               FOR NO KEY UPDATE OF v"#,
            version_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };

        let mut rec = build_version_record(row)?;
        if rec.approved_for_technicians == approved {
            return Ok(Some(ApprovalChange { version: rec, changed: false, jobs: WithdrawnJobs::default() }));
        }

        let (new_by, new_at) = if approved { (Some(actor_uuid), Some(convert::ms(now_ms)?)) } else { (None, None) };
        sqlx::query!(
            "UPDATE app.global_script_versions
             SET approved_for_technicians = $2,
                 approved_by = $3,
                 approved_at = CASE WHEN $4::bigint IS NOT NULL THEN 'epoch'::timestamptz + $4::bigint * interval '1 millisecond' ELSE NULL END
             WHERE id = $1",
            version_uuid,
            approved,
            new_by,
            new_at,
        )
        .execute(&mut *self.tx)
        .await?;

        rec.approved_for_technicians = approved;
        rec.approved_by = approved.then(|| actor.clone());
        rec.approved_ms = approved.then_some(now_ms);
        Ok(Some(ApprovalChange { version: rec, changed: true, jobs: WithdrawnJobs::default() }))
    }

    /// Approves or withdraws technician approval on a global script version scoped to `script_id`
    /// (MT-70, MT-72, MT-95 place 13, MT-99).
    ///
    /// When `approved == true`, locks `Place::GlobalScript` (`FOR NO KEY UPDATE`) before
    /// `Place::GlobalScriptVersion` so approval strictly serializes against concurrent `archive_global_script`
    /// with zero `READ COMMITTED` write skew and zero rolled-back `UPDATE`s on archived or mismatched scripts.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn set_global_script_version_approval_for_script(
        &mut self,
        script_id: &Id,
        version_id: &Id,
        approved: bool,
        actor: &Id,
        now_ms: u64,
    ) -> Result<ScriptApprovalResult, Error> {
        let script_uuid = convert::uuid(script_id)?;
        let version_uuid = convert::uuid(version_id)?;
        let actor_uuid = convert::uuid(actor)?;
        if !approved {
            let of_script = sqlx::query_scalar!(
                r#"SELECT true AS "of_script!" FROM app.global_script_versions WHERE script_id = $1 AND id = $2"#,
                script_uuid,
                version_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            if of_script.is_none() {
                return Ok(ScriptApprovalResult::NotFound);
            }
            let change = self.withdraw_global_script_version(version_id, actor, now_ms, TRIES).await?;
            return Ok(
                change.map_or(ScriptApprovalResult::NotFound, |change| ScriptApprovalResult::Applied(Box::new(change)))
            );
        }

        self.held.take(Place::GlobalScript, script_uuid, Hold::Exclusive)?;
        let parent = sqlx::query!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.global_scripts
               WHERE id = $1
               FOR NO KEY UPDATE"#,
            script_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(parent) = parent else {
            return Ok(ScriptApprovalResult::NotFound);
        };

        self.held.take(Place::GlobalScriptVersion, version_uuid, Hold::Exclusive)?;
        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.global_script_versions AS v
               JOIN app.global_scripts AS s ON s.id = v.script_id
               WHERE v.script_id = $1 AND v.id = $2
               FOR NO KEY UPDATE OF v"#,
            script_uuid,
            version_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(ScriptApprovalResult::NotFound);
        };
        if parent.archived {
            return Ok(ScriptApprovalResult::ScriptArchived);
        }

        let mut rec = build_version_record(row)?;
        if rec.approved_for_technicians == approved {
            return Ok(ScriptApprovalResult::Applied(Box::new(ApprovalChange {
                version: rec,
                changed: false,
                jobs: WithdrawnJobs::default(),
            })));
        }

        let (new_by, new_at) = if approved { (Some(actor_uuid), Some(convert::ms(now_ms)?)) } else { (None, None) };
        sqlx::query!(
            "UPDATE app.global_script_versions
             SET approved_for_technicians = $3,
                 approved_by = $4,
                 approved_at = CASE WHEN $5::bigint IS NOT NULL THEN 'epoch'::timestamptz + $5::bigint * interval '1 millisecond' ELSE NULL END
             WHERE script_id = $1 AND id = $2",
            script_uuid,
            version_uuid,
            approved,
            new_by,
            new_at,
        )
        .execute(&mut *self.tx)
        .await?;

        rec.approved_for_technicians = approved;
        rec.approved_by = approved.then(|| actor.clone());
        rec.approved_ms = approved.then_some(now_ms);
        Ok(ScriptApprovalResult::Applied(Box::new(ApprovalChange {
            version: rec,
            changed: true,
            jobs: WithdrawnJobs::default(),
        })))
    }

    /// Archives a global script (`archived_at = now_ms`). Returns `None` if missing, `Some(true)` if newly
    /// archived, `Some(false)` if already archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn archive_global_script(&mut self, script_id: &Id, now_ms: u64) -> Result<Option<bool>, Error> {
        let script_uuid = convert::uuid(script_id)?;
        self.held.take(Place::GlobalScript, script_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.global_scripts
               WHERE id = $1
               FOR NO KEY UPDATE"#,
            script_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        if row.archived {
            return Ok(Some(false));
        }
        sqlx::query!(
            "UPDATE app.global_scripts
             SET archived_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1 AND archived_at IS NULL",
            script_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(Some(true))
    }

    /// Reads one global script by id (no lock).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_script(&mut self, script_id: &Id) -> Result<Option<ScriptRecord>, Error> {
        let row = sqlx::query!(
            r#"SELECT id, name, description, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM archived_at) * 1000)::bigint AS "archived_ms?"
               FROM app.global_scripts
               WHERE id = $1"#,
            convert::uuid(script_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|r| {
            Ok(ScriptRecord {
                id: convert::id(r.id),
                name: r.name,
                description: r.description,
                created_by: convert::id(r.created_by),
                created_ms: convert::unsigned(r.created_ms)?,
                archived_ms: r.archived_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
    }

    /// Lists global scripts ordered by `name ASC`, paginated by `after_name`, at most 200 at a time.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_scripts_page(
        &mut self,
        after_name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<ScriptRecord>, Error> {
        let rows = sqlx::query!(
            r#"SELECT id, name, description, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM archived_at) * 1000)::bigint AS "archived_ms?"
               FROM app.global_scripts
               WHERE $1::text IS NULL OR name > $1
               ORDER BY name ASC
               LIMIT $2"#,
            after_name,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(ScriptRecord {
                    id: convert::id(r.id),
                    name: r.name,
                    description: r.description,
                    created_by: convert::id(r.created_by),
                    created_ms: convert::unsigned(r.created_ms)?,
                    archived_ms: r.archived_ms.map(convert::unsigned).transpose()?,
                })
            })
            .collect()
    }

    /// Reads one global script version by id (no lock).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_script_version(&mut self, version_id: &Id) -> Result<Option<ScriptVersionRecord>, Error> {
        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.global_script_versions AS v
               JOIN app.global_scripts AS s ON s.id = v.script_id
               WHERE v.id = $1"#,
            convert::uuid(version_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(build_version_record).transpose()
    }

    /// Lists versions of one global script in descending version order (newest first).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_script_versions(&mut self, script_id: &Id) -> Result<Vec<ScriptVersionRecord>, Error> {
        let rows = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.global_script_versions AS v
               JOIN app.global_scripts AS s ON s.id = v.script_id
               WHERE v.script_id = $1
               ORDER BY v.version DESC"#,
            convert::uuid(script_id)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(build_version_record).collect()
    }

    /// Lists one bounded page of versions of one global script in descending version order (newest first),
    /// optionally filtering to technician-approved versions in SQL and resuming strictly below
    /// `before_version`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_script_versions_page(
        &mut self,
        script_id: &Id,
        only_approved: bool,
        before_version: Option<u32>,
        limit: u32,
    ) -> Result<Vec<ScriptVersionRecord>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let before = before_version
            .map(i32::try_from)
            .transpose()
            .map_err(|_| Error::new(ErrorKind::Invalid, "a version cursor is out of range"))?;
        let rows = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.global_script_versions AS v
               JOIN app.global_scripts AS s ON s.id = v.script_id
               WHERE v.script_id = $1
                 AND ($2::bool = false OR v.approved_for_technicians)
                 AND ($3::integer IS NULL OR v.version < $3)
               ORDER BY v.version DESC
               LIMIT $4"#,
            convert::uuid(script_id)?,
            only_approved,
            before,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(build_version_record).collect()
    }
}

// --------------------------------------------------------------------------------------------- Tenant library

impl TenantTx {
    /// Creates a new tenant script and its unapproved version 1 (MT-70, MT-95 place 13).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Unique`] on duplicate name in this tenant,
    /// [`ErrorKind::Invalid`], or a database error.
    pub async fn create_tenant_script(
        &mut self,
        script: &NewScript,
        first_version: &NewScriptVersion,
    ) -> Result<(ScriptRecord, ScriptVersionRecord), Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        validate_script(script)?;
        let ValidatedVersion { params_json, os_names, body_sha256, timeout_s, output_cap_bytes } =
            validate_version(first_version)?;
        let script_uuid = convert::uuid(&script.id)?;
        let version_uuid = convert::uuid(&first_version.id)?;
        self.held.take(Place::TenantScript, script_uuid, Hold::Exclusive)?;

        let script_created_by = convert::uuid(&script.created_by)?;
        let script_created = convert::ms(script.created_ms)?;
        sqlx::query!(
            "INSERT INTO app.tenant_scripts (id, tenant_id, name, description, created_by, created_at)
             VALUES ($1, $2, $3, $4, $5, 'epoch'::timestamptz + $6::bigint * interval '1 millisecond')",
            script_uuid,
            self.tenant,
            script.name,
            script.description,
            script_created_by,
            script_created,
        )
        .execute(&mut *self.tx)
        .await?;

        let ver_created_by = convert::uuid(&first_version.created_by)?;
        let ver_created = convert::ms(first_version.created_ms)?;
        sqlx::query!(
            "INSERT INTO app.tenant_script_versions
                 (id, tenant_id, script_id, version, interpreter, body, body_sha256, parameters, os_families,
                  timeout_s, output_cap_bytes, approved_for_technicians, created_by, created_at)
             VALUES ($1, $2, $3, 1, $4, $5, $6, $7::text::jsonb, $8, $9, $10, false, $11,
                     'epoch'::timestamptz + $12::bigint * interval '1 millisecond')",
            version_uuid,
            self.tenant,
            script_uuid,
            interpreter_name(first_version.interpreter),
            first_version.body,
            &body_sha256[..],
            params_json,
            &os_names[..],
            timeout_s,
            output_cap_bytes,
            ver_created_by,
            ver_created,
        )
        .execute(&mut *self.tx)
        .await?;

        let script_rec = ScriptRecord {
            id: script.id.clone(),
            name: script.name.clone(),
            description: script.description.clone(),
            created_by: script.created_by.clone(),
            created_ms: script.created_ms,
            archived_ms: None,
        };
        let version_rec = ScriptVersionRecord {
            id: first_version.id.clone(),
            script_id: script.id.clone(),
            version: 1,
            interpreter: first_version.interpreter,
            body: first_version.body.clone(),
            body_sha256,
            parameters: first_version.parameters.clone(),
            os_families: os_names.iter().map(|s| parse_os_family(s)).collect::<Result<Vec<_>, _>>()?,
            timeout_s: first_version.timeout_s,
            output_cap_bytes: first_version.output_cap_bytes,
            approved_for_technicians: false,
            approved_by: None,
            approved_ms: None,
            created_by: first_version.created_by.clone(),
            created_ms: first_version.created_ms,
            script_archived_ms: None,
        };
        Ok((script_rec, version_rec))
    }

    /// Creates a new unapproved version of an active script in this tenant's library (MT-70, MT-95 place 13).
    /// Returns `None` if the script does not exist in this tenant or is archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn create_tenant_script_version(
        &mut self,
        script_id: &Id,
        version: &NewScriptVersion,
    ) -> Result<Option<ScriptVersionRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let ValidatedVersion { params_json, os_names, body_sha256, timeout_s, output_cap_bytes } =
            validate_version(version)?;
        let script_uuid = convert::uuid(script_id)?;
        let version_uuid = convert::uuid(&version.id)?;
        self.held.take(Place::TenantScript, script_uuid, Hold::Exclusive)?;

        let parent = sqlx::query!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.tenant_scripts
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            script_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if parent.is_none_or(|p| p.archived) {
            return Ok(None);
        }

        let next_version = sqlx::query_scalar!(
            r#"SELECT (coalesce(max(version), 0) + 1)::integer AS "next!"
               FROM app.tenant_script_versions
               WHERE tenant_id = $1 AND script_id = $2"#,
            self.tenant,
            script_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let ver_created_by = convert::uuid(&version.created_by)?;
        let ver_created = convert::ms(version.created_ms)?;
        sqlx::query!(
            "INSERT INTO app.tenant_script_versions
                 (id, tenant_id, script_id, version, interpreter, body, body_sha256, parameters, os_families,
                  timeout_s, output_cap_bytes, approved_for_technicians, created_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb, $9, $10, $11, false, $12,
                     'epoch'::timestamptz + $13::bigint * interval '1 millisecond')",
            version_uuid,
            self.tenant,
            script_uuid,
            next_version,
            interpreter_name(version.interpreter),
            version.body,
            &body_sha256[..],
            params_json,
            &os_names[..],
            timeout_s,
            output_cap_bytes,
            ver_created_by,
            ver_created,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(Some(ScriptVersionRecord {
            id: version.id.clone(),
            script_id: script_id.clone(),
            version: u32::try_from(next_version)
                .map_err(|_| Error::new(ErrorKind::Invalid, "negative next script version"))?,
            interpreter: version.interpreter,
            body: version.body.clone(),
            body_sha256,
            parameters: version.parameters.clone(),
            os_families: os_names.iter().map(|s| parse_os_family(s)).collect::<Result<Vec<_>, _>>()?,
            timeout_s: version.timeout_s,
            output_cap_bytes: version.output_cap_bytes,
            approved_for_technicians: false,
            approved_by: None,
            approved_ms: None,
            created_by: version.created_by.clone(),
            created_ms: version.created_ms,
            script_archived_ms: None,
        }))
    }

    /// Approves or withdraws technician approval on a version of this tenant's library under
    /// `Place::TenantScriptVersion` (MT-70, MT-95 place 13, MT-99).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn set_tenant_script_version_approval(
        &mut self,
        version_id: &Id,
        approved: bool,
        actor: &Id,
        now_ms: u64,
    ) -> Result<Option<ApprovalChange>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if !approved {
            return self.withdraw_tenant_script_version(version_id, actor, now_ms, TRIES).await;
        }
        let version_uuid = convert::uuid(version_id)?;
        let actor_uuid = convert::uuid(actor)?;
        self.held.take(Place::TenantScriptVersion, version_uuid, Hold::Exclusive)?;

        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.tenant_script_versions AS v
               JOIN app.tenant_scripts AS s ON s.tenant_id = v.tenant_id AND s.id = v.script_id
               WHERE v.tenant_id = $1 AND v.id = $2
               FOR NO KEY UPDATE OF v"#,
            self.tenant,
            version_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };

        let mut rec = build_version_record(row)?;
        if rec.approved_for_technicians == approved {
            return Ok(Some(ApprovalChange { version: rec, changed: false, jobs: WithdrawnJobs::default() }));
        }

        let (new_by, new_at) = if approved { (Some(actor_uuid), Some(convert::ms(now_ms)?)) } else { (None, None) };
        sqlx::query!(
            "UPDATE app.tenant_script_versions
             SET approved_for_technicians = $3,
                 approved_by = $4,
                 approved_at = CASE WHEN $5::bigint IS NOT NULL THEN 'epoch'::timestamptz + $5::bigint * interval '1 millisecond' ELSE NULL END
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            version_uuid,
            approved,
            new_by,
            new_at,
        )
        .execute(&mut *self.tx)
        .await?;

        rec.approved_for_technicians = approved;
        rec.approved_by = approved.then(|| actor.clone());
        rec.approved_ms = approved.then_some(now_ms);
        Ok(Some(ApprovalChange { version: rec, changed: true, jobs: WithdrawnJobs::default() }))
    }

    /// Approves or withdraws technician approval on a version of this tenant's library scoped to `script_id`
    /// (MT-70, MT-72, MT-95 place 13, MT-99).
    ///
    /// When `approved == true`, locks `Place::TenantScript` (`FOR NO KEY UPDATE`) before
    /// `Place::TenantScriptVersion` so approval strictly serializes against concurrent `archive_tenant_script`
    /// with zero `READ COMMITTED` write skew and zero rolled-back `UPDATE`s on archived or mismatched scripts.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn set_tenant_script_version_approval_for_script(
        &mut self,
        script_id: &Id,
        version_id: &Id,
        approved: bool,
        actor: &Id,
        now_ms: u64,
    ) -> Result<ScriptApprovalResult, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let script_uuid = convert::uuid(script_id)?;
        let version_uuid = convert::uuid(version_id)?;
        let actor_uuid = convert::uuid(actor)?;
        if !approved {
            let of_script = sqlx::query_scalar!(
                r#"SELECT true AS "of_script!" FROM app.tenant_script_versions
                   WHERE tenant_id = $1 AND script_id = $2 AND id = $3"#,
                self.tenant,
                script_uuid,
                version_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            if of_script.is_none() {
                return Ok(ScriptApprovalResult::NotFound);
            }
            let change = self.withdraw_tenant_script_version(version_id, actor, now_ms, TRIES).await?;
            return Ok(
                change.map_or(ScriptApprovalResult::NotFound, |change| ScriptApprovalResult::Applied(Box::new(change)))
            );
        }

        self.held.take(Place::TenantScript, script_uuid, Hold::Exclusive)?;
        let parent = sqlx::query!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.tenant_scripts
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            script_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(parent) = parent else {
            return Ok(ScriptApprovalResult::NotFound);
        };

        self.held.take(Place::TenantScriptVersion, version_uuid, Hold::Exclusive)?;
        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.tenant_script_versions AS v
               JOIN app.tenant_scripts AS s ON s.tenant_id = v.tenant_id AND s.id = v.script_id
               WHERE v.tenant_id = $1 AND v.script_id = $2 AND v.id = $3
               FOR NO KEY UPDATE OF v"#,
            self.tenant,
            script_uuid,
            version_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(ScriptApprovalResult::NotFound);
        };
        if parent.archived {
            return Ok(ScriptApprovalResult::ScriptArchived);
        }

        let mut rec = build_version_record(row)?;
        if rec.approved_for_technicians == approved {
            return Ok(ScriptApprovalResult::Applied(Box::new(ApprovalChange {
                version: rec,
                changed: false,
                jobs: WithdrawnJobs::default(),
            })));
        }

        let (new_by, new_at) = if approved { (Some(actor_uuid), Some(convert::ms(now_ms)?)) } else { (None, None) };
        sqlx::query!(
            "UPDATE app.tenant_script_versions
             SET approved_for_technicians = $4,
                 approved_by = $5,
                 approved_at = CASE WHEN $6::bigint IS NOT NULL THEN 'epoch'::timestamptz + $6::bigint * interval '1 millisecond' ELSE NULL END
             WHERE tenant_id = $1 AND script_id = $2 AND id = $3",
            self.tenant,
            script_uuid,
            version_uuid,
            approved,
            new_by,
            new_at,
        )
        .execute(&mut *self.tx)
        .await?;

        rec.approved_for_technicians = approved;
        rec.approved_by = approved.then(|| actor.clone());
        rec.approved_ms = approved.then_some(now_ms);
        Ok(ScriptApprovalResult::Applied(Box::new(ApprovalChange {
            version: rec,
            changed: true,
            jobs: WithdrawnJobs::default(),
        })))
    }

    /// Locks one version of this tenant's library exclusively at place 13 (`FOR NO KEY UPDATE`) and returns it
    /// so job creation reads live `approved_for_technicians` serialized against approval withdrawal (MT-99).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn lock_tenant_script_version(&mut self, version_id: &Id) -> Result<Option<ScriptVersionRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        lock_tenant_version(&mut self.tx, &mut self.held, self.tenant, convert::uuid(version_id)?).await
    }

    /// Locks one version of the global library exclusively at place 13 (`FOR NO KEY UPDATE`) inside a tenant
    /// transaction, after place 8 (Tenant) and any place 11 (Device) locks, so job creation reads live
    /// `approved_for_technicians` serialized against global approval withdrawal (MT-95, MT-99).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn lock_global_script_version(&mut self, version_id: &Id) -> Result<Option<ScriptVersionRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        lock_global_version(&mut self.tx, &mut self.held, convert::uuid(version_id)?).await
    }

    /// Archives a script in this tenant's library. Returns `None` if missing, `Some(true)` if newly archived,
    /// `Some(false)` if already archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn archive_tenant_script(&mut self, script_id: &Id, now_ms: u64) -> Result<Option<bool>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let script_uuid = convert::uuid(script_id)?;
        self.held.take(Place::TenantScript, script_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.tenant_scripts
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            script_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        if row.archived {
            return Ok(Some(false));
        }
        sqlx::query!(
            "UPDATE app.tenant_scripts
             SET archived_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL",
            self.tenant,
            script_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(Some(true))
    }

    /// Reads one script of this tenant's library (no lock).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant_script(&mut self, script_id: &Id) -> Result<Option<ScriptRecord>, Error> {
        let row = sqlx::query!(
            r#"SELECT id, name, description, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM archived_at) * 1000)::bigint AS "archived_ms?"
               FROM app.tenant_scripts
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(script_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|r| {
            Ok(ScriptRecord {
                id: convert::id(r.id),
                name: r.name,
                description: r.description,
                created_by: convert::id(r.created_by),
                created_ms: convert::unsigned(r.created_ms)?,
                archived_ms: r.archived_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
    }

    /// Lists scripts of this tenant's library ordered by `name ASC`, paginated by `after_name`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant_scripts_page(
        &mut self,
        after_name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<ScriptRecord>, Error> {
        let rows = sqlx::query!(
            r#"SELECT id, name, description, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM archived_at) * 1000)::bigint AS "archived_ms?"
               FROM app.tenant_scripts
               WHERE tenant_id = $1 AND ($2::text IS NULL OR name > $2)
               ORDER BY name ASC
               LIMIT $3"#,
            self.tenant,
            after_name,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(ScriptRecord {
                    id: convert::id(r.id),
                    name: r.name,
                    description: r.description,
                    created_by: convert::id(r.created_by),
                    created_ms: convert::unsigned(r.created_ms)?,
                    archived_ms: r.archived_ms.map(convert::unsigned).transpose()?,
                })
            })
            .collect()
    }

    /// Reads one version of this tenant's library (no lock).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant_script_version(&mut self, version_id: &Id) -> Result<Option<ScriptVersionRecord>, Error> {
        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.tenant_script_versions AS v
               JOIN app.tenant_scripts AS s ON s.tenant_id = v.tenant_id AND s.id = v.script_id
               WHERE v.tenant_id = $1 AND v.id = $2"#,
            self.tenant,
            convert::uuid(version_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(build_version_record).transpose()
    }

    /// Reads one version of the global library from inside a tenant transaction (no lock; safe in
    /// `begin_read` snapshots for authorization checks such as `ReadJobOutput` and `CancelJob`, MT-70, MT-88).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_script_version(&mut self, version_id: &Id) -> Result<Option<ScriptVersionRecord>, Error> {
        let row = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.global_script_versions AS v
               JOIN app.global_scripts AS s ON s.id = v.script_id
               WHERE v.id = $1"#,
            convert::uuid(version_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(build_version_record).transpose()
    }

    /// Lists versions of one script in this tenant's library in descending version order (newest first).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant_script_versions(&mut self, script_id: &Id) -> Result<Vec<ScriptVersionRecord>, Error> {
        let rows = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.tenant_script_versions AS v
               JOIN app.tenant_scripts AS s ON s.tenant_id = v.tenant_id AND s.id = v.script_id
               WHERE v.tenant_id = $1 AND v.script_id = $2
               ORDER BY v.version DESC"#,
            self.tenant,
            convert::uuid(script_id)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(build_version_record).collect()
    }

    /// Lists one bounded page of versions of one script in this tenant's library in descending version order
    /// (newest first), optionally filtering to technician-approved versions in SQL and resuming strictly
    /// below `before_version`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant_script_versions_page(
        &mut self,
        script_id: &Id,
        only_approved: bool,
        before_version: Option<u32>,
        limit: u32,
    ) -> Result<Vec<ScriptVersionRecord>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let before = before_version
            .map(i32::try_from)
            .transpose()
            .map_err(|_| Error::new(ErrorKind::Invalid, "a version cursor is out of range"))?;
        let rows = sqlx::query_as!(
            VersionRow,
            r#"SELECT v.id, v.script_id, v.version, v.interpreter, v.body, v.body_sha256,
                      v.parameters::text AS "parameters_json!", v.os_families,
                      v.timeout_s, v.output_cap_bytes, v.approved_for_technicians, v.approved_by,
                      (extract(epoch FROM v.approved_at) * 1000)::bigint AS "approved_ms?",
                      v.created_by,
                      (extract(epoch FROM v.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM s.archived_at) * 1000)::bigint AS "script_archived_ms?"
               FROM app.tenant_script_versions AS v
               JOIN app.tenant_scripts AS s ON s.tenant_id = v.tenant_id AND s.id = v.script_id
               WHERE v.tenant_id = $1
                 AND v.script_id = $2
                 AND ($3::bool = false OR v.approved_for_technicians)
                 AND ($4::integer IS NULL OR v.version < $4)
               ORDER BY v.version DESC
               LIMIT $5"#,
            self.tenant,
            convert::uuid(script_id)?,
            only_approved,
            before,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(build_version_record).collect()
    }
}
