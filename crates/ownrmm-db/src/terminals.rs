//! The record of the interactive terminals, and the facts that say whether one may go on (`docs/spec/multi-tenancy.md`, `MT-159`
//! to `MT-162`, `MT-242`; `docs/spec/terminal.md`, `RT-9`, `RT-39`, `RT-48`).
//!
//! Nothing that was typed or printed comes here, and no count of it (`RT-40`).

use std::collections::BTreeMap;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::terminal::TerminalShell;
use sqlx::types::Uuid;

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::{Role, TenantTx};

/// Why a terminal ended, as the record names it: the list of `RT-48`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TerminalEndReason {
    /// The operator closed it.
    OperatorClosed,
    /// The browser left, or went silent.
    BrowserLost,
    /// The shell exited by itself.
    Exited,
    /// No act of the operator for the idle limit.
    Idle,
    /// The longest life is over.
    LifeOver,
    /// The agent had no lease any more.
    LeaseExpired,
    /// The pseudo-terminal broke, or the agent failed.
    Failed,
    /// The agent stopped.
    AgentStopping,
    /// The machine slept.
    Suspended,
    /// The server's own fault, or nobody knows whether a withdrawal happened.
    ServerError,
    /// A rule of the frames was broken.
    ProtocolError,
    /// The device's connection ended, was replaced or went silent.
    AgentLost,
    /// The agent refused the opening.
    Refused,
    /// The agent did not answer the opening.
    NoAnswer,
    /// The server stopped.
    ServerStopping,
    /// An earlier server left it open.
    ServerRestart,
    /// The operator was disabled or recovered, or made or unmade a `super_admin`.
    OperatorChanged,
    /// The session was ended.
    SignedOut,
    /// The session reached a limit.
    SessionExpired,
    /// The role was removed or lowered.
    RoleLost,
    /// Technicians' terminals were turned off.
    TerminalsDisabled,
    /// Signed-script mode was turned on.
    SignedMode,
    /// The tenant was archived.
    TenantArchived,
    /// The device was revoked.
    DeviceRevoked,
    /// The device's agent was removed.
    AgentRemoved,
}

impl TerminalEndReason {
    /// Every reason.
    pub const ALL: [Self; 25] = [
        Self::OperatorClosed,
        Self::BrowserLost,
        Self::Exited,
        Self::Idle,
        Self::LifeOver,
        Self::LeaseExpired,
        Self::Failed,
        Self::AgentStopping,
        Self::Suspended,
        Self::ServerError,
        Self::ProtocolError,
        Self::AgentLost,
        Self::Refused,
        Self::NoAnswer,
        Self::ServerStopping,
        Self::ServerRestart,
        Self::OperatorChanged,
        Self::SignedOut,
        Self::SessionExpired,
        Self::RoleLost,
        Self::TerminalsDisabled,
        Self::SignedMode,
        Self::TenantArchived,
        Self::DeviceRevoked,
        Self::AgentRemoved,
    ];

    /// The name in the record, in the audit chain and in the browser's frame.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorClosed => "operator_closed",
            Self::BrowserLost => "browser_lost",
            Self::Exited => "exited",
            Self::Idle => "idle",
            Self::LifeOver => "life_over",
            Self::LeaseExpired => "lease_expired",
            Self::Failed => "failed",
            Self::AgentStopping => "agent_stopping",
            Self::Suspended => "suspended",
            Self::ServerError => "server_error",
            Self::ProtocolError => "protocol_error",
            Self::AgentLost => "agent_lost",
            Self::Refused => "refused",
            Self::NoAnswer => "no_answer",
            Self::ServerStopping => "server_stopping",
            Self::ServerRestart => "server_restart",
            Self::OperatorChanged => "operator_changed",
            Self::SignedOut => "signed_out",
            Self::SessionExpired => "session_expired",
            Self::RoleLost => "role_lost",
            Self::TerminalsDisabled => "terminals_disabled",
            Self::SignedMode => "signed_mode",
            Self::TenantArchived => "tenant_archived",
            Self::DeviceRevoked => "device_revoked",
            Self::AgentRemoved => "agent_removed",
        }
    }
}

const fn shell_name(shell: TerminalShell) -> &'static str {
    match shell {
        TerminalShell::Powershell => "powershell",
        TerminalShell::Cmd => "cmd",
    }
}

/// Everything that a terminal's authority rests on, as one statement read it (`RT-9`, item 1; `MT-242`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalFacts {
    /// The operator, unless there is none of that name.
    pub operator: Option<TerminalOperator>,
    /// The session, unless there is none of that name for that operator.
    pub session: Option<TerminalSession>,
    /// The operator's own role in this tenant.
    pub role: Option<Role>,
    /// The tenant is archived, or not there.
    pub tenant_archived: bool,
    /// The tenant runs signed scripts only. A tenant without settings counts as one that does (`MT-166`).
    pub signed_script_mode: bool,
    /// Technicians may open terminals here (`MT-68`).
    pub technician_terminals: bool,
    /// The device, unless this tenant has none of that name.
    pub device: Option<TerminalDevice>,
    /// Whether the terminal's row is there and open. `false` before it was written.
    pub is_open: bool,
    /// The platform's current epoch (`MT-40`).
    pub epoch: u64,
}

/// See [`TerminalFacts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalOperator {
    /// May not sign in.
    pub disabled: bool,
    /// Holds every tenant.
    pub is_super_admin: bool,
}

/// See [`TerminalFacts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSession {
    /// It was ended.
    pub revoked: bool,
    /// When it began.
    pub created_ms: u64,
    /// The last act of the operator.
    pub last_seen_ms: Option<u64>,
    /// When it ends in any case.
    pub expires_ms: u64,
}

/// See [`TerminalFacts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalDevice {
    /// It was revoked.
    pub revoked: bool,
    /// Its agent was removed.
    pub agent_removed: bool,
}

/// A terminal that is about to be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTerminal {
    /// Its name.
    pub id: Id,
    /// The device.
    pub device: Id,
    /// The operator.
    pub operator: Id,
    /// Which shell.
    pub shell: TerminalShell,
    /// The epoch of this server.
    pub epoch: u64,
}

/// How a terminal ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalEnding {
    /// Why.
    pub reason: TerminalEndReason,
    /// The agent's own reason, with [`TerminalEndReason::Refused`] only.
    pub detail: Option<String>,
    /// The shell's exit code, with [`TerminalEndReason::Exited`] only.
    pub exit_code: Option<i64>,
    /// When it ended, which can be long before this is written (`RT-39`, item 3).
    pub ended_ms: u64,
}

/// A terminal whose row was ended just now, for its audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedTerminal {
    /// Its name.
    pub id: Id,
    /// The device.
    pub device: Id,
    /// The operator who had opened it.
    pub operator: Id,
    /// Which shell.
    pub shell: String,
    /// When it was opened.
    pub opened_ms: u64,
}

impl EndedTerminal {
    /// Its `terminal.close` entry (`RT-39`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for a time out of range.
    pub fn record(&self, ending: &TerminalEnding, actor: AuditActor, now_ms: u64) -> Result<AuditRecord, Error> {
        let mut detail = entry(&self.device, &self.operator, &self.shell);
        // As the row has it: a clock that was set back ends nothing before its opening.
        let ended_ms = ending.ended_ms.max(self.opened_ms);
        detail.insert("reason".to_owned(), Value::Str(ending.reason.as_str().to_owned()));
        detail.insert("ended_ms".to_owned(), Value::Int(convert::ms(ended_ms)?));
        detail.insert("open_ms".to_owned(), Value::Int(convert::ms(ended_ms - self.opened_ms)?));
        if let Some(word) = &ending.detail {
            detail.insert("agent_reason".to_owned(), Value::Str(word.clone()));
        }
        if let Some(code) = ending.exit_code {
            detail.insert("exit_code".to_owned(), Value::Int(code));
        }
        Ok(record("terminal.close", &self.id, actor, detail, now_ms))
    }
}

fn entry(device: &Id, operator: &Id, shell: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
        ("operator_id".to_owned(), Value::Str(operator.as_str().to_owned())),
        ("shell".to_owned(), Value::Str(shell.to_owned())),
    ])
}

fn record(
    action: &str,
    terminal: &Id,
    actor: AuditActor,
    detail: BTreeMap<String, Value>,
    time_ms: u64,
) -> AuditRecord {
    let target = Some(("terminal".to_owned(), Some(terminal.clone())));
    AuditRecord { time_ms, actor, action: action.to_owned(), target, detail }
}

struct Row {
    id: Uuid,
    device_id: Uuid,
    operator_id: Uuid,
    shell: String,
    opened_ms: i64,
}

fn ended(row: Row) -> Result<EndedTerminal, Error> {
    Ok(EndedTerminal {
        id: convert::id(row.id),
        device: convert::id(row.device_id),
        operator: convert::id(row.operator_id),
        shell: row.shell,
        opened_ms: convert::unsigned(row.opened_ms)?,
    })
}

impl TenantTx {
    /// Locks a terminal's row after its device's, which guards it (`MT-95`, place 13; `MT-159`, item 5). `false` when there is
    /// none of that name.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row or the device's, or a database error.
    pub async fn lock_terminal(&mut self, device: &Id, terminal: &Id) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.require_exclusive(Place::Device, convert::uuid(device)?)?;
        let terminal = convert::uuid(terminal)?;
        self.held.take(Place::Terminal, terminal, Hold::Exclusive)?;
        let row = sqlx::query_scalar!(
            "SELECT id FROM app.terminals WHERE tenant_id = $1 AND id = $2 AND device_id = $3 FOR NO KEY UPDATE",
            self.tenant,
            terminal,
            convert::uuid(device)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.is_some())
    }

    /// Reads everything that a terminal's authority rests on, in one statement. It takes no lock: a caller that needs one has
    /// taken it before, and this then reads what will stay true until the transaction ends.
    ///
    /// # Errors
    ///
    /// A database or stored-value error.
    pub async fn terminal_facts(
        &mut self,
        operator: &Id,
        session: &Id,
        device: &Id,
        terminal: Option<&Id>,
    ) -> Result<TerminalFacts, Error> {
        let row = sqlx::query!(
            r#"SELECT p.presence_epoch,
                      o.id IS NOT NULL AS "has_operator!",
                      coalesce(o.disabled_at IS NOT NULL, false) AS "operator_disabled!",
                      coalesce(o.is_super_admin, false) AS "is_super_admin!",
                      s.id IS NOT NULL AS "has_session!",
                      coalesce(s.revoked_at IS NOT NULL, false) AS "session_revoked!",
                      (extract(epoch FROM s.created_at) * 1000)::bigint AS "created_ms?",
                      (extract(epoch FROM s.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                      (extract(epoch FROM s.expires_at) * 1000)::bigint AS "expires_ms?",
                      r.role AS "role?",
                      coalesce(t.archived_at IS NOT NULL, true) AS "archived!",
                      coalesce(c.signed_script_mode, true) AS "signed_script_mode!",
                      coalesce(c.technician_terminals, false) AS "technician_terminals!",
                      d.id IS NOT NULL AS "has_device!",
                      coalesce(d.revoked_at IS NOT NULL, false) AS "device_revoked!",
                      coalesce(d.agent_removed_at IS NOT NULL, false) AS "agent_removed!",
                      coalesce(x.id IS NOT NULL AND x.ended_at IS NULL, false) AS "is_open!"
               FROM app.platform_state AS p
               LEFT JOIN app.operators AS o ON o.id = $2
               LEFT JOIN app.sessions AS s ON s.id = $3 AND s.operator_id = $2
               LEFT JOIN app.tenants AS t ON t.id = $1
               LEFT JOIN app.tenant_settings AS c ON c.tenant_id = $1 AND c.id = $1
               LEFT JOIN app.operator_tenant_roles AS r ON r.tenant_id = $1 AND r.operator_id = $2
               LEFT JOIN app.devices AS d ON d.tenant_id = $1 AND d.id = $4
               LEFT JOIN app.terminals AS x
                   ON x.tenant_id = $1 AND x.id = $5 AND x.device_id = $4 AND x.operator_id = $2
               WHERE p.singleton"#,
            self.tenant,
            convert::uuid(operator)?,
            convert::uuid(session)?,
            convert::uuid(device)?,
            terminal.map(convert::uuid).transpose()?,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let session = match (row.has_session, row.created_ms, row.expires_ms) {
            (true, Some(created), Some(expires)) => Some(TerminalSession {
                revoked: row.session_revoked,
                created_ms: convert::unsigned(created)?,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                expires_ms: convert::unsigned(expires)?,
            }),
            _ => None,
        };
        Ok(TerminalFacts {
            operator: row
                .has_operator
                .then_some(TerminalOperator { disabled: row.operator_disabled, is_super_admin: row.is_super_admin }),
            session,
            role: row.role.as_deref().map(Role::from_tenant_role).transpose()?,
            tenant_archived: row.archived,
            signed_script_mode: row.signed_script_mode,
            technician_terminals: row.technician_terminals,
            device: row
                .has_device
                .then_some(TerminalDevice { revoked: row.device_revoked, agent_removed: row.agent_removed }),
            is_open: row.is_open,
            epoch: convert::unsigned(row.presence_epoch)?,
        })
    }

    /// Writes an open terminal and queues its `terminal.open` entry (`MT-159`, item 4; `RT-39`). The caller holds the device's
    /// row and has judged the opening under it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row or the device's, or a database error.
    pub async fn open_terminal(&mut self, new: &NewTerminal, now_ms: u64) -> Result<(), Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device = convert::uuid(&new.device)?;
        self.held.require_exclusive(Place::Device, device)?;
        let id = convert::uuid(&new.id)?;
        self.held.take(Place::Terminal, id, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.terminals (id, tenant_id, device_id, operator_id, shell, epoch, opened_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond')",
            id,
            self.tenant,
            device,
            convert::uuid(&new.operator)?,
            shell_name(new.shell),
            convert::ms(new.epoch)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        let actor = AuditActor::Operator(new.operator.clone());
        let detail = entry(&new.device, &new.operator, shell_name(new.shell));
        self.audit(record("terminal.open", &new.id, actor, detail, now_ms));
        Ok(())
    }

    /// Ends a row that is still open, and queues its `terminal.close` entry (`MT-160`, item 2). `false`, and nothing written,
    /// when it is ended already or was never there: that is success as well.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row, or a database error.
    pub async fn end_terminal(
        &mut self,
        device: &Id,
        terminal: &Id,
        ending: &TerminalEnding,
        actor: AuditActor,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if self.lock_devices_for_run(std::slice::from_ref(device)).await?.is_empty()
            || !self.lock_terminal(device, terminal).await?
        {
            return Ok(false);
        }
        let row = sqlx::query_as!(
            Row,
            r#"UPDATE app.terminals
               SET ended_at = greatest(opened_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'),
                   end_reason = $4, end_detail = $5, exit_code = $6
               WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL
               RETURNING id, device_id, operator_id, shell,
                         (extract(epoch FROM opened_at) * 1000)::bigint AS "opened_ms!""#,
            self.tenant,
            convert::uuid(terminal)?,
            convert::ms(ending.ended_ms)?,
            ending.reason.as_str(),
            ending.detail,
            ending.exit_code,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let entry = ended(row)?.record(ending, actor, now_ms)?;
        self.audit(entry);
        Ok(true)
    }

    /// Notes that the agent did not see the whole tree of a terminal end, and queues the entry `terminal.tree_left` (`RT-39`,
    /// item 4). `false` when that was noted before, or there is no such terminal.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row, or a database error.
    pub async fn note_terminal_tree_left(&mut self, device: &Id, terminal: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if self.lock_devices_for_run(std::slice::from_ref(device)).await?.is_empty()
            || !self.lock_terminal(device, terminal).await?
        {
            return Ok(false);
        }
        let row = sqlx::query!(
            "UPDATE app.terminals
             SET tree_left_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2 AND tree_left_at IS NULL
             RETURNING operator_id, shell",
            self.tenant,
            convert::uuid(terminal)?,
            convert::ms(now_ms)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let detail = entry(device, &convert::id(row.operator_id), &row.shell);
        self.audit(record("terminal.tree_left", terminal, AuditActor::System, detail, now_ms));
        Ok(true)
    }

    /// The device of a terminal of this tenant, for the look at lost rows (`MT-160`, item 4).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn terminal_device(&mut self, terminal: &Id) -> Result<Option<Id>, Error> {
        let device = sqlx::query_scalar!(
            "SELECT device_id FROM app.terminals WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            convert::uuid(terminal)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(device.map(convert::id))
    }

    /// Ends every open terminal of this tenant for its archive (`MT-160`, item 3), and queues an entry for each.
    pub(crate) async fn end_terminals_of_tenant(&mut self, now_ms: u64) -> Result<(), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take_batch(Place::Terminal, Hold::Exclusive)?;
        let ending = TerminalEnding {
            reason: TerminalEndReason::TenantArchived,
            detail: None,
            exit_code: None,
            ended_ms: now_ms,
        };
        for entry in end_open_of(&mut self.tx, self.tenant, &ending, now_ms).await? {
            self.audit(entry);
        }
        Ok(())
    }

    /// Whether technicians may open terminals in this tenant (`MT-68`). `None` without settings. No lock is taken: whoever
    /// changes it holds the tenant's row exclusively.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn terminal_policy(&mut self) -> Result<Option<TerminalPolicy>, Error> {
        let row = sqlx::query!(
            "SELECT technician_terminals, signed_script_mode FROM app.tenant_settings WHERE tenant_id = $1 AND id = $1",
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.map(|row| TerminalPolicy {
            technician_terminals: row.technician_terminals,
            signed_script_mode: row.signed_script_mode,
        }))
    }

    /// Turns technicians' terminals on or off (`MT-162`). The caller holds the tenant's row exclusively and writes the entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row, or a database error.
    pub async fn set_technician_terminals(&mut self, allowed: bool, now_ms: u64) -> Result<(), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;
        let changed = sqlx::query!(
            "UPDATE app.tenant_settings
             SET technician_terminals = $2, updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $1",
            self.tenant,
            allowed,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        if changed.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Invalid, "a tenant has no settings"))
        }
    }
}

/// What a tenant's settings say about terminals (`MT-162`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalPolicy {
    /// Technicians may open terminals.
    pub technician_terminals: bool,
    /// No terminal opens here at all.
    pub signed_script_mode: bool,
}

/// Ends every open row of one tenant with the same words, and gives the entry of each.
pub(crate) async fn end_open_of(
    connection: &mut sqlx::postgres::PgConnection,
    tenant: Uuid,
    ending: &TerminalEnding,
    now_ms: u64,
) -> Result<Vec<AuditRecord>, Error> {
    let rows = sqlx::query_as!(
        Row,
        r#"WITH targets AS MATERIALIZED (
               SELECT t.id FROM app.terminals AS t
               WHERE t.tenant_id = $1 AND t.ended_at IS NULL
               ORDER BY t.id
               FOR NO KEY UPDATE OF t
           )
           UPDATE app.terminals AS t
           SET ended_at = greatest(t.opened_at, 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'),
               end_reason = $3
           FROM targets
           WHERE t.tenant_id = $1 AND t.id = targets.id
           RETURNING t.id, t.device_id, t.operator_id, t.shell,
                     (extract(epoch FROM t.opened_at) * 1000)::bigint AS "opened_ms!""#,
        tenant,
        convert::ms(ending.ended_ms)?,
        ending.reason.as_str(),
    )
    .fetch_all(connection)
    .await?;
    rows.into_iter().map(|row| ended(row)?.record(ending, AuditActor::System, now_ms)).collect()
}
