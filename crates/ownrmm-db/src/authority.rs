//! Authority at use (MT-95): the rows a transaction locks to judge who is acting, and the order of every
//! row lock this crate can wait for.
//!
//! A request's authority is judged at the server's gate, and that judgement proves nothing about the moment
//! the request's change commits. So the transaction that commits a change locks the rows its authority
//! rests on (the operator's, the session's, the tenant's, the role's), reads them again under those locks,
//! and holds the locks until it commits: whatever would withdraw the authority must wait for it, or has
//! already been seen. Whether the rows then say yes is the server's to decide, with its own clock.
//!
//! **The order.** Two transactions that take two rows in opposite orders can wait for each other for ever.
//! MT-95 therefore puts every row a transaction may wait for in one list, and [`Held`] keeps it: each
//! transaction remembers the last place it took a lock at, and a lock that would go back up the list, or
//! strengthen one that is held, is refused before any statement is sent. A path that breaks the order
//! fails the first test that walks it.

use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::platform::{Operator, Session};
use crate::scope::Role;

/// How a transaction holds a row (MT-95, "The modes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hold {
    /// `FOR SHARE`: the row cannot change until this transaction ends, and others may hold it too.
    Shared,
    /// `FOR NO KEY UPDATE`: this transaction alone holds the row, and may change it. A foreign key's check
    /// of the row still passes.
    Exclusive,
}

/// A place in MT-95's list, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Place {
    /// 1: the platform's one row.
    PlatformState,
    /// 2: an operator's row.
    Operator,
    /// 3: a session's row.
    Session,
    /// 6: an operator's password row.
    Password,
    /// 6: an operator's TOTP row.
    Totp,
    /// 7: the tenant's row.
    Tenant,
    /// 8: a role's row.
    Role,
    /// 11: a job.
    Job,
    /// 12: the tenant's audit chain head.
    TenantHead,
    /// 13: the platform's audit chain head.
    PlatformHead,
}

/// How a transaction that only reads begins: one snapshot for everything it reads, and no write.
pub(crate) const BEGIN_READ: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY";

/// The key of a row that is the only one of its kind a transaction takes, or of several rows taken by one
/// statement.
pub(crate) const ONE: Uuid = Uuid::nil();

/// The locks one transaction holds, in the order it took them.
#[derive(Debug, Default)]
pub(crate) struct Held {
    rows: Vec<(Place, Uuid, Hold)>,
}

fn out_of_order(context: &'static str) -> Error {
    Error::new(ErrorKind::LockOrder, context)
}

impl Held {
    fn held(&self, place: Place, key: Uuid) -> Option<Hold> {
        self.rows.iter().find(|(at, of, _)| *at == place && *of == key).map(|(_, _, hold)| *hold)
    }

    /// Notes a lock that the next statement takes, or refuses it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the row's place is above the last place this transaction took a lock
    /// at, when it is an operator's row with a lower identifier than one already taken, and when the row is
    /// held shared and is now asked for exclusively.
    pub(crate) fn take(&mut self, place: Place, key: Uuid, hold: Hold) -> Result<(), Error> {
        if let Some(have) = self.held(place, key) {
            // A row this transaction holds is not waited for again; it is never strengthened.
            return if hold > have { Err(out_of_order("a held lock would be strengthened")) } else { Ok(()) };
        }
        if let Some((last, of, _)) = self.rows.iter().max_by_key(|(at, of, _)| (*at, *of)) {
            // Operators' rows are taken in ascending order of identifier. Rows of the other kinds are
            // serialized by the one row above them, so only their place counts.
            let behind = place < *last || (place == Place::Operator && *last == Place::Operator && key < *of);
            if behind {
                return Err(out_of_order("a lock was asked for above one that is held"));
            }
        }
        self.rows.push((place, key, hold));
        Ok(())
    }

    /// Requires that this transaction already holds a row exclusively: the guard of the rows below it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when it does not.
    pub(crate) fn require_exclusive(&self, place: Place, key: Uuid) -> Result<(), Error> {
        match self.held(place, key) {
            Some(Hold::Exclusive) => Ok(()),
            _ => Err(out_of_order("a guarded row would be changed without its guard")),
        }
    }
}

/// Locks an operator's row and reads it. `None` when there is no such operator.
pub(crate) async fn lock_operator(
    connection: &mut PgConnection,
    held: &mut Held,
    operator: Uuid,
    hold: Hold,
) -> Result<Option<Operator>, Error> {
    held.take(Place::Operator, operator, hold)?;
    macro_rules! locked {
        ($mode:literal) => {
            sqlx::query!(
                r#"SELECT id, email, display_name, is_super_admin, disabled_at IS NOT NULL AS "disabled!"
                   FROM app.operators
                   WHERE id = $1 "#
                    + $mode,
                operator
            )
            .fetch_optional(&mut *connection)
            .await?
            .map(|row| Operator {
                id: convert::id(row.id),
                email: row.email,
                display_name: row.display_name,
                is_super_admin: row.is_super_admin,
                disabled: row.disabled,
            })
        };
    }
    Ok(match hold {
        Hold::Shared => locked!("FOR SHARE"),
        Hold::Exclusive => locked!("FOR NO KEY UPDATE"),
    })
}

/// A session's row as it reads under its lock.
struct SessionRow {
    operator: Uuid,
    created_ms: i64,
    expires_ms: i64,
    last_seen_ms: Option<i64>,
    step_up_ms: Option<i64>,
    revoked: bool,
}

async fn lock_session(
    connection: &mut PgConnection,
    held: &mut Held,
    session: Uuid,
    hold: Hold,
) -> Result<Option<SessionRow>, Error> {
    held.take(Place::Session, session, hold)?;
    macro_rules! locked {
        ($mode:literal) => {
            sqlx::query_as!(
                SessionRow,
                r#"SELECT operator_id AS operator,
                          (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                          (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                          (extract(epoch FROM last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                          (extract(epoch FROM step_up_at) * 1000)::bigint AS "step_up_ms?",
                          revoked_at IS NOT NULL AS "revoked!"
                   FROM app.sessions
                   WHERE id = $1 "#
                    + $mode,
                session
            )
            .fetch_optional(&mut *connection)
            .await?
        };
    }
    Ok(match hold {
        Hold::Shared => locked!("FOR SHARE"),
        Hold::Exclusive => locked!("FOR NO KEY UPDATE"),
    })
}

fn session_from(id: Uuid, operator: Operator, row: &SessionRow) -> Result<Session, Error> {
    Ok(Session {
        id: convert::id(id),
        operator,
        created_ms: convert::unsigned(row.created_ms)?,
        expires_ms: convert::unsigned(row.expires_ms)?,
        last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
        step_up_ms: row.step_up_ms.map(convert::unsigned).transpose()?,
    })
}

/// Locks the rows of whoever is acting, the operator's and then the session's, and reads both under the
/// locks. `None` when the session cannot act: there is no such operator or session, the session is another
/// operator's or is revoked, or the operator is disabled. The locks that could be taken are held all the
/// same, until the transaction ends.
pub(crate) async fn lock_actor(
    connection: &mut PgConnection,
    held: &mut Held,
    operator: Uuid,
    session: Uuid,
    holds: (Hold, Hold),
) -> Result<Option<Session>, Error> {
    let found = lock_operator(connection, held, operator, holds.0).await?;
    let row = lock_session(connection, held, session, holds.1).await?;
    let (Some(found), Some(row)) = (found, row) else {
        return Ok(None);
    };
    if found.disabled || row.revoked || row.operator != operator {
        return Ok(None);
    }
    session_from(session, found, &row).map(Some)
}

/// Locks one session's row, with no row of its operator: what a renewal does, which changes that one row
/// and waits for nothing else. `None` when the session does not exist or is revoked. Whether its operator
/// is disabled is not read: a disabled operator's session is refused wherever it is used.
pub(crate) async fn lock_session_alone(
    connection: &mut PgConnection,
    held: &mut Held,
    session: Uuid,
) -> Result<Option<LockedSession>, Error> {
    let row = lock_session(connection, held, session, Hold::Exclusive).await?;
    row.filter(|row| !row.revoked)
        .map(|row| {
            Ok(LockedSession {
                created_ms: convert::unsigned(row.created_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
}

/// The times of a session whose row is locked, for a renewal to judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedSession {
    /// When it was made.
    pub created_ms: u64,
    /// When it ends, whatever happens.
    pub expires_ms: u64,
    /// When it was last renewed.
    pub last_seen_ms: Option<u64>,
}

/// Reads the rows of whoever is acting with no lock, for a transaction that only reads on one snapshot.
/// `None` as [`lock_actor`] gives it.
pub(crate) async fn read_actor(
    connection: &mut PgConnection,
    operator: Uuid,
    session: Uuid,
) -> Result<Option<Session>, Error> {
    let row = sqlx::query!(
        r#"SELECT o.email, o.display_name, o.is_super_admin,
                  (extract(epoch FROM s.created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM s.expires_at) * 1000)::bigint AS "expires_ms!",
                  (extract(epoch FROM s.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                  (extract(epoch FROM s.step_up_at) * 1000)::bigint AS "step_up_ms?"
           FROM app.sessions AS s
           JOIN app.operators AS o ON o.id = s.operator_id
           WHERE s.id = $2 AND o.id = $1 AND s.revoked_at IS NULL AND o.disabled_at IS NULL"#,
        operator,
        session
    )
    .fetch_optional(&mut *connection)
    .await?;
    row.map(|row| {
        Ok(Session {
            id: convert::id(session),
            operator: Operator {
                id: convert::id(operator),
                email: row.email,
                display_name: row.display_name,
                is_super_admin: row.is_super_admin,
                disabled: false,
            },
            created_ms: convert::unsigned(row.created_ms)?,
            expires_ms: convert::unsigned(row.expires_ms)?,
            last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
            step_up_ms: row.step_up_ms.map(convert::unsigned).transpose()?,
        })
    })
    .transpose()
}

/// A tenant's row as it reads under its lock: whether it is archived. `None` when there is no such tenant.
pub(crate) async fn lock_tenant(
    connection: &mut PgConnection,
    held: &mut Held,
    tenant: Uuid,
    hold: Hold,
) -> Result<Option<bool>, Error> {
    held.take(Place::Tenant, tenant, hold)?;
    macro_rules! locked {
        ($mode:literal) => {
            sqlx::query_scalar!(
                r#"SELECT archived_at IS NOT NULL AS "archived!" FROM app.tenants WHERE id = $1 "# + $mode,
                tenant
            )
            .fetch_optional(&mut *connection)
            .await?
        };
    }
    Ok(match hold {
        Hold::Shared => locked!("FOR SHARE"),
        Hold::Exclusive => locked!("FOR NO KEY UPDATE"),
    })
}

/// The role an operator holds in a tenant, with its row locked shared: the actor's own. `None` when they
/// hold none.
pub(crate) async fn lock_role(
    connection: &mut PgConnection,
    held: &mut Held,
    tenant: Uuid,
    operator: Uuid,
) -> Result<Option<Role>, Error> {
    // Under the tenant's row held exclusively no role's row can change, and this transaction may be about to
    // change this very row: it is then read and not locked, so that nothing is strengthened later.
    if held.held(Place::Tenant, tenant) == Some(Hold::Exclusive) {
        let role = sqlx::query_scalar!(
            "SELECT role FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2",
            tenant,
            operator
        )
        .fetch_optional(&mut *connection)
        .await?;
        return role.as_deref().map(Role::from_tenant_role).transpose();
    }
    held.take(Place::Role, operator, Hold::Shared)?;
    let role = sqlx::query_scalar!(
        "SELECT role FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2 FOR SHARE",
        tenant,
        operator
    )
    .fetch_optional(&mut *connection)
    .await?;
    role.as_deref().map(Role::from_tenant_role).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> Uuid {
        Uuid::from_bytes([byte; 16])
    }

    fn refused(result: Result<(), Error>) -> bool {
        result.is_err_and(|error| error.kind() == ErrorKind::LockOrder)
    }

    #[test]
    fn mt_95_locks_are_taken_down_the_list_and_never_back_up_it() {
        // The whole list, top to bottom, in one transaction.
        let mut held = Held::default();
        let down = [
            Place::PlatformState,
            Place::Operator,
            Place::Session,
            Place::Password,
            Place::Totp,
            Place::Tenant,
            Place::Role,
            Place::Job,
            Place::TenantHead,
            Place::PlatformHead,
        ];
        for place in down {
            held.take(place, ONE, Hold::Exclusive).expect("in order");
        }
        // From the last place, every earlier one is refused, and nothing was noted for a refusal.
        for place in &down[..down.len() - 1] {
            assert!(refused(held.take(*place, id(9), Hold::Shared)), "{place:?} after the platform's head");
        }
        assert_eq!(held.rows.len(), down.len());

        // Every pair of places, in both orders: the one order passes and the other is refused.
        for (first_index, first) in down.iter().enumerate() {
            for second in &down[first_index + 1..] {
                let mut forward = Held::default();
                forward.take(*first, id(1), Hold::Shared).expect("the first lock");
                forward.take(*second, id(1), Hold::Shared).expect("a lock below it");
                let mut backward = Held::default();
                backward.take(*second, id(1), Hold::Shared).expect("the first lock");
                assert!(refused(backward.take(*first, id(1), Hold::Shared)), "{first:?} after {second:?}");
            }
        }
    }

    #[test]
    fn mt_95_two_operators_rows_are_taken_in_ascending_order_and_other_rows_of_a_kind_in_any() {
        let mut held = Held::default();
        held.take(Place::Operator, id(2), Hold::Shared).expect("the first operator");
        held.take(Place::Operator, id(5), Hold::Exclusive).expect("a later operator");
        assert!(refused(held.take(Place::Operator, id(3), Hold::Shared)));
        // Sessions and roles are serialized by the row above them, so their own order is free.
        held.take(Place::Session, id(7), Hold::Shared).expect("a session");
        held.take(Place::Session, id(1), Hold::Exclusive).expect("another session");
        held.take(Place::Role, id(9), Hold::Shared).expect("a role");
        held.take(Place::Role, id(4), Hold::Exclusive).expect("another role");
    }

    #[test]
    fn mt_95_a_held_lock_is_taken_again_freely_and_is_never_strengthened() {
        let mut held = Held::default();
        held.take(Place::Operator, id(1), Hold::Shared).expect("shared");
        held.take(Place::Session, id(2), Hold::Exclusive).expect("exclusive");
        held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the last lock");
        // Rows it holds are not waited for again, wherever the transaction has got to.
        held.take(Place::Operator, id(1), Hold::Shared).expect("the same row, the same mode");
        held.take(Place::Session, id(2), Hold::Shared).expect("the same row, a weaker mode");
        held.take(Place::Session, id(2), Hold::Exclusive).expect("the same row, the same mode");
        // Shared and then exclusive is how two transactions come to wait for each other.
        assert!(refused(held.take(Place::Operator, id(1), Hold::Exclusive)));
        assert_eq!(held.rows.len(), 3);
    }

    #[test]
    fn mt_95_a_guarded_row_needs_its_guard_held_exclusively() {
        let mut held = Held::default();
        assert!(refused(held.require_exclusive(Place::Operator, id(1))));
        held.take(Place::Operator, id(1), Hold::Shared).expect("shared");
        assert!(refused(held.require_exclusive(Place::Operator, id(1))));
        held.take(Place::Tenant, id(3), Hold::Exclusive).expect("exclusive");
        held.require_exclusive(Place::Tenant, id(3)).expect("the guard is held");
        assert!(refused(held.require_exclusive(Place::Tenant, id(4))), "another tenant's row is no guard");
    }
}
