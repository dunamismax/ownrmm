//! Changing an operator's own row, and seeing operators (`docs/spec/operator-accounts.md`, OA-22, OA-24).
//!
//! A change is two statements at most. The display name, `is_super_admin` and `disabled` are changed by
//! one, which takes no lock the transaction does not hold already. The e-mail address is changed by
//! another, and that one is stronger by itself: the address is a unique key, so the statement waits for
//! whoever holds the same address and has not committed, and takes a lock on the row that a foreign key's
//! check waits for. It is therefore the transaction's last statement before the platform's head (MT-95,
//! "Statements that are stronger by themselves", "An insert that can meet another").
//!
//! A list reads what a `super_admin` is shown and no more: no hash, no seed, no credential id and no key
//! leaves the database for it.

use ownrmm_proto::encoding::Id;

use super::{Operator, PlatformTx};
use crate::convert;
use crate::error::{Error, ErrorKind};

/// What an operator's row is to say: all four members, as a request to change an operator carries them
/// (OA-22). Nothing here means "leave it as it is".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorChange {
    /// An address [`normalize_email`](super::normalize_email) returned.
    pub email: String,
    /// 1 to 128 bytes.
    pub display_name: String,
    /// Whether they are to be a `super_admin`.
    pub is_super_admin: bool,
    /// Whether they are to be disabled.
    pub disabled: bool,
}

impl OperatorChange {
    /// Whether the request for this change takes `platform_state`'s row before any other
    /// ([`PlatformTx::lock_platform_state`]): one that says `disabled: true` or `is_super_admin: false`
    /// could leave no usable `super_admin` (OA-7). It is decided from the request alone, whatever the
    /// operator's row says now: a row read before the locks could be wrong once they are held, and place 1
    /// is then out of reach (MT-95, "Place 1 is decided from the request").
    #[must_use]
    pub fn could_leave_no_super_admin(&self) -> bool {
        self.disabled || !self.is_super_admin
    }

    /// Which members this change would alter in a row that reads as `operator` does. A caller asks with
    /// the row it read under its lock, to decide what must come before the change;
    /// [`PlatformTx::change_operator`] answers the same from the row as it reads when it changes it.
    #[must_use]
    pub fn against(&self, operator: &Operator) -> ChangedMembers {
        ChangedMembers {
            email: self.email != operator.email,
            display_name: self.display_name != operator.display_name,
            is_super_admin: self.is_super_admin != operator.is_super_admin,
            disabled: self.disabled != operator.disabled,
        }
    }
}

/// Which members of an operator's row a change altered (OA-22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChangedMembers {
    /// The e-mail address.
    pub email: bool,
    /// The display name.
    pub display_name: bool,
    /// Whether they are a `super_admin`.
    pub is_super_admin: bool,
    /// Whether they are disabled.
    pub disabled: bool,
}

impl ChangedMembers {
    /// Whether anything changed. A change that altered nothing is recorded by no entry (MT-72).
    #[must_use]
    pub fn any(self) -> bool {
        self.email || self.display_name || self.is_super_admin || self.disabled
    }

    /// The names of the members that changed, as the API spells them and in the order a request carries
    /// them: what an audit entry lists.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        [
            (self.email, "email"),
            (self.display_name, "display_name"),
            (self.is_super_admin, "is_super_admin"),
            (self.disabled, "disabled"),
        ]
        .into_iter()
        .filter_map(|(changed, name)| changed.then_some(name))
        .collect()
    }

    /// Whether the change ends every session of the operator: it does when `disabled` or `is_super_admin`
    /// changes, either way, so that they sign in again with the authority they now have. A change of the
    /// address or the display name alone ends none (OA-22).
    #[must_use]
    pub fn ends_sessions(self) -> bool {
        self.is_super_admin || self.disabled
    }
}

/// An operator as a list shows them (OA-24).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedOperator {
    /// The operator's own row.
    pub operator: Operator,
    /// Whether they have a password hash and a confirmed TOTP seed: the two together are one method
    /// (OA-1).
    pub password_totp: bool,
    /// How many passkeys they have.
    pub passkeys: u32,
    /// When the setup token of theirs that is neither spent nor replaced expires, or `None` when they
    /// have none. Whether it has expired is the caller's to judge, with its own clock.
    pub setup_expires_ms: Option<u64>,
}

/// The most operators one page holds (OA-24).
pub const OPERATORS_PAGE: u32 = 100;

/// The statement that reads operators as a list shows them, with what follows `FROM app.operators AS o`
/// given by its caller, and handed on to `$then` as two literals.
///
/// It is written once so that the page and the single operator read the same columns, and so that the
/// test of the page's plan explains the text that runs and not a copy of it. The counts are subqueries on
/// each factor's own index; none of them reads a hash, a seed, a credential id or a key.
macro_rules! listed_operators {
    ($then:ident, $rest:literal $(, $argument:expr)* $(,)?) => {
        $then!(
            r#"SELECT o.id, o.email, o.display_name, o.is_super_admin, o.disabled_at IS NOT NULL AS "disabled!",
                      (EXISTS (SELECT 1 FROM app.operator_passwords AS p WHERE p.operator_id = o.id)
                       AND EXISTS (SELECT 1 FROM app.operator_totp AS t
                                   WHERE t.operator_id = o.id AND t.confirmed_at IS NOT NULL)) AS "password_totp!",
                      (SELECT count(*) FROM app.operator_passkeys AS k WHERE k.operator_id = o.id) AS "passkeys!",
                      (SELECT (extract(epoch FROM s.expires_at) * 1000)::bigint
                       FROM app.operator_setup_tokens AS s
                       WHERE s.operator_id = o.id AND s.spent_at IS NULL AND s.replaced_at IS NULL)
                          AS "setup_expires_ms?"
               FROM app.operators AS o "#,
            $rest
            $(, $argument)*
        )
    };
}

/// A page of [`listed_operators`]: after the operator `$1` names, or from the start when `$1` is null, in
/// the order of the address, at most `$2`.
///
/// The address is unique, so the identifier that OA-24 orders by second never decides between two rows.
/// The statement therefore orders by the address alone: that is the unique index's own order, and the page
/// is read from the index at the cursor's position with no sort and no row read and discarded. The
/// position is the address the cursor's operator has now. An identifier that names nobody compares as
/// null, and the page is empty.
macro_rules! page_of_operators {
    ($then:ident $(, $argument:expr)* $(,)?) => {
        listed_operators!(
            $then,
            "WHERE o.email > CASE WHEN $1::uuid IS NULL THEN ''
                                  ELSE (SELECT c.email FROM app.operators AS c WHERE c.id = $1) END
             ORDER BY o.email
             LIMIT $2"
            $(, $argument)*
        )
    };
}

/// Runs a statement of [`listed_operators`] through sqlx's checked macro.
macro_rules! checked {
    ($head:literal, $rest:literal $(, $argument:expr)*) => {
        sqlx::query!($head + $rest $(, $argument)*)
    };
}

/// The text of a statement of [`listed_operators`], for the test that reads its plan.
#[cfg(test)]
macro_rules! as_text {
    ($head:literal, $rest:literal) => {
        concat!($head, $rest)
    };
}

/// The page's statement, as it runs.
#[cfg(test)]
pub(crate) const PAGE_OF_OPERATORS: &str = page_of_operators!(as_text);

/// Builds a [`ListedOperator`] from a row of [`listed_operators`].
macro_rules! listed {
    ($row:expr) => {{
        let row = $row;
        Ok::<ListedOperator, Error>(ListedOperator {
            operator: Operator {
                id: convert::id(row.id),
                email: row.email,
                display_name: row.display_name,
                is_super_admin: row.is_super_admin,
                disabled: row.disabled,
            },
            password_totp: row.password_totp,
            passkeys: u32::try_from(row.passkeys)
                .map_err(|_| Error::new(ErrorKind::Invalid, "a count of passkeys is out of range"))?,
            setup_expires_ms: row.setup_expires_ms.map(convert::unsigned).transpose()?,
        })
    }};
}

impl PlatformTx {
    /// Changes an operator's own row to say what `to` says (OA-22), and says which members that altered:
    /// the caller writes one entry when any did and none when none did (MT-72). `None`, with no row
    /// changed, when there is no such operator.
    ///
    /// The caller holds the operator's row exclusively ([`PlatformTx::lock_actor_and`], or
    /// [`PlatformTx::lock_operator`] for a transaction with no actor), and calls this when it holds every
    /// other row it will take: after [`PlatformTx::revoke_sessions`], when `disabled` or `is_super_admin`
    /// changes, and after [`PlatformTx::end_setup_tokens`], when the operator is disabled.
    /// [`OperatorChange::against`] says which of those a change calls for, from the row the caller read
    /// under its lock. The address is changed last, and has its turn after every row and before the heads
    /// whether or not this change alters it: a lock asked for after this returns is refused, unless it is a
    /// head. So a path that takes one fails every time it is walked, and not only when an address changes.
    ///
    /// The display name, `is_super_admin` and `disabled` are changed by one statement, sent when one of
    /// them differs; an operator who stays disabled keeps the time they were disabled at. The address is
    /// changed by a second, sent when it differs. Enabling an operator clears `disabled_at` and touches
    /// nothing else: their factors are as they were, and a setup token that was ended stays ended.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively or a head is already held,
    /// with nothing sent. [`ErrorKind::Unique`] when another operator has the address, disabled or not,
    /// and [`ErrorKind::Check`] for an address or a name the table refuses: the transaction has then
    /// failed, and nothing of it is kept. Or another database error.
    pub async fn change_operator(
        &mut self,
        id: &Id,
        to: &OperatorChange,
        now_ms: u64,
    ) -> Result<Option<ChangedMembers>, Error> {
        let operator = convert::uuid(id)?;
        self.held.change_address(operator)?;
        // The row is held, so it reads now as it will until this transaction changes it.
        let Some(before) = self.operator(id).await? else {
            return Ok(None);
        };
        let changed = to.against(&before);
        if changed.display_name || changed.is_super_admin || changed.disabled {
            sqlx::query!(
                "UPDATE app.operators
                 SET display_name = $2,
                     is_super_admin = $3,
                     disabled_at = CASE WHEN $4
                                        THEN coalesce(disabled_at,
                                                      'epoch'::timestamptz + $5::bigint * interval '1 millisecond')
                                   END
                 WHERE id = $1",
                operator,
                to.display_name,
                to.is_super_admin,
                to.disabled,
                convert::ms(now_ms)?,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        if changed.email {
            sqlx::query!("UPDATE app.operators SET email = $2 WHERE id = $1", operator, to.email)
                .execute(&mut *self.tx)
                .await?;
        }
        Ok(Some(changed))
    }

    /// A page of operators as a list shows them (OA-24): at most `limit`, and never more than
    /// [`OPERATORS_PAGE`], in the order of their addresses, after the operator `after` names or from the
    /// start. A page shorter than `limit` is the last. An `after` that names nobody gives an empty page;
    /// no operator's row is ever deleted (MT-16), so an identifier a page returned always names one.
    ///
    /// The order is the address's alone. OA-24 orders by the identifier second, and the address is unique,
    /// so the identifier never decides. The position is where the cursor's operator stands now: when their
    /// address changed between two pages, the second page follows the new one.
    ///
    /// For a transaction from [`PlatformTx::begin_read`], which reads the actor's rows and the page as of
    /// one moment and takes no lock (MT-95, "Reads").
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn operators_page(&mut self, after: Option<&Id>, limit: u32) -> Result<Vec<ListedOperator>, Error> {
        let after = after.map(convert::uuid).transpose()?;
        let limit = i64::from(limit.min(OPERATORS_PAGE));
        let rows = page_of_operators!(checked, after, limit).fetch_all(&mut *self.tx).await?;
        rows.into_iter().map(|row| listed!(row)).collect()
    }

    /// One operator as a list shows them (OA-24), or `None`. Like [`PlatformTx::operators_page`] it is for
    /// a transaction that only reads.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn listed_operator(&mut self, id: &Id) -> Result<Option<ListedOperator>, Error> {
        let row =
            listed_operators!(checked, "WHERE o.id = $1", convert::uuid(id)?).fetch_optional(&mut *self.tx).await?;
        row.map(|row| listed!(row)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::{ChangedMembers, OperatorChange};
    use crate::platform::Operator;
    use ownrmm_proto::encoding::Id;

    fn ada() -> Operator {
        Operator {
            id: Id::from_bytes([7; 16]),
            email: "ada@example.test".to_owned(),
            display_name: "Ada".to_owned(),
            is_super_admin: true,
            disabled: false,
        }
    }

    fn as_is(operator: &Operator) -> OperatorChange {
        OperatorChange {
            email: operator.email.clone(),
            display_name: operator.display_name.clone(),
            is_super_admin: operator.is_super_admin,
            disabled: operator.disabled,
        }
    }

    #[test]
    fn oa_22_a_change_names_the_members_it_alters_and_none_when_it_alters_nothing() {
        let ada = ada();
        let same = as_is(&ada).against(&ada);
        assert_eq!(same, ChangedMembers::default());
        assert!(!same.any() && !same.ends_sessions() && same.names().is_empty());

        let renamed = OperatorChange { display_name: "Ada L.".to_owned(), ..as_is(&ada) }.against(&ada);
        assert_eq!(renamed.names(), ["display_name"]);
        let moved = OperatorChange { email: "ada@other.test".to_owned(), ..as_is(&ada) }.against(&ada);
        assert_eq!(moved.names(), ["email"]);
        // Neither ends a session; a change of authority does, in either direction.
        assert!(renamed.any() && !renamed.ends_sessions() && moved.any() && !moved.ends_sessions());
        let demoted = OperatorChange { is_super_admin: false, ..as_is(&ada) }.against(&ada);
        let disabled = OperatorChange { disabled: true, ..as_is(&ada) }.against(&ada);
        assert_eq!((demoted.names(), disabled.names()), (vec!["is_super_admin"], vec!["disabled"]));
        assert!(demoted.ends_sessions() && disabled.ends_sessions());
        let gone = Operator { is_super_admin: false, disabled: true, ..ada.clone() };
        let back = as_is(&ada).against(&gone);
        assert_eq!(back.names(), ["is_super_admin", "disabled"]);
        assert!(back.ends_sessions());

        // Everything at once, in the order a request carries its members.
        let all = OperatorChange {
            email: "a@b".to_owned(),
            display_name: "A".to_owned(),
            is_super_admin: false,
            disabled: true,
        }
        .against(&ada);
        assert_eq!(all.names(), ["email", "display_name", "is_super_admin", "disabled"]);
    }

    #[test]
    fn mt_95_place_1_is_decided_from_the_request_and_not_from_a_row() {
        let ada = ada();
        // A request that keeps a `super_admin` enabled and a `super_admin` cannot lower the count.
        assert!(!as_is(&ada).could_leave_no_super_admin());
        // One that says `disabled: true` or `is_super_admin: false` takes place 1, also when the row
        // already says so and nothing would change.
        assert!(OperatorChange { disabled: true, ..as_is(&ada) }.could_leave_no_super_admin());
        assert!(OperatorChange { is_super_admin: false, ..as_is(&ada) }.could_leave_no_super_admin());
        let technician = Operator { is_super_admin: false, ..ada };
        assert!(as_is(&technician).could_leave_no_super_admin());
    }
}
