//! An operator's role in a tenant (MT-5, MT-37, MT-87).

use ownrmm_proto::encoding::Id;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::{Role, TenantTx};

impl Role {
    /// The role as `operator_tenant_roles.role` holds it. `None` for `super_admin`, which is a property of
    /// the operator and never a tenant's row (MT-5).
    #[must_use]
    pub fn tenant_role_name(self) -> Option<&'static str> {
        match self {
            Self::SuperAdmin => None,
            Self::TenantAdmin => Some("tenant_admin"),
            Self::Technician => Some("technician"),
            Self::Auditor => Some("auditor"),
        }
    }
}

impl TenantTx {
    /// The operator who signs in with an address, unless they are disabled: what giving a role by address
    /// starts from (MT-87). The caller answers the same whether or not this finds anyone.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn active_operator_by_email(&mut self, email: &str) -> Result<Option<Id>, Error> {
        let id = sqlx::query_scalar!("SELECT id FROM app.operators WHERE email = $1 AND disabled_at IS NULL", email)
            .fetch_optional(&mut *self.tx)
            .await?;
        Ok(id.map(convert::id))
    }

    /// The tenant role an operator holds in this tenant, if any. A `super_admin` holds none by this table.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn operator_role(&mut self, operator: &Id) -> Result<Option<Role>, Error> {
        let role = sqlx::query_scalar!(
            "SELECT role FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2",
            self.tenant,
            convert::uuid(operator)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        role.as_deref().map(Role::from_tenant_role).transpose()
    }

    /// Gives an operator a role in this tenant, replacing the one they held. Returns the role they held
    /// before, so that the caller can tell a change from none and record it with [`TenantTx::audit`].
    /// `row` is the identifier of the new row when one is made.
    ///
    /// A change to anyone's role holds the tenant's row exclusively, taking it if this transaction has not:
    /// it waits for every change in flight in the tenant, whose authority may rest on the role, and each
    /// change that comes after it sees it (MT-95).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for `super_admin`, which is not a tenant's to give;
    /// [`ErrorKind::ForeignKey`] when there is no such operator; [`ErrorKind::LockOrder`] when the tenant's
    /// row is held shared or a lock below a role's is held; or another database error.
    pub async fn set_operator_role(
        &mut self,
        row: &Id,
        operator: &Id,
        role: Role,
        granted_by: &Id,
        now_ms: u64,
    ) -> Result<Option<Role>, Error> {
        let name = role
            .tenant_role_name()
            .ok_or_else(|| Error::new(ErrorKind::Invalid, "super_admin is not a role a tenant gives"))?;
        let operator_uuid = convert::uuid(operator)?;
        self.guard_tenant().await?;
        self.held.take(Place::Role, operator_uuid, Hold::Exclusive)?;
        // The row is locked, so two changes to one operator's role are made one after the other.
        let held = sqlx::query_scalar!(
            "SELECT role FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2 FOR UPDATE",
            self.tenant,
            operator_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let held = held.as_deref().map(Role::from_tenant_role).transpose()?;
        if held == Some(role) {
            return Ok(held);
        }
        sqlx::query!(
            "INSERT INTO app.operator_tenant_roles (id, tenant_id, operator_id, role, granted_by, granted_at)
             VALUES ($1, $2, $3, $4, $5, 'epoch'::timestamptz + $6::bigint * interval '1 millisecond')
             ON CONFLICT (tenant_id, operator_id) DO UPDATE
             SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by, granted_at = EXCLUDED.granted_at",
            convert::uuid(row)?,
            self.tenant,
            operator_uuid,
            name,
            convert::uuid(granted_by)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(held)
    }

    /// Takes an operator's role in this tenant away. Returns the role they held, or `None` when they held
    /// none. It takes effect on their next request (MT-37), and on a change of theirs that is in flight:
    /// like [`TenantTx::set_operator_role`] it holds the tenant's row exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is held shared or a lock below a role's is held, or a
    /// database error.
    pub async fn remove_operator_role(&mut self, operator: &Id) -> Result<Option<Role>, Error> {
        let operator_uuid = convert::uuid(operator)?;
        self.guard_tenant().await?;
        self.held.take(Place::Role, operator_uuid, Hold::Exclusive)?;
        let held = sqlx::query_scalar!(
            "DELETE FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2 RETURNING role",
            self.tenant,
            operator_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        held.as_deref().map(Role::from_tenant_role).transpose()
    }
}
