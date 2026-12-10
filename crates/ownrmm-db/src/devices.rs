//! Devices and their keys.

use ownrmm_proto::encoding::Id;

use crate::convert;
use crate::error::Error;
use crate::scope::TenantTx;

/// A device to create at enrollment (PR-37).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The site of this tenant it belongs to.
    pub site: Id,
    /// Its Ed25519 public key: the 32 bytes `ownrmm_proto::sign::PublicKey` accepts.
    pub public_key: [u8; 32],
    /// The token that enrolled it, which a repeated request is matched against (PR-35).
    pub enrollment_token: Option<Id>,
    /// When it enrolled.
    pub enrolled_ms: u64,
}

/// A device (MT-2, MT-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its identifier.
    pub id: Id,
    /// Its site.
    pub site: Id,
    /// Its ring: `canary`, `standard` or `critical`.
    pub ring: String,
    /// Its public key.
    pub public_key: [u8; 32],
    /// Whether it is revoked. A revoked device's key is never accepted again (PR-111).
    pub revoked: bool,
    /// What the agent says the machine is called: text from an endpoint (PR-66).
    pub hostname: Option<String>,
}

impl TenantTx {
    /// Creates a device with its key, in one statement. Returns `false`, and creates nothing, when a device in
    /// any tenant already holds this public key (MT-17, PR-36): the key's unique index is consulted with
    /// `ON CONFLICT DO NOTHING`, so the transaction is not aborted and can still write the refusal's audit
    /// entry (MT-38). The caller records the enrollment with [`TenantTx::audit`].
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::ForeignKey`] when the site or the token is not this tenant's, or another database
    /// error.
    pub async fn insert_device(&mut self, device: &NewDevice) -> Result<bool, Error> {
        let id = convert::uuid(&device.id)?;
        let inserted = sqlx::query!(
            "WITH key AS (
                 INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
                 VALUES ($1, $2, $1, $3, 'epoch'::timestamptz + $6::bigint * interval '1 millisecond')
                 ON CONFLICT (public_key) DO NOTHING
                 RETURNING device_id
             )
             INSERT INTO app.devices (id, tenant_id, site_id, enrollment_token_id, enrolled_at)
             SELECT key.device_id, $2, $4, $5, 'epoch'::timestamptz + $6::bigint * interval '1 millisecond'
             FROM key",
            id,
            self.tenant,
            &device.public_key[..],
            convert::uuid(&device.site)?,
            device.enrollment_token.as_ref().map(convert::uuid).transpose()?,
            convert::ms(device.enrolled_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(inserted.rows_affected() == 1)
    }

    /// One device of this tenant, or `None`: an identifier of another tenant's device finds nothing.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device(&mut self, id: &Id) -> Result<Option<Device>, Error> {
        let row = sqlx::query!(
            r#"SELECT d.site_id, d.ring, d.revoked_at IS NOT NULL AS "revoked!", d.hostname, k.public_key
               FROM app.devices AS d
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(Device {
                id: id.clone(),
                site: convert::id(row.site_id),
                ring: row.ring,
                public_key: convert::bytes32(&row.public_key)?,
                revoked: row.revoked,
                hostname: row.hostname,
            })
        })
        .transpose()
    }
}
