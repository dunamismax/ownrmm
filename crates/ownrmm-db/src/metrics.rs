//! Tenant-scoped reads of metric samples and hourly rollups (`Q-12`, `MT-27`, `MT-34`, `MT-84`, `MT-124`,
//! `MT-125`).
//!
//! Batched writes (`cross_tenant::insert_metric_samples`), hourly rollups (`cross_tenant::rollup_metrics`)
//! and partition lifecycle (`cross_tenant::roll_partitions`) live in [`crate::cross_tenant`].

use ownrmm_proto::encoding::Id;
use ownrmm_proto::metrics::MetricSampleValues;

use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Maximum rows returned by one tenant-scoped metric query.
pub const METRIC_QUERY_LIMIT_MAX: u32 = 10_000;

/// One stored 60-second metric sample row from `app.metric_samples`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMetricSample {
    /// Sample row identifier.
    pub id: Id,
    /// Owning device.
    pub device_id: Id,
    /// UTC sample timestamp in Unix milliseconds.
    pub sampled_ms: u64,
    /// Bounded CPU, memory and disk values.
    pub values: MetricSampleValues,
}

/// One stored hourly metric rollup row from `app.metric_rollups`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMetricRollup {
    /// Deterministic surrogate row identifier.
    pub id: Id,
    /// Owning device.
    pub device_id: Id,
    /// UTC hour start in Unix milliseconds.
    pub hour_ms: u64,
    /// Sample count capped at `1..=3600`.
    pub samples: u32,
    /// Mean CPU per-mille (`0..=1000`).
    pub cpu_per_mille_avg: u16,
    /// Peak CPU per-mille (`0..=1000`).
    pub cpu_per_mille_max: u16,
    /// Mean memory used in bytes.
    pub memory_used_bytes_avg: u64,
    /// Peak memory used in bytes.
    pub memory_used_bytes_max: u64,
    /// Peak total physical memory in bytes.
    pub memory_total_bytes: u64,
    /// Peak aggregate disk used in bytes.
    pub disk_used_bytes_max: u64,
    /// Peak aggregate disk total in bytes.
    pub disk_total_bytes: u64,
}

fn to_u16(value: i32) -> Result<u16, Error> {
    u16::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored metric percentage is out of range"))
}

fn to_u32(value: i32) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored metric count is negative"))
}

impl TenantTx {
    /// Reads one device's metric samples in `[from_ms, to_ms)` ordered newest-first (`sampled_at DESC`),
    /// capped at `limit.min(METRIC_QUERY_LIMIT_MAX)` (`MT-27`, `MT-34`, `MT-84`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] on invalid timestamps, or a database error.
    pub async fn metric_samples(
        &mut self,
        device: &Id,
        from_ms: u64,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<StoredMetricSample>, Error> {
        let clamped = i64::from(limit.min(METRIC_QUERY_LIMIT_MAX));
        if clamped == 0 || from_ms >= to_ms {
            return Ok(Vec::new());
        }
        let rows = sqlx::query!(
            r#"SELECT id,
                      device_id,
                      (extract(epoch FROM sampled_at) * 1000)::bigint AS "sampled_ms!",
                      cpu_per_mille,
                      memory_used_bytes,
                      memory_total_bytes,
                      disk_used_bytes,
                      disk_total_bytes
               FROM app.metric_samples
               WHERE tenant_id = $1
                 AND device_id = $2
                 AND sampled_at >= timezone(
                     'UTC',
                     'epoch'::timestamp
                         + make_interval(days => ($3::bigint / 86400000)::integer)
                         + ($3::bigint % 86400000) * interval '1 millisecond'
                 )
                 AND sampled_at < timezone(
                     'UTC',
                     'epoch'::timestamp
                         + make_interval(days => ($4::bigint / 86400000)::integer)
                         + ($4::bigint % 86400000) * interval '1 millisecond'
                 )
               ORDER BY sampled_at DESC
               LIMIT $5"#,
            self.tenant,
            convert::uuid(device)?,
            convert::ms(from_ms)?,
            convert::ms(to_ms)?,
            clamped,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        rows.into_iter()
            .map(|row| {
                Ok(StoredMetricSample {
                    id: convert::id(row.id),
                    device_id: convert::id(row.device_id),
                    sampled_ms: convert::unsigned(row.sampled_ms)?,
                    values: MetricSampleValues {
                        cpu_per_mille: to_u16(row.cpu_per_mille)?,
                        memory_used_bytes: convert::unsigned(row.memory_used_bytes)?,
                        memory_total_bytes: convert::unsigned(row.memory_total_bytes)?,
                        disk_used_bytes: convert::unsigned(row.disk_used_bytes)?,
                        disk_total_bytes: convert::unsigned(row.disk_total_bytes)?,
                    },
                })
            })
            .collect()
    }

    /// Reads one device's hourly metric rollups in `[from_ms, to_ms)` ordered oldest-first (`hour ASC`),
    /// capped at `limit.min(METRIC_QUERY_LIMIT_MAX)` (`MT-27`, `MT-34`, `MT-84`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] on invalid timestamps, or a database error.
    pub async fn metric_rollups(
        &mut self,
        device: &Id,
        from_ms: u64,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<StoredMetricRollup>, Error> {
        let clamped = i64::from(limit.min(METRIC_QUERY_LIMIT_MAX));
        if clamped == 0 || from_ms >= to_ms {
            return Ok(Vec::new());
        }
        let rows = sqlx::query!(
            r#"SELECT id,
                      device_id,
                      (extract(epoch FROM hour) * 1000)::bigint AS "hour_ms!",
                      samples,
                      cpu_per_mille_avg,
                      cpu_per_mille_max,
                      memory_used_bytes_avg,
                      memory_used_bytes_max,
                      memory_total_bytes,
                      disk_used_bytes_max,
                      disk_total_bytes
               FROM app.metric_rollups
               WHERE tenant_id = $1
                 AND device_id = $2
                 AND hour >= timezone(
                     'UTC',
                     'epoch'::timestamp
                         + make_interval(days => ($3::bigint / 86400000)::integer)
                         + ($3::bigint % 86400000) * interval '1 millisecond'
                 )
                 AND hour < timezone(
                     'UTC',
                     'epoch'::timestamp
                         + make_interval(days => ($4::bigint / 86400000)::integer)
                         + ($4::bigint % 86400000) * interval '1 millisecond'
                 )
               ORDER BY hour ASC
               LIMIT $5"#,
            self.tenant,
            convert::uuid(device)?,
            convert::ms(from_ms)?,
            convert::ms(to_ms)?,
            clamped,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        rows.into_iter()
            .map(|row| {
                Ok(StoredMetricRollup {
                    id: convert::id(row.id),
                    device_id: convert::id(row.device_id),
                    hour_ms: convert::unsigned(row.hour_ms)?,
                    samples: to_u32(row.samples)?,
                    cpu_per_mille_avg: to_u16(row.cpu_per_mille_avg)?,
                    cpu_per_mille_max: to_u16(row.cpu_per_mille_max)?,
                    memory_used_bytes_avg: convert::unsigned(row.memory_used_bytes_avg)?,
                    memory_used_bytes_max: convert::unsigned(row.memory_used_bytes_max)?,
                    memory_total_bytes: convert::unsigned(row.memory_total_bytes)?,
                    disk_used_bytes_max: convert::unsigned(row.disk_used_bytes_max)?,
                    disk_total_bytes: convert::unsigned(row.disk_total_bytes)?,
                })
            })
            .collect()
    }
}
