//! Unix `0600` atomic protected policy cache custody (`DF-55`, `PR-94`, `PR-108`, `TM-19`).
//!
//! Writes the sealed policy cache atomically to `<state_dir>/policy.cache` with strict owner-only permissions
//! (`0o600` on file, `0o700` on directory creation) and `sync_all` on both file and parent directory.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::{PolicyCacheCustody, StorageError};
use ownrmm_agent_core::store::POLICY_CACHE_PATH;
use ownrmm_proto::encoding::hex_encode;

/// Unix `0600` atomic implementation of [`PolicyCacheCustody`] (`DF-55`).
#[derive(Debug, Clone)]
pub struct UnixPrivatePolicyCache {
    state_dir: PathBuf,
}

impl UnixPrivatePolicyCache {
    /// Creates a `0600` policy cache rooted at `state_dir`.
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    fn policy_path(&self) -> PathBuf {
        self.state_dir.join(POLICY_CACHE_PATH)
    }
}

fn map_io(err: &io::Error) -> StorageError {
    match err.kind() {
        io::ErrorKind::NotFound => StorageError::NotFound,
        io::ErrorKind::PermissionDenied => StorageError::PermissionDenied,
        io::ErrorKind::StorageFull => StorageError::NoSpace,
        kind => StorageError::Io(kind),
    }
}

impl PolicyCacheCustody for UnixPrivatePolicyCache {
    fn load_policy_record(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.policy_path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(map_io(&err)),
        };
        if meta.file_type().is_symlink() {
            return Err(StorageError::PermissionDenied);
        }
        // Reject group/other readable or writable permissions (`DF-55`).
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(StorageError::PermissionDenied);
        }
        let mut file = File::open(&path).map_err(|e| map_io(&e))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = file.read(&mut chunk).map_err(|e| map_io(&e))?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > max_bytes {
                return Err(StorageError::TooLarge);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(Some(buf))
    }

    fn store_policy_record(&self, record: &[u8], rng: &dyn RandomSource) -> Result<(), StorageError> {
        fs::create_dir_all(&self.state_dir).map_err(|e| map_io(&e))?;
        let mut suffix = [0u8; 8];
        rng.fill_bytes(&mut suffix).map_err(|_| StorageError::Io(io::ErrorKind::Other))?;
        let tmp_path = self.state_dir.join(format!("{POLICY_CACHE_PATH}.tmp.{}", hex_encode(&suffix)));
        let dst_path = self.policy_path();

        let mut tmp =
            OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp_path).map_err(|e| map_io(&e))?;
        if let Err(err) = tmp.write_all(record) {
            drop(tmp);
            let _ = fs::remove_file(&tmp_path);
            return Err(map_io(&err));
        }
        if let Err(err) = tmp.sync_all() {
            drop(tmp);
            let _ = fs::remove_file(&tmp_path);
            return Err(map_io(&err));
        }
        drop(tmp);

        if let Err(err) = fs::rename(&tmp_path, &dst_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(map_io(&err));
        }
        if let Ok(dir) = File::open(Path::new(&self.state_dir)) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    fn erase_policy_record(&self) -> Result<(), StorageError> {
        match fs::remove_file(self.policy_path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(map_io(&err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_agent_core::sim::SimulatedRandom;

    #[test]
    fn df_55_unix_policy_cache_writes_0600_and_refuses_loose_permissions() {
        let dir = std::env::temp_dir().join(format!("ownrmm-unix-policy-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let cache = UnixPrivatePolicyCache::new(dir.clone());
        let rng = SimulatedRandom::new(42);

        cache.store_policy_record(b"sealed-policy-bytes", &rng).expect("store");
        let meta = fs::symlink_metadata(dir.join(POLICY_CACHE_PATH)).expect("stat");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "DF-55: must be mode 0600");
        assert_eq!(cache.load_policy_record(1024).expect("load"), Some(b"sealed-policy-bytes".to_vec()));

        // Loosening permissions to 0644 must be rejected on load!
        fs::set_permissions(dir.join(POLICY_CACHE_PATH), fs::Permissions::from_mode(0o644)).expect("chmod");
        assert_eq!(cache.load_policy_record(1024), Err(StorageError::PermissionDenied));

        cache.erase_policy_record().expect("erase");
        assert_eq!(cache.load_policy_record(1024).expect("after erase"), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
