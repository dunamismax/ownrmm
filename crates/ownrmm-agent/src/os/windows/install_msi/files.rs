//! PK-41–42. Keep the staged files and every ancestor open. Publish without replacing any existing entry.
#![expect(unsafe_code, reason = "Win32 file creation, identity, flush and same-handle rename")]

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

use super::super::{
    acl::{self, AclPolicy, CustodyError, OwnedSecurityDescriptor},
    deleting,
    handle::{OwnedHandle, path_to_wide_null},
    msi, own_folder,
};
use super::{PACKAGE, PROGRAM, ROOT, Secret};
use crate::os::install_msi::package_size;
use crate::os::msi_setup::{ENROLL_INPUT_FILE_NAME, Refusal};
use crate::os::service_path::validate_windows_local_path;
use ownrmm_proto::encoding::Sha256Hex;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DELETE, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileRenameInfo, FlushFileBuffers, GetFileInformationByHandle, READ_CONTROL, SetFileInformationByHandle, WriteFile,
};

const TEMP: &str = "enroll.input.native.tmp";
const PENDING: &str = r"C:\ProgramData\OwnRMM-install.pending";

#[derive(PartialEq, Eq, Clone, Copy)]
pub(super) struct Id(u32, u32, u32);

pub(super) fn file_id(handle: HANDLE) -> Option<Id> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an open file handle and a writable information structure.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0
        || info.nNumberOfLinks != 1
        || acl::handle_is_directory(handle).ok()?
        || acl::handle_is_delete_pending(handle).ok()?
    {
        return None;
    }
    Some(Id(info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow))
}

pub(super) fn absent(path: &Path) -> bool {
    matches!(acl::open_no_follow(path, READ_CONTROL), Err(CustodyError::NotFound))
}

pub(super) struct Package {
    pub path: PathBuf,
    locks: Vec<File>,
    pub agent: Sha256Hex,
}

fn lock(path: &Path, directory: bool) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .share_mode(FILE_SHARE_READ | if directory { FILE_SHARE_WRITE } else { 0 })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | if directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 });
    let file = opts.open(path).ok()?;
    let handle = file.as_raw_handle();
    let policy = if directory && acl::is_shared_windows_root(path) {
        AclPolicy::SharedOsRootAncestor
    } else {
        AclPolicy::InstalledProgram
    };
    acl::verify_handle_custody(handle, policy).ok()?;
    if acl::handle_is_directory(handle).ok()? != directory
        || !own_folder::final_path(handle)?.eq_ignore_ascii_case(&format!(r"\\?\{}", path.to_str()?))
    {
        return None;
    }
    if !directory {
        file_id(handle)?;
    }
    Some(file)
}

fn digest(file: &mut File) -> Option<Sha256Hex> {
    let size = file.metadata().ok()?.len();
    if !package_size(size) {
        return None;
    }
    let mut bytes = vec![0; usize::try_from(size).ok()?];
    file.read_exact(&mut bytes).ok()?;
    (file.read(&mut [0]).ok()? == 0).then(|| Sha256Hex::of(&bytes))
}

pub(super) fn image(path: &Path) -> Option<Sha256Hex> {
    acl::verify_path_custody(path, AclPolicy::ProgramBinary, true).ok()?;
    digest(&mut lock(path, false)?)
}

impl Package {
    pub fn verify(hash: Sha256Hex) -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let name = exe.to_str()?;
        validate_windows_local_path(name).ok()?;
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with(r"c:\")
            || !lower.ends_with(r"\ownrmm-agent.exe")
            || [ROOT, PROGRAM].iter().any(|p| lower.starts_with(&format!("{}\\", p.to_ascii_lowercase())))
            || !name.is_ascii()
            || name.contains(['~', '%'])
            || name.split('\\').any(|seg| seg.ends_with([' ', '.']))
        {
            return None;
        }
        let folder = exe.parent()?;
        let path = folder.join(PACKAGE);
        validate_windows_local_path(path.to_str()?).ok()?;
        if path.to_str()?.len() >= 260 || acl::is_shared_windows_root(folder) {
            return None;
        }
        let mut locks = Vec::new();
        let parents = folder.ancestors().collect::<Vec<_>>();
        for ancestor in parents.into_iter().rev() {
            locks.push(lock(ancestor, true)?);
        }
        let mut launcher = lock(&exe, false)?;
        let agent = digest(&mut launcher)?;
        locks.push(launcher);
        let mut package = lock(&path, false)?;
        if digest(&mut package)? != hash {
            return None;
        }
        locks.push(package);
        Some(Self { path, locks, agent })
    }

    pub fn intact(&self) -> bool {
        self.locks.iter().all(|file| {
            let h = file.as_raw_handle();
            let Some(path) = own_folder::final_path(h) else { return false };
            let policy = if acl::is_shared_windows_root(Path::new(&path)) {
                AclPolicy::SharedOsRootAncestor
            } else {
                AclPolicy::InstalledProgram
            };
            acl::verify_handle_custody(h, policy).is_ok()
                && (acl::handle_is_directory(h) == Ok(true) || file_id(h).is_some())
        })
    }
}

fn create(path: &Path) -> Option<OwnedHandle> {
    acl::verify_ancestors(path, true).ok()?;
    let wide = path_to_wide_null(path).ok()?;
    let sd = OwnedSecurityDescriptor::from_sddl(acl::SDDL_STATE_DIR).ok()?;
    let sa = sd.security_attributes();
    // SAFETY: the path is terminated and sa borrows the descriptor for the call. CREATE_NEW never opens a prior entry.
    let handle = OwnedHandle::new(unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL,
            0,
            &sa,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            ptr::null_mut(),
        )
    })?;
    acl::verify_handle_custody(handle.raw(), AclPolicy::ProtectedState).ok()?;
    Some(handle)
}

fn write(handle: &OwnedHandle, bytes: &[u8]) -> bool {
    let mut written = 0;
    let Ok(size) = u32::try_from(bytes.len()) else { return false };
    // SAFETY: handle is open for synchronous writes and the slice holds size bytes.
    unsafe {
        WriteFile(handle.raw(), bytes.as_ptr(), size, &mut written, ptr::null_mut()) != 0
            && written == size
            && FlushFileBuffers(handle.raw()) != 0
    }
}

/// Both a machine-wide lock and a durable stop after interruption. Even an identical prior marker blocks this job.
pub(super) struct Pending(OwnedHandle);
impl Pending {
    pub fn begin() -> Option<Self> {
        let file = create(Path::new(PENDING))?;
        write(&file, b"OwnRMM install-msi v1\r\n").then_some(Self(file))
    }
    pub fn clear(self) -> bool {
        if deleting::delete_by_handle(&self.0).is_err() {
            return false;
        }
        drop(self);
        absent(Path::new(PENDING))
    }
}

fn publish(handle: &OwnedHandle, dest: &Path) -> Option<()> {
    let name = path_to_wide_null(dest).ok()?;
    let size = size_of::<FILE_RENAME_INFO>() + size_of_val(name.as_slice());
    let mut words = vec![0usize; size.div_ceil(size_of::<usize>())];
    let info = words.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the backing array is pointer-aligned, zeroed (no replacement) and holds the full name plus terminator.
    // The handle has DELETE, the destination is absolute and both names are in the same held, proved folder.
    let ok = unsafe {
        (*info).FileNameLength = ((name.len() - 1) * 2) as u32;
        ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
        SetFileInformationByHandle(handle.raw(), FileRenameInfo, info.cast(), size as u32)
    };
    (ok != 0).then_some(())
}

pub(super) fn clear() -> bool {
    let root = Path::new(ROOT);
    if acl::verify_ancestors(root, true).is_err() {
        return false;
    }
    if absent(root) {
        return true;
    }
    own_folder::inside(root, || absent(&root.join(ENROLL_INPUT_FILE_NAME)) && absent(&root.join(TEMP))).unwrap_or(false)
}

pub(super) struct Input<'a> {
    id: Id,
    bytes: &'a Secret,
}

impl<'a> Input<'a> {
    pub fn new(bytes: &'a Secret) -> Option<Self> {
        let root = Path::new(ROOT);
        if absent(root) {
            own_folder::make(root).ok()?;
        }
        own_folder::inside(root, || {
            let dest = root.join(ENROLL_INPUT_FILE_NAME);
            if !absent(&dest) {
                return None;
            }
            let handle = create(&root.join(TEMP))?;
            let id = file_id(handle.raw())?;
            if !write(&handle, &bytes.0) || publish(&handle, &dest).is_none() {
                // Still the exclusive, just-created temporary file. It may hold a partial line.
                let _ = msi::erase_verified(handle, bytes.0.len());
                return None;
            }
            Some(Self { id, bytes })
        })
        .ok()?
    }

    pub fn intact(&self) -> bool {
        self.check(false).is_ok()
    }

    fn check(&self, erase: bool) -> Result<(), Refusal> {
        let root = Path::new(ROOT);
        own_folder::inside(root, || {
            let path = root.join(ENROLL_INPUT_FILE_NAME);
            let Some((file, raw)) = msi::open_protected_input(&path, erase, false)? else {
                return if erase { Ok(()) } else { Err(Refusal::InputMissing) };
            };
            let raw = Secret(raw);
            if file_id(file.raw()) != Some(self.id)
                || raw.0 != self.bytes.0
                || !absent(&root.join(TEMP))
                || own_folder::final_path(file.raw()).as_deref() != Some(&format!(r"\\?\{}", path.display()))
            {
                return Err(Refusal::InputInvalid);
            }
            if erase {
                msi::erase_verified(file, raw.0.len())?;
            }
            Ok(())
        })
        .map_err(|_| Refusal::InputNotProtected)?
    }

    pub fn clean(&self) -> bool {
        let start = Instant::now();
        while !clear() {
            match self.check(true) {
                Ok(()) => break,
                Err(Refusal::Storage) if start.elapsed() < Duration::from_millis(4750) => {
                    std::thread::sleep(Duration::from_millis(250))
                }
                Err(_) => return false,
            }
        }
        clear()
    }
}
