//! The release store: the folder on the server's disk that holds the agent's releases (`docs/spec/protocol.md`, `PR-210`).
//!
//! It holds no SQL. It is here because the server reads the store and `ownrmm-cli release add` writes to it, and both have
//! to mean the same by "a release". Everything in it blocks: the server calls it off its runtime.
//!
//! A release is judged by what the agent will judge again: the owner's signature, and the program's size and SHA-256. The
//! server cannot make one, so whoever takes it over gains nothing here (D-12).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::json;
use ownrmm_proto::limits::RELEASE_FILE_BYTES;
use ownrmm_proto::manifest::{ReleaseManifest, open_manifest};
use ownrmm_proto::sign::{Envelope, PublicKey};

/// This many releases count, those with the highest versions (`PR-210`, item 3).
pub const RELEASES_MAX: usize = 64;

/// The largest manifest file: the envelope around 4 KiB, as `ownrmm-cli release sign` writes it.
pub const RELEASE_MANIFEST_BYTES: usize = 16 * 1024;

/// A folder with more manifests than this is no release store, and none of it is read.
const NAMES_MAX: usize = 1_024;

const PROGRAM: &str = ".bin";
const MANIFEST: &str = ".manifest.json";

/// Why a release does not count, or could not be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseProblem {
    /// The folder cannot be read, or is none.
    Store,
    /// The folder holds more than a release store ever does.
    TooManyFiles,
    /// The manifest cannot be read, or is no plain file of a manifest's size.
    ManifestFile,
    /// The manifest is not signed by a release key that this program holds, or is not in its form.
    Manifest,
    /// The manifest is for another program.
    AnotherProgram,
    /// The program cannot be read, or is no plain file.
    ProgramFile,
    /// The program has another size than the manifest says.
    Size,
    /// The program has another SHA-256 than the manifest says.
    Content,
    /// Another program with the same version and target is there.
    SameVersion,
    /// There are [`RELEASES_MAX`] with a higher version.
    Full,
    /// The store has a file of this name that is not this one.
    InTheWay,
    /// The store cannot be written to.
    Write,
    /// The look was ended, because the server stops.
    Stopped,
    /// The system could open no file at this moment, which says nothing about any release.
    NotNow,
}

impl ReleaseProblem {
    /// A fixed word for the server's log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::TooManyFiles => "too_many_files",
            Self::ManifestFile => "manifest_file",
            Self::Manifest => "manifest",
            Self::AnotherProgram => "another_program",
            Self::ProgramFile => "program_file",
            Self::Size => "size",
            Self::Content => "content",
            Self::SameVersion => "same_version",
            Self::Full => "full",
            Self::InTheWay => "in_the_way",
            Self::Write => "write",
            Self::Stopped => "stopped",
            Self::NotNow => "not_now",
        }
    }
}

impl fmt::Display for ReleaseProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Store => "the release store cannot be read, or is no folder",
            Self::TooManyFiles => "the release store holds too many files",
            Self::ManifestFile => "its manifest cannot be read, or is no plain file of a manifest's size",
            Self::Manifest => "its manifest is not signed with a release key that this program holds, or is damaged",
            Self::AnotherProgram => "its manifest is for another program",
            Self::ProgramFile => "the program cannot be read, or is no plain file",
            Self::Size => "the program has another size than its manifest says",
            Self::Content => "the program has another SHA-256 than its manifest says",
            Self::SameVersion => "the store has another program with the same version for the same target",
            Self::Full => "the store has as many releases as it may hold, all with a higher version",
            Self::InTheWay => "the store has a file of that name with something else in it",
            Self::Write => "the release store cannot be written to",
            Self::Stopped => "the look into the release store was ended",
            Self::NotNow => "the system could open no file at this moment",
        })
    }
}

impl std::error::Error for ReleaseProblem {}

/// Whether a file could not be opened for a reason that is not the file's, such as too many open ones. It is there, and
/// may be opened the next moment.
#[must_use]
pub fn is_passing(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{IsADirectory, NotADirectory, NotFound, PermissionDenied};
    !matches!(error.kind(), NotFound | NotADirectory | IsADirectory | PermissionDenied)
}

fn open(path: &Path, problem: ReleaseProblem) -> Result<File, ReleaseProblem> {
    File::open(path).map_err(|error| if is_passing(&error) { ReleaseProblem::NotNow } else { problem })
}

/// What tells that a file is still the one that was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    len: u64,
    modified: Option<SystemTime>,
    /// Where the system has them: the file's number and when anything about it changed last. That time cannot be set, so a
    /// program that was exchanged for another one with the old size and time is seen as well.
    changed: Option<(u64, i64, i64)>,
}

impl Seen {
    /// Only a plain file counts, and no link to one.
    fn of(path: &Path) -> Option<Self> {
        let found = fs::symlink_metadata(path).ok().filter(fs::Metadata::is_file)?;
        #[cfg(unix)]
        let changed = {
            use std::os::unix::fs::MetadataExt as _;
            Some((found.ino(), found.ctime(), found.ctime_nsec()))
        };
        #[cfg(not(unix))]
        let changed = None;
        Some(Self { len: found.len(), modified: found.modified().ok(), changed })
    }
}

/// A release that counts. Whoever has one has seen its signature, its size and its SHA-256 hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRelease {
    manifest: ReleaseManifest,
    envelope: Envelope,
    program: PathBuf,
    seen: (Seen, Seen),
}

impl StoredRelease {
    /// What the owner signed.
    #[must_use]
    pub const fn manifest(&self) -> &ReleaseManifest {
        &self.manifest
    }

    /// The manifest as it travels in an offer.
    #[must_use]
    pub const fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    /// Where the program lies. It is made from the store's folder and the SHA-256, and from nothing that a client sent.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Whether this release may be offered to a device at all (`UP-27`): it is for its target, above the version that runs
    /// there and reachable from it, and above `barred`, what the device rolled back from. The PC judges the same again.
    /// When a device gets it is `P4.5d`'s to say.
    #[must_use]
    pub fn may_be_offered(&self, installed: Version, target: &str, barred: Option<Version>) -> bool {
        self.manifest.fits(installed, target, &self.envelope.key_id).is_ok()
            && barred.is_none_or(|barred| self.manifest.version > barred)
    }
}

/// What a look into the store found.
#[derive(Debug, Clone, Default)]
pub struct Look {
    /// The releases that count, by the SHA-256 of their program.
    pub releases: BTreeMap<Sha256Hex, Arc<StoredRelease>>,
    /// Those that do not, and why.
    pub passed_over: Vec<(Sha256Hex, ReleaseProblem)>,
    /// The programs that were read and are not what was signed, so that they are not read again at every look.
    refused: BTreeMap<Sha256Hex, (StoredRelease, ReleaseProblem)>,
}

/// What became of `release add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddedRelease {
    /// It is in the store now.
    Added(ReleaseManifest),
    /// It was there before.
    AlreadyThere(ReleaseManifest),
}

/// The release store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseStore {
    root: PathBuf,
}

/// Reads a manifest and the owner's word in it (`PR-210`, item 2).
fn read_manifest(path: &Path, trusted: &[PublicKey]) -> Result<(Envelope, ReleaseManifest), ReleaseProblem> {
    let limit = u64::try_from(RELEASE_MANIFEST_BYTES).unwrap_or(u64::MAX);
    if Seen::of(path).is_none_or(|seen| seen.len > limit) {
        return Err(ReleaseProblem::ManifestFile);
    }
    let mut text = Vec::new();
    let file = open(path, ReleaseProblem::ManifestFile)?;
    file.take(limit).read_to_end(&mut text).map_err(|_| ReleaseProblem::ManifestFile)?;
    let envelope: Envelope = json::decode(&text, RELEASE_MANIFEST_BYTES).map_err(|_| ReleaseProblem::Manifest)?;
    let manifest = open_manifest(&envelope, trusted).map_err(|_| ReleaseProblem::Manifest)?;
    // No agent takes one that breaks these (`PR-100`, `UP-4`).
    if manifest.size_bytes > RELEASE_FILE_BYTES || manifest.retired_keys.contains(&envelope.key_id) {
        return Err(ReleaseProblem::Manifest);
    }
    Ok((envelope, manifest))
}

/// Reads a program whole and compares it with its manifest.
fn read_program(path: &Path, manifest: &ReleaseManifest) -> Result<Vec<u8>, ReleaseProblem> {
    let seen = Seen::of(path).ok_or(ReleaseProblem::ProgramFile)?;
    if seen.len != manifest.size_bytes {
        return Err(ReleaseProblem::Size);
    }
    let mut program = Vec::new();
    let file = open(path, ReleaseProblem::ProgramFile)?;
    let read = file.take(manifest.size_bytes.saturating_add(1)).read_to_end(&mut program);
    read.map_err(|_| ReleaseProblem::ProgramFile)?;
    if program.len() as u64 != manifest.size_bytes {
        return Err(ReleaseProblem::Size);
    }
    if Sha256Hex::of(&program) != manifest.sha256 {
        return Err(ReleaseProblem::Content);
    }
    Ok(program)
}

/// Writes a file whole or not at all, and never over another one.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ReleaseProblem> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().and_then(|name| name.to_str()).ok_or(ReleaseProblem::Write)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // The dot keeps it out of every look. A name that is taken was left by a run that was cut off, or is somebody else's.
    let opened = (0..1_000).find_map(|_| {
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let beside = path.with_file_name(format!(".{name}.{}.{number}.new", std::process::id()));
        match options.open(&beside) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
            opened => Some(opened.map(|file| (file, beside))),
        }
    });
    let (file, beside) = opened.and_then(Result::ok).ok_or(ReleaseProblem::Write)?;
    let written = Ok(file).and_then(|mut file: File| {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // A release is no secret, and the server's account has to read what root wrote.
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.sync_all()?;
        drop(file);
        // A link, unlike a rename, fails if the name is taken: also by somebody who adds the same at this moment.
        fs::hard_link(&beside, path)
    });
    let _ = fs::remove_file(&beside);
    if let Some(folder) = path.parent().and_then(|folder| File::open(folder).ok()) {
        let _ = folder.sync_all();
    }
    written.map_err(|error| match error.kind() {
        std::io::ErrorKind::AlreadyExists => ReleaseProblem::InTheWay,
        _ => ReleaseProblem::Write,
    })
}

type Candidate = (Sha256Hex, Envelope, ReleaseManifest, (Seen, Seen));

impl ReleaseStore {
    /// The store in this folder. Nothing is read yet.
    #[must_use]
    pub const fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn program_path(&self, sha256: &Sha256Hex) -> PathBuf {
        self.root.join(format!("{sha256}{PROGRAM}"))
    }

    fn manifest_path(&self, sha256: &Sha256Hex) -> PathBuf {
        self.root.join(format!("{sha256}{MANIFEST}"))
    }

    /// The names that a manifest has here.
    fn names(&self) -> Result<Vec<Sha256Hex>, ReleaseProblem> {
        let mut names = Vec::new();
        let problem = |error| if is_passing(&error) { ReleaseProblem::NotNow } else { ReleaseProblem::Store };
        for entry in fs::read_dir(&self.root).map_err(problem)? {
            let name = entry.map_err(problem)?.file_name();
            let sha256 = name.to_str().and_then(|name| name.strip_suffix(MANIFEST)).map(Sha256Hex::parse);
            if let Some(Ok(sha256)) = sha256 {
                if names.len() == NAMES_MAX {
                    return Err(ReleaseProblem::TooManyFiles);
                }
                names.push(sha256);
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// One manifest and whether its program is there, before that is read.
    fn candidate(&self, sha256: Sha256Hex, trusted: &[PublicKey]) -> Result<Candidate, ReleaseProblem> {
        let path = self.manifest_path(&sha256);
        // Taken before the reading: what changes meanwhile is another file at the next look.
        let manifest_seen = Seen::of(&path).ok_or(ReleaseProblem::ManifestFile)?;
        let (envelope, manifest) = read_manifest(&path, trusted)?;
        if manifest.sha256 != sha256 {
            return Err(ReleaseProblem::AnotherProgram);
        }
        let program_seen = Seen::of(&self.program_path(&sha256)).ok_or(ReleaseProblem::ProgramFile)?;
        Ok((sha256, envelope, manifest, (manifest_seen, program_seen)))
    }

    /// Looks what counts (`PR-210`). `before` is the last look: a program that has the size and the time that it had then is not
    /// read again. `stops` is asked before each program that is read.
    ///
    /// # Errors
    ///
    /// [`ReleaseProblem::Store`] or [`ReleaseProblem::TooManyFiles`], when there is no store that has a release, and
    /// [`ReleaseProblem::NotNow`] or [`ReleaseProblem::Stopped`], when the last look is still what is known.
    pub fn look(&self, trusted: &[PublicKey], before: &Look, stops: impl Fn() -> bool) -> Result<Look, ReleaseProblem> {
        let mut look = Look::default();
        let mut candidates = Vec::new();
        for sha256 in self.names()? {
            match self.candidate(sha256, trusted) {
                Ok(candidate) => candidates.push(candidate),
                Err(ReleaseProblem::NotNow) => return Err(ReleaseProblem::NotNow),
                Err(problem) => look.passed_over.push((sha256, problem)),
            }
        }
        let mut of_version: BTreeMap<(Version, String), usize> = BTreeMap::new();
        for (_, _, manifest, _) in &candidates {
            *of_version.entry((manifest.version, manifest.target_triple.clone())).or_default() += 1;
        }
        candidates.sort_by(|(one, _, a, _), (other, _, b, _)| b.version.cmp(&a.version).then(one.cmp(other)));
        for (sha256, envelope, manifest, seen) in candidates {
            if of_version.get(&(manifest.version, manifest.target_triple.clone())) != Some(&1) {
                look.passed_over.push((sha256, ReleaseProblem::SameVersion));
                continue;
            }
            if look.releases.len() == RELEASES_MAX {
                look.passed_over.push((sha256, ReleaseProblem::Full));
                continue;
            }
            let release = StoredRelease { manifest, envelope, program: self.program_path(&sha256), seen };
            if let Some(known) = before.releases.get(&sha256).filter(|known| ***known == release) {
                look.releases.insert(sha256, known.clone());
                continue;
            }
            let known = before.refused.get(&sha256).filter(|(known, _)| *known == release);
            let problem = if let Some((_, problem)) = known {
                *problem
            } else if stops() {
                return Err(ReleaseProblem::Stopped);
            } else {
                match read_program(&release.program, &release.manifest) {
                    Ok(_) => {
                        look.releases.insert(sha256, Arc::new(release));
                        continue;
                    }
                    Err(ReleaseProblem::NotNow) => return Err(ReleaseProblem::NotNow),
                    Err(problem) => problem,
                }
            };
            look.passed_over.push((sha256, problem));
            // One that could not be read may be read the next time.
            if problem != ReleaseProblem::ProgramFile {
                look.refused.insert(sha256, (release, problem));
            }
        }
        Ok(look)
    }

    /// Puts a signed release into the store (`PR-210`, item 4). `program` has its manifest beside it, as
    /// `ownrmm-cli release sign` left it.
    ///
    /// # Errors
    ///
    /// The [`ReleaseProblem`] that is in the way. The store then has no release more than before.
    pub fn add(&self, program: &Path, trusted: &[PublicKey]) -> Result<AddedRelease, ReleaseProblem> {
        let mut manifest_path = program.as_os_str().to_owned();
        manifest_path.push(MANIFEST);
        let (envelope, manifest) = read_manifest(Path::new(&manifest_path), trusted)?;
        let bytes = read_program(program, &manifest)?;

        let sha256 = manifest.sha256;
        self.has_room_for(&manifest, trusted)?;
        // The manifest comes last, because it is what makes a release of the two.
        let its_program = self.program_path(&sha256);
        let wrote_program = match write_new(&its_program, &bytes) {
            Err(ReleaseProblem::InTheWay) => {
                read_program(&its_program, &manifest).map_err(|_| ReleaseProblem::InTheWay)?;
                false
            }
            written => written.map(|()| true)?,
        };
        let its_manifest = self.manifest_path(&sha256);
        let text = json::encode(&envelope, RELEASE_MANIFEST_BYTES).map_err(|_| ReleaseProblem::Manifest)?;
        let wrote_manifest = match write_new(&its_manifest, &text) {
            Err(ReleaseProblem::InTheWay) => {
                // Another signature over the same manifest counts as well, and stays.
                match read_manifest(&its_manifest, trusted) {
                    Ok((_, there)) if there == manifest => false,
                    _ => return Err(ReleaseProblem::InTheWay),
                }
            }
            written => written.map(|()| true)?,
        };
        // Somebody may have added another one meanwhile. What this run wrote goes back; without its manifest it is no release.
        if let Err(problem) = self.has_room_for(&manifest, trusted) {
            if wrote_manifest {
                let _ = fs::remove_file(&its_manifest);
            }
            return Err(problem);
        }
        Ok(if wrote_program || wrote_manifest {
            AddedRelease::Added(manifest)
        } else {
            AddedRelease::AlreadyThere(manifest)
        })
    }

    /// Whether the store may have this release beside what is there (`PR-210`, item 3).
    fn has_room_for(&self, manifest: &ReleaseManifest, trusted: &[PublicKey]) -> Result<(), ReleaseProblem> {
        let mut higher = 0_usize;
        for other in self.names()? {
            // Without a good manifest and a program beside it, it is not in the way.
            let there = match self.candidate(other, trusted) {
                Ok((_, _, there, _)) => there,
                Err(ReleaseProblem::NotNow) => return Err(ReleaseProblem::NotNow),
                Err(_) => continue,
            };
            if other == manifest.sha256 {
                continue;
            }
            if (there.version, &there.target_triple) == (manifest.version, &manifest.target_triple) {
                return Err(ReleaseProblem::SameVersion);
            }
            higher += usize::from(there.version > manifest.version);
        }
        if higher >= RELEASES_MAX { Err(ReleaseProblem::Full) } else { Ok(()) }
    }
}
