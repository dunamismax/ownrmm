//! The release store on a real disk (`PR-210`). Every key here is a throwaway one (D-12).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::json;
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, Purpose, SigningKey};

use crate::releases::{AddedRelease, Look, RELEASE_MANIFEST_BYTES, RELEASES_MAX, ReleaseProblem, ReleaseStore};

const TARGET: &str = "x86_64-pc-windows-msvc";

/// A folder to work in, with a store and a place where the owner's files lie.
struct Folder {
    root: PathBuf,
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Release, &[seed; 32])
}

fn trusted() -> Vec<PublicKey> {
    vec![key(1).public_key(), key(2).public_key()]
}

const fn v(major: u16, minor: u16) -> Version {
    Version::new(major, minor, 0)
}

fn manifest(version: Version, program: &[u8]) -> ReleaseManifest {
    ReleaseManifest {
        format: 1,
        version,
        target_triple: TARGET.to_owned(),
        sha256: Sha256Hex::of(program),
        size_bytes: program.len() as u64,
        min_version: v(0, 0),
        created_ms: 1_800_000_000_000,
        retired_keys: Vec::new(),
    }
}

/// An envelope whose payload its maker wrote by hand.
fn by_hand(signer: u8, manifest: &ReleaseManifest) -> Envelope {
    let payload = json::encode(manifest, 4_096).expect("a payload");
    Envelope::seal(&key(signer), Purpose::ReleaseManifest, &key(signer).public_key().key_id(), payload).expect("sealed")
}

impl Folder {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("ownrmm-releases-{}-{number}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("store")).expect("a folder");
        Self { root }
    }

    fn store(&self) -> ReleaseStore {
        ReleaseStore::new(self.root.join("store"))
    }

    fn in_store(&self, program: &[u8], ending: &str) -> PathBuf {
        self.root.join("store").join(format!("{}{ending}", Sha256Hex::of(program)))
    }

    /// The owner's files: a program, and a manifest beside it.
    fn signed(&self, program: &[u8], envelope: &Envelope) -> PathBuf {
        let path = self.root.join("agent.exe");
        fs::write(&path, program).expect("a program");
        fs::write(self.root.join("agent.exe.manifest.json"), json::encode(envelope, 16_384).expect("a manifest"))
            .expect("a manifest");
        path
    }

    fn add(&self, version: Version, program: &[u8]) -> Result<AddedRelease, ReleaseProblem> {
        let envelope = sign_manifest(&key(1), &manifest(version, program)).expect("signs");
        self.store().add(&self.signed(program, &envelope), &trusted())
    }

    /// Lays both files into the store as somebody would who does not use the tool.
    fn lay(&self, name: &[u8], program: &[u8], envelope: &Envelope) {
        fs::write(self.in_store(name, ".bin"), program).expect("a program");
        fs::write(self.in_store(name, ".manifest.json"), json::encode(envelope, 16_384).expect("a manifest"))
            .expect("a manifest");
    }

    fn look(&self) -> Look {
        self.store().look(&trusted(), &Look::default(), || false).expect("a look")
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.root.join("store"))
            .expect("the store")
            .map(|entry| entry.expect("an entry").file_name().into_string().expect("a name"))
            .collect();
        names.sort();
        names
    }
}

fn versions(look: &Look) -> Vec<Version> {
    let mut versions: Vec<_> = look.releases.values().map(|release| release.manifest().version).collect();
    versions.sort();
    versions
}

fn problems(look: &Look) -> Vec<ReleaseProblem> {
    look.passed_over.iter().map(|(_, problem)| *problem).collect()
}

#[test]
fn pr_210_a_signed_release_is_added_once_and_counts() {
    let folder = Folder::new();
    assert_eq!(folder.look().releases.len(), 0);
    let program = b"the agent, version 1.5".as_slice();
    let signed = manifest(v(1, 5), program);
    assert_eq!(folder.add(v(1, 5), program), Ok(AddedRelease::Added(signed.clone())));
    let sha256 = Sha256Hex::of(program);
    // The two files, and nothing that was half written.
    assert_eq!(folder.names(), [format!("{sha256}.bin"), format!("{sha256}.manifest.json")]);
    assert_eq!(fs::read(folder.in_store(program, ".bin")).expect("a file"), program);

    let look = folder.look();
    assert_eq!(problems(&look), []);
    let release = look.releases.get(&sha256).expect("it counts");
    assert_eq!(release.manifest(), &signed);
    assert_eq!(release.envelope(), &sign_manifest(&key(1), &signed).expect("signs"));
    assert_eq!(release.program(), folder.in_store(program, ".bin"));

    // The same again, also signed with the other key, changes nothing.
    let before = fs::read(folder.in_store(program, ".manifest.json")).expect("a file");
    assert_eq!(folder.add(v(1, 5), program), Ok(AddedRelease::AlreadyThere(signed.clone())));
    let other = folder.signed(program, &sign_manifest(&key(2), &signed).expect("signs"));
    assert_eq!(folder.store().add(&other, &trusted()), Ok(AddedRelease::AlreadyThere(signed.clone())));
    assert_eq!(fs::read(folder.in_store(program, ".manifest.json")).expect("a file"), before);

    // A cut between the two files leaves no release, and adding it again finishes the work.
    fs::remove_file(folder.in_store(program, ".manifest.json")).expect("removed");
    assert_eq!(folder.look().releases.len(), 0);
    assert_eq!(folder.add(v(1, 5), program), Ok(AddedRelease::Added(signed)));
    assert_eq!(versions(&folder.look()), [v(1, 5)]);
}

#[test]
fn pr_210_what_no_pc_would_take_neither_counts_nor_is_added() {
    let good = b"a program".as_slice();
    let honest = manifest(v(1, 5), good);
    let retires_its_signer = ReleaseManifest { retired_keys: vec![key(1).public_key().key_id()], ..honest.clone() };
    let too_large = ReleaseManifest { size_bytes: 67_108_865, ..honest.clone() };
    let mut changed = by_hand(1, &honest);
    changed.payload.0[20] ^= 1;
    let sealed = by_hand(1, &honest);
    for (what, program, envelope, problem) in [
        ("another key", good, by_hand(9, &honest), ReleaseProblem::Manifest),
        ("a changed payload", good, changed, ReleaseProblem::Manifest),
        ("it retires its signer", good, by_hand(1, &retires_its_signer), ReleaseProblem::Manifest),
        ("too large to be one", good, by_hand(1, &too_large), ReleaseProblem::Manifest),
        ("longer", b"a program!", sealed.clone(), ReleaseProblem::Size),
        ("shorter", b"a progra", sealed.clone(), ReleaseProblem::Size),
        ("another program of that size", b"a Program", sealed, ReleaseProblem::Content),
    ] {
        let folder = Folder::new();
        assert_eq!(folder.store().add(&folder.signed(program, &envelope), &trusted()), Err(problem), "{what}");
        assert_eq!(folder.names(), Vec::<String>::new(), "{what}");
        folder.lay(good, program, &envelope);
        let look = folder.look();
        assert_eq!((look.releases.len(), problems(&look)), (0, vec![problem]), "{what}");
    }

    let folder = Folder::new();
    // A good manifest under another program's name.
    folder.lay(b"another", good, &by_hand(1, &honest));
    assert_eq!(problems(&folder.look()), [ReleaseProblem::AnotherProgram]);
    // Without a key nothing is a release.
    let path = folder.signed(good, &by_hand(1, &honest));
    assert_eq!(folder.store().add(&path, &[]), Err(ReleaseProblem::Manifest));
    // No manifest, no program, and no store.
    fs::remove_file(folder.root.join("agent.exe.manifest.json")).expect("removed");
    assert_eq!(folder.store().add(&path, &trusted()), Err(ReleaseProblem::ManifestFile));
    let nowhere = ReleaseStore::new(folder.root.join("nowhere"));
    assert_eq!(nowhere.look(&trusted(), &Look::default(), || false).err(), Some(ReleaseProblem::Store));
    let path = folder.signed(good, &by_hand(1, &honest));
    assert_eq!(nowhere.add(&path, &trusted()), Err(ReleaseProblem::Store));
    fs::remove_file(&path).expect("removed");
    assert_eq!(folder.store().add(&path, &trusted()), Err(ReleaseProblem::ProgramFile));
}

#[test]
fn pr_210_only_plain_files_under_the_right_names_are_looked_at() {
    let folder = Folder::new();
    let program = b"a program".as_slice();
    folder.add(v(1, 5), program).expect("added");
    let sha256 = Sha256Hex::of(program).to_string();
    let store = folder.root.join("store");
    for name in ["README.txt", ".manifest.json", "x.manifest.json", &format!("{}.manifest.json", &sha256[1..])] {
        fs::write(store.join(name), "{}").expect("a file");
    }
    let look = folder.look();
    assert_eq!((versions(&look), problems(&look)), (vec![v(1, 5)], vec![]));

    // A manifest that is too large, one that is a folder, and one without its program.
    fs::write(folder.in_store(b"1", ".manifest.json"), vec![b' '; RELEASE_MANIFEST_BYTES + 1]).expect("a file");
    fs::create_dir(folder.in_store(b"2", ".manifest.json")).expect("a folder");
    let alone = json::encode(&by_hand(1, &manifest(v(1, 6), b"3")), 16_384).expect("a manifest");
    fs::write(folder.in_store(b"3", ".manifest.json"), alone).expect("a file");
    let mut found = problems(&folder.look());
    found.sort_by_key(|problem| problem.as_str());
    assert_eq!(found, [ReleaseProblem::ManifestFile, ReleaseProblem::ManifestFile, ReleaseProblem::ProgramFile]);

    #[cfg(unix)]
    {
        // A link is no file of the store's, wherever it leads.
        let elsewhere = folder.root.join("elsewhere");
        fs::rename(folder.in_store(program, ".bin"), &elsewhere).expect("moved");
        std::os::unix::fs::symlink(&elsewhere, folder.in_store(program, ".bin")).expect("a link");
        assert_eq!(versions(&folder.look()), []);
    }
}

#[test]
fn pr_210_nothing_in_the_store_is_written_over() {
    let folder = Folder::new();
    let program = b"a program".as_slice();
    fs::write(folder.in_store(program, ".bin"), b"something").expect("a file");
    assert_eq!(folder.add(v(1, 5), program), Err(ReleaseProblem::InTheWay));
    assert_eq!(fs::read(folder.in_store(program, ".bin")).expect("a file"), b"something");

    let folder = Folder::new();
    fs::write(folder.in_store(program, ".manifest.json"), b"something").expect("a file");
    assert_eq!(folder.add(v(1, 5), program), Err(ReleaseProblem::InTheWay));
    assert_eq!(fs::read(folder.in_store(program, ".manifest.json")).expect("a file"), b"something");

    // One program that was signed twice, as two versions.
    let folder = Folder::new();
    folder.add(v(1, 5), program).expect("added");
    assert_eq!(folder.add(v(1, 6), program), Err(ReleaseProblem::InTheWay));
    assert_eq!(versions(&folder.look()), [v(1, 5)]);
}

#[test]
fn pr_210_two_programs_with_one_version_are_a_mistake_and_neither_counts() {
    let folder = Folder::new();
    folder.add(v(1, 5), b"one").expect("added");
    folder.add(v(1, 6), b"next").expect("added");
    assert_eq!(folder.add(v(1, 5), b"two"), Err(ReleaseProblem::SameVersion));
    // The same version for the other processor is another release.
    let arm = ReleaseManifest { target_triple: "aarch64-pc-windows-msvc".to_owned(), ..manifest(v(1, 5), b"arm") };
    let path = folder.signed(b"arm", &by_hand(1, &arm));
    assert!(matches!(folder.store().add(&path, &trusted()), Ok(AddedRelease::Added(_))));
    assert_eq!(versions(&folder.look()), [v(1, 5), v(1, 5), v(1, 6)]);

    folder.lay(b"two", b"two", &by_hand(2, &manifest(v(1, 5), b"two")));
    let look = folder.look();
    assert_eq!(versions(&look), [v(1, 5), v(1, 6)]);
    assert!(look.releases.contains_key(&Sha256Hex::of(b"arm")));
    assert_eq!(problems(&look), [ReleaseProblem::SameVersion, ReleaseProblem::SameVersion]);
    // Without a program it is no release, and so not in the way.
    fs::remove_file(folder.in_store(b"two", ".bin")).expect("removed");
    assert_eq!(versions(&folder.look()), [v(1, 5), v(1, 5), v(1, 6)]);
}

#[test]
fn pr_210_the_highest_versions_count_when_there_are_too_many() {
    let folder = Folder::new();
    let max = u16::try_from(RELEASES_MAX).expect("small");
    for minor in 1..=max {
        let program = format!("program {minor}");
        folder.lay(program.as_bytes(), program.as_bytes(), &by_hand(1, &manifest(v(1, minor), program.as_bytes())));
    }
    assert_eq!(folder.look().releases.len(), RELEASES_MAX);
    assert_eq!(folder.add(v(1, 0), b"an old one"), Err(ReleaseProblem::Full));
    // A new one gets in, and the lowest one no longer counts.
    folder.add(v(2, 0), b"a new one").expect("added");
    let look = folder.look();
    assert_eq!(look.releases.len(), RELEASES_MAX);
    assert_eq!((versions(&look)[0], versions(&look)[RELEASES_MAX - 1]), (v(1, 2), v(2, 0)));
    assert_eq!(problems(&look), [ReleaseProblem::Full]);
}

/// Changes a file and gives it the time that it had.
fn exchange(path: &PathBuf, bytes: &[u8]) {
    let time = fs::metadata(path).and_then(|found| found.modified()).expect("a time");
    fs::write(path, bytes).expect("changed");
    fs::File::options().write(true).open(path).and_then(|file| file.set_modified(time)).expect("a time");
}

#[test]
fn pr_210_a_program_is_read_once_and_again_when_it_has_changed() {
    let folder = Folder::new();
    let (program, other) = (b"a program".as_slice(), b"a Program".as_slice());
    folder.add(v(1, 5), program).expect("added");
    let sha256 = Sha256Hex::of(program);
    let path = folder.in_store(program, ".bin");
    let reads = AtomicU32::new(0);
    // It is asked once before each program that is read.
    let look = |before: &Look| {
        reads.store(0, Ordering::Relaxed);
        let counts = || reads.fetch_add(1, Ordering::Relaxed) > 1_000;
        let look = folder.store().look(&trusted(), before, counts).expect("a look");
        (look, reads.load(Ordering::Relaxed))
    };
    let (first, read) = look(&Look::default());
    assert_eq!((versions(&first), read), (vec![v(1, 5)], 1));
    let (again, read) = look(&first);
    assert!(Arc::ptr_eq(&again.releases[&sha256], &first.releases[&sha256]) && read == 0);

    // Another program in its place. Where the system tells, also one with the old size and time.
    if cfg!(unix) {
        exchange(&path, other)
    } else {
        fs::write(&path, b"another one").expect("changed")
    }
    let (bad, read) = look(&again);
    assert_eq!((bad.releases.len(), problems(&bad).len(), read), (0, 1, 1));
    // One that is not what was signed is not read at every look either.
    let (still_bad, read) = look(&bad);
    assert_eq!((problems(&still_bad), read), (problems(&bad), 0));
    if cfg!(unix) {
        exchange(&path, program)
    } else {
        fs::write(&path, program).expect("as it was")
    }
    let (good, read) = look(&still_bad);
    assert_eq!((good.releases.len(), problems(&good), read), (1, vec![], 1));

    // The server stops: the look ends before the program, and says nothing about it.
    let stopped = folder.store().look(&trusted(), &Look::default(), || true);
    assert_eq!(stopped.err(), Some(ReleaseProblem::Stopped));
    fs::remove_file(folder.in_store(program, ".manifest.json")).expect("removed");
    assert_eq!(look(&good).0.releases.len(), 0);
}

#[test]
fn pr_210_two_who_add_at_the_same_time() {
    // The same release: both succeed, and there is one.
    for _ in 0..20 {
        let folder = Folder::new();
        let path = folder.signed(b"a program", &by_hand(1, &manifest(v(1, 5), b"a program")));
        let (store, keys) = (folder.store(), trusted());
        let both: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4).map(|_| scope.spawn(|| store.add(&path, &keys))).collect();
            threads.into_iter().map(|thread| thread.join().expect("no panic")).collect()
        });
        assert!(both.iter().all(Result::is_ok), "{both:?}");
        assert_eq!((versions(&folder.look()), folder.names().len()), (vec![v(1, 5)], 2));
    }
    // Two programs with one version: whoever is told that theirs was added has a release that counts.
    for _ in 0..20 {
        let folder = Folder::new();
        let paths = [b"one".as_slice(), b"two"].map(|program| {
            let path = folder.signed(program, &by_hand(1, &manifest(v(1, 5), program)));
            let own = folder.root.join(format!("{}.exe", Sha256Hex::of(program)));
            fs::rename(&path, &own).expect("moved");
            fs::rename(folder.root.join("agent.exe.manifest.json"), own.with_extension("exe.manifest.json"))
                .expect("moved");
            own
        });
        let (store, keys) = (folder.store(), trusted());
        let both: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = paths.iter().map(|path| scope.spawn(|| store.add(path, &keys))).collect();
            threads.into_iter().map(|thread| thread.join().expect("no panic")).collect()
        });
        let added = both.iter().filter(|added| added.is_ok()).count();
        assert!(both.iter().all(|added| !matches!(added, Err(problem) if *problem != ReleaseProblem::SameVersion)));
        assert_eq!(folder.look().releases.len(), added, "{both:?}");
        assert!(added <= 1);
    }
}

#[test]
fn up_27_pr_151_what_may_be_offered_is_what_the_pc_could_take() {
    let folder = Folder::new();
    folder.add(v(1, 5), b"1.5").expect("added");
    let newest = ReleaseManifest { min_version: v(1, 5), ..manifest(v(2, 0), b"2.0") };
    folder.store().add(&folder.signed(b"2.0", &by_hand(1, &newest)), &trusted()).expect("added");
    let look = folder.look();
    let may = |program: &[u8], installed, target: &str, barred| {
        look.releases[&Sha256Hex::of(program)].may_be_offered(installed, target, barred)
    };
    // From 1.0 only the one in between, from there the newest, and never the same or an older one.
    assert!(may(b"1.5", v(1, 0), TARGET, None) && !may(b"2.0", v(1, 0), TARGET, None));
    assert!(may(b"2.0", v(1, 5), TARGET, None) && !may(b"1.5", v(1, 5), TARGET, None));
    assert!(!may(b"2.0", v(2, 0), TARGET, None) && !may(b"1.5", v(2, 0), TARGET, None));
    // The other processor.
    assert!(!may(b"1.5", v(1, 0), "aarch64-pc-windows-msvc", None));
    // What the device rolled back from, and everything below it.
    assert!(!may(b"1.5", v(1, 0), TARGET, Some(v(1, 5))) && !may(b"1.5", v(1, 0), TARGET, Some(v(1, 9))));
    assert!(may(b"2.0", v(1, 5), TARGET, Some(v(1, 9))) && !may(b"2.0", v(1, 5), TARGET, Some(v(2, 0))));
}
