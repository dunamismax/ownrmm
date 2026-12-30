//! The agent's releases: which of them this server holds, and `GET /v1/agent/releases/{sha256}` (`docs/spec/protocol.md`,
//! `PR-210`, `PR-211`).
//!
//! The server hands out what the owner has signed and can make nothing of its own (D-12). It hands it out to anybody who
//! names its SHA-256, because a release is public (`PR-130`). Which device hears of one, and when, is `rollout_worker.rs`'s.
//!
//! Every read of the disk runs off the runtime. A download holds one piece in memory at a time.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs::File;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Extension;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use hyper::body::{Frame, SizeHint};
use ownrmm_db::releases::{Look, ReleaseProblem, ReleaseStore, StoredRelease, is_passing};
use ownrmm_proto::encoding::Sha256Hex;
use ownrmm_proto::sign::PublicKey;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Notify, Semaphore, watch};

use crate::client::ClientKey;
use crate::config::Config;
use crate::listener::{Answer, Connection};
use crate::log::Value;
use crate::ratelimit::Decision;
use crate::respond::Refusal;
use crate::state::{AppState, Bounds, Listener, Shared};

/// How much of a file is read, hashed and sent at a time.
pub(crate) const PIECE_BYTES: usize = 64 * 1024;

/// After a look that could open no file, the next one comes this soon.
const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// The downloads that run, for each client address.
struct Places {
    /// How many may run at once, and how many of them for one address.
    most: usize,
    most_of_one: usize,
    taken: Mutex<HashMap<ClientKey, usize>>,
}

impl Places {
    fn taken(&self) -> MutexGuard<'_, HashMap<ClientKey, usize>> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(self: &Arc<Self>, client: ClientKey) -> Option<Place> {
        let mut taken = self.taken();
        // At most `most` entries, because an address without a download has none.
        let of_one = taken.get(&client).copied().unwrap_or(0);
        if of_one >= self.most_of_one || taken.values().sum::<usize>() >= self.most {
            return None;
        }
        taken.insert(client, of_one + 1);
        Some(Place { places: self.clone(), client })
    }
}

/// The place of one download, until it is dropped.
struct Place {
    places: Arc<Places>,
    client: ClientKey,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.places.taken();
        if let Some(of_one) = taken.get_mut(&self.client) {
            *of_one = of_one.saturating_sub(1);
            if *of_one == 0 {
                taken.remove(&self.client);
            }
        }
    }
}

#[derive(Default)]
struct Held {
    /// What the last look found.
    found: Look,
    /// Those whose file was another one when it was sent. The next look reads them again.
    doubted: BTreeSet<Sha256Hex>,
}

/// The releases that count, as the last look into the store found them.
pub(crate) struct Releases {
    store: Option<ReleaseStore>,
    trusted: Vec<PublicKey>,
    held: Mutex<Held>,
    /// Held by the look that is under way: a second one beside it could bring back what was doubted.
    looking: Mutex<()>,
    /// Wakes the worker before its time.
    look_now: Notify,
    stopping: AtomicBool,
    /// The looks that have ended, which a test waits for.
    looks: AtomicU64,
    downloads: Arc<Places>,
    /// The reads that may occupy a thread at once.
    reads: Arc<Semaphore>,
}

impl fmt::Debug for Releases {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Releases").field("held", &self.count()).finish_non_exhaustive()
    }
}

impl Releases {
    pub(crate) fn new(config: &Config, bounds: &Bounds) -> Self {
        Self {
            store: config.release_dir.clone().map(ReleaseStore::new),
            trusted: config.release_keys.clone(),
            held: Mutex::default(),
            looking: Mutex::default(),
            look_now: Notify::new(),
            stopping: AtomicBool::new(false),
            looks: AtomicU64::new(0),
            downloads: Arc::new(Places {
                most: bounds.release_downloads_at_once,
                most_of_one: bounds.release_downloads_of_one_address,
                taken: Mutex::default(),
            }),
            reads: Arc::new(Semaphore::new(bounds.release_reads.max(1))),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this server can serve releases, and so announces `update.v1` (`PR-209`): it has a store, and holds a key that
    /// can say what in it is a release.
    pub(crate) fn can_serve(&self) -> bool {
        self.store.is_some() && !self.trusted.is_empty()
    }

    /// The release with this program, if it counts at this moment.
    pub(crate) fn find(&self, sha256: &Sha256Hex) -> Option<Arc<StoredRelease>> {
        self.held().found.releases.get(sha256).cloned()
    }

    /// Every release that counts at this moment.
    pub(crate) fn all(&self) -> Vec<Arc<StoredRelease>> {
        self.held().found.releases.values().cloned().collect()
    }

    /// This release's file is not what was signed any more. It counts again when a look has read it and found it good, and
    /// that begins now.
    fn doubt(&self, sha256: Sha256Hex) {
        let mut held = self.held();
        held.found.releases.remove(&sha256);
        held.doubted.insert(sha256);
        drop(held);
        self.look_now.notify_one();
    }

    /// Looks into the store and takes over what counts. Blocks. Gives the releases that do not count, and why. If there is
    /// no store that can be read, nothing counts. If only this moment is a bad one, the last look still holds.
    pub(crate) fn look(&self) -> Result<Vec<(Sha256Hex, ReleaseProblem)>, ReleaseProblem> {
        let Some(store) = &self.store else { return Ok(Vec::new()) };
        let _alone = self.looking.lock().unwrap_or_else(PoisonError::into_inner);
        let before = self.begin_look();
        let found = self.settle(store.look(&self.trusted, &before, || self.stopping.load(Ordering::Relaxed)));
        self.looks.fetch_add(1, Ordering::Relaxed);
        found
    }

    fn settle(&self, found: Result<Look, ReleaseProblem>) -> Result<Vec<(Sha256Hex, ReleaseProblem)>, ReleaseProblem> {
        match found {
            Ok(found) => Ok(self.end_look(found)),
            Err(problem) => {
                if !matches!(problem, ReleaseProblem::NotNow | ReleaseProblem::Stopped) {
                    self.end_look(Look::default());
                }
                Err(problem)
            }
        }
    }

    /// How many looks have ended.
    #[cfg(test)]
    pub(crate) fn looks(&self) -> u64 {
        self.looks.load(Ordering::Relaxed)
    }

    fn begin_look(&self) -> Look {
        let mut held = self.held();
        held.doubted.clear();
        held.found.clone()
    }

    fn end_look(&self, mut found: Look) -> Vec<(Sha256Hex, ReleaseProblem)> {
        let mut held = self.held();
        // What a download found wrong while this look was under way is read again by the next one.
        for sha256 in &held.doubted {
            found.releases.remove(sha256);
        }
        let passed_over = found.passed_over.clone();
        held.found = found;
        passed_over
    }

    /// How many releases count.
    pub(crate) fn count(&self) -> usize {
        self.held().found.releases.len()
    }
}

/// Looks into the store at the start, then every `Bounds::release_look_interval`, and at once when a download has found a
/// file changed (`PR-210`, item 5). It asks the database nothing, so its first look need not wait.
pub async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    if shared.releases.store.is_some() && !shared.releases.can_serve() {
        shared.log.warn("releases_off", &[("reason", Value::Text("this build holds no release key"))]);
    }
    if !shared.releases.can_serve() {
        return;
    }
    let mut said = None;
    loop {
        let look = async {
            let state = state.clone();
            let found = tokio::task::spawn_blocking(move || state.0.releases.look()).await;
            let found = found.unwrap_or(Err(ReleaseProblem::NotNow));
            let interval = shared.bounds.release_look_interval;
            let wait = if found == Err(ReleaseProblem::NotNow) { interval.min(LOOK_AGAIN) } else { interval };
            let now = (shared.releases.count(), found);
            // Each state of the store is said once and not every minute.
            if said.as_ref() != Some(&now) {
                say(shared, &now.1);
                said = Some(now);
            }
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = shared.releases.look_now.notified() => {}
            }
        };
        tokio::select! {
            biased;
            _ = stop.wait_for(|stopping| *stopping) => {
                // A look that is under way ends before its next file, or the process would wait for it.
                shared.releases.stopping.store(true, Ordering::Relaxed);
                return;
            }
            () = look => {}
        }
    }
}

fn say(shared: &Shared, found: &Result<Vec<(Sha256Hex, ReleaseProblem)>, ReleaseProblem>) {
    match found {
        Err(problem) => shared.log.error("release_store_unreadable", &[("problem", Value::Text(problem.as_str()))]),
        Ok(passed_over) => {
            for (sha256, problem) in passed_over {
                shared.log.warn(
                    "release_passed_over",
                    &[("sha256", Value::Text(&sha256.to_string())), ("problem", Value::Text(problem.as_str()))],
                );
            }
        }
    }
    let count = u64::try_from(shared.releases.count()).unwrap_or(u64::MAX);
    shared.log.info("releases", &[("count", Value::Number(count))]);
}

/// Why a download ended before its last byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// The file is not what was signed, or is gone.
    Changed,
    /// It is there and cannot be read.
    Unreadable,
    /// The system could open no file at this moment, which says nothing about this one.
    NotNow,
}

impl fmt::Display for Cut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Changed => "the release's file has changed",
            Self::Unreadable => "the release's file cannot be read",
            Self::NotNow => "the release's file cannot be opened now",
        })
    }
}

impl std::error::Error for Cut {}

/// A file that is read from its first byte to its last, once.
struct Reader {
    file: File,
    left: u64,
    hasher: Sha256,
    expected: Sha256Hex,
}

#[cfg(unix)]
fn is_symlink_loop(error: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    const ELOOP: i32 = 40;

    error.raw_os_error() == Some(ELOOP)
}

#[cfg(not(unix))]
fn is_symlink_loop(_error: &std::io::Error) -> bool {
    false
}

#[cfg(unix)]
fn open_release_file(path: &std::path::Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")))]
    const O_NOFOLLOW: i32 = 0x0002_0000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW: i32 = 0x0001_0000;

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        )
    ))]
    {
        options.custom_flags(O_NOFOLLOW);
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        )
    )))]
    {
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(std::io::Error::from_raw_os_error(40));
        }
    }
    options.open(path)
}

#[cfg(not(unix))]
fn open_release_file(path: &std::path::Path) -> std::io::Result<File> {
    File::open(path)
}

impl Reader {
    /// Opens a release's file without following symlinks on Unix (`O_NOFOLLOW`). Blocks.
    fn open(release: &StoredRelease) -> Result<Self, Cut> {
        let manifest = release.manifest();
        let file = open_release_file(release.program()).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Cut::Changed,
            _ if is_symlink_loop(&error) => Cut::Changed,
            _ if is_passing(&error) => Cut::NotNow,
            _ => Cut::Unreadable,
        })?;
        let found = file.metadata().map_err(|_| Cut::Unreadable)?;
        if !found.is_file() || found.len() != manifest.size_bytes {
            return Err(Cut::Changed);
        }
        Ok(Self { file, left: manifest.size_bytes, hasher: Sha256::new(), expected: manifest.sha256 })
    }

    /// The next piece. The last one is given out only if the whole file was the right one (`PR-211`, item 3). Blocks.
    fn next(mut self) -> Result<(Self, Vec<u8>), Cut> {
        let wanted = usize::try_from(self.left).map_or(PIECE_BYTES, |left| left.min(PIECE_BYTES));
        let mut piece = vec![0; wanted];
        self.file.read_exact(&mut piece).map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => Cut::Changed,
            _ => Cut::Unreadable,
        })?;
        self.hasher.update(&piece);
        self.left = self.left.saturating_sub(wanted as u64);
        if self.left == 0 {
            let whole: [u8; 32] = std::mem::take(&mut self.hasher).finalize().into();
            let goes_on = self.file.read(&mut [0]).map_err(|_| Cut::Unreadable)? > 0;
            if goes_on || Sha256Hex(whole) != self.expected {
                return Err(Cut::Changed);
            }
        }
        Ok((self, piece))
    }
}

type Reading = Pin<Box<dyn Future<Output = Result<(Reader, Vec<u8>), Cut>> + Send>>;

fn read_on(reader: Reader, reads: Arc<Semaphore>) -> Reading {
    Box::pin(async move {
        let permit = reads.acquire_owned().await.map_err(|_| Cut::NotNow)?;
        let work = tokio::task::spawn_blocking(move || {
            // It goes into the worker, which runs on when the client has gone.
            let _permit = permit;
            reader.next()
        });
        work.await.unwrap_or(Err(Cut::NotNow))
    })
}

/// The body of an answer: a release's file.
struct Download {
    state: AppState,
    sha256: Sha256Hex,
    /// What the client has not been given yet.
    left: u64,
    reading: Option<Reading>,
    /// The connection's own deadline for this answer. It ends with the body.
    answer: Answer,
    _place: Place,
}

impl HttpBody for Download {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        // Asking for more is what a client does that has taken what it was given.
        this.answer.moves();
        let Some(reading) = this.reading.as_mut() else { return Poll::Ready(None) };
        match std::task::ready!(reading.as_mut().poll(context)) {
            Ok((reader, piece)) => {
                this.left = reader.left;
                this.reading = (reader.left > 0).then(|| read_on(reader, this.state.0.releases.reads.clone()));
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(piece)))))
            }
            Err(cut) => {
                this.reading = None;
                give_up(&this.state.0, this.sha256, cut);
                // hyper ends the connection, and the client has fewer bytes than it was told of.
                Poll::Ready(Some(Err(Box::new(cut))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0 && self.reading.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

fn give_up(state: &Shared, sha256: Sha256Hex, cut: Cut) {
    let problem = match cut {
        Cut::Changed => "changed",
        Cut::Unreadable => "unreadable",
        Cut::NotNow => "not_now",
    };
    // A moment without a free file handle takes no release away.
    if cut != Cut::NotNow {
        state.releases.doubt(sha256);
    }
    state.log.error(
        "release_not_served",
        &[("sha256", Value::Text(&sha256.to_string())), ("problem", Value::Text(problem))],
    );
}

/// `GET /v1/agent/releases/{sha256}` (`PR-211`).
pub async fn download(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    Extension(connection): Extension<Connection>,
    name: Result<Path<String>, PathRejection>,
) -> Response {
    let name = name.ok().map(|Path(name)| name);
    let answered = try_download(state, client, &connection, name.as_deref()).await;
    answered.unwrap_or_else(|refusal| refusal.response(Listener::Agent))
}

async fn try_download(
    state: AppState,
    client: ClientKey,
    connection: &Connection,
    name: Option<&str>,
) -> Result<Response, Refusal> {
    let shared = &state.0;
    let now_ms = shared.clock.monotonic_ms();
    let limited = |decision| match decision {
        Decision::Limited { retry_after_s } => Err(Refusal::RateLimited { retry_after_s }),
        Decision::Allowed => Ok(()),
    };
    limited(shared.release_downloads.peek(client, now_ms))?;
    // What was asked for is a key of a map from here on, and never a piece of a path.
    let asked = name.and_then(|name| Sha256Hex::parse(name).ok());
    let Some((sha256, release)) = asked.and_then(|sha256| Some((sha256, shared.releases.find(&sha256)?))) else {
        limited(shared.release_downloads.check(client, now_ms))?;
        return Err(Refusal::NotFound);
    };
    // Whoever finds every place taken is asked to come back, and that costs nothing of the limit (`PR-225`).
    let place = shared.releases.downloads.take(client).ok_or(Refusal::Unavailable)?;
    limited(shared.release_downloads.check(client, now_ms))?;
    let size = release.manifest().size_bytes;

    let permit = shared.releases.reads.clone().acquire_owned().await.map_err(|_| Refusal::Unavailable)?;
    let opened = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // An empty file has no last piece to hold back, so it is read here.
        Reader::open(&release)
            .and_then(|reader| if reader.left == 0 { reader.next() } else { Ok((reader, Vec::new())) })
    });
    let reader = match opened.await.unwrap_or(Err(Cut::NotNow)) {
        Ok((reader, _)) => reader,
        Err(cut) => {
            give_up(shared, sha256, cut);
            return Err(if cut == Cut::NotNow { Refusal::Unavailable } else { Refusal::NotFound });
        }
    };

    let reads = shared.releases.reads.clone();
    let body = Download {
        sha256,
        left: size,
        reading: (size > 0).then(|| read_on(reader, reads)),
        answer: connection.answer_within(shared.bounds.release_time, shared.bounds.release_idle),
        _place: place,
        state: state.clone(),
    };
    let mut response = Response::new(Body::new(body));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    response.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from(size));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
    use ownrmm_proto::sign::{KeyFamily, SigningKey};

    use super::*;

    #[test]
    fn pr_211_a_release_that_was_doubted_during_a_look_waits_for_the_next_one() {
        let folder = std::env::temp_dir().join(format!("ownrmm-doubted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("store")).expect("a folder");
        let key = SigningKey::from_seed(KeyFamily::Release, &[1; 32]);
        let manifest = ReleaseManifest {
            format: 1,
            version: ownrmm_proto::encoding::Version::new(1, 5, 0),
            target_triple: "x86_64-pc-windows-msvc".to_owned(),
            sha256: Sha256Hex::of(b"a program"),
            size_bytes: 9,
            min_version: ownrmm_proto::encoding::Version::new(0, 0, 0),
            created_ms: 0,
            retired_keys: Vec::new(),
        };
        let envelope = sign_manifest(&key, &manifest).expect("signs");
        std::fs::write(folder.join("a.exe"), b"a program").expect("a program");
        let text = ownrmm_proto::json::encode(&envelope, 16_384).expect("a manifest");
        std::fs::write(folder.join("a.exe.manifest.json"), text).expect("a manifest");
        let store = ReleaseStore::new(folder.join("store"));
        store.add(&folder.join("a.exe"), &[key.public_key()]).expect("added");
        let config = Config {
            release_dir: Some(folder.join("store")),
            release_keys: vec![key.public_key()],
            ..crate::tests::config(crate::tests::NO_DATABASE, 1)
        };
        let releases = Releases::new(&config, &Bounds::default());
        assert_eq!((releases.look(), releases.count()), (Ok(Vec::new()), 1));

        // The look has begun with what it knew. Then a download finds the file wrong, and the look ends.
        let before = releases.begin_look();
        let found = store.look(&releases.trusted, &before, || false).expect("a look");
        assert_eq!(found.releases.len(), 1);
        releases.doubt(manifest.sha256);
        assert_eq!((releases.end_look(found), releases.count()), (Vec::new(), 0));
        // The next one reads the file, and that is good.
        assert!(!releases.begin_look().releases.contains_key(&manifest.sha256));
        assert_eq!((releases.look(), releases.count()), (Ok(Vec::new()), 1));

        // A moment in which nothing can be opened, and a server that stops, leave what is known. A store that is gone does not.
        for problem in [ReleaseProblem::NotNow, ReleaseProblem::Stopped] {
            assert_eq!((releases.settle(Err(problem)), releases.count()), (Err(problem), 1));
        }
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!((releases.look(), releases.count()), (Err(ReleaseProblem::Store), 0));
    }

    #[test]
    fn pr_211_one_address_never_has_all_the_places() {
        let places = Arc::new(Places { most: 5, most_of_one: 3, taken: Mutex::default() });
        let salt = crate::client::Salt::new([7; 32]);
        let client = |last: u8| ClientKey::of(&salt, std::net::IpAddr::from([203, 0, 113, last]));
        let mut first: Vec<_> = (0..3).map(|_| places.take(client(1)).expect("a place")).collect();
        assert!(places.take(client(1)).is_none());
        let second: Vec<_> = (0..2).map(|_| places.take(client(2)).expect("a place")).collect();
        // All five are taken, whoever asks.
        assert!(places.take(client(2)).is_none() && places.take(client(3)).is_none());
        first.pop();
        let third = places.take(client(3)).expect("the place that is free again");
        drop((first, second, third));
        assert!(places.taken().is_empty(), "nothing is remembered of an address without a download");
    }

    #[cfg(unix)]
    #[test]
    fn pr_211_reader_open_refuses_symlink() {
        let folder = std::env::temp_dir().join(format!("ownrmm-symlink-release-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("store")).expect("folder");
        let key = SigningKey::from_seed(KeyFamily::Release, &[9; 32]);
        let payload = b"genuine release bytes";
        let manifest = ReleaseManifest {
            format: 1,
            version: ownrmm_proto::encoding::Version::new(1, 6, 0),
            target_triple: "x86_64-pc-windows-msvc".to_owned(),
            sha256: Sha256Hex::of(payload),
            size_bytes: payload.len() as u64,
            min_version: ownrmm_proto::encoding::Version::new(0, 0, 0),
            created_ms: 0,
            retired_keys: Vec::new(),
        };
        let envelope = sign_manifest(&key, &manifest).expect("signs");
        std::fs::write(folder.join("a.exe"), payload).expect("exe");
        let text = ownrmm_proto::json::encode(&envelope, 16_384).expect("manifest");
        std::fs::write(folder.join("a.exe.manifest.json"), text).expect("manifest");
        let store = ReleaseStore::new(folder.join("store"));
        store.add(&folder.join("a.exe"), &[key.public_key()]).expect("added");
        let config = Config {
            release_dir: Some(folder.join("store")),
            release_keys: vec![key.public_key()],
            ..crate::tests::config(crate::tests::NO_DATABASE, 1)
        };
        let releases = Releases::new(&config, &Bounds::default());
        let before = releases.begin_look();
        let found = store.look(&[key.public_key()], &before, || false).expect("look");
        let release = found.releases.get(&manifest.sha256).expect("stored release");

        // Replace the stored binary with a symlink pointing to an external copy of the same bytes.
        let outside = folder.join("outside.bin");
        std::fs::write(&outside, payload).expect("outside");
        std::fs::remove_file(release.program()).expect("remove stored exe");
        std::os::unix::fs::symlink(&outside, release.program()).expect("symlink");

        let opened = Reader::open(release);
        let _ = std::fs::remove_dir_all(&folder);
        assert!(
            matches!(opened, Err(Cut::Changed)),
            "Reader::open must refuse symlinks via O_NOFOLLOW, got {:?}",
            opened.map(|_| ())
        );
    }
}
