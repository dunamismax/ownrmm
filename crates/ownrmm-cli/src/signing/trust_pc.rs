//! Local PC verification store (`verified-pcs.json`), two-phase interactive verification, and `signing trust-pc`
//! (`docs/spec/signed-intent.md`, `SI-111` to `SI-116`, `Q-244`).
//!
//! Unlike `signed.json` (`SI-49`, item 5), `verified-pcs.json` is strictly fail-closed: an unreadable, oversized,
//! symlinked, non-regular, or invariant-violating pin store refuses signing and management commands whole.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{DevicePinCode, Target};
use ownrmm_proto::json;
use ownrmm_proto::sign::{KeyFamily, PublicKey};
use serde::{Deserialize, Serialize};

use super::home::{Home, KnownTenant, Problem, make_folder, replace, same_name};
use super::root::root_file;
use super::screen::{Screen, agrees, ask, show};
use super::text::{Row, one_line};
use super::time::date;
use super::{End, Surroundings, after_commit};

/// File name of the local pin store (`SI-112`).
pub const VERIFIED_PCS_FILE: &str = "verified-pcs.json";
/// Hard size cap on `verified-pcs.json` and import files, enforced before buffering into memory (`SI-112`, item 1–2).
pub const VERIFIED_PCS_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of verified PCs across all tenants (`SI-112`, item 1 & 3). No silent eviction.
pub const VERIFIED_PCS_MAX_ENTRIES: usize = 10_000;
/// Maximum length of an operator-chosen local `note` (`SI-112`, item 1).
const NOTE_MAX_BYTES: usize = 128;
/// Maximum attempts for interactive verification code or shared-name confirmation prompts (`SI-113`, `SI-114`).
const VERIFY_TRIES: usize = 3;

/// One PC whose identity has been verified out-of-band (`SI-112`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPc {
    /// Canonical tenant UUID (`Id`).
    pub tenant_id: Id,
    /// Strict canonical 19-byte uppercase `XXXX-XXXX-XXXX-XXXX` (`SI-111`, `SI-112`).
    pub pin_code: String,
    /// Verified hostname (1 to 255 bytes).
    pub hostname: String,
    /// Bound `device_id`, present if and only if `device_key` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Id>,
    /// Bound `device_key` (valid `PR-20` Ed25519 public key), present if and only if `device_id` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<FixedBytes<32>>,
    /// Optional operator-chosen local note (1..=128 bytes, no control chars, trimmed). Never set from server `site`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// UTC milliseconds when verified.
    pub verified_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedPcsFile {
    format: u32,
    pcs: Vec<VerifiedPc>,
}

/// A validated in-memory view of `verified-pcs.json` (`SI-112`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedPcs {
    pcs: Vec<VerifiedPc>,
}

/// Subcommand of `ownrmm-cli signing trust-pc` (`SI-116`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustPcAction {
    /// Interactive `ownrmm-cli signing trust-pc [--root <folder>]`.
    Add,
    /// `ownrmm-cli signing trust-pc list [--root <folder>]`.
    List,
    /// `ownrmm-cli signing trust-pc remove [--root <folder>]`.
    Remove,
    /// `ownrmm-cli signing trust-pc import <file> [--root <folder>]`.
    Import(PathBuf),
}

/// Parsed `ownrmm-cli signing trust-pc ...` command (`SI-116`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPcCommand {
    /// Optional offline root-key folder (`--root <folder>`).
    pub root: Option<PathBuf>,
    /// Subcommand to execute.
    pub action: TrustPcAction,
}

/// How a target compares against the local pin store (`SI-113`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetMatch {
    /// Exact verified match (bound `(device_id, device_key)`, matching `pin_code`, case-insensitive `hostname`).
    Verified { idx: usize },
    /// Pre-pinned offline by `pin_code` alone (`device_id`/`device_key` absent), hostname matches; needs atomic bind.
    NeedsBind { idx: usize },
    /// Matches by `pin_code` (and bound `(device_id, device_key)` if bound), but stored hostname differs (`SI-113` item 3).
    Renamed { idx: usize, needs_bind: bool },
    /// No entry matches `pin_code`, `device_id`, `device_key`, or hostname (`SI-113` item 4).
    Unpinned,
    /// Unpinned target whose hostname is already pinned to one or more other PCs (`SI-113` item 5 bullet 1).
    HostnameConflict { indices: Vec<usize> },
    /// `device_id` matches a pinned entry with a different `device_key` (`SI-113` item 5 bullet 2).
    DeviceIdConflict { idx: usize },
    /// Unoverridable conflict: `device_id` matches one entry while `device_key` matches another, or `pin_code`
    /// matches an existing entry whose bound `(device_id, device_key)` differs (`SI-113` item 5 bullet 2).
    FatalConflict { reason: &'static str },
}

/// Validates a local operator `note` (`SI-112`, item 1): 1..=128 bytes, no control chars, no leading/trailing whitespace.
pub fn is_valid_note(note: &str) -> bool {
    (1..=NOTE_MAX_BYTES).contains(&note.len()) && !note.chars().any(char::is_control) && note.trim() == note
}

fn is_valid_hostname(hostname: &str) -> bool {
    (1..=255).contains(&hostname.len())
}

/// Reads a regular non-symlink file with a hard pre-buffer byte cap (`SI-112`, item 2).
///
/// Returns `Ok(None)` when the path does not exist. Refuses symlinks, directories, FIFOs, other non-regular files,
/// and files larger than `max_bytes` before buffering more than `max_bytes + 1` bytes.
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Option<String>, Problem> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{} cannot be read: {}.", path.display(), error.kind())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file (symlinks and special files are refused).", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("{} is too large (exceeds {} bytes).", path.display(), max_bytes));
    }
    let file = fs::File::open(path).map_err(|error| format!("{} cannot be read: {}.", path.display(), error.kind()))?;
    let open_meta = file.metadata().map_err(|error| format!("{} cannot be read: {}.", path.display(), error.kind()))?;
    if !open_meta.is_file() || open_meta.len() > max_bytes as u64 {
        return Err(format!("{} cannot be read: too large or not a regular file.", path.display()));
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|error| format!("{} cannot be read: {}.", path.display(), error.kind()))?;
    if buf.len() > max_bytes {
        return Err(format!("{} is too large (exceeds {} bytes).", path.display(), max_bytes));
    }
    String::from_utf8(buf).map(Some).map_err(|_| format!("{} is not valid UTF-8.", path.display()))
}

impl VerifiedPcs {
    /// An empty pin store.
    pub const fn empty() -> Self {
        Self { pcs: Vec::new() }
    }

    /// All verified entries.
    pub fn entries(&self) -> &[VerifiedPc] {
        &self.pcs
    }

    /// Strictly validates a vector of entries against every invariant of `SI-112`.
    pub fn validate(pcs: Vec<VerifiedPc>, required_tenant: Option<&Id>) -> Result<Self, Problem> {
        if pcs.len() > VERIFIED_PCS_MAX_ENTRIES {
            return Err(format!(
                "verified-pcs.json holds more than {VERIFIED_PCS_MAX_ENTRIES} entries. Remove retired entries first."
            ));
        }
        let mut pins: BTreeSet<(Id, DevicePinCode)> = BTreeSet::new();
        let mut device_ids: BTreeSet<(Id, Id)> = BTreeSet::new();
        let mut device_keys: BTreeSet<(Id, [u8; 32])> = BTreeSet::new();
        let mut by_hostname: BTreeMap<(Id, String), Vec<Option<String>>> = BTreeMap::new();

        for entry in &pcs {
            if let Some(required) = required_tenant
                && entry.tenant_id != *required
            {
                return Err(format!(
                    "verified-pcs.json holds an entry for tenant {}, which does not match this root key's tenant {required}.",
                    entry.tenant_id
                ));
            }
            let pin = DevicePinCode::parse_canonical(&entry.pin_code)
                .map_err(|_| "verified-pcs.json holds a non-canonical pin_code.")?;
            if !is_valid_hostname(&entry.hostname) {
                return Err("verified-pcs.json holds an invalid hostname.".to_owned());
            }
            if let Some(note) = &entry.note
                && !is_valid_note(note)
            {
                return Err(
                    "verified-pcs.json holds an invalid local note (must be 1 to 128 bytes, no control characters, no leading or trailing whitespace)."
                        .to_owned(),
                );
            }
            match (&entry.device_id, &entry.device_key) {
                (Some(device_id), Some(device_key)) => {
                    if PublicKey::from_bytes(KeyFamily::Device, &device_key.0).is_err() {
                        return Err("verified-pcs.json holds an invalid device_key.".to_owned());
                    }
                    if DevicePinCode::derive(&entry.tenant_id, &device_key.0) != pin {
                        return Err("verified-pcs.json holds a pin_code that does not match its device_key.".to_owned());
                    }
                    if !device_ids.insert((entry.tenant_id.clone(), device_id.clone())) {
                        return Err("verified-pcs.json holds a duplicate device_id in one tenant.".to_owned());
                    }
                    if !device_keys.insert((entry.tenant_id.clone(), device_key.0)) {
                        return Err("verified-pcs.json holds a duplicate device_key in one tenant.".to_owned());
                    }
                }
                (None, None) => {}
                (Some(_), None) | (None, Some(_)) => {
                    return Err("verified-pcs.json holds only one of device_id and device_key.".to_owned());
                }
            }
            if !pins.insert((entry.tenant_id.clone(), pin)) {
                return Err("verified-pcs.json holds a duplicate pin_code in one tenant.".to_owned());
            }
            by_hostname
                .entry((entry.tenant_id.clone(), entry.hostname.to_lowercase()))
                .or_default()
                .push(entry.note.clone());
        }

        for notes in by_hostname.values() {
            if notes.len() >= 2 {
                let mut distinct: BTreeSet<String> = BTreeSet::new();
                for note in notes {
                    let Some(note) = note else {
                        return Err(
                            "verified-pcs.json holds two PCs with the same hostname without local notes.".to_owned()
                        );
                    };
                    if !distinct.insert(note.to_lowercase()) {
                        return Err("verified-pcs.json holds two PCs with the same hostname and the same local note."
                            .to_owned());
                    }
                }
            }
        }
        Ok(Self { pcs })
    }

    /// Loads `verified-pcs.json` fail-closed (`SI-112`, item 2).
    pub fn load(path: &Path, required_tenant: Option<&Id>) -> Result<Self, Problem> {
        let Some(text) = read_regular_bounded(path, VERIFIED_PCS_MAX_BYTES)? else {
            return Ok(Self::empty());
        };
        let file: VerifiedPcsFile =
            json::decode(text.trim_ascii().as_bytes(), VERIFIED_PCS_MAX_BYTES).map_err(|_| {
                format!("{} cannot be read. Restore a backup or inspect and move it aside.", path.display())
            })?;
        if file.format != 1 {
            return Err(format!("{} has an unsupported format version.", path.display()));
        }
        Self::validate(file.pcs, required_tenant)
            .map_err(|problem| format!("{} failed verification: {problem}", path.display()))
    }

    /// Validates and saves `verified-pcs.json` atomically (`SI-112`, item 4).
    pub fn save(&self, folder: &Path, path: &Path, required_tenant: Option<&Id>) -> Result<(), Problem> {
        let _ = Self::validate(self.pcs.clone(), required_tenant)?;
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(format!("{} is not a regular file and cannot be written.", path.display()));
        }
        make_folder(folder)?;
        let text = serde_json::to_string_pretty(&VerifiedPcsFile { format: 1, pcs: self.pcs.clone() })
            .map_err(|_| "verified-pcs.json cannot be encoded.")?;
        if text.len().saturating_add(1) > VERIFIED_PCS_MAX_BYTES {
            return Err("verified-pcs.json exceeds the 4 MiB limit.".to_owned());
        }
        replace(path, &text)
    }

    /// Entries in `tenant_id` whose hostname matches `hostname` case-insensitively.
    pub fn same_hostname_indices(&self, tenant_id: &Id, hostname: &str) -> Vec<usize> {
        self.pcs
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.tenant_id == *tenant_id && same_name(&entry.hostname, hostname))
            .map(|(index, _)| index)
            .collect()
    }

    /// Whether two or more pinned PCs in `tenant_id` share `hostname` case-insensitively.
    pub fn has_shared_hostname(&self, tenant_id: &Id, hostname: &str) -> bool {
        self.same_hostname_indices(tenant_id, hostname).len() >= 2
    }

    /// Classifies `target` in `tenant_id` against this store (`SI-113`).
    pub fn classify(&self, tenant_id: &Id, target: &Target) -> TargetMatch {
        let pin = target.pin_code(tenant_id).canonical();
        let pin_idx = self.pcs.iter().position(|entry| entry.tenant_id == *tenant_id && entry.pin_code == pin);
        let id_idx = self
            .pcs
            .iter()
            .position(|entry| entry.tenant_id == *tenant_id && entry.device_id.as_ref() == Some(&target.device_id));
        let key_idx = self
            .pcs
            .iter()
            .position(|entry| entry.tenant_id == *tenant_id && entry.device_key == Some(target.device_key));

        // M-2: compound conflict — device_id matches one entry while device_key matches a different entry.
        if let (Some(i), Some(k)) = (id_idx, key_idx)
            && i != k
        {
            return TargetMatch::FatalConflict {
                reason: "device_id matches one verified PC while device_key matches a different verified PC",
            };
        }

        if let Some(p) = pin_idx {
            let entry = &self.pcs[p];
            match (&entry.device_id, &entry.device_key) {
                (Some(d), Some(k)) => {
                    if *d != target.device_id || *k != target.device_key {
                        return TargetMatch::FatalConflict {
                            reason: "pin_code matches a verified PC whose bound device_id or device_key differs",
                        };
                    }
                    return if same_name(&entry.hostname, &target.hostname) {
                        TargetMatch::Verified { idx: p }
                    } else {
                        TargetMatch::Renamed { idx: p, needs_bind: false }
                    };
                }
                (None, None) => {
                    if id_idx.is_some() || key_idx.is_some() {
                        return TargetMatch::FatalConflict {
                            reason: "target's device_id or device_key already belongs to another verified PC",
                        };
                    }
                    return if same_name(&entry.hostname, &target.hostname) {
                        TargetMatch::NeedsBind { idx: p }
                    } else {
                        TargetMatch::Renamed { idx: p, needs_bind: true }
                    };
                }
                _ => {
                    return TargetMatch::FatalConflict { reason: "verified PC entry has inconsistent binding" };
                }
            }
        }

        if key_idx.is_some() {
            return TargetMatch::FatalConflict { reason: "device_key matches a verified PC with a different pin_code" };
        }
        if let Some(idx) = id_idx {
            return TargetMatch::DeviceIdConflict { idx };
        }
        let name_indices = self.same_hostname_indices(tenant_id, &target.hostname);
        if !name_indices.is_empty() {
            return TargetMatch::HostnameConflict { indices: name_indices };
        }
        TargetMatch::Unpinned
    }

    /// Test helper: inserts a verified PC directly.
    #[cfg(test)]
    pub fn push_for_test(&mut self, entry: VerifiedPc) {
        self.pcs.push(entry);
    }
}

/// Renders one PC's rows with `site` labelled as the server's word and its local verification state (`SI-46`, `SI-92`).
///
/// Never reveals the expected `pin_code` of an unverified or conflicting PC (`SI-111`, item 4).
pub fn pc_rows_with_status(target: &Target, site: &str, store: &VerifiedPcs, tenant_id: &Id) -> Vec<Row> {
    let status = match store.classify(tenant_id, target) {
        TargetMatch::Verified { idx } | TargetMatch::NeedsBind { idx } => {
            let entry = &store.entries()[idx];
            let shared = if store.has_shared_hostname(tenant_id, &target.hostname) { " [shared name]" } else { "" };
            match &entry.note {
                Some(note) => format!("verified, pin {}, note: {note}{shared}", entry.pin_code),
                None => format!("verified, pin {}{shared}", entry.pin_code),
            }
        }
        TargetMatch::Renamed { idx, .. } => {
            let entry = &store.entries()[idx];
            match &entry.note {
                Some(note) => {
                    format!("verified as {} (name changed), pin {}, note: {note}", entry.hostname, entry.pin_code)
                }
                None => format!("verified as {} (name changed), pin {}", entry.hostname, entry.pin_code),
            }
        }
        TargetMatch::Unpinned => {
            "NOT VERIFIED YET (verification code required from ownrmm-agent trust show)".to_owned()
        }
        TargetMatch::HostnameConflict { .. } => {
            "CONFLICT: name already verified as another PC (verification code required)".to_owned()
        }
        TargetMatch::DeviceIdConflict { .. } | TargetMatch::FatalConflict { .. } => {
            "IDENTITY CONFLICT: identifier or key conflicts with verified PC".to_owned()
        }
    };
    vec![
        Row::after("    PC   ", target.hostname.clone()),
        Row::after("         site ", format!("{site} (the server's word)")),
        Row::after("         id   ", target.device_id.as_str()),
        Row::after("         pin  ", status),
    ]
}

/// Formats one pinned entry for display via `Row::after` (`SI-47`).
fn describe_entry_row(prefix: &str, entry: &VerifiedPc) -> Row {
    let note = entry.note.as_deref().unwrap_or("(no note)");
    let dev = entry.device_id.as_ref().map_or("not yet bound", Id::as_str);
    Row::after(
        prefix,
        format!(
            "{} | note: {} | pin {} | id {} | verified {}",
            entry.hostname,
            note,
            entry.pin_code,
            dev,
            date(entry.verified_ms)
        ),
    )
}

/// Asks for a PC's verification code from `ownrmm-agent trust show` (up to 3 tries, Enter alone stops, expected code
/// never revealed, constant-time compare; `SI-111`, `SI-113`).
fn ask_matching_pin(screen: &mut dyn Screen, expected: DevicePinCode) -> Result<(), End> {
    for left in (0..VERIFY_TRIES).rev() {
        let answer = ask(
            screen,
            "Type the PC's 16-character verification code from ownrmm-agent trust show (Enter alone: stop): ",
        )?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        match DevicePinCode::parse_input(&answer) {
            Ok(typed) if typed.ct_eq(&expected) => return Ok(()),
            Ok(_) => {
                screen.print(
                    "!! That verification code does NOT match this target. Either you mistyped it, or the server \
                     substituted another PC.",
                )?;
            }
            Err(_) => {
                screen.print("That is not a 16-character verification code (like K7QF-2MXD-9W4R-8H3P).")?;
            }
        }
        if left == 0 {
            return Err("Verification code did not match. Nothing was signed.".into());
        }
    }
    Err("Verification code did not match. Nothing was signed.".into())
}

/// Asks for an optional local note (`SI-112`, item 1). Enter alone returns `None`.
fn ask_optional_note(screen: &mut dyn Screen) -> Result<Option<String>, End> {
    loop {
        let answer = ask(screen, "Optional local note to recognize this PC (Enter alone: none): ")?;
        if answer.is_empty() {
            return Ok(None);
        }
        if is_valid_note(&answer) {
            return Ok(Some(answer));
        }
        screen.print("A note must be 1 to 128 bytes with no control characters.")?;
    }
}

/// Asks for a required, non-empty, case-insensitively distinct local note (`SI-112`, `SI-114` item 1).
fn ask_distinct_note(screen: &mut dyn Screen, prompt: &str, forbidden_lower: &BTreeSet<String>) -> Result<String, End> {
    loop {
        let answer = ask(screen, prompt)?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        if !is_valid_note(&answer) {
            screen.print("A note must be 1 to 128 bytes with no control characters.")?;
            continue;
        }
        if forbidden_lower.contains(&answer.to_lowercase()) {
            screen
                .print("Another verified PC with this hostname already uses that local note. Choose a distinct one.")?;
            continue;
        }
        return Ok(answer);
    }
}

/// Ensures every existing entry in `existing_indices` has a non-empty distinct local note, then asks for a distinct
/// note for the newly added/renamed entry (`SI-114` item 1).
fn collect_shared_hostname_notes(
    screen: &mut dyn Screen,
    store: &mut VerifiedPcs,
    existing_indices: &[usize],
    new_pc_desc: &str,
) -> Result<String, End> {
    let mut used: BTreeSet<String> =
        existing_indices.iter().filter_map(|&idx| store.pcs[idx].note.as_ref().map(|n| n.to_lowercase())).collect();
    for &idx in existing_indices {
        if store.pcs[idx].note.is_none() {
            let entry = &store.pcs[idx];
            show(
                screen,
                &[
                    Row::own(
                        "Another verified PC already has this hostname and needs a local note to tell them apart:",
                    ),
                    describe_entry_row("  Existing: ", entry),
                ],
            )?;
            let note =
                ask_distinct_note(screen, "Local note for that EXISTING verified PC (Enter alone: stop): ", &used)?;
            used.insert(note.to_lowercase());
            store.pcs[idx].note = Some(note);
        }
    }
    let prompt = format!("Local note for {new_pc_desc} (must differ from the existing one; Enter alone: stop): ");
    ask_distinct_note(screen, &prompt, &used)
}

/// Two-phase interactive target verification (`SI-113`, `SI-114`).
///
/// Phase 1 resolves every unpinned, pre-pinned unbound, renamed, or conflicting target and persists each verified
/// update atomically (enforcing `SI-114` item 1 distinct non-empty local notes).
/// Phase 2 runs shared-name disambiguation (`SI-114` item 2) across all targeted shared-name PCs, skipping
/// re-confirmation only for targets whose own `pin_code` was already typed and matched in Phase 1 of this run.
#[allow(clippy::too_many_arguments, reason = "explicit store context avoids hidden globals")]
pub fn verify_targets(
    screen: &mut dyn Screen,
    around: &Surroundings,
    store: &mut VerifiedPcs,
    store_folder: &Path,
    store_path: &Path,
    required_tenant: Option<&Id>,
    tenant_id: &Id,
    targets: &[(&Target, &str)],
) -> Result<(), End> {
    if targets.is_empty() {
        return Ok(());
    }

    // Fail fast on any unoverridable conflict before prompting for anything (`SI-113` item 5 bullet 2).
    for (target, _) in targets {
        if let TargetMatch::FatalConflict { reason } = store.classify(tenant_id, target) {
            show(
                screen,
                &[
                    Row::after("!! IDENTITY CONFLICT for ", target.hostname.clone()),
                    Row::after("   id   ", target.device_id.as_str()),
                    Row::own(format!("   {reason}. This conflict cannot be overridden.")),
                ],
            )?;
            return Err("Target identity conflicts with verified-pcs.json. Nothing was signed.".into());
        }
    }

    // Phase 1: binding, renames, unpinned targets, and conflicts (`SI-113` items 1, 3, 4, 5).
    let mut pin_verified_in_phase1: BTreeSet<DevicePinCode> = BTreeSet::new();
    for (target, site) in targets {
        let expected_pin = target.pin_code(tenant_id);
        match store.classify(tenant_id, target) {
            TargetMatch::FatalConflict { reason } => {
                show(
                    screen,
                    &[
                        Row::after("!! IDENTITY CONFLICT for ", target.hostname.clone()),
                        Row::own(format!("   {reason}. This conflict cannot be overridden.")),
                    ],
                )?;
                return Err("Target identity conflicts with verified-pcs.json. Nothing was signed.".into());
            }
            TargetMatch::Verified { .. } => {}
            TargetMatch::NeedsBind { idx } => {
                store.pcs[idx].device_id = Some(target.device_id.clone());
                store.pcs[idx].device_key = Some(target.device_key);
                store.save(store_folder, store_path, required_tenant)?;
            }
            TargetMatch::Renamed { idx, needs_bind } => {
                let old = store.pcs[idx].clone();
                show(
                    screen,
                    &[
                        Row::own(""),
                        Row::own("!! A verified PC now has a DIFFERENT hostname:"),
                        describe_entry_row("   Pinned as: ", &old),
                        Row::after("   Now says:  ", target.hostname.clone()),
                        Row::after("   site:      ", format!("{site} (the server's word)")),
                    ],
                )?;
                if !agrees(screen, "Confirm that this PC was renamed?")? {
                    return Err(End::Nothing);
                }
                let other_same: Vec<usize> = store
                    .same_hostname_indices(tenant_id, &target.hostname)
                    .into_iter()
                    .filter(|&other| other != idx)
                    .collect();
                if !other_same.is_empty() {
                    show(
                        screen,
                        &[Row::after(
                            "!! Another verified PC already has the name ",
                            format!("{}. Each needs a distinct local note.", target.hostname),
                        )],
                    )?;
                    let note = if let Some(existing_note) = store.pcs[idx].note.clone() {
                        // Ensure all other_same entries have notes and differ from existing_note.
                        let mut used: BTreeSet<String> = other_same
                            .iter()
                            .filter_map(|&other| store.pcs[other].note.as_ref().map(|n| n.to_lowercase()))
                            .collect();
                        for &other in &other_same {
                            if store.pcs[other].note.is_none() {
                                let mut forbidden = used.clone();
                                forbidden.insert(existing_note.to_lowercase());
                                show(screen, &[describe_entry_row("  Existing: ", &store.pcs[other])])?;
                                let other_note = ask_distinct_note(
                                    screen,
                                    "Local note for that EXISTING verified PC (Enter alone: stop): ",
                                    &forbidden,
                                )?;
                                used.insert(other_note.to_lowercase());
                                store.pcs[other].note = Some(other_note);
                            }
                        }
                        if used.contains(&existing_note.to_lowercase()) {
                            ask_distinct_note(
                                screen,
                                "New distinct local note for this renamed PC (Enter alone: stop): ",
                                &used,
                            )?
                        } else {
                            existing_note.clone()
                        }
                    } else {
                        collect_shared_hostname_notes(screen, store, &other_same, "this renamed PC")?
                    };
                    store.pcs[idx].note = Some(note);
                }
                store.pcs[idx].hostname = target.hostname.clone();
                if needs_bind {
                    store.pcs[idx].device_id = Some(target.device_id.clone());
                    store.pcs[idx].device_key = Some(target.device_key);
                }
                store.pcs[idx].verified_ms = (around.now_ms)();
                store.save(store_folder, store_path, required_tenant)?;
            }
            TargetMatch::Unpinned => {
                if store.pcs.len() >= VERIFIED_PCS_MAX_ENTRIES {
                    return Err(format!(
                        "verified-pcs.json already holds {VERIFIED_PCS_MAX_ENTRIES} PCs. Remove retired entries with: \
                         ownrmm-cli signing trust-pc remove"
                    )
                    .into());
                }
                show(
                    screen,
                    &[
                        Row::own(""),
                        Row::after("This PC has not been verified yet: ", target.hostname.clone()),
                        Row::after("  id   ", target.device_id.as_str()),
                        Row::after("  site ", format!("{site} (the server's word)")),
                        Row::own("Run ownrmm-agent trust show on that PC itself (never read a code from the console)."),
                    ],
                )?;
                ask_matching_pin(screen, expected_pin)?;
                let note = ask_optional_note(screen)?;
                store.pcs.push(VerifiedPc {
                    tenant_id: tenant_id.clone(),
                    pin_code: expected_pin.canonical(),
                    hostname: target.hostname.clone(),
                    device_id: Some(target.device_id.clone()),
                    device_key: Some(target.device_key),
                    note,
                    verified_ms: (around.now_ms)(),
                });
                store.save(store_folder, store_path, required_tenant)?;
                pin_verified_in_phase1.insert(expected_pin);
            }
            TargetMatch::HostnameConflict { indices } => {
                let mut rows = vec![
                    Row::own(""),
                    Row::after("!! CONFLICT: this name is already verified as another PC: ", target.hostname.clone()),
                    Row::own(
                        "   A compromised server can swap one PC for another with the same name and forge its site.",
                    ),
                    Row::after("   Offered id   ", target.device_id.as_str()),
                    Row::after("   Offered site ", format!("{site} (the server's word)")),
                    Row::own("   Already verified under this name:"),
                ];
                for &idx in &indices {
                    rows.push(describe_entry_row("     ", &store.pcs[idx]));
                }
                rows.push(Row::own(
                    "Run ownrmm-agent trust show on the PC you intend (never read a code from the console).",
                ));
                show(screen, &rows)?;
                ask_matching_pin(screen, expected_pin)?;

                let choice = loop {
                    let answer = ask(
                        screen,
                        "Does this PC REPLACE an existing one, or is it ANOTHER PC with the same name? Type replace or another (Enter alone: stop): ",
                    )?;
                    if answer.is_empty() {
                        return Err(End::Nothing);
                    }
                    if answer.eq_ignore_ascii_case("replace") {
                        break true;
                    }
                    if answer.eq_ignore_ascii_case("another") {
                        break false;
                    }
                };

                if choice {
                    // Replace an existing entry with this hostname (`M-2`: if 2+ entries share it, choose which).
                    let replace_idx = if indices.len() == 1 {
                        indices[0]
                    } else {
                        let mut pick_rows = vec![Row::own("Which existing verified PC does it replace?")];
                        for (pos, &idx) in indices.iter().enumerate() {
                            pick_rows.push(describe_entry_row(&format!("  {:>2}. ", pos + 1), &store.pcs[idx]));
                        }
                        show(screen, &pick_rows)?;
                        loop {
                            let answer = ask(screen, "Type the number of the PC to replace (Enter alone: stop): ")?;
                            if answer.is_empty() {
                                return Err(End::Nothing);
                            }
                            if let Some(pos) = answer.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
                                && let Some(&idx) = indices.get(pos)
                            {
                                break idx;
                            }
                        }
                    };
                    let remaining: Vec<usize> = indices.iter().copied().filter(|&idx| idx != replace_idx).collect();
                    let note = if remaining.is_empty() {
                        ask_optional_note(screen)?
                    } else {
                        Some(collect_shared_hostname_notes(screen, store, &remaining, "this replacement PC")?)
                    };
                    store.pcs[replace_idx] = VerifiedPc {
                        tenant_id: tenant_id.clone(),
                        pin_code: expected_pin.canonical(),
                        hostname: target.hostname.clone(),
                        device_id: Some(target.device_id.clone()),
                        device_key: Some(target.device_key),
                        note,
                        verified_ms: (around.now_ms)(),
                    };
                    store.save(store_folder, store_path, required_tenant)?;
                } else {
                    // Add as another PC with the same hostname (`SI-114` item 1).
                    if store.pcs.len() >= VERIFIED_PCS_MAX_ENTRIES {
                        return Err(format!(
                            "verified-pcs.json already holds {VERIFIED_PCS_MAX_ENTRIES} PCs. Remove retired entries \
                             first."
                        )
                        .into());
                    }
                    let note = collect_shared_hostname_notes(screen, store, &indices, "this new PC")?;
                    store.pcs.push(VerifiedPc {
                        tenant_id: tenant_id.clone(),
                        pin_code: expected_pin.canonical(),
                        hostname: target.hostname.clone(),
                        device_id: Some(target.device_id.clone()),
                        device_key: Some(target.device_key),
                        note: Some(note),
                        verified_ms: (around.now_ms)(),
                    });
                    store.save(store_folder, store_path, required_tenant)?;
                }
                pin_verified_in_phase1.insert(expected_pin);
            }
            TargetMatch::DeviceIdConflict { idx } => {
                let stale = store.pcs[idx].clone();
                show(
                    screen,
                    &[
                        Row::own(""),
                        Row::own(
                            "!! IDENTITY CONFLICT: this device_id is already verified with a DIFFERENT device key:",
                        ),
                        describe_entry_row("   Verified: ", &stale),
                        Row::after("   Offered:  ", target.hostname.clone()),
                        Row::after("   id:       ", target.device_id.as_str()),
                        Row::after("   site:     ", format!("{site} (the server's word)")),
                        Row::own(
                            "Run ownrmm-agent trust show on the PC you intend (never read a code from the console).",
                        ),
                    ],
                )?;
                ask_matching_pin(screen, expected_pin)?;
                if !agrees(screen, "Replace the stale verified PC entry with this PC?")? {
                    return Err(End::Nothing);
                }
                // M-2: if replacing this entry creates a shared hostname with another remaining pinned entry,
                // show the hostname conflict warning and enforce SI-114 item 1 distinct non-empty local notes.
                let other_same: Vec<usize> = store
                    .same_hostname_indices(tenant_id, &target.hostname)
                    .into_iter()
                    .filter(|&other| other != idx)
                    .collect();
                let note = if other_same.is_empty() {
                    ask_optional_note(screen)?
                } else {
                    let mut rows = vec![Row::after(
                        "!! CONFLICT: another verified PC already has the name ",
                        target.hostname.clone(),
                    )];
                    for &other in &other_same {
                        rows.push(describe_entry_row("     ", &store.pcs[other]));
                    }
                    show(screen, &rows)?;
                    Some(collect_shared_hostname_notes(screen, store, &other_same, "this replacement PC")?)
                };
                store.pcs[idx] = VerifiedPc {
                    tenant_id: tenant_id.clone(),
                    pin_code: expected_pin.canonical(),
                    hostname: target.hostname.clone(),
                    device_id: Some(target.device_id.clone()),
                    device_key: Some(target.device_key),
                    note,
                    verified_ms: (around.now_ms)(),
                };
                store.save(store_folder, store_path, required_tenant)?;
                pin_verified_in_phase1.insert(expected_pin);
            }
        }
    }

    // Phase 2: shared-name disambiguation (`SI-114` item 2, `M-2`, `m-4`).
    let mut request_name_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut targeted_pins: BTreeSet<String> = BTreeSet::new();
    for (target, _) in targets {
        *request_name_counts.entry(target.hostname.to_lowercase()).or_insert(0) += 1;
        targeted_pins.insert(target.pin_code(tenant_id).canonical());
    }

    for (target, site) in targets {
        let expected_pin = target.pin_code(tenant_id);
        let store_same = store.same_hostname_indices(tenant_id, &target.hostname);
        let req_count = request_name_counts.get(&target.hostname.to_lowercase()).copied().unwrap_or(0);
        if store_same.len() < 2 && req_count < 2 {
            continue;
        }
        if pin_verified_in_phase1.contains(&expected_pin) {
            continue;
        }
        let target_canonical = expected_pin.canonical();
        let entry = store_same
            .iter()
            .map(|&idx| &store.pcs[idx])
            .find(|entry| entry.pin_code == target_canonical)
            .ok_or("Internal error: target missing from verified-pcs.json after Phase 1.")?;

        let mut rows = vec![
            Row::own(""),
            Row::after("!! SHARED HOSTNAME: confirm which PC you mean for ", target.hostname.clone()),
            Row::after(
                "   Do not compare sites: the site (",
                format!("{site}) is the server's word and can be forged."),
            ),
            Row::own("   Verified PCs with this name in this tenant:"),
        ];
        for &idx in &store_same {
            let candidate = &store.pcs[idx];
            let marker = if candidate.pin_code == target_canonical {
                "  [THIS TARGET] "
            } else if targeted_pins.contains(&candidate.pin_code) {
                "  [TARGETED]    "
            } else {
                "                "
            };
            rows.push(describe_entry_row(marker, candidate));
        }
        show(screen, &rows)?;

        for left in (0..VERIFY_TRIES).rev() {
            let answer =
                ask(screen, "Confirm this target by typing its local note or verification code (Enter alone: stop): ")?;
            if answer.is_empty() {
                return Err(End::Nothing);
            }
            let note_matches = entry.note.as_deref().is_some_and(|note| note.to_lowercase() == answer.to_lowercase());
            let pin_matches = DevicePinCode::parse_input(&answer).is_ok_and(|typed| typed.ct_eq(&expected_pin));
            if note_matches || pin_matches {
                break;
            }
            screen.print("That does not match this target's local note or verification code.")?;
            if left == 0 {
                return Err("Shared-name PC was not confirmed. Nothing was signed.".into());
            }
        }
    }

    Ok(())
}

/// Runs `ownrmm-cli signing trust-pc ...` (`SI-116`).
pub fn run(screen: &mut dyn Screen, around: &Surroundings, home: &Home, command: &TrustPcCommand) -> Result<(), End> {
    let (store_folder, store_path, required_tenant, tenants) = match &command.root {
        None => (home.folder().to_path_buf(), home.verified_pcs_path(), None, home.tenants()?),
        Some(folder) => {
            let (_, tenant_id) = root_file(folder)?;
            (folder.clone(), folder.join(VERIFIED_PCS_FILE), Some(tenant_id), Vec::new())
        }
    };
    match &command.action {
        TrustPcAction::Add => add_pc(screen, around, &store_folder, &store_path, required_tenant.as_ref(), &tenants),
        TrustPcAction::List => list_pcs(screen, &store_path, required_tenant.as_ref(), &tenants),
        TrustPcAction::Remove => remove_pc(screen, &store_folder, &store_path, required_tenant.as_ref(), &tenants),
        TrustPcAction::Import(file) => {
            import_pcs(screen, &store_folder, &store_path, required_tenant.as_ref(), &tenants, file)
        }
    }
}

fn tenant_label(tenant_id: &Id, tenants: &[KnownTenant]) -> String {
    tenants
        .iter()
        .find(|known| known.anchor().is_some_and(|anchor| anchor.tenant_id() == tenant_id))
        .map_or_else(|| tenant_id.to_string(), |known| format!("{} ({tenant_id})", known.name))
}

fn choose_tenant(screen: &mut dyn Screen, required_tenant: Option<&Id>, tenants: &[KnownTenant]) -> Result<Id, End> {
    if let Some(tenant_id) = required_tenant {
        return Ok(tenant_id.clone());
    }
    match tenants {
        [] => Err("This tool knows no tenant yet. Enter one with: ownrmm-cli signing add-tenant".into()),
        [only] => only
            .anchor()
            .map(|anchor| anchor.tenant_id().clone())
            .ok_or_else(|| "The tenant's trust line cannot be read.".into()),
        several => {
            for (index, tenant) in several.iter().enumerate() {
                show(screen, &[Row::after(format!("{:>3}  ", index + 1), tenant.name.clone())])?;
            }
            loop {
                let answer = ask(screen, "Type the number of the tenant (Enter alone: stop): ")?;
                if answer.is_empty() {
                    return Err(End::Nothing);
                }
                if let Some(tenant) = answer.parse::<usize>().ok().and_then(|n| several.get(n.checked_sub(1)?)) {
                    let anchor = tenant.anchor().ok_or("The tenant's trust line cannot be read.")?;
                    return Ok(anchor.tenant_id().clone());
                }
            }
        }
    }
}

fn add_pc(
    screen: &mut dyn Screen,
    around: &Surroundings,
    store_folder: &Path,
    store_path: &Path,
    required_tenant: Option<&Id>,
    tenants: &[KnownTenant],
) -> Result<(), End> {
    let mut store = VerifiedPcs::load(store_path, required_tenant)?;
    if store.pcs.len() >= VERIFIED_PCS_MAX_ENTRIES {
        return Err(format!(
            "verified-pcs.json already holds {VERIFIED_PCS_MAX_ENTRIES} PCs. Remove retired entries first."
        )
        .into());
    }
    let tenant_id = choose_tenant(screen, required_tenant, tenants)?;
    show(screen, &[Row::after("Pinning a PC for tenant: ", tenant_label(&tenant_id, tenants))])?;
    screen.print("Run ownrmm-agent trust show on the PC itself and read its Pin code.")?;
    let hostname = loop {
        let answer = ask(screen, "PC hostname (Enter alone: stop): ")?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        if is_valid_hostname(&answer) {
            break answer;
        }
        screen.print("A hostname must be 1 to 255 bytes.")?;
    };
    let pin = loop {
        let answer = ask(screen, "Verification code from ownrmm-agent trust show (Enter alone: stop): ")?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        match DevicePinCode::parse_input(&answer) {
            Ok(pin) => break pin,
            Err(_) => screen.print("That is not a 16-character verification code (like K7QF-2MXD-9W4R-8H3P).")?,
        }
    };
    let canonical = pin.canonical();
    if store.pcs.iter().any(|entry| entry.tenant_id == tenant_id && entry.pin_code == canonical) {
        return Err("That verification code is already pinned for this tenant.".into());
    }
    let same_name_indices = store.same_hostname_indices(&tenant_id, &hostname);
    let note = if same_name_indices.is_empty() {
        ask_optional_note(screen)?
    } else {
        show(
            screen,
            &[Row::after(
                "Another verified PC in this tenant already has the name ",
                format!("{hostname}. Each needs a distinct local note."),
            )],
        )?;
        Some(collect_shared_hostname_notes(screen, &mut store, &same_name_indices, "this PC")?)
    };
    store.pcs.push(VerifiedPc {
        tenant_id,
        pin_code: canonical.clone(),
        hostname: hostname.clone(),
        device_id: None,
        device_key: None,
        note,
        verified_ms: (around.now_ms)(),
    });
    store.save(store_folder, store_path, required_tenant)?;
    after_commit(show(screen, &[Row::after("Pinned ", format!("{hostname} ({canonical})."))]), || {
        format!("Pinned {} ({canonical}). The terminal could not show the rest.", one_line(&hostname))
    })
}

fn list_pcs(
    screen: &mut dyn Screen,
    store_path: &Path,
    required_tenant: Option<&Id>,
    tenants: &[KnownTenant],
) -> Result<(), End> {
    let store = VerifiedPcs::load(store_path, required_tenant)?;
    if store.pcs.is_empty() {
        screen.print("No verified PCs are stored yet.")?;
        return Ok(());
    }
    let mut grouped: BTreeMap<Id, Vec<&VerifiedPc>> = BTreeMap::new();
    for entry in &store.pcs {
        grouped.entry(entry.tenant_id.clone()).or_default().push(entry);
    }
    let mut rows = Vec::new();
    for (tenant_id, entries) in grouped {
        rows.push(Row::after("Tenant: ", tenant_label(&tenant_id, tenants)));
        for entry in entries {
            rows.push(describe_entry_row("  ", entry));
        }
    }
    show(screen, &rows)?;
    Ok(())
}

fn remove_pc(
    screen: &mut dyn Screen,
    store_folder: &Path,
    store_path: &Path,
    required_tenant: Option<&Id>,
    tenants: &[KnownTenant],
) -> Result<(), End> {
    let mut store = VerifiedPcs::load(store_path, required_tenant)?;
    if store.pcs.is_empty() {
        screen.print("No verified PCs are stored yet.")?;
        return Ok(());
    }
    let mut rows = Vec::new();
    for (index, entry) in store.pcs.iter().enumerate() {
        let prefix = format!("{:>3}  [{}] ", index + 1, one_line(&tenant_label(&entry.tenant_id, tenants)));
        rows.push(describe_entry_row(&prefix, entry));
    }
    show(screen, &rows)?;
    let idx = loop {
        let answer = ask(screen, "Type the pin code or number of the PC to remove (Enter alone: stop): ")?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        if let Some(pos) = answer.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
            && pos < store.pcs.len()
        {
            break pos;
        }
        if let Ok(pin) = DevicePinCode::parse_input(&answer) {
            let canonical = pin.canonical();
            let matches: Vec<usize> = store
                .pcs
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.pin_code == canonical)
                .map(|(index, _)| index)
                .collect();
            match matches.as_slice() {
                [only] => break *only,
                [] => screen.print("No verified PC has that pin code.")?,
                _ => screen.print("That pin code appears in more than one tenant. Type its number from the list.")?,
            }
            continue;
        }
        screen.print("Enter a list number or a 16-character verification code.")?;
    };
    show(screen, &[describe_entry_row("Removing: ", &store.pcs[idx])])?;
    if !agrees(screen, "Remove this verified PC?")? {
        return Err(End::Nothing);
    }
    let removed = store.pcs.remove(idx);
    store.save(store_folder, store_path, required_tenant)?;
    after_commit(
        show(screen, &[Row::after("Removed ", format!("{} ({}).", removed.hostname, removed.pin_code))]),
        || {
            format!(
                "Removed {} ({}). The terminal could not show the rest.",
                one_line(&removed.hostname),
                removed.pin_code
            )
        },
    )
}

fn import_pcs(
    screen: &mut dyn Screen,
    store_folder: &Path,
    store_path: &Path,
    required_tenant: Option<&Id>,
    tenants: &[KnownTenant],
    file: &Path,
) -> Result<(), End> {
    let store = VerifiedPcs::load(store_path, required_tenant)?;
    let incoming = VerifiedPcs::load(file, None)?;
    if incoming.pcs.is_empty() {
        return Err(format!("{} holds no verified PCs.", file.display()).into());
    }
    screen.print(
        "WARNING: Import verified PCs ONLY from files collected from the PCs themselves (ownrmm-agent trust show) \
         or your own records — NEVER from the OwnRMM server.",
    )?;

    let filtered: Vec<VerifiedPc> = if let Some(required) = required_tenant {
        let mut kept = Vec::new();
        let mut skipped_other_tenant = 0_usize;
        for entry in incoming.pcs {
            if entry.tenant_id == *required {
                kept.push(entry);
            } else {
                skipped_other_tenant += 1;
            }
        }
        if skipped_other_tenant > 0 {
            screen.print(&format!(
                "Skipped {skipped_other_tenant} entr{} for other tenants.",
                if skipped_other_tenant == 1 { "y" } else { "ies" }
            ))?;
        }
        if kept.is_empty() {
            return Err(format!(
                "No entries in {} match this root key's tenant {required}. Nothing was imported.",
                file.display()
            )
            .into());
        }
        kept
    } else {
        let known_ids: BTreeSet<Id> =
            tenants.iter().filter_map(|t| t.anchor().map(|a| a.tenant_id().clone())).collect();
        for entry in &incoming.pcs {
            if !known_ids.contains(&entry.tenant_id) {
                return Err(format!(
                    "Import contains tenant {}, which this tool does not know. Run ownrmm-cli signing add-tenant \
                     first. Nothing was imported.",
                    entry.tenant_id
                )
                .into());
            }
        }
        incoming.pcs
    };

    let mut merged_pcs = store.pcs.clone();
    let mut added: Vec<VerifiedPc> = Vec::new();
    let mut enriched: Vec<VerifiedPc> = Vec::new();
    let mut skipped_identical = 0_usize;

    for cand in filtered {
        let existing_pin_idx =
            merged_pcs.iter().position(|entry| entry.tenant_id == cand.tenant_id && entry.pin_code == cand.pin_code);
        if let Some(idx) = existing_pin_idx {
            let existing = &merged_pcs[idx];
            let identical = same_name(&existing.hostname, &cand.hostname)
                && existing.device_id == cand.device_id
                && existing.device_key == cand.device_key
                && existing.note == cand.note;
            if identical {
                skipped_identical += 1;
                continue;
            }
            // Enrich a matching pre-pinned unbound entry when the import supplies valid matching (device_id, device_key).
            let can_enrich = existing.device_id.is_none()
                && existing.device_key.is_none()
                && cand.device_id.is_some()
                && cand.device_key.is_some()
                && same_name(&existing.hostname, &cand.hostname)
                && (existing.note == cand.note || existing.note.is_none());
            if can_enrich {
                let mut updated = existing.clone();
                updated.device_id = cand.device_id.clone();
                updated.device_key = cand.device_key;
                if updated.note.is_none() {
                    updated.note = cand.note.clone();
                }
                merged_pcs[idx] = updated.clone();
                enriched.push(updated);
                continue;
            }
            return Err(format!(
                "Import conflict for pin {} ({}): differs from existing verified PC. Nothing was imported.",
                cand.pin_code,
                one_line(&cand.hostname)
            )
            .into());
        }
        // Check device_id/device_key conflicts against other entries.
        if let Some(dev_id) = &cand.device_id
            && merged_pcs
                .iter()
                .any(|entry| entry.tenant_id == cand.tenant_id && entry.device_id.as_ref() == Some(dev_id))
        {
            return Err(format!(
                "Import conflict: device_id {dev_id} is already pinned to another PC. Nothing was imported."
            )
            .into());
        }
        if let Some(dev_key) = cand.device_key
            && merged_pcs.iter().any(|entry| entry.tenant_id == cand.tenant_id && entry.device_key == Some(dev_key))
        {
            return Err("Import conflict: a device_key is already pinned to another PC. Nothing was imported.".into());
        }
        merged_pcs.push(cand.clone());
        added.push(cand);
    }

    // Validate the whole merged result atomically (enforces 10,000 cap + shared-hostname distinct notes).
    let merged = VerifiedPcs::validate(merged_pcs, required_tenant)
        .map_err(|problem| format!("Import refused: {problem} Nothing was imported."))?;

    if added.is_empty() && enriched.is_empty() {
        screen.print(&format!("All {skipped_identical} entries are already present. Nothing changed."))?;
        return Ok(());
    }

    let mut rows = vec![Row::own(format!(
        "Ready to import: {} new, {} enriched, {} unchanged.",
        added.len(),
        enriched.len(),
        skipped_identical
    ))];
    for entry in &added {
        rows.push(describe_entry_row("  + ", entry));
    }
    for entry in &enriched {
        rows.push(describe_entry_row("  ~ ", entry));
    }
    show(screen, &rows)?;
    if !agrees(screen, "Import these verified PCs?")? {
        return Err(End::Nothing);
    }
    merged.save(store_folder, store_path, required_tenant)?;
    let done = format!("Imported {} new and {} enriched verified PCs.", added.len(), enriched.len());
    after_commit(screen.print(&done), || format!("{done} The terminal could not show the rest."))
}
