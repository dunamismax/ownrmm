//! Which Windows update may install (`docs/spec/patching.md`, `WU-48` to `WU-64`, `WU-96`, `WU-119`).
//!
//! Three steps, each pure. [`compile_windows_update`] folds the policies and the decisions of every level into one
//! family. [`UpdateSettings`] is what a device makes of it, with the cautious reading of whatever it does not know.
//! [`decide`] says for each update that a scan offered whether it may install, and what decided that. The agent acts on
//! the answer and the server explains it with the same function.
//!
//! **An agent that ships acts on none of it before `P3.2d5`** (`WU-4`). An eligible update still has to pass every check of `WU-41`.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::DecodeError;
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::patch::{
    AttentionReason, Classification, EvidenceKind, MAX_UNKNOWN_SETTINGS, Moment, OfferedUpdate, PatchDecision,
    ReleaseEvidence, SourceKind, UpdateIdentity, is_setting_name, snapshot_stale_after_ms,
};
use ownrmm_proto::policy::{
    ApprovalLimit, AutomaticUpdating, AwaySessions, CascadePlaces, CompiledWindowsUpdateSettings, DecisionSource,
    EnforcementMode, Inclusion, LicenceTerms, MAX_UPDATE_DECISIONS, MaintenanceWindow, MergedDecision, MergedScalar,
    MeteredDownloads, PolicyLevel, PolicyValue, ProvenanceSource, RestartPolicy, RingApproval, ScalarOverride,
    UnknownPolicyValue, UpdateDecision, UpdateKey, WINDOWS_UPDATE_BUILTIN_VERSION, WINDOWS_UPDATE_FAMILY,
    WiderDecision, WindowsUpdatePolicyDocument,
};

use crate::CompileError;
use crate::defender::{PolicyLayer, Sets, SourceDocument, collect_scalar, order_layers};
use crate::fold::{FoldMode, fold_choice};
use crate::windows::longest_period_minutes;

const DAY_MS: u64 = 86_400_000;
/// The shortest time in which a machine can install, restart and install again (`WU-119`): the 40 minutes that settle
/// nothing after a start, and the 30 that an install needs.
const SECOND_INSTALL_MINUTES: u64 = 70;
/// 2015-07-29, the day Windows 10 was released: no evidence can be older (`WU-48`).
const OLDEST_EVIDENCE_MS: u64 = 1_438_128_000_000;
/// How far ahead of the server's time evidence may be (`WU-48`).
const EVIDENCE_AHEAD_MS: u64 = 300_000;
const RING_WAIT_DAYS: &str = "ring_wait_days";
const RING_APPROVAL: &str = "ring_approval";

// ---------------------------------------------------------------------------------------------------------
// The cascade (WU-52 to WU-55, WU-61, PR-194)
// ---------------------------------------------------------------------------------------------------------

impl SourceDocument for WindowsUpdatePolicyDocument {
    fn check(&self) -> Result<(), DecodeError> {
        self.validate()
    }
}

/// One assigned policy of this family.
pub type WindowsUpdateLayer = PolicyLayer<WindowsUpdatePolicyDocument>;

/// One decision that applies to a device (`WU-59` to `WU-62`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionLayer {
    /// What it is about.
    pub key: UpdateKey,
    /// Where it was made.
    pub source: DecisionSource,
    /// What it says, and whether it binds narrower levels.
    pub decision: ScalarOverride<UpdateDecision>,
}

/// Everything that one device's `windows_update` family is compiled from, in any order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsUpdateInput {
    /// The device's ring (`WU-55`).
    pub ring: DeviceRing,
    /// The policies.
    pub layers: Vec<WindowsUpdateLayer>,
    /// The decisions.
    pub decisions: Vec<DecisionLayer>,
}

pub(crate) const fn ring_name(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

/// The classifications that a policy names, each with its built-in value (`WU-53`).
fn built_in_classifications() -> impl Iterator<Item = (Classification, Inclusion)> {
    Classification::ALL.iter().filter_map(|kind| {
        let value = match kind {
            Classification::CriticalUpdates
            | Classification::SecurityUpdates
            | Classification::UpdateRollups
            | Classification::Updates
            | Classification::ServicePacks => Inclusion::Include,
            Classification::Application
            | Classification::Connectors
            | Classification::DefinitionUpdates
            | Classification::DeveloperKits
            | Classification::FeaturePacks
            | Classification::Guidance
            | Classification::Tools
            | Classification::Upgrades => Inclusion::Exclude,
            Classification::Unknown => return None,
        };
        Some((*kind, value))
    })
}

const fn built_in_wait_days(ring: DeviceRing) -> u64 {
    match ring {
        DeviceRing::Canary => 0,
        DeviceRing::Standard => 7,
        DeviceRing::Critical => 14,
    }
}

/// Folds one device's family, and names the policies that entered it in the order of the cascade (`PR-168`).
///
/// [`FoldMode::IgnoreLocks`] gives the values as if no level had locked any, for the comparison of `WU-58`.
///
/// # Errors
///
/// [`CompileError`] for an invalid or doubled policy, level, tag or decision, or more than 512 decisions (`WU-97`).
pub fn compile_windows_update(
    device_id: &Id,
    input: &WindowsUpdateInput,
    mode: FoldMode,
) -> Result<(Box<CompiledWindowsUpdateSettings>, Vec<ProvenanceSource>), CompileError> {
    fold_windows_update(device_id, input, mode, Sets::Bounded)
}

pub(crate) fn fold_windows_update(
    device_id: &Id,
    input: &WindowsUpdateInput,
    mode: FoldMode,
    sets: Sets,
) -> Result<(Box<CompiledWindowsUpdateSettings>, Vec<ProvenanceSource>), CompileError> {
    let built_in = &ProvenanceSource::builtin(WINDOWS_UPDATE_BUILTIN_VERSION);
    let layers = order_layers(&input.layers, device_id)?;
    let ring = ring_name(input.ring);
    let elsewhere = |level: PolicyLevel, target: Option<&str>| level == PolicyLevel::Ring && target != Some(ring);
    if layers.iter().any(|layer| elsewhere(layer.source.level, layer.source.target.as_deref())) {
        return Err(CompileError::InvalidLayerSource(DecodeError::Invalid));
    }

    macro_rules! choice {
        ($setting:ident, $value:expr) => {
            fold_choice($value, built_in, &collect_scalar(&layers, |document| document.$setting.as_ref()), mode)
        };
    }
    macro_rules! choice_of {
        ($map:ident, $key:expr, $value:expr) => {
            fold_choice($value, built_in, &collect_scalar(&layers, |document| document.$map.get(&$key)), mode)
        };
    }
    let rings = DeviceRing::ALL;
    let settings = CompiledWindowsUpdateSettings {
        ring: PolicyValue::Known(input.ring),
        enforcement_mode: choice!(enforcement_mode, EnforcementMode::Observe),
        scan_interval_hours: choice!(scan_interval_hours, 22),
        windows_automatic_updates: choice!(windows_automatic_updates, AutomaticUpdating::Hold),
        optional_updates: choice!(optional_updates, Inclusion::Exclude),
        maintenance_windows: choice!(maintenance_windows, Vec::new()),
        restart_policy: choice!(restart_policy, RestartPolicy::Suppress),
        notice_minutes: choice!(notice_minutes, 30),
        snooze_minutes: choice!(snooze_minutes, 60),
        snooze_limit: choice!(snooze_limit, 3),
        notice_message: choice!(notice_message, String::new()),
        away_sessions: choice!(away_sessions, AwaySessions::Wait),
        metered_downloads: choice!(metered_downloads, MeteredDownloads::Pause),
        minimum_free_disk_mb: choice!(minimum_free_disk_mb, 10_240),
        licence_terms: choice!(licence_terms, LicenceTerms::NeedsAttention),
        classifications: built_in_classifications()
            .map(|(kind, value)| (kind.as_str().to_owned(), choice_of!(classifications, kind, value)))
            .collect(),
        ring_wait_days: rings
            .iter()
            .map(|r| (ring_name(*r).to_owned(), choice_of!(ring_wait_days, *r, built_in_wait_days(*r))))
            .collect(),
        ring_approval: rings
            .iter()
            .map(|r| (ring_name(*r).to_owned(), choice_of!(ring_approval, *r, RingApproval::Automatic)))
            .collect(),
        update_decisions: fold_decisions(device_id, ring, &layers, &input.decisions, mode, sets)?,
        unknown_settings: BTreeMap::new(),
    };
    let sources = std::iter::once(built_in.clone()).chain(layers.iter().map(|layer| layer.source.clone()));
    Ok((Box::new(settings), sources.collect()))
}

/// Folds the decisions key by key (`WU-61`). There is no built-in one, so the widest level that has one begins.
fn fold_decisions(
    device_id: &Id,
    ring: &str,
    policies: &[&WindowsUpdateLayer],
    decisions: &[DecisionLayer],
    mode: FoldMode,
    sets: Sets,
) -> Result<BTreeMap<String, MergedDecision>, CompileError> {
    let mut by_key: BTreeMap<String, Vec<(DecisionSource, ScalarOverride<UpdateDecision>)>> = BTreeMap::new();
    // The device is in one place, and its policies and its decisions agree on it. The agent checks the same.
    let mut places = CascadePlaces::default();
    if !policies.iter().all(|layer| places.add(&layer.source)) {
        return Err(CompileError::InvalidLayerSource(DecodeError::Invalid));
    }
    for DecisionLayer { key, source, decision } in decisions {
        let elsewhere = source.level == PolicyLevel::Ring && source.target.as_deref() != Some(ring);
        let fits = source.validate(device_id).is_ok() && decision.value.fits(key);
        if elsewhere || !fits || !places.add(&source.as_provenance()) {
            return Err(CompileError::InvalidDecision(key.to_string()));
        }
        by_key.entry(key.to_string()).or_default().push((source.clone(), decision.clone()));
    }
    let place = |source: &DecisionSource| (source.level, source.tag_priority.unwrap_or(0));
    let mut folded = BTreeMap::new();
    for (key, mut levels) in by_key {
        levels.sort_by_key(|(source, _)| place(source));
        if levels.windows(2).any(|pair| matches!(pair, [(a, _), (b, _)] if place(a) == place(b))) {
            return Err(CompileError::InvalidDecision(key));
        }
        let Some((widest, first)) = levels.first().cloned() else { continue };
        let mut merged = fold_choice(first.value, &widest, &levels, mode);
        let otherwise = behind(&merged, &levels);
        // What a lock voids says nothing to a device, and would make a policy grow without a bound under a global lock
        // (`WU-126`). The server shows it from the decisions themselves.
        merged.refused.clear();
        folded.insert(key, MergedDecision { merged, otherwise });
    }
    let (count, limit) = (folded.len(), MAX_UPDATE_DECISIONS);
    if mode == FoldMode::EnforceLocks && sets == Sets::Bounded && count > limit {
        let (family, setting) = (WINDOWS_UPDATE_FAMILY, "update_decisions");
        return Err(CompileError::SetLimitExceeded { family, setting, count, limit });
    }
    Ok(folded)
}

/// The wider decisions that an approval leaves something to (`WU-61`): it replaces them only for what it covers. Without
/// them, an old approval on a device would hide its tenant's hold on the next revision.
pub(crate) fn behind(
    merged: &MergedScalar<PolicyValue<UpdateDecision>, DecisionSource>,
    levels: &[(DecisionSource, ScalarOverride<UpdateDecision>)],
) -> Vec<WiderDecision> {
    let refused = |source: &DecisionSource| merged.refused.iter().any(|refused| refused.source == *source);
    let mut otherwise = Vec::new();
    let mut heard = merged.value.as_known().is_some_and(|value| !value.stops());
    for (source, entry) in levels.iter().rev().filter(|(source, _)| *source != merged.source && !refused(source)) {
        if heard {
            otherwise.push(WiderDecision { value: PolicyValue::Known(entry.value), source: source.clone() });
            heard = !entry.value.stops();
        }
    }
    otherwise
}

// ---------------------------------------------------------------------------------------------------------
// What a device makes of it (WU-54)
// ---------------------------------------------------------------------------------------------------------

/// What the device's own ring asks of an update (`WU-55`, `WU-56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingRule {
    /// An update installs by itself this many days after its release.
    After(u64),
    /// Each update needs an approval, and this setting is why.
    Manual(&'static str),
}

/// How OwnRMM restarts the machine by policy (`WU-74`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartRules {
    /// When. [`RestartPolicy::Suppress`] too if any value that the notice promises is not known.
    pub policy: RestartPolicy,
    /// What the notice promises, if all of it is known. An operator's restart needs it as well (`WU-93`).
    pub notice: Option<NoticeRules>,
    /// What becomes of somebody who is signed in and away.
    pub away_sessions: AwaySessions,
}

/// What a notice promises (`WU-73`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeRules {
    /// How long it is shown, in minutes.
    pub minutes: u64,
    /// How long a snooze lasts, in minutes.
    pub snooze_minutes: u64,
    /// How many snoozes there are.
    pub snooze_limit: u64,
    /// What it says beside its standard text.
    pub message: String,
}

/// What one decision means to this device.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Meaning {
    Approve(ApprovalLimit),
    Hold,
    Decline,
}

/// What the levels say about one key, from the narrowest on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownKey {
    key: UpdateKey,
    says: Vec<(Meaning, DecisionSource)>,
}

impl KnownKey {
    /// The first level that speaks about an update with this key: an approval only about what it covers (`WU-62`).
    fn speaks(&self, update: &OfferedUpdate, released_ms: Option<u64>) -> Option<&(Meaning, DecisionSource)> {
        self.covering(update, released_ms).next()
    }

    /// Every level that has something to say about it.
    fn covering(
        &self,
        update: &OfferedUpdate,
        released_ms: Option<u64>,
    ) -> impl Iterator<Item = &(Meaning, DecisionSource)> {
        let (matches, revision) = (self.key.matches(update), update.identity.revision());
        self.says.iter().filter(move |(meaning, _)| {
            matches
                && match meaning {
                    Meaning::Hold | Meaning::Decline => true,
                    Meaning::Approve(ApprovalLimit::ThroughRevision(last)) => revision <= *last,
                    Meaning::Approve(ApprovalLimit::ReleasedThroughMs(last)) => {
                        released_ms.is_some_and(|at| at <= *last)
                    }
                }
        })
    }
}

/// The effective settings of a device, with the cautious reading of what it does not know (`WU-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSettings {
    /// Whether the policy says that the agent acts (`WU-4`).
    pub enforce: bool,
    /// What becomes of Windows' own automatic updating. `None` if it is not known, or if the mode is not: then nothing is
    /// written and nothing is taken back (`WU-16`).
    pub automatic_updates: Option<AutomaticUpdating>,
    /// Hours between two scans.
    pub scan_interval_hours: u64,
    /// The windows. None if any part of any window is not known.
    pub windows: Vec<MaintenanceWindow>,
    /// Restarts by policy.
    pub restarts: RestartRules,
    /// Whether a download may use a connection that costs money.
    pub metered_downloads: bool,
    /// The free space that a download and an install need, in megabytes. `None` if it is not known: then there is neither.
    pub minimum_free_disk_mb: Option<u64>,
    /// Whether the operator accepts licence terms.
    pub accept_licences: bool,
    /// What the device's ring asks for.
    pub ring: RingRule,
    /// Names of settings that are not known or have a value that is not, ascending, at most 32 (`PR-192`).
    pub unknown_settings: Vec<String>,
    optional_updates: bool,
    included: BTreeSet<Classification>,
    decisions: Vec<KnownKey>,
    /// A decision whose key has a form that this version does not know. It may mean any update.
    unknown_key: Option<(String, DecisionSource)>,
}

/// Collects the names of settings with a value that this version does not know.
#[derive(Default)]
struct Unknown(BTreeSet<String>);

impl Unknown {
    fn known<T: Clone, S>(&mut self, setting: &str, merged: &MergedScalar<PolicyValue<T>, S>) -> Option<T> {
        let known = merged.value.as_known().cloned();
        if known.is_none() {
            self.0.insert(setting.to_owned());
        }
        known
    }
}

impl UpdateSettings {
    /// The built-in notice promise when no Windows Update policy reaches a PC (`WU-53`, `WU-93`, `Q-240`).
    #[must_use]
    pub fn builtin_notice() -> NoticeRules {
        NoticeRules { minutes: 30, snooze_minutes: 60, snooze_limit: 3, message: String::new() }
    }

    /// Reads a compiled family. `None` is a device without one: it takes the built-in values, and has no ring (`WU-63`).
    #[must_use]
    pub fn of(settings: Option<&CompiledWindowsUpdateSettings>) -> Self {
        settings.map_or_else(Self::without_policy, Self::read)
    }

    fn without_policy() -> Self {
        Self {
            enforce: false,
            automatic_updates: None,
            scan_interval_hours: 22,
            windows: Vec::new(),
            restarts: RestartRules { policy: RestartPolicy::Suppress, notice: None, away_sessions: AwaySessions::Wait },
            metered_downloads: false,
            minimum_free_disk_mb: Some(10_240),
            accept_licences: false,
            ring: RingRule::Manual("ring"),
            unknown_settings: Vec::new(),
            optional_updates: false,
            included: built_in_classifications()
                .filter(|(_, value)| *value == Inclusion::Include)
                .map(|(kind, _)| kind)
                .collect(),
            decisions: Vec::new(),
            unknown_key: None,
        }
    }

    fn read(settings: &CompiledWindowsUpdateSettings) -> Self {
        // Each member is taken apart, so that a setting that is added and not read here is an error.
        let CompiledWindowsUpdateSettings {
            ring,
            enforcement_mode,
            scan_interval_hours,
            windows_automatic_updates,
            optional_updates,
            maintenance_windows,
            restart_policy,
            notice_minutes,
            snooze_minutes,
            snooze_limit,
            notice_message,
            away_sessions,
            metered_downloads,
            minimum_free_disk_mb,
            licence_terms,
            classifications,
            ring_wait_days,
            ring_approval,
            update_decisions,
            unknown_settings,
        } = settings;
        let mut unknown = Unknown(unknown_settings.keys().cloned().collect());

        let mode = unknown.known("enforcement_mode", enforcement_mode);
        let automatic_updates = unknown.known("windows_automatic_updates", windows_automatic_updates);

        let policy = unknown.known("restart_policy", restart_policy);
        let minutes = unknown.known("notice_minutes", notice_minutes);
        let snooze_length = unknown.known("snooze_minutes", snooze_minutes);
        let limit = unknown.known("snooze_limit", snooze_limit);
        let message = unknown.known("notice_message", notice_message);
        let notice = match (minutes, snooze_length, limit, message) {
            (Some(minutes), Some(snooze_minutes), Some(snooze_limit), Some(message)) => {
                Some(NoticeRules { minutes, snooze_minutes, snooze_limit, message })
            }
            _ => None,
        };
        let restarts = RestartRules {
            policy: policy.filter(|_| notice.is_some()).unwrap_or(RestartPolicy::Suppress),
            notice,
            away_sessions: unknown.known("away_sessions", away_sessions).unwrap_or(AwaySessions::Wait),
        };

        let mut included = BTreeSet::new();
        for (name, merged) in classifications {
            let value = unknown.known("classifications", merged);
            match Classification::parse(name) {
                Some(kind) if value == Some(Inclusion::Include) => {
                    included.insert(kind);
                }
                Some(_) => {}
                None => {
                    unknown.0.insert("classifications".to_owned());
                }
            }
        }

        // Every value is looked at, so that one of another ring that is not known is reported too.
        let known_ring = |name: &str| DeviceRing::ALL.iter().any(|ring| ring_name(*ring) == name);
        let own = ring.as_known().map(|ring| ring_name(*ring));
        let (mut approval, mut wait) = (None, None);
        for (name, merged) in ring_approval {
            let value = unknown.known(RING_APPROVAL, merged);
            if own == Some(name.as_str()) {
                approval = value;
            } else if !known_ring(name) {
                unknown.0.insert(RING_APPROVAL.to_owned());
            }
        }
        for (name, merged) in ring_wait_days {
            let value = unknown.known(RING_WAIT_DAYS, merged);
            if own == Some(name.as_str()) {
                wait = value;
            } else if !known_ring(name) {
                unknown.0.insert(RING_WAIT_DAYS.to_owned());
            }
        }
        let ring = match (own, approval, wait) {
            (None, ..) => {
                unknown.0.insert("ring".to_owned());
                RingRule::Manual("ring")
            }
            (_, Some(RingApproval::Automatic), Some(days)) => RingRule::After(days),
            (_, Some(RingApproval::Automatic), None) => RingRule::Manual(RING_WAIT_DAYS),
            (_, Some(RingApproval::Manual) | None, _) => RingRule::Manual(RING_APPROVAL),
        };

        let mut decisions = Vec::new();
        let mut unknown_key = None;
        for (key, decision) in update_decisions {
            if decision.in_order().any(|(value, _)| value.as_known().is_none()) {
                unknown.0.insert("update_decisions".to_owned());
            }
            let Ok(known_key) = UpdateKey::parse(key) else {
                // An approval that cannot be matched allows nothing. Anything else may be meant for any update.
                let stops = decision.in_order().find(|(value, _)| !says_approve(value));
                if unknown_key.is_none() {
                    unknown_key = stops.map(|(_, source)| (key.clone(), source.clone()));
                }
                continue;
            };
            let meaning = |value: &PolicyValue<UpdateDecision>| match value.as_known() {
                Some(UpdateDecision::Approve(limit)) => Meaning::Approve(*limit),
                Some(UpdateDecision::Decline) => Meaning::Decline,
                Some(UpdateDecision::Hold) | None => Meaning::Hold,
            };
            let says = decision.in_order().map(|(value, source)| (meaning(value), source.clone())).collect();
            decisions.push(KnownKey { key: known_key, says });
        }

        let scan_interval_hours = unknown.known("scan_interval_hours", scan_interval_hours).unwrap_or(22);
        let windows = unknown.known("maintenance_windows", maintenance_windows).unwrap_or_default();
        let metered = unknown.known("metered_downloads", metered_downloads);
        let minimum_free_disk_mb = unknown.known("minimum_free_disk_mb", minimum_free_disk_mb);
        let licences = unknown.known("licence_terms", licence_terms);
        let optional = unknown.known("optional_updates", optional_updates);
        Self {
            enforce: mode == Some(EnforcementMode::Enforce),
            automatic_updates: mode.and(automatic_updates),
            scan_interval_hours,
            windows,
            restarts,
            metered_downloads: metered == Some(MeteredDownloads::Allow),
            minimum_free_disk_mb,
            accept_licences: licences == Some(LicenceTerms::Accept),
            ring,
            unknown_settings: unknown
                .0
                .into_iter()
                .filter(|name| is_setting_name(name))
                .take(MAX_UNKNOWN_SETTINGS)
                .collect(),
            optional_updates: optional == Some(Inclusion::Include),
            included,
            decisions,
            unknown_key,
        }
    }
}

/// Whether a decision for a key of an unknown form is an approval, which then allows nothing (`WU-54`).
pub(crate) fn says_approve(value: &PolicyValue<UpdateDecision>) -> bool {
    match value {
        PolicyValue::Known(decision) => matches!(decision, UpdateDecision::Approve(_)),
        PolicyValue::Unknown(UnknownPolicyValue::Other(Value::Object(map))) => {
            map.get("decision") == Some(&Value::Str("approve".to_owned()))
        }
        PolicyValue::Unknown(_) => false,
    }
}

// ---------------------------------------------------------------------------------------------------------
// The decision for one update (WU-48 to WU-50, WU-62, WU-63)
// ---------------------------------------------------------------------------------------------------------

/// One update that a scan offered, and whether something about it could not be read (`WU-37`, `WU-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offer<'a> {
    /// The update. Its `decision` and `eligible_at_ms` are not looked at.
    pub update: &'a OfferedUpdate,
    /// A property that decides could not be read.
    pub unreadable: bool,
}

/// What [`decide`] looks at beside the policy.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The updates of the last snapshot.
    pub offered: &'a [Offer<'a>],
    /// Where that snapshot came from. A release date counts only if a source of this kind can give it (`WU-48`).
    pub source: SourceKind,
    /// What each update replaces, by `UpdateID`, as far as this machine has seen it. What an offered update says itself
    /// need not be here.
    pub replaces: &'a BTreeMap<Id, BTreeSet<Id>>,
    /// The updates whose install is verified on this machine. One that is offered again does not count.
    pub verified: &'a BTreeSet<Id>,
    /// The updates with an install that is not settled: one that waits for its restart, or for a search to say what came
    /// of it. They count until that is known.
    pub unsettled: &'a BTreeSet<Id>,
    /// The server's time as the caller knows it. `None` while it is uncertain (`PR-146`).
    pub now_ms: Option<u64>,
}

/// What decided about an update (`WU-64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// OwnRMM never installs it: a beta or a feature update (`WU-2`).
    NeverInstalled,
    /// Nobody knows what kind of update it is (`WU-8`).
    UnknownClassification,
    /// Something about it could not be read (`WU-37`).
    Unreadable,
    /// The decision for this key, and where it was made.
    Key(String, DecisionSource),
    /// This update replaces it.
    ReplacedBy(Id),
    /// This setting.
    Setting(&'static str),
    /// It has no release date that can be used (`WU-49`).
    NoEvidence,
}

/// The decision for one update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    /// The decision.
    pub decision: PatchDecision,
    /// When the ring's wait ends, for an update that waits.
    pub eligible_at_ms: Option<u64>,
    /// What decided.
    pub cause: Cause,
}

impl Decided {
    const fn because(decision: PatchDecision, cause: Cause) -> Self {
        Self { decision, eligible_at_ms: None, cause }
    }

    /// Whether an operator may ask for this update by name (`WU-92`): none of lines 1 to 6 of `WU-63` decided. It still
    /// has to pass the checks of `WU-41`.
    #[must_use]
    pub const fn may_be_asked_for(&self) -> bool {
        match self.decision {
            PatchDecision::Held | PatchDecision::Declined | PatchDecision::Superseded => false,
            PatchDecision::Excluded => matches!(self.cause, Cause::Setting(_)),
            PatchDecision::Eligible
            | PatchDecision::AwaitingApproval
            | PatchDecision::ReleaseUnknown
            | PatchDecision::Waiting => true,
        }
    }
}

/// How far ahead of the server's time an observation may be (`DF-65`).
const OBSERVATION_AHEAD_MS: u64 = 300_000;

/// Whether a snapshot is current (`WU-25`): both its receipt and its observation are younger than two missed scans. One that
/// was observed at a time that the device's own clock gave, or that lies ahead, is not.
#[must_use]
pub const fn is_snapshot_current(observed: Moment, received_ms: u64, now_ms: u64, scan_interval_hours: u64) -> bool {
    let limit = scan_interval_hours.saturating_mul(snapshot_stale_after_ms(1));
    let is_ambiguous = !matches!(observed.time_source, InventoryTimeSource::ServerEstimate)
        || observed.at_ms > now_ms.saturating_add(OBSERVATION_AHEAD_MS)
        || observed.at_ms > received_ms.saturating_add(OBSERVATION_AHEAD_MS);
    !is_ambiguous && now_ms.saturating_sub(received_ms) < limit && now_ms.saturating_sub(observed.at_ms) < limit
}

/// The time of the release, if it can be believed (`WU-48`, item 4).
pub(crate) fn released_at(update: &OfferedUpdate, source: SourceKind, now_ms: Option<u64>) -> Option<u64> {
    let ReleaseEvidence { kind, at_ms } = update.evidence?;
    let given = match source {
        SourceKind::WindowsUpdate | SourceKind::MicrosoftUpdate => kind == EvidenceKind::Published,
        SourceKind::Wsus => kind == EvidenceKind::ServerDeployed,
        SourceKind::Other | SourceKind::Unknown => false,
    };
    let too_far = now_ms.is_some_and(|now| at_ms > now.saturating_add(EVIDENCE_AHEAD_MS));
    (given && at_ms >= OLDEST_EVIDENCE_MS && !too_far).then_some(at_ms)
}

impl UpdateSettings {
    /// Lines 1 to 5 of `WU-63`: what stops an update whatever else is true.
    fn ruled_out(&self, offer: &Offer<'_>, released_ms: Option<u64>) -> Option<Decided> {
        let update = offer.update;
        let because = |decision, cause| Some(Decided::because(decision, cause));
        if update.beta || update.classification == Classification::Upgrades {
            return because(PatchDecision::Excluded, Cause::NeverInstalled);
        }
        if update.classification == Classification::Unknown {
            return because(PatchDecision::Excluded, Cause::UnknownClassification);
        }
        if update.kbs.truncated || offer.unreadable {
            return because(PatchDecision::Held, Cause::Unreadable);
        }
        if let Some((key, source)) = &self.unknown_key {
            return because(PatchDecision::Held, Cause::Key(key.clone(), source.clone()));
        }
        if let Some(declined) = self.said(update, released_ms, |meaning| *meaning == Meaning::Decline) {
            return because(PatchDecision::Declined, declined);
        }
        let held = self.said(update, released_ms, |meaning| *meaning == Meaning::Hold)?;
        because(PatchDecision::Held, held)
    }

    /// The first key, in the order of its text, whose decision about this update is of a kind.
    fn said(
        &self,
        update: &OfferedUpdate,
        released_ms: Option<u64>,
        wanted: impl Fn(&Meaning) -> bool,
    ) -> Option<Cause> {
        self.decisions.iter().find_map(|decision| {
            let (meaning, source) = decision.speaks(update, released_ms)?;
            wanted(meaning).then(|| Cause::Key(decision.key.to_string(), source.clone()))
        })
    }

    /// Every approval that covers this update, by identifier and version, one behind another included. After three failed
    /// installs a new one lets it be tried again: one that was not here at the third (`WU-36`).
    #[must_use]
    pub fn approvals(&self, update: &OfferedUpdate, source: SourceKind, now_ms: Option<u64>) -> BTreeSet<(Id, u64)> {
        let released = released_at(update, source, now_ms);
        self.decisions
            .iter()
            .flat_map(|decision| decision.covering(update, released))
            .filter(|(meaning, _)| matches!(meaning, Meaning::Approve(_)))
            .map(|(_, source)| (source.decision_id.clone(), source.decision_version))
            .collect()
    }

    /// Lines 7 to 12.
    fn allowed(&self, update: &OfferedUpdate, released_ms: Option<u64>, now_ms: Option<u64>) -> Decided {
        if let Some(approval) = self.said(update, released_ms, |meaning| matches!(meaning, Meaning::Approve(_))) {
            return Decided::because(PatchDecision::Eligible, approval);
        }
        if update.optional && !self.optional_updates {
            return Decided::because(PatchDecision::Excluded, Cause::Setting("optional_updates"));
        }
        if !self.included.contains(&update.classification) {
            return Decided::because(PatchDecision::Excluded, Cause::Setting("classifications"));
        }
        let days = match self.ring {
            RingRule::Manual(setting) => {
                return Decided::because(PatchDecision::AwaitingApproval, Cause::Setting(setting));
            }
            RingRule::After(days) => days,
        };
        let Some(released) = released_ms else {
            return Decided::because(PatchDecision::ReleaseUnknown, Cause::NoEvidence);
        };
        // The wait is elapsed time and no number of calendar days (`WU-56`).
        let ends_ms = released.saturating_add(days.saturating_mul(DAY_MS));
        let cause = Cause::Setting(RING_WAIT_DAYS);
        if now_ms.is_some_and(|now| now >= ends_ms) {
            Decided::because(PatchDecision::Eligible, cause)
        } else {
            Decided { decision: PatchDecision::Waiting, eligible_at_ms: Some(ends_ms), cause }
        }
    }

    /// Whether a person has to do something before this update can install (`WU-42`, `WU-50`).
    fn needs_attention(&self, update: &OfferedUpdate) -> bool {
        match update.attention {
            // It ends by itself.
            None | Some(AttentionReason::LowDisk) => false,
            Some(AttentionReason::LicenceTerms) => !self.accept_licences,
            Some(AttentionReason::UserInput | AttentionReason::HiddenLocally | AttentionReason::RepeatedFailure) => {
                true
            }
        }
    }
}

/// Decides about every update that is offered (`WU-63`).
#[must_use]
pub fn decide(settings: &UpdateSettings, evidence: &Evidence<'_>) -> BTreeMap<UpdateIdentity, Decided> {
    // Without line 6 first: whether an update stands for those it replaces depends on nothing that replaces it.
    let mut decided: BTreeMap<UpdateIdentity, (Decided, bool)> = BTreeMap::new();
    let mut standing: BTreeSet<&Id> = BTreeSet::new();
    let offered: BTreeSet<&Id> = evidence.offered.iter().map(|offer| offer.update.identity.update_id()).collect();
    for offer in evidence.offered {
        let update = offer.update;
        let released_ms = released_at(update, evidence.source, evidence.now_ms);
        let (one, final_answer) = match settings.ruled_out(offer, released_ms) {
            Some(ruled_out) => (ruled_out, true),
            None => (settings.allowed(update, released_ms, evidence.now_ms), false),
        };
        if one.decision == PatchDecision::Eligible && !settings.needs_attention(update) {
            standing.insert(update.identity.update_id());
        }
        decided.insert(update.identity.clone(), (one, final_answer));
    }
    // One that is offered again is missing, whatever was verified before.
    standing.extend(evidence.verified.iter().filter(|id| !offered.contains(id)));
    standing.extend(evidence.unsettled);

    let replaced = replaced_by(&standing, evidence);
    decided
        .into_iter()
        .map(|(identity, (one, final_answer))| {
            let by = replaced.get(identity.update_id()).filter(|_| !final_answer);
            let one =
                by.map_or(one, |by| Decided::because(PatchDecision::Superseded, Cause::ReplacedBy((*by).clone())));
            (identity, one)
        })
        .collect()
}

/// For each update that one of `standing` replaces, directly or through others, the one that does (`WU-50`).
fn replaced_by<'a>(standing: &BTreeSet<&'a Id>, evidence: &Evidence<'a>) -> BTreeMap<&'a Id, &'a Id> {
    let mut graph: BTreeMap<&Id, BTreeSet<&Id>> = BTreeMap::new();
    let kept = evidence.replaces.iter().flat_map(|(newer, older)| older.iter().map(move |older| (newer, older)));
    let own = evidence
        .offered
        .iter()
        .flat_map(|offer| offer.update.supersedes.iter().map(|older| (offer.update.identity.update_id(), older)));
    for (newer, older) in kept.chain(own) {
        graph.entry(newer).or_default().insert(older);
    }
    let circle = circles(&graph);
    let mut replaced: BTreeMap<&Id, &Id> = BTreeMap::new();
    for &origin in standing {
        let mut reached = BTreeSet::from([origin]);
        let mut open = vec![origin];
        while let Some(newer) = open.pop() {
            for &older in graph.get(newer).into_iter().flatten() {
                // A relation between two members of one circle counts for nothing.
                let same = circle.get(newer).is_some_and(|mark| circle.get(older) == Some(mark));
                if !same && reached.insert(older) {
                    replaced.entry(older).or_insert(origin);
                    open.push(older);
                }
            }
        }
    }
    replaced
}

/// Marks each update with the group of updates that can reach each other. One that is in no circle is alone in its group.
///
/// This is Kosaraju's algorithm without recursion, because a machine can report a chain of any length.
fn circles<'a>(graph: &BTreeMap<&'a Id, BTreeSet<&'a Id>>) -> BTreeMap<&'a Id, usize> {
    let mut back: BTreeMap<&Id, BTreeSet<&Id>> = BTreeMap::new();
    let mut all: BTreeSet<&Id> = BTreeSet::new();
    for (&newer, olders) in graph {
        all.insert(newer);
        for &older in olders {
            all.insert(older);
            back.entry(older).or_default().insert(newer);
        }
    }
    let mut finished = Vec::with_capacity(all.len());
    let mut visited = BTreeSet::new();
    for &start in &all {
        let mut stack = vec![(start, false)];
        while let Some((node, done)) = stack.pop() {
            if done {
                finished.push(node);
            } else if visited.insert(node) {
                stack.push((node, true));
                stack.extend(graph.get(node).into_iter().flatten().map(|next| (*next, false)));
            }
        }
    }
    let mut group = BTreeMap::new();
    for (mark, &start) in finished.iter().rev().enumerate() {
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            if group.contains_key(node) {
                continue;
            }
            group.insert(node, mark);
            stack.extend(back.get(node).into_iter().flatten());
        }
    }
    group
}

// ---------------------------------------------------------------------------------------------------------
// What the server says when something is saved (WU-96, WU-119)
// ---------------------------------------------------------------------------------------------------------

/// Something an operator should know about a policy that is saved (`WU-119`). None of these stops the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UpdatePolicyWarning {
    /// It enforces and has no window, so nothing installs.
    NoWindow,
    /// It restarts only in a window, and no window has room for the notice.
    NoRestartInWindow,
    /// After a restart in a window, nothing more installs in that window.
    OneInstallPerWindow,
    /// It installs and never restarts by policy.
    NeverRestarts,
}

impl UpdatePolicyWarning {
    /// Its name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoWindow => "no_window",
            Self::NoRestartInWindow => "no_restart_in_window",
            Self::OneInstallPerWindow => "one_install_per_window",
            Self::NeverRestarts => "never_restarts",
        }
    }
}

/// What to say about the settings that a device would get.
#[must_use]
pub fn update_policy_warnings(settings: &UpdateSettings) -> Vec<UpdatePolicyWarning> {
    if !settings.enforce {
        return Vec::new();
    }
    if settings.windows.is_empty() {
        return vec![UpdatePolicyWarning::NoWindow];
    }
    let longest = longest_period_minutes(&settings.windows);
    let restarts = &settings.restarts;
    let mut warnings = Vec::new();
    let notice = restarts.notice.as_ref().map_or(0, |notice| notice.minutes);
    if restarts.policy == RestartPolicy::WindowOnly && longest < notice.saturating_add(5) {
        warnings.push(UpdatePolicyWarning::NoRestartInWindow);
    }
    if restarts.policy == RestartPolicy::Suppress {
        warnings.push(UpdatePolicyWarning::NeverRestarts);
    } else if longest < SECOND_INSTALL_MINUTES {
        warnings.push(UpdatePolicyWarning::OneInstallPerWindow);
    }
    warnings
}

/// How a decision changes what wider levels say about the same key (`WU-96`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuterEffect {
    /// More may install.
    Widens,
    /// Less may install.
    Narrows,
    /// The same may install.
    Same,
}

impl OuterEffect {
    /// Its name in the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Widens => "widens",
            Self::Narrows => "narrows",
            Self::Same => "same",
        }
    }

    /// Compares how far approvals reach before and after a change. `None` is a hold or a decline.
    pub(crate) fn between(before: Option<u64>, after: Option<u64>) -> Self {
        match after.cmp(&before) {
            std::cmp::Ordering::Greater => Self::Widens,
            std::cmp::Ordering::Less => Self::Narrows,
            std::cmp::Ordering::Equal => Self::Same,
        }
    }
}
