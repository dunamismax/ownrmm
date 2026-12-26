//! What a decision on a Windows update does to the devices it is for, judged from what they reported last
//! (`docs/spec/patching.md`, `WU-95`, `WU-121`, `WU-123`, `WU-125`).
//!
//! It reads at most `update_preview_devices_at_once` reports at a time and keeps counts alone, and it judges beside the async
//! runtime. All that a device reports is its own word: a report that cannot be read is counted and stops nothing.

use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::sync::Arc;

use ownrmm_db::{ActiveDevicePolicyInput, DeviceOffers, Offers, PolicyTarget, TenantTx};
use ownrmm_policy::{
    DecisionLayer, DefenderBuiltins, Evidence, FoldMode, LimitReports, Offer, UpdateSettings, approval_limits,
    compile_windows_update, decide, effect_of_deciding, is_snapshot_current,
};
use ownrmm_proto::api::{
    ApprovalLimitInfo, DeviceRing, OfferedUpdateInfo, PatchDecision, PolicyLevel, ReleaseEvidenceInfo, RingCounts,
    SourceKind, UpdateDecisionChange, UpdateDecisionEffect, UpdateDecisionVoided,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::patch::{OfferedUpdate, UpdateIdentity};
use ownrmm_proto::policy::{ApprovalLimit, DEFENDER_FAMILY, RestartPolicy, UpdateKey};

use crate::policy_change::takes_updates;
use crate::policy_input::{GlobalLevel, Input, Spot, TenantLevels, compile_for_delivery};
use crate::respond::Refusal;
use crate::session::database_refusal;
use crate::state::Shared;

/// Most different changes that are counted. More only means that devices report what nobody else does.
const COUNTED_CHANGES: usize = 2_000;

/// The devices that a decision is for in one tenant, and the levels there before and after it.
pub(crate) struct Scene {
    pub(crate) before: (GlobalLevel, TenantLevels),
    pub(crate) after: (GlobalLevel, TenantLevels),
    pub(crate) devices: BTreeMap<Id, ActiveDevicePolicyInput>,
    pub(crate) tags: BTreeMap<Id, Vec<Id>>,
    pub(crate) key: UpdateKey,
    /// The target, or `None` for every tenant.
    pub(crate) target: Option<PolicyTarget>,
    /// The identifier of the decision that is made. `None` for a withdrawal.
    pub(crate) made: Option<Id>,
    pub(crate) builtins: DefenderBuiltins,
}

impl Scene {
    fn spot(&self, device: &ActiveDevicePolicyInput) -> Spot {
        spot_of(device, &self.tags)
    }
}

/// Where a device stands, for its policy.
fn spot_of(device: &ActiveDevicePolicyInput, tags: &BTreeMap<Id, Vec<Id>>) -> Spot {
    Spot {
        device: device.device_id.clone(),
        site: Some(device.site_id.clone()),
        ring: Some(device.ring),
        tags: tags.get(&device.device_id).cloned().unwrap_or_default(),
    }
}

/// Reads what the active ones among `devices` were offered and hands it on in batches. `each` answers whether to go on.
async fn read<T: Send + 'static>(
    tx: &mut TenantTx,
    devices: &[Id],
    (key, limit): (&UpdateKey, Option<ApprovalLimit>),
    state: &Shared,
    mut kept: T,
    each: impl Fn(T, Vec<DeviceOffers>) -> (T, bool) + Clone + Send + 'static,
) -> Result<T, Refusal> {
    for batch in devices.chunks(state.bounds.update_preview_devices_at_once.max(1)) {
        let offers = tx.device_offers(batch, key, limit).await;
        let offers = offers.map_err(|error| database_refusal(state, &error))?;
        let each = each.clone();
        let (back, goes_on) = beside(state, move || each(kept, offers)).await?;
        kept = back;
        if !goes_on {
            break;
        }
    }
    Ok(kept)
}

/// Runs what computes for long on a thread that may block. The permit goes with the work.
pub(crate) async fn beside<T: Send + 'static>(
    state: &Shared,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Refusal> {
    let permit = Arc::clone(&state.policy_judges).acquire_owned().await.map_err(|_| Refusal::Unavailable)?;
    let done = tokio::task::spawn_blocking(move || {
        let done = work();
        drop(permit);
        done
    });
    done.await.map_err(|_| Refusal::Internal)
}

/// The limits that devices report, with how many do (`WU-121`).
pub(crate) type Limits = BTreeMap<ApprovalLimit, LimitReports>;

fn reported(key: &UpdateKey, offers: &[DeviceOffers], now_ms: u64) -> Limits {
    let devices = offers.iter().filter_map(|device| match &device.offers {
        Offers::Some(source, updates) => Some((updates.as_slice(), *source)),
        Offers::None | Offers::Unreadable => None,
    });
    approval_limits(key, devices, now_ms)
}

/// Adds the limits that `devices` report to `limits`.
pub(crate) async fn add_limits(
    tx: &mut TenantTx,
    devices: &[Id],
    key: &UpdateKey,
    limits: Limits,
    now_ms: u64,
    state: &Shared,
) -> Result<Limits, Refusal> {
    let own = key.clone();
    let add = move |mut limits: Limits, offers: Vec<DeviceOffers>| {
        for (limit, reports) in reported(&own, &offers, now_ms) {
            let all = limits.entry(limit).or_default();
            all.devices += reports.devices;
            all.from_wsus += reports.from_wsus;
        }
        (limits, true)
    };
    read(tx, devices, (key, None), state, limits, add).await
}

/// Whether one of `devices` reports exactly this limit now (`WU-121`, `WU-122`). It stops at the first.
pub(crate) async fn is_reported(
    tx: &mut TenantTx,
    devices: &[Id],
    key: &UpdateKey,
    limit: ApprovalLimit,
    now_ms: u64,
    state: &Shared,
) -> Result<bool, Refusal> {
    let own = key.clone();
    let look = move |_, offers: Vec<DeviceOffers>| {
        let is_there = reported(&own, &offers, now_ms).contains_key(&limit);
        (is_there, !is_there)
    };
    read(tx, devices, (key, Some(limit)), state, false, look).await
}

/// The limit that most devices report. Among those that equally many do, the one that reaches least far (`WU-129`).
pub(crate) fn proposed(limits: &Limits) -> Option<ApprovalLimit> {
    let most = limits.values().map(|reports| reports.devices).max()?;
    limits.iter().find(|(_, reports)| reports.devices == most).map(|(limit, _)| *limit)
}

/// What the policy says about updates at one place, before and after.
struct Class {
    before: UpdateSettings,
    after: UpdateSettings,
    /// The level whose lock voids the decision there.
    voided: Option<PolicyLevel>,
}

/// The counts, while they are made.
#[derive(Default)]
pub(crate) struct Tally {
    rings: RingCounts,
    without_snapshot: u64,
    stale_snapshot: u64,
    not_judged: u64,
    unsupported_agent: u64,
    observing: u64,
    offered: u64,
    changes: BTreeMap<(UpdateIdentity, PatchDecision, PatchDecision), (OfferedUpdate, u64)>,
    has_more_changes: bool,
    voided: BTreeMap<PolicyLevel, u64>,
}

/// Adds devices to the count of a ring.
pub(crate) fn count_ring(rings: &mut RingCounts, ring: DeviceRing, devices: u64) {
    match ring {
        DeviceRing::Canary => rings.canary += devices,
        DeviceRing::Standard => rings.standard += devices,
        DeviceRing::Critical => rings.critical += devices,
    }
}

fn settings_of(input: &Input) -> Option<UpdateSettings> {
    if !input.unreadable.is_empty() {
        return None;
    }
    let device = &input.input.defender.device_id;
    let compiled = compile_windows_update(device, &input.input.updates, FoldMode::EnforceLocks).ok()?;
    Some(UpdateSettings::of(Some(&compiled.0)))
}

/// The level whose lock voids the decision `made` at this spot, if one does (`WU-123`).
fn voided_at(scene: &Scene, spot: &Spot) -> Option<PolicyLevel> {
    let (made, target) = (scene.made.as_ref()?, scene.target.as_ref()?);
    let (global, levels) = &scene.after;
    let heard = levels.heard(global, spot, &scene.key, None);
    let own = heard.iter().find(|layer| layer.source.decision_id == *made)?;
    let wider = levels.heard(global, spot, &scene.key, Some(target));
    effect_of_deciding(&wider.iter().collect::<Vec<&DecisionLayer>>(), own).refused_by
}

/// `None` where nothing can be said: a policy there cannot be read, or what the agent takes is past a limit after the change,
/// so that the change does not reach the device (`WU-125`; `MT-186`, item 8).
fn class_at(scene: &Scene, spot: &Spot, listed: &BTreeMap<String, u16>) -> Option<Class> {
    let input = |(global, levels): &(GlobalLevel, TenantLevels)| levels.input(global, spot);
    let after = input(&scene.after);
    if takes_updates(listed) && compile_for_delivery(&after.input, listed, &scene.builtins).is_err() {
        return None;
    }
    Some(Class {
        before: settings_of(&input(&scene.before))?,
        after: settings_of(&after)?,
        voided: voided_at(scene, spot),
    })
}

/// The devices that stand in the same place share what their policy says.
#[derive(Default)]
struct Judging {
    tally: Tally,
    classes: BTreeMap<(Spot, Spot, [bool; 2]), Option<Class>>,
}

impl Judging {
    fn add(&mut self, scene: &Scene, told: &DeviceOffers, now_ms: u64) {
        let Some(device) = scene.devices.get(&told.device_id) else { return };
        let tally = &mut self.tally;
        count_ring(&mut tally.rings, device.ring, 1);
        tally.without_snapshot += u64::from(told.snapshot.is_none());
        let spot = scene.spot(device);
        let takes = [device.policy_schemas.contains_key(DEFENDER_FAMILY), takes_updates(&device.policy_schemas)];
        let place = (scene.before.1.standing(&spot), scene.after.1.standing(&spot), takes);
        let class = match self.classes.entry(place) {
            Entry::Occupied(found) => found.into_mut(),
            Entry::Vacant(empty) => empty.insert(class_at(scene, &spot, &device.policy_schemas)),
        };
        // A policy that cannot be compiled says nothing about scans, so the built-in interval counts.
        let hours = class
            .as_ref()
            .map_or_else(|| UpdateSettings::of(None).scan_interval_hours, |c| c.after.scan_interval_hours);
        let is_stale = |(observed, received)| !is_snapshot_current(observed, received, now_ms, hours);
        tally.stale_snapshot += u64::from(told.snapshot.is_some_and(is_stale));
        let (Some(class), false) = (class, told.offers == Offers::Unreadable) else {
            tally.not_judged += 1;
            return;
        };
        tally.unsupported_agent += u64::from(!takes_updates(&device.policy_schemas));
        tally.observing += u64::from(!class.after.enforce);
        if let Some(level) = class.voided {
            *tally.voided.entry(level).or_default() += 1;
        }
        // The decision about an update changes only where the key matches one, or one that replaces it or is replaced by it,
        // and those are in the same snapshot (`WU-50`).
        if let Offers::Some(source, updates) = &told.offers {
            tally.offered += 1;
            tally.compare(class, *source, updates, now_ms);
        }
    }
}

/// What another agent on some PCs would begin with (`UP-44`), while it is counted.
#[derive(Default)]
pub(crate) struct Beginning {
    /// The PCs in question that nobody has looked at yet.
    left: BTreeSet<Id>,
    /// Those that would install by their policy.
    pub(crate) install: u64,
    /// Those that would also restart by it.
    pub(crate) restart: u64,
    /// Those of which nobody can say it.
    unknown: u64,
}

impl Beginning {
    pub(crate) fn of(left: BTreeSet<Id>) -> Self {
        Self { left, ..Self::default() }
    }

    /// Looks at the PCs of one tenant. `None` for its policies if they cannot be read.
    pub(crate) fn add(
        &mut self,
        global: &GlobalLevel,
        levels: Option<&TenantLevels>,
        devices: &[ActiveDevicePolicyInput],
        tags: &BTreeMap<Id, Vec<Id>>,
    ) {
        let mut places = BTreeMap::new();
        for device in devices.iter().filter(|device| self.left.remove(&device.device_id)) {
            if takes_updates(&device.policy_schemas) {
                // Its agent acts on the policy already.
                continue;
            }
            let Some(levels) = levels else {
                self.unknown += 1;
                continue;
            };
            let spot = spot_of(device, tags);
            let judge = || settings_of(&levels.input(global, &spot)).map(|settings| begins(&settings));
            match *places.entry(levels.standing(&spot)).or_insert_with(judge) {
                Some((installs, restarts)) => {
                    self.install += u64::from(installs);
                    self.restart += u64::from(restarts);
                }
                None => self.unknown += 1,
            }
        }
    }

    /// With those that the look did not reach.
    pub(crate) fn not_known(&self) -> u64 {
        self.unknown + u64::try_from(self.left.len()).unwrap_or(u64::MAX)
    }
}

/// Whether an agent that acts on this policy installs, and whether it restarts (`WU-65`, `WU-72`). It installs in a window
/// only, and with `window_only` it restarts there only.
fn begins(settings: &UpdateSettings) -> (bool, bool) {
    let has_window = !settings.windows.is_empty();
    let may_restart = match settings.restarts.policy {
        RestartPolicy::Suppress => false,
        RestartPolicy::Notify => true,
        RestartPolicy::WindowOnly => has_window,
    };
    let restarts = may_restart && settings.restarts.notice.is_some();
    (settings.enforce && has_window, settings.enforce && restarts)
}

impl Tally {
    /// Counts devices about which nothing can be said, because the policies of their tenant cannot be read.
    pub(crate) fn add_unreadable(&mut self, devices: &[ActiveDevicePolicyInput]) {
        for device in devices {
            count_ring(&mut self.rings, device.ring, 1);
            self.not_judged += 1;
        }
    }

    fn compare(&mut self, class: &Class, source: SourceKind, updates: &[OfferedUpdate], now_ms: u64) {
        // What only the device knows is left out (`WU-64`).
        let offered: Vec<Offer<'_>> = updates.iter().map(|update| Offer { update, unreadable: false }).collect();
        let evidence = Evidence {
            offered: &offered,
            source,
            replaces: &BTreeMap::new(),
            verified: &std::collections::BTreeSet::new(),
            unsettled: &std::collections::BTreeSet::new(),
            now_ms: Some(now_ms),
        };
        let (before, after) = (decide(&class.before, &evidence), decide(&class.after, &evidence));
        for update in updates {
            let decided = (before.get(&update.identity), after.get(&update.identity));
            let (Some(from), Some(to)) = decided else { continue };
            if from.decision == to.decision {
                continue;
            }
            let is_full = self.changes.len() >= COUNTED_CHANGES;
            match self.changes.entry((update.identity.clone(), from.decision, to.decision)) {
                Entry::Occupied(found) => found.into_mut().1 += 1,
                Entry::Vacant(_) if is_full => self.has_more_changes = true,
                Entry::Vacant(empty) => _ = empty.insert((update.clone(), 1)),
            }
        }
    }

    /// The counts as an answer has them, with the limits of an approval.
    pub(crate) fn into_effect(self, limits: &Limits, state: &Shared) -> UpdateDecisionEffect {
        let most = state.bounds.update_preview_rows_max;
        let mut changes: Vec<_> = self
            .changes
            .into_iter()
            .map(|((_, from, to), (update, device_count))| UpdateDecisionChange {
                update: describe(&update),
                from,
                to,
                device_count,
            })
            .collect();
        // The sort keeps the order of the identities among equals.
        changes.sort_by_key(|change| std::cmp::Reverse(change.device_count));
        let changes_truncated = self.has_more_changes || changes.len() > most;
        changes.truncate(most);
        let mut limits: Vec<_> = limits.iter().collect();
        limits.sort_by_key(|(_, reports)| std::cmp::Reverse(reports.devices));
        let limits_truncated = limits.len() > most;
        UpdateDecisionEffect {
            device_count: self.rings.canary + self.rings.standard + self.rings.critical,
            rings: self.rings,
            without_snapshot_count: self.without_snapshot,
            stale_snapshot_count: self.stale_snapshot,
            not_judged_count: self.not_judged,
            unsupported_agent_count: self.unsupported_agent,
            observing_count: self.observing,
            offered_count: self.offered,
            changes,
            changes_truncated,
            voided: self
                .voided
                .into_iter()
                .map(|(level, device_count)| UpdateDecisionVoided { level, device_count })
                .collect(),
            limits: limits
                .into_iter()
                .take(most)
                .map(|(limit, reports)| {
                    let (through_revision, released_through_ms) = limit_fields(Some(*limit));
                    ApprovalLimitInfo {
                        through_revision,
                        released_through_ms,
                        device_count: reports.devices,
                        wsus_device_count: reports.from_wsus,
                    }
                })
                .collect(),
            limits_truncated,
        }
    }
}

/// Counts what the decision does to the devices of a scene.
pub(crate) async fn add_effect(
    scene: Arc<Scene>,
    tx: &mut TenantTx,
    tally: Tally,
    now_ms: u64,
    state: &Shared,
) -> Result<Tally, Refusal> {
    let judging = Judging { tally, classes: BTreeMap::new() };
    let judged = Arc::clone(&scene);
    let devices: Vec<Id> = scene.devices.keys().cloned().collect();
    let add = move |mut judging: Judging, offers: Vec<DeviceOffers>| {
        offers.iter().for_each(|told| judging.add(&judged, told, now_ms));
        (judging, true)
    };
    let judging = read(tx, &devices, (&scene.key, None), state, judging, add).await?;
    Ok(judging.tally)
}

/// A limit in the two members that requests and answers have.
pub(crate) const fn limit_fields(limit: Option<ApprovalLimit>) -> (Option<u32>, Option<u64>) {
    match limit {
        Some(ApprovalLimit::ThroughRevision(revision)) => (Some(revision), None),
        Some(ApprovalLimit::ReleasedThroughMs(at_ms)) => (None, Some(at_ms)),
        None => (None, None),
    }
}

/// An update as an answer describes it.
pub(crate) fn describe(update: &OfferedUpdate) -> OfferedUpdateInfo {
    OfferedUpdateInfo {
        update_id: update.identity.update_id().clone(),
        revision: update.identity.revision(),
        title: update.title.clone(),
        kbs: update.kbs.numbers.clone(),
        kbs_truncated: update.kbs.truncated,
        classification: update.classification,
        severity: update.severity,
        optional: update.optional,
        beta: update.beta,
        evidence: update.evidence.map(|evidence| ReleaseEvidenceInfo { kind: evidence.kind, at_ms: evidence.at_ms }),
    }
}
