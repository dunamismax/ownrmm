//! What the policy in force comes to at this moment (`docs/spec/patching.md`, `WU-54`, `WU-57`, `WU-63` to `WU-71`,
//! `WU-150`; `docs/spec/protection-floor.md`, `PF-27`; `P3.2d1`).
//!
//! [`PatchEngine::meet_policy`] is asked before every tick. It reads the verified policy, the last snapshot, the journal
//! and the clocks, and gives the permission of this moment. What it finds is what the report says. Every check of `WU-41`
//! still follows, on what Windows says then.
//!
//! **A build that ships does not act on this family** ([`WINDOWS_UPDATES`]), whatever policy lies in its cache. `P3.2d5`
//! changes that.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::windows::{self, LocalClock, Open, Slot};
use ownrmm_policy::{Decided, Evidence, Offer, RestartRules, UpdateSettings, decide};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::patch::{
    AttentionReason, OfferedUpdate, PatchDecision, PatchReport, PatchSnapshot, PatchWindow, ScanTrigger, UpdateIdentity,
};
use ownrmm_proto::policy::{AutomaticUpdating, CompiledWindowsUpdateSettings, MaintenanceWindow};

use super::hold::HoldWish;
use super::work::{OpenSlot, PatchPermission, among_installed, may_ever_install};
use super::{HOUR_MS, MAX_INT_U64, MINUTE_MS, PatchEngine, PatchTiming, RawSearch, WINDOWS_UPDATES, with_jitter};
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;

/// The verified policy and the clocks, as they are now.
pub struct PolicyInput<'a> {
    /// The policy that is in force and what it says about updates, if it says anything.
    pub family: Option<(Sha256Hex, &'a CompiledWindowsUpdateSettings)>,
    /// A verified policy is in force and says nothing about updates, and that is no doubt (`WU-16`, `PF-4`).
    pub is_absent: bool,
    /// This program is still being tried (`UP-19`), and can be exchanged for one that knows nothing of a hold.
    pub is_candidate: bool,
    /// Somebody's policy is in it, and not the built-in values alone (`WU-93`).
    pub has_policy: bool,
    /// How far the machine's local clock is from UTC (`WU-68`).
    pub local: &'a dyn LocalClock,
    /// The machine's own wall clock, in signed-script mode only (`PF-27`).
    pub wall_ms: Option<u64>,
    /// Setting names raised above the held policy by the protection floor (`PF-5`, `PR-275`).
    pub raised_settings: Vec<String>,
}

impl std::fmt::Debug for PolicyInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyInput").field("policy", &self.family.map(|(sha256, _)| sha256)).finish_non_exhaustive()
    }
}

/// What came of it the last time.
#[derive(Debug, Default)]
pub(super) struct Plan {
    policy: Option<(Sha256Hex, UpdateSettings)>,
    /// A verified compiled policy is held (and `windows_update` was not omitted in signed-script mode, `PF-4`, `Q-240`).
    has_verified_policy: bool,
    /// What it says of Windows' own updating (`WU-16`).
    pub wish: HoldWish,
    /// Somebody made it. The built-in values alone are no policy (`WU-93`).
    is_made: bool,
    open: Option<Open>,
    next: Option<Slot>,
    /// `None` while nobody can tell, and then the report keeps what it says.
    missed: Option<Option<Slot>>,
    /// The time between two scans that was planned with.
    interval_ms: Option<u64>,
    /// The time was certain.
    is_certain: bool,
    /// The decision about each update of the snapshot, and what the policy allows without a window.
    decided: BTreeMap<UpdateIdentity, (PatchDecision, Option<u64>)>,
    permission: Option<PatchPermission>,
    /// What both were worked out from.
    basis: Option<Basis>,
    /// How often they were worked out, for a test.
    #[cfg(test)]
    count: u64,
    /// Grows with each change of the journal.
    pub journal_changes: u64,
    /// When the windows ahead and behind are looked at again.
    look_mono_ms: u64,
    /// The notes are not on the disk, and when that is tried again.
    pub save_mono_ms: Option<u64>,
    /// The report has something new to say.
    pub is_new: bool,
    /// Setting names raised above the held policy by the protection floor (`PF-5`, `PR-275`).
    raised_settings: Vec<String>,
}

/// What the decisions depend on. They are worked out again when one of these changes, and once a minute for the waits that
/// end with time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Basis {
    policy: Sha256Hex,
    /// The report that has the snapshot.
    sequence: u64,
    journal_changes: u64,
    /// The server's time less the monotonic clock. It changes only with a new estimate.
    server_offset_ms: Option<i128>,
    minute: u64,
}

impl Plan {
    pub(super) fn enforces(&self) -> bool {
        self.policy.as_ref().is_some_and(|(_, settings)| settings.enforce)
    }

    /// Puts into a report what the policy says of the machine as a whole.
    pub(super) fn say(&self, report: &mut PatchReport) {
        // A server can say any time, also one whose windows no report can name.
        let window = |slot: Slot| PatchWindow { start_ms: slot.start_ms, end_ms: slot.end_ms };
        let can_be_named = |slot: &Slot| slot.end_ms <= MAX_INT_U64;
        report.policy_sha256 = self.policy.as_ref().map(|(sha256, _)| *sha256);
        report.unknown_settings =
            self.policy.as_ref().map(|(_, settings)| settings.unknown_settings.clone()).unwrap_or_default();
        report.raised_settings = self.raised_settings.clone();
        report.next_window = self.next.filter(can_be_named).map(window);
        if let Some(missed) = self.missed {
            report.missed_window = missed.filter(can_be_named).map(window);
        }
    }
}

/// What the policy says of Windows' own updating. Doubt is neither yes nor no (`WU-16`, `WU-54`).
fn wish(settings: Option<&UpdateSettings>, is_absent: bool) -> HoldWish {
    // A build that installs nothing must not keep Windows from it either.
    if !WINDOWS_UPDATES {
        return HoldWish::No;
    }
    let Some(settings) = settings else { return if is_absent { HoldWish::No } else { HoldWish::Unknown } };
    let is_unknown = |name: &str| settings.unknown_settings.iter().any(|unknown| unknown == name);
    match settings.automatic_updates {
        _ if is_unknown("enforcement_mode") => HoldWish::Unknown,
        _ if !settings.enforce => HoldWish::No,
        None => HoldWish::Unknown,
        Some(AutomaticUpdating::Leave) => HoldWish::No,
        Some(AutomaticUpdating::Hold) if !settings.windows.is_empty() => HoldWish::Yes,
        Some(AutomaticUpdating::Hold) if is_unknown("maintenance_windows") => HoldWish::Unknown,
        Some(AutomaticUpdating::Hold) => HoldWish::No,
    }
}

/// Names a set of windows, to see when it changes. A compiled policy has them in one order (`WU-120`).
fn hash_of(windows: &[MaintenanceWindow]) -> Sha256Hex {
    let mut text = String::new();
    for window in windows {
        let days: Vec<&str> = window.days().iter().map(|day| day.as_str()).collect();
        text.push_str(&format!("{}+{}:{};", window.start_minute(), window.length_minutes(), days.join(",")));
    }
    Sha256Hex::of(text.as_bytes())
}

impl PatchEngine {
    /// Takes the policy that is in force, and gives what it allows now. Call it right before [`Self::tick`].
    pub fn meet_policy(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &mut PatchTiming,
        input: &PolicyInput<'_>,
        now: u64,
    ) -> Option<PatchPermission> {
        let family = input.family.filter(|_| WINDOWS_UPDATES);
        self.plan.has_verified_policy = WINDOWS_UPDATES && (family.is_some() || input.is_absent);
        let next_settings = family.map(|(_, settings)| UpdateSettings::of(Some(settings)));
        if self.plan.policy.as_ref().map(|(sha256, _)| *sha256) != family.map(|(sha256, _)| sha256)
            || self.plan.policy.as_ref().map(|(_, settings)| settings) != next_settings.as_ref()
            || self.plan.raised_settings != input.raised_settings
        {
            self.plan.policy = family.map(|(sha256, _)| sha256).zip(next_settings);
            self.plan.raised_settings = input.raised_settings.clone();
            // `PF-5`, `PF-16` item 4: invalidate cached decision basis immediately when effective settings or
            // raised floor settings change within the same monotonic minute (e.g., on timed exception expiry).
            self.plan.basis = None;
            self.plan.is_made = family.is_some() && input.has_policy;
            (self.plan.is_new, self.plan.look_mono_ms) = (true, now);
        } else {
            self.plan.is_made = family.is_some() && input.has_policy;
        }
        // Taken out for as long as it is read.
        let policy = self.plan.policy.take();
        let settings = policy.as_ref().map(|(_, settings)| settings);
        let wish = wish(settings, input.is_absent);
        if std::mem::replace(&mut self.plan.wish, wish) != wish {
            // The next look acts on it.
            self.next_look_mono_ms = now;
        }
        if std::mem::replace(&mut self.is_candidate, input.is_candidate) && !input.is_candidate {
            // It stays, and may take a hold from now on.
            self.next_look_mono_ms = now;
        }
        let own_ms = timing.scan_interval_ms;
        let interval_ms = settings.map_or(own_ms, |settings| settings.scan_interval_hours.saturating_mul(HOUR_MS));
        self.follow_interval(driver, timing, interval_ms, now);
        let server_now_ms = estimator.estimate_ms(now);
        if self.plan.is_certain != server_now_ms.is_some() {
            self.plan.is_certain = server_now_ms.is_some();
            self.plan.look_mono_ms = now;
        }
        let before = self.journal.notes.clone();
        let basis = policy.as_ref().map(|(sha256, _)| Basis {
            policy: *sha256,
            sequence: self.state.next_sequence,
            journal_changes: self.plan.journal_changes,
            server_offset_ms: server_now_ms.map(|at| i128::from(at) - i128::from(now)),
            minute: now / MINUTE_MS,
        });
        if basis != self.plan.basis || basis.is_none() {
            let decided = self.follow_decisions(settings, server_now_ms);
            self.plan.permission = self.permit(policy.as_ref(), &decided, server_now_ms);
            let decided = decided.into_iter().map(|(identity, one)| (identity, (one.decision, one.eligible_at_ms)));
            let decided = decided.collect();
            if decided != self.plan.decided {
                self.plan.decided = decided;
                self.plan.is_new = true;
            }
            self.plan.basis = basis;
            #[cfg(test)]
            {
                self.plan.count += 1;
            }
        }
        self.follow_windows(settings.filter(|settings| settings.enforce), input, server_now_ms, now);
        self.keep_notes(driver, before != self.journal.notes, now);
        self.plan.policy = policy;
        let slot = self.plan.open.map(|open| OpenSlot { id: open.slot.name, left_ms: open.left_ms });
        self.plan.permission.clone().map(|permission| permission.in_slot(slot))
    }

    /// How often the decisions were worked out.
    #[cfg(test)]
    pub(crate) const fn decided(&self) -> u64 {
        self.plan.count
    }

    /// What the policy says of restarts, if one is in force that the agent acts on.
    #[must_use]
    pub fn restart_rules(&self) -> Option<&RestartRules> {
        self.plan.policy.as_ref().filter(|(_, settings)| settings.enforce).map(|(_, settings)| &settings.restarts)
    }

    /// The settings of the policy in force, whatever it says, if there is one for this family.
    pub(super) fn policy_settings(&self) -> Option<&UpdateSettings> {
        self.plan.policy.as_ref().map(|(_, settings)| settings)
    }

    /// Whether somebody's policy for this family reaches the machine, and not the built-in values alone (`WU-93`).
    pub(super) fn has_policy(&self) -> bool {
        self.plan.policy.is_some() && self.plan.is_made
    }

    /// Whether a verified compiled policy has reached this agent (and `windows_update` was not omitted in
    /// signed-script mode per `PF-4`, `Q-240`).
    pub(super) const fn has_verified_policy(&self) -> bool {
        self.plan.has_verified_policy
    }

    /// The window that is open now, by every clock that counts (`WU-71`, `PF-27`).
    #[must_use]
    pub const fn open_window(&self) -> Option<Open> {
        self.plan.open
    }

    /// Whether a policy is in force that says `enforce`.
    #[must_use]
    pub fn enforces(&self) -> bool {
        self.plan.enforces()
    }

    /// What the policy allows now (`WU-63`, `WU-71`).
    #[cfg(any(test, feature = "windows-updates"))]
    fn permit(
        &self,
        policy: Option<&(Sha256Hex, UpdateSettings)>,
        decided: &BTreeMap<UpdateIdentity, Decided>,
        server_now_ms: Option<u64>,
    ) -> Option<PatchPermission> {
        let (sha256, settings) = policy?;
        let snapshot = self.state.report.as_ref()?.snapshot.as_ref()?;
        self.with_evidence(snapshot, server_now_ms, |evidence| {
            PatchPermission::by_decisions(*sha256, settings, evidence, decided)
        })
    }

    #[cfg(not(any(test, feature = "windows-updates")))]
    #[expect(clippy::unused_self, reason = "the same call in every build")]
    const fn permit(
        &self,
        _policy: Option<&(Sha256Hex, UpdateSettings)>,
        _decided: &BTreeMap<UpdateIdentity, Decided>,
        _now: Option<u64>,
    ) -> Option<PatchPermission> {
        PatchPermission::from_policy(None)
    }

    /// Takes the policy's time between two scans (`WU-18`). One that changes counts from the last scan.
    fn follow_interval(&mut self, driver: &dyn AgentDriver, timing: &mut PatchTiming, interval_ms: u64, now: u64) {
        timing.scan_interval_ms = interval_ms;
        if self.plan.interval_ms.replace(interval_ms) == Some(interval_ms) {
            return;
        }
        let (Some(last), Some((due, trigger))) = (self.last_scan_mono_ms, self.next_scan) else { return };
        let candidate = last.saturating_add(with_jitter(driver, interval_ms));
        self.next_regular_mono_ms = if candidate <= now {
            // A policy reaches many machines at one moment, and they do not all scan then.
            let spread = driver.rng().uniform_u64(0, timing.start_spread_ms).unwrap_or(timing.start_spread_ms);
            now.saturating_add(spread)
        } else {
            candidate
        };
        self.next_scan = Some(match trigger {
            ScanTrigger::Schedule => (self.next_regular_mono_ms, trigger),
            _ => (due.min(self.next_regular_mono_ms), trigger),
        });
    }

    /// Decides about the last snapshot, and keeps since when something could have been installed (`WU-70`).
    fn follow_decisions(
        &mut self,
        settings: Option<&UpdateSettings>,
        server_now_ms: Option<u64>,
    ) -> BTreeMap<UpdateIdentity, Decided> {
        let (Some(settings), Some(report)) = (settings, &self.state.report) else {
            self.journal.notes.ready_since_ms = None;
            return BTreeMap::new();
        };
        let decided = match &report.snapshot {
            Some(snapshot) => self.with_evidence(snapshot, server_now_ms, |evidence| decide(settings, evidence)),
            None => BTreeMap::new(),
        };
        // Without the time nobody can say that a wait is over, so nothing ends either.
        if let Some(server_now_ms) = server_now_ms {
            let updates = report.snapshot.iter().flat_map(|snapshot| &snapshot.updates);
            let is_ready = |update: &OfferedUpdate| {
                let needs_nobody = match update.attention {
                    None | Some(AttentionReason::LowDisk) => true,
                    Some(AttentionReason::LicenceTerms) => settings.accept_licences,
                    Some(_) => false,
                };
                needs_nobody
                    && decided.get(&update.identity).is_some_and(|one| one.decision == PatchDecision::Eligible)
                    && !self.waiting_for_restart.contains(&update.identity)
                    && !self.journal.has_open_install(&update.identity)
            };
            let ready = settings.enforce && updates.into_iter().any(is_ready);
            let since = &mut self.journal.notes.ready_since_ms;
            *since = if ready { Some(since.unwrap_or(server_now_ms).min(server_now_ms)) } else { None };
        }
        decided
    }

    /// Looks at the windows of a policy that enforces (`WU-65` to `WU-71`).
    fn follow_windows(
        &mut self,
        settings: Option<&UpdateSettings>,
        input: &PolicyInput<'_>,
        server_now_ms: Option<u64>,
        now: u64,
    ) {
        let notes = &mut self.journal.notes;
        let was_open = self.plan.open.map(|open| open.slot);
        let (next, missed);
        if let Some(settings) = settings {
            let windows = &settings.windows;
            self.plan.open = windows::open(windows, input.local, server_now_ms, input.wall_ms, &mut notes.seen);
            if now < self.plan.look_mono_ms && was_open == self.plan.open.map(|open| open.slot) {
                return;
            }
            self.plan.look_mono_ms = now.saturating_add(MINUTE_MS);
            let hash = hash_of(windows);
            // With a zone that cannot be read nobody can tell either.
            let server_now_ms = server_now_ms.filter(|now| input.local.offset_minutes(*now).is_some());
            if let Some(server_now_ms) = server_now_ms {
                // A time that lies ahead is from a clock that was wrong.
                let since = notes.windows.filter(|(known, _)| *known == hash).map_or(server_now_ms, |(_, since)| since);
                notes.windows = Some((hash, since.min(server_now_ms)));
                let since = notes.ready_since_ms.zip(notes.windows).map(|(ready, (_, same))| ready.max(same));
                next = windows::next(windows, input.local, server_now_ms, &notes.seen);
                missed = Some(since.and_then(|since| {
                    windows::missed(windows, input.local, server_now_ms, since, &notes.began, &notes.seen)
                }));
            } else {
                (next, missed) = (None, None);
            }
        } else {
            (self.plan.open, notes.windows) = (None, None);
            (next, missed) = (None, Some(None));
        }
        if (next, missed) != (self.plan.next, self.plan.missed) {
            (self.plan.next, self.plan.missed) = (next, missed);
            self.plan.is_new = true;
        }
    }

    /// Writes the notes down, and whatever else of the journal is not on the disk yet. On a full disk that is tried again
    /// every half minute.
    fn keep_notes(&mut self, driver: &dyn AgentDriver, is_changed: bool, now: u64) {
        let is_due = self.plan.save_mono_ms.map_or(is_changed, |at| now >= at);
        if is_due {
            self.save_journal(driver);
        }
    }

    /// Everything that decides beside the policy (`WU-64`).
    fn with_evidence<T>(
        &self,
        snapshot: &PatchSnapshot,
        now_ms: Option<u64>,
        read: impl FnOnce(&Evidence<'_>) -> T,
    ) -> T {
        let unreadable = |update: &OfferedUpdate| self.state.unreadable.contains(&update.identity);
        let offered: Vec<Offer<'_>> =
            snapshot.updates.iter().map(|update| Offer { update, unreadable: unreadable(update) }).collect();
        read(&Evidence {
            offered: &offered,
            source: snapshot.source.kind,
            replaces: self.journal.replaces(),
            verified: &self.journal.verified(),
            unsettled: &self.journal.unsettled(),
            now_ms,
        })
    }

    /// Sets `attention`, `decision` and `eligible_at_ms` of each update as they are now (`WU-42`, `WU-63`).
    pub(super) fn judge_updates(&self, snapshot: &mut PatchSnapshot, server_now_ms: Option<u64>) {
        self.judge_attention(&mut snapshot.updates);
        let built_in;
        let settings = match &self.plan.policy {
            Some((_, settings)) => settings,
            None => {
                built_in = UpdateSettings::of(None);
                &built_in
            }
        };
        let decided = self.with_evidence(snapshot, server_now_ms, |evidence| decide(settings, evidence));
        // A permission given directly in unit tests has no policy behind it.
        let by_hand = self.allowed.as_ref().filter(|_| !settings.enforce).map(|(_, eligible)| eligible);
        for update in &mut snapshot.updates {
            let Some(Decided { decision, eligible_at_ms, .. }) = decided.get(&update.identity) else { continue };
            (update.decision, update.eligible_at_ms) = (*decision, *eligible_at_ms);
            let is_allowed = by_hand.is_some_and(|eligible| eligible.contains(&update.identity));
            if is_allowed
                && update.decision != PatchDecision::Held
                && may_ever_install(update.classification, update.beta)
            {
                (update.decision, update.eligible_at_ms) = (PatchDecision::Eligible, None);
            }
        }
    }

    /// Remembers what a search says about what replaces what (`WU-50`).
    ///
    /// `installed` is everything that is installed, if it was read and Windows had finished with the last boot.
    pub(super) fn learn(&mut self, driver: &dyn AgentDriver, search: &RawSearch, installed: Option<&RawSearch>) {
        let known: BTreeSet<&str> = self.state.seen.keys().map(|key| key.identity.update_id().as_str()).collect();
        let mut found: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for raw in search.updates.iter().filter(|raw| raw.installed != Some(true)) {
            let Some(identity) = super::identity(raw) else { continue };
            let older = raw.supersedes.iter().filter_map(|id| Id::parse(&id.to_ascii_lowercase()).ok());
            let older = older.filter(|id| id != identity.update_id() && known.contains(id.as_str()));
            found.entry(identity.update_id().clone()).or_default().extend(older);
        }
        let (verified, _) = self.journal.verified_and_replaced();
        let is_gone = |identity: &UpdateIdentity| among_installed(identity, installed) == Some(None);
        let gone: BTreeSet<UpdateIdentity> = verified.into_iter().filter(is_gone).collect();
        if self.journal.learn(&found, &gone) {
            self.save_journal(driver);
        }
    }
}
