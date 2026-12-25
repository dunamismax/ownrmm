//! What the server judges when somebody changes the family `windows_update` (`docs/spec/patching.md`, `WU-58`, `WU-62`,
//! `WU-96`, `WU-121`, `WU-122`, `WU-127`): whether machines begin or stop being patched, how far an approval may reach, and
//! what a decision does to the wider ones.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::Id;
use ownrmm_proto::patch::{OfferedUpdate, SourceKind};
use ownrmm_proto::policy::{
    ApprovalLimit, DecisionSource, EnforcementMode, MergedScalar, PolicyLevel, PolicyValue, ProvenanceSource,
    ScalarOverride, UpdateDecision, UpdateKey, WINDOWS_UPDATE_BUILTIN_VERSION, WiderDecision,
    WindowsUpdatePolicyDocument,
};

use crate::CompileError;
use crate::defender::{collect_scalar, order_layers};
use crate::fold::{FoldMode, fold_choice};
use crate::updates::{DecisionLayer, OuterEffect, WindowsUpdateLayer, behind, released_at};

/// Whether one device would begin or stop being patched, now or when a lock goes (`WU-127`). The policies of the same device
/// before and after a change. A decision about an update has no part in it.
///
/// # Errors
///
/// [`CompileError`] for an invalid or doubled policy, level or tag.
pub fn changes_patching(
    device_id: &Id,
    before: &[WindowsUpdateLayer],
    after: &[WindowsUpdateLayer],
) -> Result<bool, CompileError> {
    Ok(modes(device_id, before)? != modes(device_id, after)?)
}

/// The mode as it is enforced, and as it would be if no level had locked any.
fn modes(device_id: &Id, layers: &[WindowsUpdateLayer]) -> Result<[PolicyValue<EnforcementMode>; 2], CompileError> {
    let layers = order_layers(layers, device_id)?;
    let set = collect_scalar(&layers, |document| document.enforcement_mode.as_ref());
    let built_in = ProvenanceSource::builtin(WINDOWS_UPDATE_BUILTIN_VERSION);
    let folded = |mode| fold_choice(EnforcementMode::Observe, &built_in, &set, mode).value;
    Ok([folded(FoldMode::EnforceLocks), folded(FoldMode::IgnoreLocks)])
}

/// Whether a change of the global document could do that in some tenant. None is compiled for it, so every change of the
/// setting counts, its lock included (`WU-127`).
#[must_use]
pub fn global_changes_patching(
    before: Option<&WindowsUpdatePolicyDocument>,
    after: Option<&WindowsUpdatePolicyDocument>,
) -> bool {
    let of = |document: Option<&WindowsUpdatePolicyDocument>| document.and_then(|d| d.enforcement_mode.clone());
    of(before) != of(after)
}

/// How many devices report one limit of an approval (`WU-121`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LimitReports {
    /// All of them.
    pub devices: u64,
    /// Those among them that get their updates from a WSUS server. Their date says when that server offered the update, which
    /// is later than its release (`WU-48`).
    pub from_wsus: u64,
}

/// The limits that an approval for `key` can have (`WU-121`, `WU-122`): each revision, or each release date that counts,
/// that a device it is for was offered, with the number of these devices. None if no device reported one.
///
/// An operator chooses among them. The highest is never taken by itself, because one device can report anything (`DF-58`).
/// `devices` has the updates of each device's last snapshot, and where that came from.
#[must_use]
pub fn approval_limits<'a>(
    key: &UpdateKey,
    devices: impl IntoIterator<Item = (&'a [OfferedUpdate], SourceKind)>,
    now_ms: u64,
) -> BTreeMap<ApprovalLimit, LimitReports> {
    let mut reports: BTreeMap<ApprovalLimit, LimitReports> = BTreeMap::new();
    for (offered, source) in devices {
        let matching = offered.iter().filter(|update| key.matches(update));
        let limits: BTreeSet<ApprovalLimit> = match key {
            UpdateKey::Update(_) => {
                matching.map(|update| ApprovalLimit::ThroughRevision(update.identity.revision())).collect()
            }
            // A date that is ahead of the server's time by less than the tolerance counts as evidence. It is no limit yet.
            UpdateKey::Kb(_) => matching
                .filter_map(|update| released_at(update, source, Some(now_ms)))
                .filter(|at_ms| *at_ms <= now_ms)
                .map(ApprovalLimit::ReleasedThroughMs)
                .collect(),
        };
        for limit in limits {
            let of_limit = reports.entry(limit).or_default();
            of_limit.devices += 1;
            of_limit.from_wsus += u64::from(source == SourceKind::Wsus);
        }
    }
    reports
}

/// What a change of a decision does to the wider ones about the same key (`WU-96`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionEffect {
    /// How far approvals reach from now on, compared with what the wider levels say, or for a withdrawal with what counted
    /// until now. `None` if the wider levels say nothing.
    pub outer: Option<OuterEffect>,
    /// The level whose lock voids the decision (`MT-56`).
    pub refused_by: Option<PolicyLevel>,
}

/// Judges a decision that is made. `wider` holds the decisions about the same key at every wider level that has the whole
/// target.
#[must_use]
pub fn effect_of_deciding(wider: &[&DecisionLayer], made: &DecisionLayer) -> DecisionEffect {
    let outer = Chain::of(wider.iter().copied());
    let now = Chain::of(wider.iter().copied().chain([made]));
    let refused_by = now.as_ref().and_then(|now| {
        let is_refused = now.merged.refused.iter().any(|refused| refused.source == made.source);
        now.merged.lock.as_ref().filter(|_| is_refused).map(|lock| lock.source.level)
    });
    DecisionEffect { outer: compare(outer.as_ref(), now.as_ref()), refused_by }
}

/// Judges the withdrawal of a decision.
#[must_use]
pub fn effect_of_withdrawing(wider: &[&DecisionLayer], withdrawn: &DecisionLayer) -> DecisionEffect {
    let until_now = Chain::of(wider.iter().copied().chain([withdrawn]));
    let outer = Chain::of(wider.iter().copied());
    DecisionEffect { outer: compare(until_now.as_ref(), outer.as_ref()), refused_by: None }
}

fn compare(before: Option<&Chain>, after: Option<&Chain>) -> Option<OuterEffect> {
    Some(OuterEffect::between(before?.reach(), after?.reach()))
}

/// The decisions about one key that are heard (`WU-61`).
struct Chain {
    merged: MergedScalar<PolicyValue<UpdateDecision>, DecisionSource>,
    otherwise: Vec<WiderDecision>,
}

impl Chain {
    /// `None` without a decision.
    fn of<'a>(decisions: impl Iterator<Item = &'a DecisionLayer>) -> Option<Self> {
        let mut levels: Vec<(DecisionSource, ScalarOverride<UpdateDecision>)> =
            decisions.map(|layer| (layer.source.clone(), layer.decision.clone())).collect();
        levels.sort_by_key(|(source, _)| (source.level, source.tag_priority.unwrap_or(0)));
        let (widest, first) = levels.first().cloned()?;
        let merged = fold_choice(first.value, &widest, &levels, FoldMode::EnforceLocks);
        let otherwise = behind(&merged, &levels);
        Some(Self { merged, otherwise })
    }

    /// How far its approvals reach together, up to the first hold or decline. `None` if that comes first.
    fn reach(&self) -> Option<u64> {
        let heard = std::iter::once(&self.merged.value).chain(self.otherwise.iter().map(|wider| &wider.value));
        heard
            .map_while(|value| match value.as_known()? {
                UpdateDecision::Approve(ApprovalLimit::ThroughRevision(revision)) => Some(u64::from(*revision)),
                UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(at_ms)) => Some(*at_ms),
                UpdateDecision::Hold | UpdateDecision::Decline => None,
            })
            .max()
    }
}
