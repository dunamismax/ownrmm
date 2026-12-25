//! What a change of a policy, an assignment, a tag or a device's place does (`docs/spec/multi-tenancy.md`, `MT-55`, `MT-63`,
//! `MT-96`, `MT-117`, `MT-186`; `docs/spec/patching.md`, `WU-58`, `WU-119`, `WU-126`, `WU-127`).
//!
//! A preview and a commit judge with the same code. It compiles every device that the change reaches, so it runs beside the
//! async runtime ([`Change::judge`]) while the commit holds the tenant's row.

use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::sync::Arc;

use ownrmm_db::{ActiveDevicePolicyInput, PolicyTarget};
use ownrmm_policy::{
    CompileError, CompiledPolicy, DefenderBuiltins, DeviceInput, IMAGINED_DEVICE_ID_BYTES, SharedPolicy,
    UpdatePolicyWarning, WeakeningKind, WeakeningPass, WeakeningReport, changes_patching,
    compare_defender_device_with_builtins,
};
use ownrmm_proto::api::{
    ApiPolicyTarget, DevicePolicyPreview, DeviceRing, PolicyPreviewFinding, PolicyWeakeningKind, PolicyWeakeningPass,
    TargetPolicyPreview, WindowsUpdateWarning,
};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::policy::{DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0};

use crate::policy_api::to_api_target;
use crate::policy_input::{GlobalLevel, Input, Spot, TenantLevels, compile_for_delivery};
use crate::respond::Refusal;
use crate::state::{Bounds, Shared};

/// What kind of change it is. That decides which bounds it is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A Defender policy or its assignment. `PR-92` bounds it, and `WU-126` only for a device whose agent takes both families.
    Defender,
    /// A policy about Windows updates or its assignment, or a decision that is made.
    Updates,
    /// A decision that is withdrawn. No bound refuses that (`WU-126`): it can uncover approvals that a hold had hidden, and a
    /// device whose policy gets too long by it keeps the one it has.
    Withdrawal,
    /// A device's place, or a tag. Both can change every family.
    Place,
}

impl Kind {
    pub(crate) fn of_family(family: &str) -> Self {
        if family == WINDOWS_UPDATE_FAMILY { Self::Updates } else { Self::Defender }
    }
}

/// The new place of the one device that is moved.
#[derive(Debug, Clone)]
pub(crate) struct Moved {
    pub(crate) site: Id,
    pub(crate) ring: DeviceRing,
    pub(crate) tags: Vec<Id>,
}

/// A change, with everything that is needed to judge it.
pub(crate) struct Change {
    pub(crate) kind: Kind,
    pub(crate) global: GlobalLevel,
    pub(crate) before: TenantLevels,
    pub(crate) after: TenantLevels,
    /// The active devices that it reaches, and their tags until now.
    pub(crate) devices: Vec<ActiveDevicePolicyInput>,
    pub(crate) tags: BTreeMap<Id, Vec<Id>>,
    /// Set if the change is the move of the one device.
    pub(crate) moved: Option<Moved>,
    /// The targets that it is made at.
    pub(crate) targets: Vec<PolicyTarget>,
    /// Whether an operator only wants to see it.
    pub(crate) is_preview: bool,
}

/// A policy to store and send. Devices that stand in the same place share what was compiled: at 2,500 devices the documents
/// alone could be hundreds of megabytes.
#[derive(Clone)]
pub(crate) struct DeliveryCompile {
    pub(crate) device_id: Id,
    document: Document,
    pub(crate) unsupported_families: Vec<String>,
}

#[derive(Clone)]
enum Document {
    /// None: the device keeps what it has.
    Kept,
    Own(Arc<CompiledPolicy>),
    Shared(Arc<SharedPolicy>),
}

impl DeliveryCompile {
    /// The device's own document, and its hash. `None` if it keeps what it has.
    pub(crate) fn into_document(self) -> Option<(Vec<u8>, Sha256Hex)> {
        Some(match self.document {
            Document::Kept => return None,
            Document::Own(compiled) => (compiled.canonical_bytes.clone(), compiled.sha256),
            Document::Shared(shared) => shared.for_device(&self.device_id),
        })
    }
}

/// What a change does.
#[derive(Default)]
pub(crate) struct Judged {
    pub(crate) weakens_defender: bool,
    pub(crate) changes_patching: bool,
    pub(crate) warnings: Vec<WindowsUpdateWarning>,
    pub(crate) affected_device_count: u64,
    pub(crate) changed_device_count: u64,
    pub(crate) weakened_device_count: u64,
    pub(crate) patching_device_count: u64,
    pub(crate) kept_device_count: u64,
    pub(crate) empty_target_evaluated: bool,
    pub(crate) empty_target_weakened: bool,
    pub(crate) findings: Vec<PolicyPreviewFinding>,
    pub(crate) findings_truncated: bool,
    pub(crate) sample_devices: Vec<DevicePolicyPreview>,
    pub(crate) sample_devices_truncated: bool,
    pub(crate) target_previews: Vec<TargetPolicyPreview>,
    pub(crate) target_previews_truncated: bool,
    pub(crate) delivery_compiles: Vec<DeliveryCompile>,
}

impl Judged {
    /// Whether the change asks for a fresh proof (`MT-63`, `WU-58`).
    pub(crate) const fn requires_step_up(&self) -> bool {
        self.weakens_defender || self.changes_patching
    }
}

fn map_pass(pass: WeakeningPass) -> PolicyWeakeningPass {
    match pass {
        WeakeningPass::Effective => PolicyWeakeningPass::Effective,
        WeakeningPass::LocksIgnored => PolicyWeakeningPass::LocksIgnored,
        WeakeningPass::GlobalDocument => PolicyWeakeningPass::GlobalDocument,
    }
}

fn map_kind(kind: WeakeningKind) -> PolicyWeakeningKind {
    match kind {
        WeakeningKind::ValueWeakened => PolicyWeakeningKind::ValueWeakened,
        WeakeningKind::BuiltinFloorToExplicit => PolicyWeakeningKind::BuiltinFloorToExplicit,
        WeakeningKind::EnforcementScopeRelaxed => PolicyWeakeningKind::EnforcementScopeRelaxed,
        WeakeningKind::ChoiceChanged => PolicyWeakeningKind::ChoiceChanged,
        WeakeningKind::SetGainedMembers => PolicyWeakeningKind::SetGainedMembers,
        WeakeningKind::LockRemoved => PolicyWeakeningKind::LockRemoved,
        WeakeningKind::LockWeakened => PolicyWeakeningKind::LockWeakened,
        WeakeningKind::LockScopeNarrowed => PolicyWeakeningKind::LockScopeNarrowed,
        WeakeningKind::UnknownSettingChanged => PolicyWeakeningKind::UnknownSettingChanged,
    }
}

/// The findings of a report, as an answer names them.
pub(crate) fn findings_of(
    report: &WeakeningReport,
) -> impl Iterator<Item = (String, PolicyWeakeningPass, PolicyWeakeningKind)> {
    report.findings.iter().map(|found| (found.setting.clone(), map_pass(found.pass), map_kind(found.kind)))
}

pub(crate) const fn map_warning(warning: UpdatePolicyWarning) -> WindowsUpdateWarning {
    match warning {
        UpdatePolicyWarning::NoWindow => WindowsUpdateWarning::NoWindow,
        UpdatePolicyWarning::NoRestartInWindow => WindowsUpdateWarning::NoRestartInWindow,
        UpdatePolicyWarning::OneInstallPerWindow => WindowsUpdateWarning::OneInstallPerWindow,
        UpdatePolicyWarning::NeverRestarts => WindowsUpdateWarning::NeverRestarts,
    }
}

pub(crate) const fn is_limit(error: &CompileError) -> bool {
    matches!(error, CompileError::SetLimitExceeded { .. } | CompileError::DocumentTooLarge { .. })
}

pub(crate) fn map_compile_err(error: CompileError) -> Refusal {
    if is_limit(&error) { Refusal::Conflict } else { Refusal::Internal }
}

/// What a change does at one spot. It is the same for each device that stands in the same place.
#[derive(Clone, Default)]
struct Effect {
    findings: BTreeSet<(String, PolicyWeakeningPass, PolicyWeakeningKind)>,
    weakens: bool,
    patching: bool,
    warnings: Vec<UpdatePolicyWarning>,
}

/// What a change does to every device that stands in one place and whose agent takes the same families.
struct Class {
    effect: Effect,
    /// Whether what an operator is shown for it changes. Only a preview asks.
    changes: bool,
    /// The policy to send.
    delivery: DeliveryCompile,
}

/// A compiled policy, and the families that its agent does not take.
type Compiled = (CompiledPolicy, Vec<String>);

pub(crate) fn takes_updates(listed: &BTreeMap<String, u16>) -> bool {
    listed.get(WINDOWS_UPDATE_FAMILY).is_some_and(|major| *major >= WINDOWS_UPDATE_SCHEMA_V1_0.major)
}

struct Judge<'a> {
    change: &'a Change,
    builtins: &'a DefenderBuiltins,
    bounds: &'a Bounds,
}

impl Judge<'_> {
    fn inputs(&self, before: &Spot, after: &Spot) -> (Input, Input) {
        let change = self.change;
        (change.before.input(&change.global, before), change.after.input(&change.global, after))
    }

    /// Judges one spot. `takes_updates` is whether an agent there takes the family `windows_update`.
    fn effect(&self, before: &Input, after: &Input, takes_updates: bool) -> Result<Effect, Refusal> {
        let mut effect = Effect::default();
        let (old, new) = (&before.input, &after.input);
        // MT-55, PR-92: a limit of Defender's own part refuses a change of it here, as it always did. A change that has no part
        // in it is not refused for it.
        if old.defender != new.defender {
            let compared = compare_defender_device_with_builtins(&old.defender, &new.defender, self.builtins);
            let report = compared.map_err(map_compile_err)?.report;
            effect.weakens = report.is_weakening();
            effect.findings = findings_of(&report).collect();
        }
        let is_readable = before.unreadable.is_empty() && after.unreadable.is_empty();
        let policies = |input: &DeviceInput| (input.updates.ring, input.updates.layers.clone());
        if policies(old) != policies(new) || before.unreadable != after.unreadable {
            // What cannot be read could have said anything (`MT-96`).
            effect.patching = !is_readable
                || changes_patching(&new.defender.device_id, &old.updates.layers, &new.updates.layers)
                    .map_err(map_compile_err)?;
            if after.unreadable.is_empty() {
                effect.warnings = new.warnings().map_err(map_compile_err)?;
            }
        }
        // WU-126: what makes a bound worse is refused, and nothing else.
        let is_bounded = match self.change.kind {
            Kind::Defender => takes_updates,
            Kind::Updates | Kind::Place => true,
            Kind::Withdrawal => false,
        };
        if is_bounded {
            let room = |input: &DeviceInput| input.room(self.builtins).map_err(map_compile_err);
            let (old, new) = (room(old)?, room(new)?);
            // How many bytes an unreadable policy took is not known, and replacing it must be possible. The keys are counted
            // without any policy.
            if old.has_too_many_keys(new) || (is_readable && old.is_overrun_by(new)) {
                return Err(Refusal::Conflict);
            }
        }
        Ok(effect)
    }

    /// Compiles for an agent that lists these families. `None` if that cannot be: a limit is passed, or a policy of a family
    /// that it takes cannot be read.
    fn compiled(&self, input: &Input, listed: &BTreeMap<String, u16>) -> Result<Option<Compiled>, Refusal> {
        if takes_updates(listed) && !input.unreadable.is_empty() {
            return Ok(None);
        }
        match compile_for_delivery(&input.input, listed, self.builtins) {
            Ok(compiled) => Ok(Some(compiled)),
            Err(error) if is_limit(&error) => Ok(None),
            Err(error) => Err(map_compile_err(error)),
        }
    }

    /// What an operator is shown for a device: Defender, and the other families that its agent takes (`MT-117`, item 5).
    fn shown(&self, input: &Input, listed: &BTreeMap<String, u16>) -> Result<Option<CompiledPolicy>, Refusal> {
        let mut families = listed.clone();
        families.insert(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major);
        Ok(self.compiled(input, &families)?.map(|(compiled, _)| compiled))
    }

    /// What an operator is shown for a target: every family, or Defender alone if that is all that can be compiled.
    fn shown_at_target(&self, input: &Input) -> Result<Option<CompiledPolicy>, Refusal> {
        let every = BTreeMap::from([(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major)]);
        match self.shown(input, &every)? {
            Some(compiled) => Ok(Some(compiled)),
            None => self.shown(input, &BTreeMap::new()),
        }
    }

    fn class(
        &self,
        before: &Input,
        after: &Input,
        device: &ActiveDevicePolicyInput,
        takes_updates: bool,
    ) -> Result<Class, Refusal> {
        let effect = self.effect(before, after, takes_updates)?;
        // A preview compiles it as well, so that it refuses what the commit would refuse.
        let delivery = self.delivery(before, after, device)?;
        let hash = |input| -> Result<Option<Sha256Hex>, Refusal> {
            Ok(self.shown(input, &device.policy_schemas)?.map(|policy| policy.sha256))
        };
        // One that keeps what it has is sent nothing.
        let changes = self.change.is_preview
            && before != after
            && match hash(after)? {
                Some(after) => hash(before)? != Some(after),
                None => false,
            };
        Ok(Class { effect, changes, delivery })
    }

    /// What a device is to be sent. It keeps what it has if it could not be compiled before either: the change does not make
    /// that worse (`WU-126`, `MT-123`, `MT-186`, item 8). Only a withdrawal may leave it so.
    fn delivery(
        &self,
        before: &Input,
        after: &Input,
        device: &ActiveDevicePolicyInput,
    ) -> Result<DeliveryCompile, Refusal> {
        let device_id = device.device_id.clone();
        let Some((compiled, unsupported_families)) = self.compiled(after, &device.policy_schemas)? else {
            let is_worse =
                self.change.kind != Kind::Withdrawal && self.compiled(before, &device.policy_schemas)?.is_some();
            if is_worse {
                return Err(Refusal::Conflict);
            }
            return Ok(DeliveryCompile { device_id, document: Document::Kept, unsupported_families: Vec::new() });
        };
        let document = match SharedPolicy::of(&compiled) {
            Some(shared) => Document::Shared(Arc::new(shared)),
            None => Document::Own(Arc::new(compiled)),
        };
        Ok(DeliveryCompile { device_id, document, unsupported_families })
    }

    /// The imagined devices of a target (`MT-117`, `WU-126`, `WU-127`). The first one stands at the target and at the wider
    /// levels alone. The others combine it with each site and each ring where something about Windows updates is set.
    fn imagined(&self, target: &PolicyTarget) -> Vec<Spot> {
        let spot = |site: Option<&Id>, ring: Option<DeviceRing>, tags: Vec<Id>| Spot {
            device: Id::from_bytes(IMAGINED_DEVICE_ID_BYTES),
            site: site.cloned(),
            ring,
            tags,
        };
        let (mut sites, mut rings) = self.change.before.update_places();
        let (sites_after, rings_after) = self.change.after.update_places();
        sites.extend(sites_after);
        rings.extend(rings_after);
        let each_ring = || std::iter::once(None).chain(rings.iter().copied().map(Some));
        let each_site = || std::iter::once(None).chain(sites.iter().map(Some));
        match target {
            PolicyTarget::Tenant => {
                each_site().flat_map(|site| each_ring().map(move |ring| spot(site, ring, Vec::new()))).collect()
            }
            PolicyTarget::Site(site) => each_ring().map(|ring| spot(Some(site), ring, Vec::new())).collect(),
            PolicyTarget::Ring(ring) => each_site().map(|site| spot(site, Some(*ring), Vec::new())).collect(),
            PolicyTarget::Tag(tag) => vec![spot(None, None, vec![tag.clone()])],
            PolicyTarget::Device(device) => vec![Spot { device: device.clone(), ..spot(None, None, Vec::new()) }],
        }
    }

    /// Judges an imagined device. Several targets of one policy imagine the same places.
    fn imagined_effect(&self, spot: &Spot, known: &mut BTreeMap<(Spot, Spot), Effect>) -> Result<Effect, Refusal> {
        let place = (self.change.before.standing(spot), self.change.after.standing(spot));
        if let Some(effect) = known.get(&place) {
            return Ok(effect.clone());
        }
        let (old, new) = self.inputs(spot, spot);
        let effect = self.effect(&old, &new, false)?;
        known.insert(place, effect.clone());
        Ok(effect)
    }

    fn judge(&self) -> Result<Judged, Refusal> {
        let change = self.change;
        let mut judged = Judged {
            affected_device_count: u64::try_from(change.devices.len()).unwrap_or(u64::MAX),
            ..Judged::default()
        };
        let mut findings: BTreeMap<_, (u64, bool)> = BTreeMap::new();
        let mut warnings = BTreeSet::new();
        let mut known: BTreeMap<_, Class> = BTreeMap::new();

        for device in &change.devices {
            let tags = change.tags.get(&device.device_id).cloned().unwrap_or_default();
            let id = device.device_id.clone();
            let before = Spot { device: id.clone(), site: Some(device.site_id.clone()), ring: Some(device.ring), tags };
            let after = match &change.moved {
                Some(to) => {
                    Spot { device: id, site: Some(to.site.clone()), ring: Some(to.ring), tags: to.tags.clone() }
                }
                None => before.clone(),
            };
            let takes_defender = device.policy_schemas.get(DEFENDER_FAMILY);
            let takes_defender = takes_defender.is_some_and(|major| *major >= DEFENDER_SCHEMA_V1_0.major);
            let takes_updates = takes_updates(&device.policy_schemas);
            let place =
                (change.before.standing(&before), change.after.standing(&after), [takes_defender, takes_updates]);
            let class = match known.entry(place) {
                Entry::Occupied(found) => found.into_mut(),
                Entry::Vacant(empty) => {
                    let (old, new) = self.inputs(&before, &after);
                    empty.insert(self.class(&old, &new, device, takes_updates)?)
                }
            };
            let effect = &class.effect;
            judged.changed_device_count += u64::from(class.changes);
            judged.weakened_device_count += u64::from(effect.weakens);
            judged.patching_device_count += u64::from(effect.patching);
            judged.kept_device_count += u64::from(matches!(class.delivery.document, Document::Kept));
            warnings.extend(effect.warnings.iter().copied());
            for finding in &effect.findings {
                findings.entry(finding.clone()).or_default().0 += 1;
            }
            if !change.is_preview {
                let own = match class.delivery.document {
                    Document::Own(_) if class.delivery.device_id != device.device_id => {
                        let (old, new) = self.inputs(&before, &after);
                        self.delivery(&old, &new, device)?
                    }
                    _ => DeliveryCompile { device_id: device.device_id.clone(), ..class.delivery.clone() },
                };
                judged.delivery_compiles.push(own);
                continue;
            }
            if judged.sample_devices.len() >= self.bounds.policy_preview_sample_devices_max {
                judged.sample_devices_truncated = true;
                continue;
            }
            let (old, new) = self.inputs(&before, &after);
            if let Some(shown) = self.shown(&new, &device.policy_schemas)? {
                let before_sha256 = self.shown(&old, &device.policy_schemas)?.map(|policy| policy.sha256);
                judged.sample_devices.push(DevicePolicyPreview {
                    device_id: device.device_id.clone(),
                    hash_changed: before_sha256 != Some(shown.sha256),
                    before_sha256: before_sha256.map(|hash| hash.to_string()),
                    after_sha256: shown.sha256.to_string(),
                    weakens: effect.weakens,
                    changes_patching: effect.patching,
                    after_document: shown.document.to_json_value().into(),
                });
            }
        }

        // Each target once, in the order of the answer (`MT-117`, item 3).
        let targets: BTreeMap<ApiPolicyTarget, &PolicyTarget> =
            change.targets.iter().map(|target| (to_api_target(target), target)).collect();
        let mut target_weakens = false;
        let mut target_patches = false;
        let mut imagined = BTreeMap::new();
        for (api_target, target) in targets {
            let empty_scope = !change.devices.iter().any(|device| self.is_at(device, target));
            // An active device was judged above, whole.
            if matches!(target, PolicyTarget::Device(_)) && !empty_scope {
                continue;
            }
            let mut spots = self.imagined(target).into_iter();
            let Some(first) = spots.next() else { continue };
            let (old, new) = self.inputs(&first, &first);
            let mut effect = self.imagined_effect(&first, &mut imagined)?;
            // Only Windows updates can differ in the others.
            if change.kind != Kind::Defender {
                for spot in spots {
                    let combined = self.imagined_effect(&spot, &mut imagined)?;
                    effect.patching |= combined.patching;
                    effect.warnings.extend(combined.warnings);
                }
            }
            target_weakens |= effect.weakens;
            target_patches |= effect.patching;
            judged.empty_target_evaluated |= empty_scope;
            judged.empty_target_weakened |= empty_scope && effect.weakens;
            warnings.extend(effect.warnings);
            for finding in effect.findings {
                findings.entry(finding).or_default().1 = true;
            }
            if !change.is_preview {
                continue;
            }
            if judged.target_previews.len() >= self.bounds.policy_preview_targets_max {
                judged.target_previews_truncated = true;
            } else if let Some(shown) = self.shown_at_target(&new)? {
                let before_sha256 = self.shown_at_target(&old)?.map(|policy| policy.sha256);
                judged.target_previews.push(TargetPolicyPreview {
                    target: api_target,
                    empty_scope,
                    hash_changed: before_sha256 != Some(shown.sha256),
                    before_sha256: before_sha256.map(|hash| hash.to_string()),
                    after_sha256: shown.sha256.to_string(),
                    weakens: effect.weakens,
                    changes_patching: effect.patching,
                    after_document: shown.document.to_json_value().into(),
                });
            }
        }

        judged.weakens_defender = judged.weakened_device_count > 0 || target_weakens;
        judged.changes_patching = judged.patching_device_count > 0 || target_patches;
        judged.warnings = warnings.into_iter().map(map_warning).collect();
        judged.findings_truncated = findings.len() > self.bounds.policy_preview_findings_max;
        judged.findings = findings
            .into_iter()
            .take(self.bounds.policy_preview_findings_max)
            .map(|((setting, pass, kind), (device_count, includes_target_baseline))| PolicyPreviewFinding {
                setting,
                pass,
                kind,
                device_count,
                includes_target_baseline,
            })
            .collect();
        Ok(judged)
    }

    fn is_at(&self, device: &ActiveDevicePolicyInput, target: &PolicyTarget) -> bool {
        match target {
            PolicyTarget::Tenant => true,
            PolicyTarget::Site(site) => device.site_id == *site,
            PolicyTarget::Ring(ring) => device.ring == *ring,
            PolicyTarget::Tag(tag) => {
                self.change.tags.get(&device.device_id).is_some_and(|carried| carried.contains(tag))
            }
            PolicyTarget::Device(id) => device.device_id == *id,
        }
    }
}

impl Change {
    /// Judges the change on a thread that may block: at 2,500 devices it computes for longer than the runtime may wait. The
    /// permit goes with the work, because the work goes on when the client hangs up.
    ///
    /// # Errors
    ///
    /// [`Refusal::Conflict`] for a change that a bound refuses.
    pub(crate) async fn judge(self, state: &Shared) -> Result<Judged, Refusal> {
        let permit = Arc::clone(&state.policy_judges).acquire_owned().await.map_err(|_| Refusal::Unavailable)?;
        let (builtins, bounds) = (state.builtins.clone(), state.bounds);
        let judged = tokio::task::spawn_blocking(move || {
            let judged = Judge { change: &self, builtins: &builtins, bounds: &bounds }.judge();
            drop(permit);
            judged
        });
        judged.await.map_err(|_| Refusal::Internal)?
    }
}
