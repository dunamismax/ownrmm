//! What a device's policy is compiled from, in every family (`docs/spec/multi-tenancy.md`, `MT-114`, `MT-117`, `MT-186`).
//!
//! There is one way from the rows to a device's input: the `hello`, the sweep, each change by an operator and each preview
//! take it. They differ only in what they read, one device's rows or a whole tenant's.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_db::{DevicePolicyCascade, GlobalPolicies, PolicyTarget, StoredDecision, TenantPolicies};
use ownrmm_policy::{
    CompileError, CompiledPolicy, DecisionLayer, DefenderBuiltins, DefenderCompileInput, DeviceInput,
    IMAGINED_DEVICE_ID_BYTES, PolicyLayer, WindowsUpdateInput,
};
use ownrmm_proto::api::{ApiPolicyTarget, DeviceRing, WindowsUpdateWarning};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::policy::{
    DEFENDER_FAMILY, DecisionSource, DefenderPolicyDocument, PolicyLevel, ProvenanceSource, ScalarOverride,
    UpdateDecision, UpdateKey, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0, WindowsUpdatePolicyDocument,
};

use crate::policy_change::map_warning;

/// A stored policy that its family's rules do not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unreadable;

/// The names of the families, as they stand in requests and in the database.
pub(crate) fn family_named(text: &str) -> Option<&'static str> {
    [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY].into_iter().find(|family| *family == text)
}

/// One policy of either family, as an operator writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyDocument {
    Defender(Box<DefenderPolicyDocument>),
    WindowsUpdate(Box<WindowsUpdatePolicyDocument>),
}

impl PolicyDocument {
    /// Reads the document of a request. `None` if the family's rules do not allow it.
    pub(crate) fn from_request(family: &str, value: &serde_json::Value) -> Option<Self> {
        match family {
            DEFENDER_FAMILY => DefenderPolicyDocument::from_serde_value(value).ok().map(Box::new).map(Self::Defender),
            WINDOWS_UPDATE_FAMILY => {
                WindowsUpdatePolicyDocument::from_serde_value(value).ok().map(Box::new).map(Self::WindowsUpdate)
            }
            _ => None,
        }
    }

    pub(crate) fn from_stored(family: &str, json: &str) -> Result<Self, Unreadable> {
        match family {
            DEFENDER_FAMILY => DefenderPolicyDocument::decode(json.as_bytes()).map(Box::new).map(Self::Defender),
            WINDOWS_UPDATE_FAMILY => {
                WindowsUpdatePolicyDocument::decode(json.as_bytes()).map(Box::new).map(Self::WindowsUpdate)
            }
            _ => return Err(Unreadable),
        }
        .map_err(|_| Unreadable)
    }

    pub(crate) fn as_defender(&self) -> Option<&DefenderPolicyDocument> {
        if let Self::Defender(document) = self { Some(document) } else { None }
    }

    pub(crate) fn as_windows_update(&self) -> Option<&WindowsUpdatePolicyDocument> {
        if let Self::WindowsUpdate(document) = self { Some(document) } else { None }
    }

    /// What to know about it if a device had this policy and no other (`WU-119`).
    pub(crate) fn warnings_alone(&self) -> Vec<WindowsUpdateWarning> {
        let Some(document) = self.as_windows_update() else { return Vec::new() };
        let policy = PolicyLayer::global(Id::from_bytes(IMAGINED_DEVICE_ID_BYTES), 1, document.clone());
        let input = DeviceInput {
            defender: DefenderCompileInput::new(Id::from_bytes(IMAGINED_DEVICE_ID_BYTES)),
            updates: WindowsUpdateInput { ring: DeviceRing::Standard, layers: vec![policy], decisions: Vec::new() },
        };
        input.warnings().unwrap_or_default().into_iter().map(map_warning).collect()
    }

    /// Whether it sets nothing.
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Defender(document) => **document == DefenderPolicyDocument::default(),
            Self::WindowsUpdate(document) => **document == WindowsUpdatePolicyDocument::default(),
        }
    }

    /// The canonical text that is stored. `None` if the document cannot be stored.
    pub(crate) fn canonical(&self) -> Option<String> {
        let bytes = match self {
            Self::Defender(document) => document.encode_canonical(),
            Self::WindowsUpdate(document) => document.encode_canonical(),
        };
        String::from_utf8(bytes.ok()?).ok()
    }

    pub(crate) fn to_serde(&self) -> serde_json::Value {
        match self {
            Self::Defender(document) => document.to_json_value().into(),
            Self::WindowsUpdate(document) => document.to_json_value().into(),
        }
    }
}

/// A policy with what names it in a source.
#[derive(Debug, Clone)]
struct Named<D> {
    id: Id,
    version: u64,
    document: D,
}

/// The policies of one family in a tenant, and where they are assigned.
#[derive(Debug, Clone)]
struct Family<D> {
    policies: BTreeMap<Id, Named<D>>,
    /// Those whose stored document this server cannot read.
    unreadable: BTreeSet<Id>,
    assigned: BTreeMap<ApiPolicyTarget, Id>,
}

impl<D> Default for Family<D> {
    fn default() -> Self {
        Self { policies: BTreeMap::new(), unreadable: BTreeSet::new(), assigned: BTreeMap::new() }
    }
}

impl<D> Family<D> {
    fn at(&self, target: &ApiPolicyTarget) -> Option<&Named<D>> {
        self.policies.get(self.assigned.get(target)?)
    }

    fn put(&mut self, id: &Id, version: u64, document: D) {
        self.unreadable.remove(id);
        self.policies.insert(id.clone(), Named { id: id.clone(), version, document });
    }

    fn remove(&mut self, id: &Id) {
        self.unreadable.remove(id);
        self.policies.remove(id);
        self.assigned.retain(|_, assigned| assigned != id);
    }
}

/// A decision, without its target.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Made {
    key: UpdateKey,
    id: Id,
    version: u64,
    decision: ScalarOverride<UpdateDecision>,
}

impl Made {
    fn of(stored: &StoredDecision) -> Self {
        Self {
            key: stored.key.clone(),
            id: stored.id.clone(),
            version: stored.version,
            decision: ScalarOverride { value: stored.decision, locked: stored.locked },
        }
    }

    fn at(&self, place: &Level) -> DecisionLayer {
        let provenance = place.source(&self.id, self.version);
        DecisionLayer {
            key: self.key.clone(),
            source: DecisionSource {
                level: provenance.level,
                target: provenance.target,
                tag_priority: provenance.tag_priority,
                decision_id: self.id.clone(),
                decision_version: self.version,
            },
            decision: self.decision.clone(),
        }
    }
}

/// One level of the cascade that a device stands in.
enum Level {
    Global,
    Tenant(Id),
    Site(Id),
    Ring(DeviceRing),
    Tag(Id, i32),
    Device(Id),
}

impl Level {
    fn source(&self, id: &Id, version: u64) -> ProvenanceSource {
        let id = id.clone();
        match self {
            Self::Global => ProvenanceSource::global(id, version),
            Self::Tenant(tenant) => ProvenanceSource::tenant(tenant, id, version),
            Self::Site(site) => ProvenanceSource::site(site, id, version),
            Self::Ring(ring) => ProvenanceSource::ring(*ring, id, version),
            Self::Tag(tag, priority) => ProvenanceSource::tag(tag, *priority, id, version),
            Self::Device(device) => ProvenanceSource::device(device, id, version),
        }
    }

    /// The target of an assignment or a decision at this level. The `global` level has none.
    fn target(&self) -> Option<ApiPolicyTarget> {
        Some(match self {
            Self::Global => return None,
            Self::Tenant(_) => ApiPolicyTarget::Tenant {},
            Self::Site(site_id) => ApiPolicyTarget::Site { site_id: site_id.clone() },
            Self::Ring(ring) => ApiPolicyTarget::Ring { ring: *ring },
            Self::Tag(tag_id, _) => ApiPolicyTarget::Tag { tag_id: tag_id.clone() },
            Self::Device(device_id) => ApiPolicyTarget::Device { device_id: device_id.clone() },
        })
    }
}

/// Where a device stands. One that is only imagined (`MT-117`, `WU-126`, `WU-127`) can lack a site or a ring.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Spot {
    pub(crate) device: Id,
    pub(crate) site: Option<Id>,
    pub(crate) ring: Option<DeviceRing>,
    pub(crate) tags: Vec<Id>,
}

/// What the policy at a spot is compiled from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Input {
    pub(crate) input: DeviceInput,
    /// The policies for Windows updates there that cannot be read. While there is one, no agent that takes the family can be
    /// sent a policy.
    pub(crate) unreadable: BTreeSet<Id>,
}

/// The `global` level.
#[derive(Debug, Clone)]
pub(crate) struct GlobalLevel {
    pub(crate) global_policy_version: u64,
    pub(crate) builtin_policy_version: u64,
    defender: Option<Named<DefenderPolicyDocument>>,
    updates: Option<Named<WindowsUpdatePolicyDocument>>,
    unreadable: Option<Id>,
    decisions: Vec<Made>,
}

/// Whether a policy that cannot be read leaves the others alone. A Defender policy never did. One for Windows updates must not
/// keep a device from its Defender policy (`MT-186`, item 1), nor an operator from repairing it.
fn stands_alone(family: &str) -> bool {
    family == WINDOWS_UPDATE_FAMILY
}

/// Puts a decision among those of one target, in the place of the one about the same key.
fn put_decision(decisions: &mut Vec<Made>, decision: &StoredDecision) {
    decisions.retain(|made| made.key != decision.key);
    decisions.push(Made::of(decision));
}

impl GlobalLevel {
    /// Puts a decision of the `global` level into force.
    pub(crate) fn decide(&mut self, decision: &StoredDecision) {
        put_decision(&mut self.decisions, decision);
    }

    /// Ends one.
    pub(crate) fn withdraw(&mut self, id: &Id) {
        self.decisions.retain(|made| made.id != *id);
    }

    pub(crate) fn read(rows: &GlobalPolicies) -> Result<Self, Unreadable> {
        let mut level = Self {
            global_policy_version: rows.global_policy_version,
            builtin_policy_version: rows.builtin_policy_version,
            defender: None,
            updates: None,
            unreadable: None,
            decisions: rows.decisions.iter().map(Made::of).collect(),
        };
        for row in rows.policies.values() {
            let (id, version) = (row.id.clone(), row.version);
            match PolicyDocument::from_stored(&row.family, &row.document_json) {
                Ok(PolicyDocument::Defender(document)) => {
                    level.defender = Some(Named { id, version, document: *document });
                }
                Ok(PolicyDocument::WindowsUpdate(document)) => {
                    level.updates = Some(Named { id, version, document: *document });
                }
                Err(Unreadable) if stands_alone(&row.family) => level.unreadable = Some(id),
                Err(Unreadable) => return Err(Unreadable),
            }
        }
        Ok(level)
    }
}

/// The levels of one tenant: what it has assigned and decided.
#[derive(Debug, Clone)]
pub(crate) struct TenantLevels {
    tenant: Id,
    defender: Family<DefenderPolicyDocument>,
    updates: Family<WindowsUpdatePolicyDocument>,
    decisions: BTreeMap<ApiPolicyTarget, Vec<Made>>,
    tags: BTreeMap<Id, i32>,
}

fn target_of(target: &PolicyTarget) -> ApiPolicyTarget {
    crate::policy_api::to_api_target(target)
}

impl TenantLevels {
    pub(crate) fn read(tenant: &Id, rows: &TenantPolicies) -> Result<Self, Unreadable> {
        let mut levels = Self {
            tenant: tenant.clone(),
            defender: Family::default(),
            updates: Family::default(),
            decisions: BTreeMap::new(),
            tags: rows.tags.values().map(|tag| (tag.id.clone(), tag.priority)).collect(),
        };
        for row in rows.policies.values() {
            match PolicyDocument::from_stored(&row.family, &row.document_json) {
                Ok(document) => levels.put_policy(&row.id, row.version, document),
                Err(Unreadable) if stands_alone(&row.family) => _ = levels.updates.unreadable.insert(row.id.clone()),
                Err(Unreadable) => return Err(Unreadable),
            }
        }
        for row in &rows.assignments {
            levels.assign(&row.family, &row.target, &row.policy_id);
        }
        for row in &rows.decisions {
            levels.decisions.entry(target_of(&row.target)).or_default().push(Made::of(&row.decision));
        }
        Ok(levels)
    }

    pub(crate) fn put_policy(&mut self, id: &Id, version: u64, document: PolicyDocument) {
        match document {
            PolicyDocument::Defender(document) => self.defender.put(id, version, *document),
            PolicyDocument::WindowsUpdate(document) => self.updates.put(id, version, *document),
        }
    }

    /// Removes a policy with its assignments.
    pub(crate) fn remove_policy(&mut self, id: &Id) {
        self.defender.remove(id);
        self.updates.remove(id);
    }

    fn assigned_in(&mut self, family: &str) -> Option<&mut BTreeMap<ApiPolicyTarget, Id>> {
        match family {
            DEFENDER_FAMILY => Some(&mut self.defender.assigned),
            WINDOWS_UPDATE_FAMILY => Some(&mut self.updates.assigned),
            _ => None,
        }
    }

    /// Assigns a policy, in the place of the one of its family that is there.
    pub(crate) fn assign(&mut self, family: &str, target: &PolicyTarget, policy: &Id) {
        if let Some(assigned) = self.assigned_in(family) {
            assigned.insert(target_of(target), policy.clone());
        }
    }

    pub(crate) fn unassign(&mut self, family: &str, target: &PolicyTarget) {
        if let Some(assigned) = self.assigned_in(family) {
            assigned.remove(&target_of(target));
        }
    }

    pub(crate) fn set_tag_priority(&mut self, tag: &Id, priority: i32) {
        self.tags.insert(tag.clone(), priority);
    }

    /// Puts a decision into force, in the place of the one about the same key that is there (`WU-124`).
    pub(crate) fn decide(&mut self, target: &PolicyTarget, decision: &StoredDecision) {
        put_decision(self.decisions.entry(target_of(target)).or_default(), decision);
    }

    /// Ends a decision.
    pub(crate) fn withdraw(&mut self, target: &PolicyTarget, id: &Id) {
        let target = target_of(target);
        if let Some(made) = self.decisions.get_mut(&target) {
            made.retain(|made| made.id != *id);
            // A target without a decision is no place where one is set (`WU-126`, `MT-186`, item 4).
            if made.is_empty() {
                self.decisions.remove(&target);
            }
        }
    }

    /// The decisions about `key` that a spot has, each with where it was made, from the widest on. `below` leaves out that
    /// target and every narrower one: what is left is what a decision there meets (`WU-96`, `WU-123`).
    pub(crate) fn heard(
        &self,
        global: &GlobalLevel,
        spot: &Spot,
        key: &UpdateKey,
        below: Option<&PolicyTarget>,
    ) -> Vec<DecisionLayer> {
        let place = |level: PolicyLevel, tag: Option<i32>| (level, tag.unwrap_or(0));
        let limit = below.map(|target| match target {
            PolicyTarget::Tenant => place(PolicyLevel::Tenant, None),
            PolicyTarget::Site(_) => place(PolicyLevel::Site, None),
            PolicyTarget::Ring(_) => place(PolicyLevel::Ring, None),
            PolicyTarget::Tag(tag) => place(PolicyLevel::Tag, self.tags.get(tag).copied()),
            PolicyTarget::Device(_) => place(PolicyLevel::Device, None),
        });
        let decisions = self.decisions_at(global, &self.levels(spot));
        let mut heard: Vec<_> = decisions.into_iter().filter(|made| made.key == *key).collect();
        heard.retain(|made| limit.is_none_or(|limit| place(made.source.level, made.source.tag_priority) < limit));
        heard.sort_by_key(|made| place(made.source.level, made.source.tag_priority));
        heard
    }

    /// Removes a tag with every assignment and decision that is there.
    pub(crate) fn remove_tag(&mut self, tag: &Id) {
        let target = ApiPolicyTarget::Tag { tag_id: tag.clone() };
        self.tags.remove(tag);
        self.defender.assigned.remove(&target);
        self.updates.assigned.remove(&target);
        self.decisions.remove(&target);
    }

    /// Whether a policy of any family or a decision is set at a target (`MT-186`, item 4).
    pub(crate) fn has_any_at(&self, target: &PolicyTarget) -> bool {
        self.has_at(&target_of(target))
    }

    fn has_at(&self, target: &ApiPolicyTarget) -> bool {
        self.defender.assigned.contains_key(target) || self.concerns_updates(target)
    }

    /// Whether a policy or a decision about Windows updates is set at a target.
    fn concerns_updates(&self, target: &ApiPolicyTarget) -> bool {
        self.updates.assigned.contains_key(target) || self.decisions.contains_key(target)
    }

    /// The sites and the rings where something about Windows updates is set (`WU-126`, `WU-127`).
    pub(crate) fn update_places(&self) -> (BTreeSet<Id>, BTreeSet<DeviceRing>) {
        let (mut sites, mut rings) = (BTreeSet::new(), BTreeSet::new());
        for target in self.updates.assigned.keys().chain(self.decisions.keys()) {
            match target {
                ApiPolicyTarget::Site { site_id } => _ = sites.insert(site_id.clone()),
                ApiPolicyTarget::Ring { ring } => _ = rings.insert(*ring),
                ApiPolicyTarget::Tenant {} | ApiPolicyTarget::Tag { .. } | ApiPolicyTarget::Device { .. } => {}
            }
        }
        (sites, rings)
    }

    /// What of a spot matters to the policy that stands there. Two devices with the same get the same policy but for their
    /// identifiers.
    pub(crate) fn standing(&self, spot: &Spot) -> Spot {
        let matters = |target: ApiPolicyTarget| self.has_at(&target);
        let device = matters(ApiPolicyTarget::Device { device_id: spot.device.clone() });
        Spot {
            device: if device { spot.device.clone() } else { Id::from_bytes([0; 16]) },
            site: spot.site.clone().filter(|site| matters(ApiPolicyTarget::Site { site_id: site.clone() })),
            ring: spot.ring,
            tags: spot
                .tags
                .iter()
                .filter(|tag| matters(ApiPolicyTarget::Tag { tag_id: (*tag).clone() }))
                .cloned()
                .collect(),
        }
    }

    /// The levels of a spot, from the widest on.
    fn levels(&self, spot: &Spot) -> Vec<Level> {
        let mut levels = vec![Level::Global, Level::Tenant(self.tenant.clone())];
        levels.extend(spot.site.clone().map(Level::Site));
        levels.extend(spot.ring.map(Level::Ring));
        levels.extend(spot.tags.iter().filter_map(|tag| Some(Level::Tag(tag.clone(), *self.tags.get(tag)?))));
        levels.push(Level::Device(spot.device.clone()));
        levels
    }

    fn decisions_at(&self, global: &GlobalLevel, levels: &[Level]) -> Vec<DecisionLayer> {
        let mut decisions = Vec::new();
        for level in levels {
            let made = match level.target() {
                None => Some(&global.decisions),
                Some(target) => self.decisions.get(&target),
            };
            decisions.extend(made.into_iter().flatten().map(|made| made.at(level)));
        }
        decisions
    }

    /// Everything that the policy at a spot is compiled from.
    pub(crate) fn input(&self, global: &GlobalLevel, spot: &Spot) -> Input {
        fn layers<D: Clone>(levels: &[Level], global: Option<&Named<D>>, own: &Family<D>) -> Vec<PolicyLayer<D>> {
            let at = |level: &Level| match level.target() {
                None => global.map(|policy| (level.source(&policy.id, policy.version), policy)),
                Some(target) => own.at(&target).map(|policy| (level.source(&policy.id, policy.version), policy)),
            };
            let found = levels.iter().filter_map(at);
            found.map(|(source, policy)| PolicyLayer { source, document: policy.document.clone() }).collect()
        }
        let levels = self.levels(spot);
        let decisions = self.decisions_at(global, &levels);
        let assigned = levels.iter().filter_map(|level| self.updates.assigned.get(&level.target()?));
        let unreadable = assigned.filter(|id| self.updates.unreadable.contains(*id)).chain(&global.unreadable);
        let unreadable = unreadable.cloned().collect();
        let input = DeviceInput {
            defender: DefenderCompileInput {
                device_id: spot.device.clone(),
                builtin_version: global.builtin_policy_version,
                layers: layers(&levels, global.defender.as_ref(), &self.defender),
            },
            updates: WindowsUpdateInput {
                // A device begins in this ring.
                ring: spot.ring.unwrap_or(DeviceRing::Standard),
                layers: layers(&levels, global.updates.as_ref(), &self.updates),
                decisions,
            },
        };
        Input { input, unreadable }
    }
}

/// The input of one device, from what was read for it alone.
pub(crate) fn input_of(cascade: &DevicePolicyCascade, tenant: &Id) -> Result<DeviceInput, Unreadable> {
    let global = GlobalLevel::read(&cascade.global)?;
    let levels = TenantLevels::read(tenant, &cascade.tenant)?;
    let spot = Spot {
        device: cascade.device_id.clone(),
        site: Some(cascade.site_id.clone()),
        ring: Some(cascade.ring),
        tags: cascade.tenant.tags.keys().cloned().collect(),
    };
    let input = levels.input(&global, &spot);
    let takes_updates = cascade
        .policy_schemas
        .get(WINDOWS_UPDATE_FAMILY)
        .is_some_and(|major| *major >= WINDOWS_UPDATE_SCHEMA_V1_0.major);
    if takes_updates && !input.unreadable.is_empty() {
        return Err(Unreadable);
    }
    Ok(input.input)
}

/// What a device is sent, and the families that its agent does not act on (`PR-95`; `MT-186`, item 7).
pub(crate) fn compile_for_delivery(
    input: &DeviceInput,
    listed: &BTreeMap<String, u16>,
    builtins: &DefenderBuiltins,
) -> Result<(CompiledPolicy, Vec<String>), CompileError> {
    let compiled = input.compile(listed, builtins)?;
    let missing = [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY]
        .into_iter()
        .filter(|family| !compiled.document.families.contains_key(*family));
    let missing = missing.map(str::to_owned).collect();
    Ok((compiled, missing))
}
