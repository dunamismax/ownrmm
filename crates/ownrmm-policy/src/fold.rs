//! Pure `MT-85` policy fold primitives (`docs/spec/multi-tenancy.md`, MT-53 to MT-58, MT-85, MT-96;
//! `docs/spec/protocol.md`, PR-169).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::policy::{
    MergedScalar, MergedSet, PolicyValue, ProvenanceSource, RefusedScalar, RefusedSetEntry, ScalarLock, ScalarOverride,
    SetMember, SetOverride,
};

use crate::CompileError;

/// Whether adding members to a set weakens or strengthens protection (`MT-55`, `MT-56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetGrowth {
    /// Adding entries weakens protection (e.g. Defender exclusions): a lock blocks narrower additions.
    LargerIsWeaker,
    /// Adding entries strengthens protection: narrower levels may still add after a lock.
    LargerIsStronger,
}

/// Whether the fold enforces active locks or ignores them for `MT-63`/`MT-96` weakening checks (`PR-169`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FoldMode {
    /// Normal compilation: enforce locks and effective set-size limits (`MT-55`, `MT-56`, `MT-85`).
    EnforceLocks,
    /// Weakening-check compilation: ignore locks and skip set-size limits (`MT-63`, `MT-96`, `PR-169` item 4).
    IgnoreLocks,
}

/// Folds a *choice* setting across cascade-ordered overrides (`MT-53`, `MT-56`, `MT-85`, `PR-169`).
///
/// `overrides` must already be sorted in strict ascending cascade order (`ProvenanceSource::cascade_key`). `S` is where a
/// value comes from: a policy, or for a decision about an update the decision itself (`PR-194`).
#[must_use]
pub fn fold_choice<T: Clone + Eq, S: Clone>(
    builtin_value: T,
    builtin_source: &S,
    overrides: &[(S, ScalarOverride<T>)],
    mode: FoldMode,
) -> MergedScalar<PolicyValue<T>, S> {
    let mut value = builtin_value;
    let mut source = builtin_source.clone();
    let mut lock: Option<ScalarLock<T, S>> = None;
    let mut refused = Vec::new();

    for (level_source, entry) in overrides {
        if mode == FoldMode::EnforceLocks
            && let Some(active_lock) = &lock
            && entry.value != active_lock.value
        {
            refused
                .push(RefusedScalar { value: PolicyValue::Known(entry.value.clone()), source: level_source.clone() });
            continue;
        }
        value = entry.value.clone();
        source = level_source.clone();
        if mode == FoldMode::EnforceLocks && entry.locked && lock.is_none() {
            lock = Some(ScalarLock { value: entry.value.clone(), source: level_source.clone() });
        }
    }

    MergedScalar {
        value: PolicyValue::Known(value),
        source,
        lock: lock.map(|l| ScalarLock { value: PolicyValue::Known(l.value), source: l.source }),
        refused,
    }
}

/// Folds a *graded* setting across cascade-ordered overrides (`MT-54`, `MT-56`, `MT-85`, `PR-169`).
///
/// `cmp_strength(a, b)` returns `Ordering::Less` when `a` is strictly weaker than `b`, `Ordering::Equal`
/// when equally strong, and `Ordering::Greater` when `a` is strictly stronger than `b`.
/// `overrides` must already be sorted in strict ascending cascade order.
#[must_use]
pub fn fold_graded<T: Copy + Eq>(
    builtin_value: T,
    builtin_source: &ProvenanceSource,
    overrides: &[(ProvenanceSource, ScalarOverride<T>)],
    cmp_strength: impl Fn(&T, &T) -> Ordering,
    mode: FoldMode,
) -> MergedScalar<PolicyValue<T>> {
    let mut value = builtin_value;
    let mut source = builtin_source.clone();
    let mut lock: Option<ScalarLock<T>> = None;
    let mut refused: Vec<RefusedScalar<PolicyValue<T>>> = Vec::new();

    for (level_source, entry) in overrides {
        if mode == FoldMode::EnforceLocks
            && let Some(active_lock) = &lock
            && cmp_strength(&entry.value, &active_lock.value) == Ordering::Less
        {
            refused.push(RefusedScalar { value: PolicyValue::Known(entry.value), source: level_source.clone() });
            continue;
        }
        value = entry.value;
        source = level_source.clone();
        if mode == FoldMode::EnforceLocks && entry.locked {
            let should_update = match &lock {
                None => true,
                Some(active_lock) => cmp_strength(&entry.value, &active_lock.value) == Ordering::Greater,
            };
            if should_update {
                lock = Some(ScalarLock { value: entry.value, source: level_source.clone() });
            }
        }
    }

    MergedScalar {
        value: PolicyValue::Known(value),
        source,
        lock: lock.map(|l| ScalarLock { value: PolicyValue::Known(l.value), source: l.source }),
        refused,
    }
}

/// Folds a *set* setting across cascade-ordered overrides (`MT-55`, `MT-56`, `MT-85`, `PR-169`).
///
/// `overrides` must already be sorted in strict ascending cascade order.
///
/// # Errors
///
/// [`CompileError::SetLimitExceeded`] when `mode == FoldMode::EnforceLocks` and the effective set exceeds
/// `max_effective` entries (`MT-55`: never truncates).
pub fn fold_set(
    overrides: &[(ProvenanceSource, &SetOverride)],
    growth: SetGrowth,
    family: &'static str,
    setting: &'static str,
    max_effective: usize,
    mode: FoldMode,
) -> Result<MergedSet, CompileError> {
    let mut member_map: BTreeMap<String, Vec<ProvenanceSource>> = BTreeMap::new();
    let mut lock: Option<ProvenanceSource> = None;
    let mut refused: Vec<RefusedSetEntry> = Vec::new();

    for (level_source, entry) in overrides {
        if mode == FoldMode::EnforceLocks && lock.is_some() && growth == SetGrowth::LargerIsWeaker {
            // Every member contributed after a lock on a `LargerIsWeaker` set is refused, even if a wider
            // level already supplied the same member (`MT-85`, `PR-169`). `BTreeSet` iterates in ascending
            // UTF-8 byte order.
            for item in &entry.values {
                refused.push(RefusedSetEntry { value: item.clone(), source: level_source.clone() });
            }
            // Any `locked: true` on this narrower level is void; the wider level keeps `lock`.
            continue;
        }

        for item in &entry.values {
            member_map.entry(item.clone()).or_default().push(level_source.clone());
        }
        if mode == FoldMode::EnforceLocks && entry.locked && lock.is_none() {
            lock = Some(level_source.clone());
        }
    }

    if mode == FoldMode::EnforceLocks && member_map.len() > max_effective {
        return Err(CompileError::SetLimitExceeded { family, setting, count: member_map.len(), limit: max_effective });
    }

    let members = member_map.into_iter().map(|(value, sources)| SetMember { value, sources }).collect();
    Ok(MergedSet { members, lock, refused })
}

/// Folds a map of graded settings key by key (`MT-57`, `MT-85`).
#[must_use]
pub fn fold_map_graded<K: Ord + Clone, T: Copy + Eq>(
    builtins: &BTreeMap<K, T>,
    builtin_source: &ProvenanceSource,
    layers: &[(ProvenanceSource, &BTreeMap<K, ScalarOverride<T>>)],
    cmp_strength: impl Fn(&T, &T) -> Ordering,
    mode: FoldMode,
) -> BTreeMap<K, MergedScalar<PolicyValue<T>>> {
    let mut out = BTreeMap::new();
    for (key, &builtin_value) in builtins {
        let mut key_overrides = Vec::new();
        for (source, map) in layers {
            if let Some(entry) = map.get(key) {
                key_overrides.push((source.clone(), entry.clone()));
            }
        }
        out.insert(key.clone(), fold_graded(builtin_value, builtin_source, &key_overrides, &cmp_strength, mode));
    }
    out
}

/// Folds a map of set settings key by key, omitting keys whose folded set is trivial (`MT-57`, `PR-170`).
///
/// # Errors
///
/// [`CompileError::SetLimitExceeded`] if any key's effective set exceeds `max_effective` under
/// [`FoldMode::EnforceLocks`].
pub fn fold_map_set<K: Ord + Clone>(
    layers: &[(ProvenanceSource, &BTreeMap<K, SetOverride>)],
    growth: SetGrowth,
    family: &'static str,
    setting: &'static str,
    max_effective: usize,
    mode: FoldMode,
) -> Result<BTreeMap<K, MergedSet>, CompileError> {
    let mut keys: BTreeSet<K> = BTreeSet::new();
    for (_, map) in layers {
        for key in map.keys() {
            keys.insert(key.clone());
        }
    }

    let mut out = BTreeMap::new();
    for key in keys {
        let mut key_overrides = Vec::new();
        for (source, map) in layers {
            if let Some(entry) = map.get(&key) {
                key_overrides.push((source.clone(), entry));
            }
        }
        let merged = fold_set(&key_overrides, growth, family, setting, max_effective, mode)?;
        if !merged.is_trivial() {
            out.insert(key, merged);
        }
    }
    Ok(out)
}
