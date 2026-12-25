//! What one device's whole policy is compiled from, and how much room it takes (`docs/spec/multi-tenancy.md`, `MT-186`;
//! `docs/spec/patching.md`, `WU-126`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::json;
use ownrmm_proto::policy::{
    DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, PolicyLevel, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
};

use crate::CompileError;
use crate::defender::{CompiledPolicy, DefenderBuiltins, DefenderCompileInput, Sets, assemble, compile_families};
use crate::fold::FoldMode;
use crate::updates::{
    UpdatePolicyWarning, UpdateSettings, WindowsUpdateInput, compile_windows_update, update_policy_warnings,
};

/// Most keys that one device gets from its own tenant's decisions (`WU-126`). With the 128 of the `global` level they stay
/// below the 512 of `WU-97`.
pub const TENANT_KEYS_PER_DEVICE: usize = 256;
/// Most bytes of a device's document after a change that `WU-126` names. The rest of `PR-92` is for global decisions.
pub const SAVED_POLICY_BYTES: usize = 196_608;

/// Everything that one device's policy is compiled from, in every family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInput {
    /// The device and its Defender policies.
    pub defender: DefenderCompileInput,
    /// Its ring, and its policies and decisions about Windows updates.
    pub updates: WindowsUpdateInput,
}

/// What of `WU-126`'s room a device's policy takes, compiled as if its agent listed every family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// Keys that its own tenant decided about.
    pub tenant_keys: usize,
    /// Bytes of the whole document, also of one that is past a limit and cannot be compiled: what repairs it is then seen to
    /// make it smaller.
    pub bytes: usize,
}

impl Room {
    /// Whether a change to `after` gives the device more keys than it may have, and more than it has.
    #[must_use]
    pub const fn has_too_many_keys(self, after: Self) -> bool {
        after.tenant_keys > TENANT_KEYS_PER_DEVICE && after.tenant_keys > self.tenant_keys
    }

    /// Whether a change to `after` has to be refused. Only what makes a bound worse is, each bound judged for itself.
    #[must_use]
    pub const fn is_overrun_by(self, after: Self) -> bool {
        let keys = self.has_too_many_keys(after);
        let bytes = after.bytes > SAVED_POLICY_BYTES && after.bytes > self.bytes;
        keys || bytes
    }
}

fn listing(families: &[(&str, u16)]) -> BTreeMap<String, u16> {
    families.iter().map(|(family, major)| ((*family).to_owned(), *major)).collect()
}

const DEFENDER: (&str, u16) = (DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0.major);
const UPDATES: (&str, u16) = (WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0.major);

impl DeviceInput {
    /// What the device is sent: the families that its agent listed (`PR-95`).
    ///
    /// # Errors
    ///
    /// [`CompileError`], as [`compile_families`].
    pub fn compile(
        &self,
        listed: &BTreeMap<String, u16>,
        builtins: &DefenderBuiltins,
    ) -> Result<CompiledPolicy, CompileError> {
        compile_families(&self.defender, Some(&self.updates), listed, builtins)
    }

    /// What an operator is shown for a device: what its agent listed, and Defender whatever it listed. For an agent that takes
    /// Defender it is what the device is sent, byte for byte (`MT-117`).
    ///
    /// # Errors
    ///
    /// [`CompileError`], as [`compile_families`].
    pub fn compile_to_show(
        &self,
        listed: &BTreeMap<String, u16>,
        builtins: &DefenderBuiltins,
    ) -> Result<CompiledPolicy, CompileError> {
        let mut families = listed.clone();
        families.insert(DEFENDER.0.to_owned(), DEFENDER.1);
        self.compile(&families, builtins)
    }

    /// The room that the policy takes.
    ///
    /// # Errors
    ///
    /// [`CompileError`] for an input that is not valid, and never for one that is only too much.
    pub fn room(&self, builtins: &DefenderBuiltins) -> Result<Room, CompileError> {
        let own = self.updates.decisions.iter().filter(|made| made.source.level != PolicyLevel::Global);
        let tenant_keys = own.map(|made| &made.key).collect::<BTreeSet<_>>().len();
        let families = listing(&[DEFENDER, UPDATES]);
        let document = assemble(&self.defender, Some(&self.updates), &families, builtins, Sets::Unbounded)?;
        Ok(Room { tenant_keys, bytes: json::to_canonical(&document.to_json_value()).len() })
    }

    /// What to say about the policy that the device would get (`WU-119`).
    ///
    /// # Errors
    ///
    /// [`CompileError`], as [`compile_windows_update`].
    pub fn warnings(&self) -> Result<Vec<UpdatePolicyWarning>, CompileError> {
        // No decision has a part in a warning, and none can keep one from being given.
        let (ring, layers) = (self.updates.ring, self.updates.layers.clone());
        let policies = WindowsUpdateInput { ring, layers, decisions: Vec::new() };
        let (settings, _) = compile_windows_update(&self.defender.device_id, &policies, FoldMode::EnforceLocks)?;
        Ok(update_policy_warnings(&UpdateSettings::of(Some(&settings))))
    }
}
