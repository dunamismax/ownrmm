//! The policy engine for OwnRMM: the cascade that compiles one device's effective policy with its provenance,
//! and the diff of desired state against actual state.
//!
//! This crate is pure. It depends on `ownrmm-proto` alone and has no I/O, no async runtime and no system clock.

use std::fmt;

use ownrmm_proto::DecodeError;
use ownrmm_proto::policy::{PolicyLevel, ProvenanceSource};

pub mod defender;
pub mod fold;

pub use defender::{
    CompiledPolicy, DefenderCompileInput, DefenderLayer, compile_defender, compile_defender_unblocked,
    compile_for_device,
};
pub use fold::{FoldMode, SetGrowth, fold_choice, fold_graded, fold_map_graded, fold_map_set, fold_set};

/// Why compiling a policy cascade failed (`MT-51`, `MT-52`, `MT-55`, `PR-92`, `PR-168` to `PR-170`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// A source policy document failed `PR-170` validation.
    InvalidSourceDocument {
        /// Which cascade layer held the invalid document.
        source: ProvenanceSource,
        /// The underlying validation error.
        error: DecodeError,
    },
    /// A layer's provenance violated `PR-168` (or tried to pass `PolicyLevel::Builtin` as an assigned layer).
    InvalidLayerSource(DecodeError),
    /// `builtin_version` was 0 or exceeded `2^53 - 1`.
    InvalidBuiltinVersion,
    /// Two layers occupied the same non-tag cascade level (`MT-51`).
    DuplicateLevel(PolicyLevel),
    /// Two tag layers shared the same `tag_priority` (`MT-52`).
    DuplicateTagPriority(i32),
    /// Two tag layers named the same `tag_id` (`MT-51`).
    DuplicateTagId(String),
    /// An effective set exceeded its family limit (`MT-55`, `DF-30`; the compiler never truncates).
    SetLimitExceeded {
        /// Family name (e.g. `"defender"`).
        family: &'static str,
        /// Setting name (e.g. `"exclusion_paths"`).
        setting: &'static str,
        /// Number of effective members produced.
        count: usize,
        /// Maximum allowed effective members.
        limit: usize,
    },
    /// The canonical compiled document exceeded `POLICY_BYTES` (`PR-92`, `MT-55`).
    DocumentTooLarge {
        /// Maximum allowed document size in bytes.
        limit: usize,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSourceDocument { source, error } => {
                write!(f, "invalid source policy document at level {}: {error}", source.level.as_str())
            }
            Self::InvalidLayerSource(error) => write!(f, "invalid policy layer source: {error}"),
            Self::InvalidBuiltinVersion => write!(f, "invalid built-in policy version"),
            Self::DuplicateLevel(level) => write!(f, "duplicate policy assignment at level {}", level.as_str()),
            Self::DuplicateTagPriority(priority) => write!(f, "duplicate tag priority {priority}"),
            Self::DuplicateTagId(tag_id) => write!(f, "duplicate tag assignment for {tag_id}"),
            Self::SetLimitExceeded { family, setting, count, limit } => {
                write!(f, "{family}.{setting} effective set has {count} entries, limit is {limit}")
            }
            Self::DocumentTooLarge { limit } => {
                write!(f, "compiled policy document exceeds {limit} bytes")
            }
        }
    }
}

impl std::error::Error for CompileError {}
