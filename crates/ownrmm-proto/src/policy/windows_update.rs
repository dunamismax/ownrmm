//! The policy family `windows_update` (`docs/spec/patching.md`, `WU-52` to `WU-63`, `WU-113`, `WU-120`;
//! `docs/spec/protocol.md`, `PR-194`).
//!
//! An operator's choices come in two forms. The *settings* are a policy document like any other. A *decision* about one
//! update is a row of its own, because somebody may decide updates who may not edit a policy (`WU-61`). Both end in one
//! compiled family.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::{
    CascadeSource, EnforcementMode, MergedScalar, PolicyLevel, PolicyValue, ProvenanceSource, ScalarOverride,
    SchemaVersion, UnknownPolicyValue, decode_merged, encode_merged_scalar, expect_array, expect_int, expect_object,
    expect_pos_u64, expect_str, insert_scalar_override, parse_plain_u32, parse_ranged_u64, parse_ring_str,
    parse_scalar_override, ring_as_str, scalar_override_to_value,
};
use crate::api::DeviceRing;
use crate::encoding::{Id, require};
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, MAX_INT, Value};
use crate::limits::POLICY_BYTES;
use crate::patch::{Classification, OfferedUpdate, is_setting_name};

/// The family (`WU-52`).
pub const WINDOWS_UPDATE_FAMILY: &str = "windows_update";
/// Its schema.
pub const WINDOWS_UPDATE_SCHEMA_V1_0: SchemaVersion = SchemaVersion { major: 1, minor: 0 };
/// The version of its built-in values.
pub const WINDOWS_UPDATE_BUILTIN_VERSION: u64 = 1;

/// Most windows of one policy (`WU-53`).
pub const MAX_MAINTENANCE_WINDOWS: usize = 14;
/// Most decisions in one device's compiled policy (`WU-97`).
pub const MAX_UPDATE_DECISIONS: usize = 512;
/// The longest message of a notice, in bytes (`WU-53`).
pub const MAX_NOTICE_MESSAGE_BYTES: usize = 500;
/// The longest wait of a ring in days (`WU-51`, `WU-53`).
pub const MAX_RING_WAIT_DAYS: u64 = 21;
/// The longest key of a decision, one of a form that a later schema adds included.
const MAX_DECISION_KEY_BYTES: usize = 128;

const MINUTES_A_DAY: u64 = 1_440;

macro_rules! choices {
    ($($(#[$meta:meta])* $name:ident { $($(#[$about:meta])* $variant:ident = $text:literal,)+ })+) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$about])* $variant,)+ }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Its name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }

            /// Reads a name.
            ///
            /// # Errors
            ///
            /// [`DecodeError::Invalid`] for any other text.
            pub fn parse(text: &str) -> Result<Self, DecodeError> {
                match text { $($text => Ok(Self::$variant),)+ _ => Err(DecodeError::Invalid) }
            }

            fn read(value: &Value) -> Result<Self, DecodeError> {
                Self::parse(expect_str(value)?)
            }

            fn write(&self) -> Value {
                Value::Str(self.as_str().to_owned())
            }
        }
    )+};
}

choices! {
    /// Whether a kind of update is wanted.
    Inclusion {
        /// It is.
        Include = "include",
        /// It is not.
        Exclude = "exclude",
    }
    /// What becomes of Windows' own automatic updating (`WU-16`).
    AutomaticUpdating {
        /// It goes on.
        Leave = "leave",
        /// OwnRMM holds it.
        Hold = "hold",
    }
    /// Whether updates of a ring wait for a person.
    RingApproval {
        /// They install when their wait is over.
        Automatic = "automatic",
        /// Each needs an approval.
        Manual = "manual",
    }
    /// When OwnRMM restarts a machine (`WU-74`).
    RestartPolicy {
        /// Never by policy.
        Suppress = "suppress",
        /// After the notice, at any time of day.
        Notify = "notify",
        /// After the notice, in a window.
        WindowOnly = "window_only",
    }
    /// What a restart does about somebody who is signed in and away (`WU-77`).
    AwaySessions {
        /// It waits.
        Wait = "wait",
        /// It goes on after their notice.
        AfterNotice = "after_notice",
    }
    /// Whether to download over a connection that costs money (`WU-45`).
    MeteredDownloads {
        /// No.
        Pause = "pause",
        /// Yes.
        Allow = "allow",
    }
    /// What to do about licence terms (`WU-43`).
    LicenceTerms {
        /// A person has to accept them.
        NeedsAttention = "needs_attention",
        /// The operator accepts them.
        Accept = "accept",
    }
    /// A day of the week, in its order.
    Weekday {
        /// Monday.
        Monday = "monday",
        /// Tuesday.
        Tuesday = "tuesday",
        /// Wednesday.
        Wednesday = "wednesday",
        /// Thursday.
        Thursday = "thursday",
        /// Friday.
        Friday = "friday",
        /// Saturday.
        Saturday = "saturday",
        /// Sunday.
        Sunday = "sunday",
    }
}

// ---------------------------------------------------------------------------------------------------------
// Maintenance windows (WU-65, WU-120)
// ---------------------------------------------------------------------------------------------------------

/// One maintenance window (`WU-65`). The order is that of a policy's list (`WU-120`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaintenanceWindow {
    start_minute: u16,
    length_minutes: u16,
    days: BTreeSet<Weekday>,
}

impl MaintenanceWindow {
    /// The shortest and the longest window, in minutes.
    pub const LENGTH: (u64, u64) = (60, MINUTES_A_DAY);

    /// A window that starts at a minute of the local day, on each of these days.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] without a day, or for a start or a length out of its range.
    pub fn new(
        days: impl IntoIterator<Item = Weekday>,
        start_minute: u16,
        length_minutes: u16,
    ) -> Result<Self, DecodeError> {
        let days: BTreeSet<Weekday> = days.into_iter().collect();
        let (shortest, longest) = Self::LENGTH;
        require(!days.is_empty() && u64::from(start_minute) < MINUTES_A_DAY)?;
        require((shortest..=longest).contains(&u64::from(length_minutes)))?;
        Ok(Self { start_minute, length_minutes, days })
    }

    /// Minutes from local midnight to its start.
    #[must_use]
    pub const fn start_minute(&self) -> u16 {
        self.start_minute
    }

    /// Its length in minutes of elapsed time.
    #[must_use]
    pub const fn length_minutes(&self) -> u16 {
        self.length_minutes
    }

    /// The days on which it starts.
    #[must_use]
    pub const fn days(&self) -> &BTreeSet<Weekday> {
        &self.days
    }

    fn read(value: &Value) -> Result<Self, DecodeError> {
        let map = expect_object(value)?;
        require(map.len() == 3)?;
        let member = |name: &str| map.get(name).ok_or(DecodeError::Invalid);
        let minutes = |name: &str| u16::try_from(expect_int(member(name)?)?).map_err(|_| DecodeError::Invalid);
        let days = expect_array(member("days")?)?.iter().map(Weekday::read).collect::<Result<Vec<_>, _>>()?;
        let window = Self::new(days.iter().copied(), minutes("start_minute")?, minutes("length_minutes")?)?;
        require(window.days.len() == days.len())?;
        Ok(window)
    }

    fn write(&self) -> Value {
        Value::Object(BTreeMap::from([
            ("days".to_owned(), Value::Array(self.days.iter().map(Weekday::write).collect())),
            ("length_minutes".to_owned(), Value::Int(i64::from(self.length_minutes))),
            ("start_minute".to_owned(), Value::Int(i64::from(self.start_minute))),
        ]))
    }

    /// Reads a policy's whole list, in the one form it is compiled and signed in (`WU-120`, `PF-10`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any part of any window is not known, or the list is too long or out of order.
    pub fn read_list(value: &Value) -> Result<Vec<Self>, DecodeError> {
        let windows = Self::read_any_order(value)?;
        require(windows.windows(2).all(|pair| matches!(pair, [a, b] if a < b)))?;
        // The days of each are in order too if this is how the list is written.
        require(Self::write_list(&windows) == *value)?;
        Ok(windows)
    }

    fn read_any_order(value: &Value) -> Result<Vec<Self>, DecodeError> {
        let items = expect_array(value)?;
        require(items.len() <= MAX_MAINTENANCE_WINDOWS)?;
        items.iter().map(Self::read).collect()
    }

    /// As an operator saves it: windows and days in any order, and none twice.
    fn read_source(value: &Value) -> Result<Vec<Self>, DecodeError> {
        let windows = Self::read_any_order(value)?;
        let sorted: BTreeSet<Self> = windows.iter().cloned().collect();
        require(sorted.len() == windows.len())?;
        Ok(sorted.into_iter().collect())
    }

    /// Writes a policy's list.
    #[must_use]
    pub fn write_list(windows: &[Self]) -> Value {
        Value::Array(windows.iter().map(Self::write).collect())
    }
}

/// Reads the message of a notice: plain text without a control character but the line feed (`WU-53`).
///
/// # Errors
///
/// [`DecodeError::Invalid`] for anything else, or more than [`MAX_NOTICE_MESSAGE_BYTES`].
pub fn read_notice_message(value: &Value) -> Result<String, DecodeError> {
    let text = expect_str(value)?;
    require(text.len() <= MAX_NOTICE_MESSAGE_BYTES && !text.chars().any(|c| c.is_control() && c != '\n'))?;
    Ok(text.to_owned())
}

// ---------------------------------------------------------------------------------------------------------
// Decisions (WU-59 to WU-62, PR-194)
// ---------------------------------------------------------------------------------------------------------

/// What a decision is about (`WU-60`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateKey {
    /// Every update that carries this number.
    Kb(u32),
    /// Every revision of this identifier.
    Update(Id),
}

impl UpdateKey {
    /// Reads `kb:<number>` or `update:<UpdateID>`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other form.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        if let Some(number) = text.strip_prefix("kb:") {
            let number = parse_plain_u32(number)?;
            require(number >= 1)?;
            Ok(Self::Kb(number))
        } else {
            Id::parse(text.strip_prefix("update:").ok_or(DecodeError::Invalid)?).map(Self::Update)
        }
    }

    /// Whether this key names the update.
    #[must_use]
    pub fn matches(&self, update: &OfferedUpdate) -> bool {
        match self {
            Self::Kb(number) => update.kbs.numbers.contains(number),
            Self::Update(id) => update.identity.update_id() == id,
        }
    }
}

impl fmt::Display for UpdateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kb(number) => write!(f, "kb:{number}"),
            Self::Update(id) => write!(f, "update:{id}"),
        }
    }
}

/// How far an approval reaches (`WU-62`). It is given for content that exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalLimit {
    /// For an `update:` key: this revision and earlier ones.
    ThroughRevision(u32),
    /// For a `kb:` key: updates with release evidence at or before this time.
    ReleasedThroughMs(u64),
}

/// A decision about updates (`WU-59`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpdateDecision {
    /// May install without waiting, as far as the limit reaches.
    Approve(ApprovalLimit),
    /// Must not install until this is removed.
    Hold,
    /// Is not wanted.
    Decline,
}

impl UpdateDecision {
    /// Its name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve(_) => "approve",
            Self::Hold => "hold",
            Self::Decline => "decline",
        }
    }

    /// Whether it speaks about every update that its key names, so that nothing wider is ever heard (`WU-61`).
    #[must_use]
    pub const fn stops(self) -> bool {
        matches!(self, Self::Hold | Self::Decline)
    }

    /// Whether it can be a decision for this key: an approval has the limit that goes with the key, in its range.
    #[must_use]
    pub fn fits(self, key: &UpdateKey) -> bool {
        match (self, key) {
            (Self::Hold | Self::Decline, _) => true,
            (Self::Approve(ApprovalLimit::ThroughRevision(revision)), UpdateKey::Update(_)) => {
                revision <= i32::MAX.unsigned_abs()
            }
            (Self::Approve(ApprovalLimit::ReleasedThroughMs(at_ms)), UpdateKey::Kb(_)) => {
                at_ms <= MAX_INT.unsigned_abs()
            }
            (Self::Approve(_), _) => false,
        }
    }

    fn read(value: &Value, key: &UpdateKey) -> Result<Self, DecodeError> {
        let map = expect_object(value)?;
        let decision = match (expect_str(map.get("decision").ok_or(DecodeError::Invalid)?)?, key) {
            ("hold", _) => Self::Hold,
            ("decline", _) => Self::Decline,
            ("approve", UpdateKey::Update(_)) => {
                let revision = expect_int(map.get("through_revision").ok_or(DecodeError::Invalid)?)?;
                let revision = u32::try_from(revision).map_err(|_| DecodeError::Invalid)?;
                Self::Approve(ApprovalLimit::ThroughRevision(revision))
            }
            ("approve", UpdateKey::Kb(_)) => {
                let at_ms = expect_int(map.get("released_through_ms").ok_or(DecodeError::Invalid)?)?;
                let at_ms = u64::try_from(at_ms).map_err(|_| DecodeError::Invalid)?;
                Self::Approve(ApprovalLimit::ReleasedThroughMs(at_ms))
            }
            _ => return Err(DecodeError::Invalid),
        };
        let members = if matches!(decision, Self::Approve(_)) { 2 } else { 1 };
        require(map.len() == members && decision.fits(key))?;
        Ok(decision)
    }

    fn write(&self) -> Value {
        let mut map = BTreeMap::from([("decision".to_owned(), Value::Str(self.as_str().to_owned()))]);
        match self {
            Self::Approve(ApprovalLimit::ThroughRevision(revision)) => {
                map.insert("through_revision".to_owned(), Value::Int(i64::from(*revision)));
            }
            Self::Approve(ApprovalLimit::ReleasedThroughMs(at_ms)) => {
                map.insert("released_through_ms".to_owned(), Value::Int(i64::try_from(*at_ms).unwrap_or(MAX_INT)));
            }
            Self::Hold | Self::Decline => {}
        }
        Value::Object(map)
    }
}

/// The places in the cascade that one device's sources name. It has one tenant, one site and one ring, and each of its tags
/// has one priority (`MT-51`, `MT-52`).
#[derive(Debug, Clone, Default)]
pub struct CascadePlaces {
    places: BTreeMap<(u8, i32), Option<String>>,
    tags: BTreeMap<Option<String>, i32>,
}

impl CascadePlaces {
    /// Adds a source. `false` if it names another target or another priority than one before it.
    #[must_use]
    pub fn add(&mut self, source: &ProvenanceSource) -> bool {
        let place = source.cascade_key();
        let tag =
            source.level != PolicyLevel::Tag || *self.tags.entry(source.target.clone()).or_insert(place.1) == place.1;
        tag && *self.places.entry(place).or_insert_with(|| source.target.clone()) == source.target
    }
}

/// Where a decision was made (`PR-194`, item 2). It comes from no policy, and there is no built-in one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecisionSource {
    /// The level.
    pub level: PolicyLevel,
    /// The target, as [`ProvenanceSource::target`].
    pub target: Option<String>,
    /// Exactly for [`PolicyLevel::Tag`].
    pub tag_priority: Option<i32>,
    /// The decision's identifier.
    pub decision_id: Id,
    /// Its version.
    pub decision_version: u64,
}

impl DecisionSource {
    /// The level, the target and the priority, checked by the rules of a policy's source.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken, or for the built-in level.
    pub fn validate(&self, device_id: &Id) -> Result<(), DecodeError> {
        require(self.level != PolicyLevel::Builtin)?;
        self.as_provenance().validate(Some(device_id))
    }

    /// The same place, as a policy's source has it.
    #[must_use]
    pub fn as_provenance(&self) -> ProvenanceSource {
        ProvenanceSource {
            level: self.level,
            tag_priority: self.tag_priority,
            target: self.target.clone(),
            policy_id: Some(self.decision_id.clone()),
            policy_version: self.decision_version,
        }
    }

    fn read(value: &Value, device_id: &Id) -> Result<Self, DecodeError> {
        let map = expect_object(value)?;
        let text = |name: &str| map.get(name).map(expect_str).transpose();
        let level = PolicyLevel::parse(text("level")?.ok_or(DecodeError::Invalid)?)?;
        let target = text("target")?.map(str::to_owned);
        let tag_priority = map.get("tag_priority").map(expect_int).transpose()?;
        let tag_priority = tag_priority.map(i32::try_from).transpose().map_err(|_| DecodeError::Invalid)?;
        let source = Self {
            level,
            decision_id: Id::parse(text("decision_id")?.ok_or(DecodeError::Invalid)?)?,
            decision_version: expect_pos_u64(map.get("decision_version").ok_or(DecodeError::Invalid)?)?,
            target,
            tag_priority,
        };
        let members = 3 + usize::from(source.target.is_some()) + usize::from(source.tag_priority.is_some());
        require(map.len() == members)?;
        source.validate(device_id)?;
        Ok(source)
    }
}

impl CascadeSource for DecisionSource {
    fn cascade_key(&self) -> (u8, i32) {
        (self.level.rank(), self.tag_priority.unwrap_or(0))
    }

    fn is_builtin(&self) -> bool {
        self.level == PolicyLevel::Builtin
    }

    fn to_value(&self) -> Value {
        let mut map = BTreeMap::from([
            ("level".to_owned(), Value::Str(self.level.as_str().to_owned())),
            ("decision_id".to_owned(), Value::Str(self.decision_id.as_str().to_owned())),
            ("decision_version".to_owned(), Value::Int(i64::try_from(self.decision_version).unwrap_or(MAX_INT))),
        ]);
        if let Some(target) = &self.target {
            map.insert("target".to_owned(), Value::Str(target.clone()));
        }
        if let Some(priority) = self.tag_priority {
            map.insert("tag_priority".to_owned(), Value::Int(i64::from(priority)));
        }
        Value::Object(map)
    }
}

/// The decisions that count for one key, and where each comes from (`WU-61`, `PR-194`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedDecision {
    /// The narrowest one, merged like any choice.
    pub merged: MergedScalar<PolicyValue<UpdateDecision>, DecisionSource>,
    /// What wider levels say about an update that an approval does not reach, from the narrowest on. A hold or a decline is
    /// the last. Empty unless `merged` is an approval.
    pub otherwise: Vec<WiderDecision>,
}

/// One decision behind an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WiderDecision {
    /// What it says.
    pub value: PolicyValue<UpdateDecision>,
    /// Where it was made.
    pub source: DecisionSource,
}

impl MergedDecision {
    /// Every decision about the key, in the order in which they speak.
    pub fn in_order(&self) -> impl Iterator<Item = (&PolicyValue<UpdateDecision>, &DecisionSource)> {
        let wider = self.otherwise.iter().map(|wider| (&wider.value, &wider.source));
        std::iter::once((&self.merged.value, &self.merged.source)).chain(wider)
    }

    fn write(&self) -> Value {
        let mut value = encode_merged_scalar(&self.merged, UpdateDecision::write);
        if let (Value::Object(map), false) = (&mut value, self.otherwise.is_empty()) {
            let wider = self.otherwise.iter().map(|wider| {
                Value::Object(BTreeMap::from([
                    ("source".to_owned(), wider.source.to_value()),
                    ("value".to_owned(), super::encode_policy_value(&wider.value, UpdateDecision::write)),
                ]))
            });
            map.insert("otherwise".to_owned(), Value::Array(wider.collect()));
        }
        value
    }

    fn read(
        value: &Value,
        minor: u16,
        read: impl Fn(&Value) -> Result<UpdateDecision, DecodeError>,
        device_id: &Id,
    ) -> Result<Self, DecodeError> {
        let source = |value: &Value| DecisionSource::read(value, device_id);
        let mut map = expect_object(value)?.clone();
        let wider = map.remove("otherwise");
        let merged = read_choice(&Value::Object(map), minor, &read, source)?;
        let mut otherwise = Vec::new();
        if let Some(wider) = &wider {
            let items = expect_array(wider)?;
            require(!items.is_empty())?;
            for item in items {
                let item = expect_object(item)?;
                require(item.len() == 2)?;
                let member = |name: &str| item.get(name).ok_or(DecodeError::Invalid);
                let value = known_or_later(member("value")?, minor, &read)?;
                otherwise.push(WiderDecision { value, source: source(member("source")?)? });
            }
        }
        let decision = Self { merged, otherwise };
        let places: Vec<_> = decision.in_order().map(|(_, source)| source.cascade_key()).collect();
        require(places.windows(2).all(|pair| matches!(pair, [a, b] if a > b)))?;
        // A decision behind one that always speaks would never be heard.
        let last = decision.in_order().count();
        let stops = decision.in_order().position(|(value, _)| value.as_known().is_some_and(|known| known.stops()));
        require(minor > 0 || stops.is_none_or(|at| at + 1 == last))?;
        Ok(decision)
    }
}

// ---------------------------------------------------------------------------------------------------------
// The settings (WU-53)
// ---------------------------------------------------------------------------------------------------------

fn number(value: &u64) -> Value {
    Value::Int(i64::try_from(*value).unwrap_or(MAX_INT))
}

/// A value that this version knows, or one of a later schema that is kept as it came (`WU-54`).
fn known_or_later<T>(
    value: &Value,
    minor: u16,
    read: impl Fn(&Value) -> Result<T, DecodeError>,
) -> Result<PolicyValue<T>, DecodeError> {
    match read(value) {
        Ok(known) => Ok(PolicyValue::Known(known)),
        // No version writes `null` (`PR-168`).
        Err(_) if minor > 0 && *value != Value::Null => Ok(PolicyValue::Unknown(match value {
            Value::Str(text) => UnknownPolicyValue::String(text.clone()),
            Value::Int(number) => UnknownPolicyValue::Int(*number),
            other => UnknownPolicyValue::Other(other.clone()),
        })),
        Err(error) => Err(error),
    }
}

/// Reads one merged choice (`PR-169`): under a lock the value is the locked one, and what was refused is not.
fn read_choice<T: PartialEq, S: CascadeSource>(
    value: &Value,
    minor: u16,
    read: impl Fn(&Value) -> Result<T, DecodeError>,
    source: impl Fn(&Value) -> Result<S, DecodeError>,
) -> Result<MergedScalar<PolicyValue<T>, S>, DecodeError> {
    decode_merged(value, minor, source, |v| known_or_later(v, minor, &read), |v, lock| v == lock, |v, lock| v != lock)
}

macro_rules! settings {
    ($($(#[$meta:meta])* $name:ident: $value:ty = $read:expr, $read_source:expr, $write:expr;)+) => {
        /// The settings that one policy of this family sets (`WU-53`, `MT-49`). What is absent is left to wider levels.
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct WindowsUpdatePolicyDocument {
            $($(#[$meta])* pub $name: Option<ScalarOverride<$value>>,)+
            /// Which kinds of update are wanted. Never [`Classification::Unknown`].
            pub classifications: BTreeMap<Classification, ScalarOverride<Inclusion>>,
            /// How many days each ring waits.
            pub ring_wait_days: BTreeMap<DeviceRing, ScalarOverride<u64>>,
            /// Whether updates of each ring wait for a person.
            pub ring_approval: BTreeMap<DeviceRing, ScalarOverride<RingApproval>>,
        }

        impl WindowsUpdatePolicyDocument {
            /// Reads a policy from a value that was already parsed.
            ///
            /// # Errors
            ///
            /// [`DecodeError::Invalid`] for a name or a value that `WU-53` does not have.
            pub fn from_json_value(value: &Value) -> Result<Self, DecodeError> {
                let mut document = Self::default();
                for (key, member) in expect_object(value)? {
                    $(if key == stringify!($name) {
                        document.$name = Some(parse_scalar_override(member, $read_source)?);
                        continue;
                    })+
                    match key.as_str() {
                        "classifications" => {
                            document.classifications = read_map(member, read_classification, Inclusion::read)?;
                        }
                        "ring_wait_days" => {
                            document.ring_wait_days = read_map(member, parse_ring_str, read_wait_days)?;
                        }
                        "ring_approval" => {
                            document.ring_approval = read_map(member, parse_ring_str, RingApproval::read)?;
                        }
                        _ => return Err(DecodeError::Invalid),
                    }
                }
                Ok(document)
            }

            /// The policy as a value.
            #[must_use]
            pub fn to_json_value(&self) -> Value {
                let mut map = BTreeMap::new();
                $(insert_scalar_override(&mut map, stringify!($name), self.$name.as_ref(), $write);)+
                write_map(&mut map, "classifications", &self.classifications, Classification::as_str, Inclusion::write);
                write_map(&mut map, "ring_wait_days", &self.ring_wait_days, ring_as_str, number);
                write_map(&mut map, "ring_approval", &self.ring_approval, ring_as_str, RingApproval::write);
                Value::Object(map)
            }
        }

        /// The compiled family (`PR-194`). A name of a map that a later schema adds is kept, and read by nobody here.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct CompiledWindowsUpdateSettings {
            /// The device's ring. It is the device's place and no policy's value (`WU-55`).
            pub ring: PolicyValue<DeviceRing>,
            $($(#[$meta])* pub $name: MergedScalar<PolicyValue<$value>>,)+
            /// Which kinds of update are wanted, by the names of `WU-8`.
            pub classifications: BTreeMap<String, MergedScalar<PolicyValue<Inclusion>>>,
            /// How many days each ring waits.
            pub ring_wait_days: BTreeMap<String, MergedScalar<PolicyValue<u64>>>,
            /// Whether updates of each ring wait for a person.
            pub ring_approval: BTreeMap<String, MergedScalar<PolicyValue<RingApproval>>>,
            /// The decisions, by key (`WU-60`).
            pub update_decisions: BTreeMap<String, MergedDecision>,
            /// Settings that a later schema adds.
            pub unknown_settings: BTreeMap<String, Value>,
        }

        impl CompiledWindowsUpdateSettings {
            pub(super) fn to_json_value(&self) -> Value {
                let ring = match &self.ring {
                    PolicyValue::Known(ring) => Value::Str(ring_as_str(*ring).to_owned()),
                    PolicyValue::Unknown(unknown) => unknown.to_json_value(),
                };
                let ring = Value::Object(BTreeMap::from([("value".to_owned(), ring)]));
                let mut map = BTreeMap::from([("ring".to_owned(), ring)]);
                $(map.insert(stringify!($name).to_owned(), encode_merged_scalar(&self.$name, $write));)+
                map.insert("classifications".to_owned(), write_merged(&self.classifications, Inclusion::write));
                map.insert("ring_wait_days".to_owned(), write_merged(&self.ring_wait_days, number));
                map.insert("ring_approval".to_owned(), write_merged(&self.ring_approval, RingApproval::write));
                map.insert("update_decisions".to_owned(), Value::Object(self.update_decisions.iter().map(|(key, one)| (key.clone(), one.write())).collect()));
                map.extend(self.unknown_settings.clone());
                Value::Object(map)
            }

            pub(super) fn read(
                map: &BTreeMap<String, Value>,
                minor: u16,
                device_id: &Id,
                sources: &BTreeSet<ProvenanceSource>,
            ) -> Result<Box<Self>, DecodeError> {
                let source = |value: &Value| super::decode_provenance_checked(value, sources);
                let rings = || DeviceRing::ALL.iter().map(|ring| ring_as_str(*ring));
                let kinds = || Classification::ALL.iter().filter(|kind| is_named(**kind)).map(|kind| kind.as_str());
                $(let mut $name = None;)+
                let (mut ring, mut classifications, mut ring_wait_days, mut ring_approval) = (None, None, None, None);
                let mut update_decisions = None;
                let mut unknown_settings = BTreeMap::new();
                for (key, member) in map {
                    $(if key == stringify!($name) {
                        $name = Some(read_choice(member, minor, $read, source)?);
                        continue;
                    })+
                    match key.as_str() {
                        "ring" => {
                            let placed = expect_object(member)?;
                            require(placed.len() == 1)?;
                            let value = placed.get("value").ok_or(DecodeError::Invalid)?;
                            ring = Some(known_or_later(value, minor, |v| parse_ring_str(expect_str(v)?))?);
                        }
                        "classifications" => {
                            let read = |v: &Value| read_choice(v, minor, Inclusion::read, source);
                            classifications = Some(read_merged(member, minor, kinds(), read)?);
                        }
                        "ring_wait_days" => {
                            let read = |v: &Value| read_choice(v, minor, read_wait_days, source);
                            ring_wait_days = Some(read_merged(member, minor, rings(), read)?);
                        }
                        "ring_approval" => {
                            let read = |v: &Value| read_choice(v, minor, RingApproval::read, source);
                            ring_approval = Some(read_merged(member, minor, rings(), read)?);
                        }
                        "update_decisions" => {
                            update_decisions = Some(read_decisions(member, minor, device_id, sources)?);
                        }
                        later => {
                            require(minor > 0 && *member != Value::Null)?;
                            unknown_settings.insert(later.to_owned(), member.clone());
                        }
                    }
                }
                Ok(Box::new(Self {
                    ring: ring.ok_or(DecodeError::Invalid)?,
                    $($name: $name.ok_or(DecodeError::Invalid)?,)+
                    classifications: classifications.ok_or(DecodeError::Invalid)?,
                    ring_wait_days: ring_wait_days.ok_or(DecodeError::Invalid)?,
                    ring_approval: ring_approval.ok_or(DecodeError::Invalid)?,
                    update_decisions: update_decisions.ok_or(DecodeError::Invalid)?,
                    unknown_settings,
                }))
            }
        }
    };
}

settings! {
    /// Whether the agent acts, or only scans and reports (`WU-4`).
    enforcement_mode: EnforcementMode = read_mode, read_mode, |v| Value::Str(v.as_str().to_owned());
    /// Hours between two scans (`WU-18`).
    scan_interval_hours: u64 = |v| parse_ranged_u64(v, 4, 24), |v| parse_ranged_u64(v, 4, 24), number;
    /// What becomes of Windows' own automatic updating (`WU-16`).
    windows_automatic_updates: AutomaticUpdating =
        AutomaticUpdating::read, AutomaticUpdating::read, AutomaticUpdating::write;
    /// Whether optional updates are wanted (`WU-10`).
    optional_updates: Inclusion = Inclusion::read, Inclusion::read, Inclusion::write;
    /// The maintenance windows, all of them as one value (`WU-65`).
    maintenance_windows: Vec<MaintenanceWindow> =
        MaintenanceWindow::read_list, MaintenanceWindow::read_source, |v| MaintenanceWindow::write_list(v);
    /// When OwnRMM restarts the machine (`WU-74`).
    restart_policy: RestartPolicy = RestartPolicy::read, RestartPolicy::read, RestartPolicy::write;
    /// How long a notice is shown (`WU-73`).
    notice_minutes: u64 = |v| parse_ranged_u64(v, 5, 1_440), |v| parse_ranged_u64(v, 5, 1_440), number;
    /// How long a snooze lasts.
    snooze_minutes: u64 = |v| parse_ranged_u64(v, 15, 1_440), |v| parse_ranged_u64(v, 15, 1_440), number;
    /// How often a person may snooze.
    snooze_limit: u64 = |v| parse_ranged_u64(v, 0, 20), |v| parse_ranged_u64(v, 0, 20), number;
    /// What the notice says beside its standard text.
    notice_message: String = read_notice_message, read_notice_message, |v| Value::Str(v.clone());
    /// What a restart does about somebody who is signed in and away (`WU-77`).
    away_sessions: AwaySessions = AwaySessions::read, AwaySessions::read, AwaySessions::write;
    /// Whether to download over a connection that costs money (`WU-45`).
    metered_downloads: MeteredDownloads = MeteredDownloads::read, MeteredDownloads::read, MeteredDownloads::write;
    /// Free space that the system drive has to have (`WU-41`).
    minimum_free_disk_mb: u64 =
        |v| parse_ranged_u64(v, 2_048, 102_400), |v| parse_ranged_u64(v, 2_048, 102_400), number;
    /// What to do about licence terms (`WU-43`).
    licence_terms: LicenceTerms = LicenceTerms::read, LicenceTerms::read, LicenceTerms::write;
}

fn read_mode(value: &Value) -> Result<EnforcementMode, DecodeError> {
    EnforcementMode::parse(expect_str(value)?)
}

fn read_wait_days(value: &Value) -> Result<u64, DecodeError> {
    parse_ranged_u64(value, 0, MAX_RING_WAIT_DAYS)
}

/// Whether a policy can name it: every classification but the one that stands for none (`WU-8`).
const fn is_named(kind: Classification) -> bool {
    !matches!(kind, Classification::Unknown)
}

fn read_classification(name: &str) -> Result<Classification, DecodeError> {
    Classification::parse(name).filter(|kind| is_named(*kind)).ok_or(DecodeError::Invalid)
}

fn read_map<K: Ord, V>(
    value: &Value,
    key: impl Fn(&str) -> Result<K, DecodeError>,
    read: impl Fn(&Value) -> Result<V, DecodeError>,
) -> Result<BTreeMap<K, ScalarOverride<V>>, DecodeError> {
    expect_object(value)?.iter().map(|(name, entry)| Ok((key(name)?, parse_scalar_override(entry, &read)?))).collect()
}

fn write_map<K: Copy, V>(
    map: &mut BTreeMap<String, Value>,
    name: &str,
    entries: &BTreeMap<K, ScalarOverride<V>>,
    key: impl Fn(K) -> &'static str,
    write: impl Fn(&V) -> Value,
) {
    if !entries.is_empty() {
        let written = entries.iter().map(|(at, entry)| (key(*at).to_owned(), scalar_override_to_value(entry, &write)));
        map.insert(name.to_owned(), Value::Object(written.collect()));
    }
}

fn write_merged<V>(entries: &BTreeMap<String, MergedScalar<PolicyValue<V>>>, write: impl Fn(&V) -> Value) -> Value {
    Value::Object(entries.iter().map(|(key, entry)| (key.clone(), encode_merged_scalar(entry, &write))).collect())
}

/// Reads a compiled map: every known name is there, and a name nobody knows only in a later schema (`WU-120`).
fn read_merged<'a, V>(
    value: &Value,
    minor: u16,
    known: impl Iterator<Item = &'a str> + Clone,
    read: impl Fn(&Value) -> Result<V, DecodeError>,
) -> Result<BTreeMap<String, V>, DecodeError> {
    let map = expect_object(value)?;
    require(known.clone().all(|name| map.contains_key(name)))?;
    let later = |name: &str| minor > 0 && is_setting_name(name);
    require(map.keys().all(|name| later(name) || known.clone().any(|known| known == name)))?;
    map.iter().map(|(name, entry)| Ok((name.clone(), read(entry)?))).collect()
}

fn read_decisions(
    value: &Value,
    minor: u16,
    device_id: &Id,
    policies: &BTreeSet<ProvenanceSource>,
) -> Result<BTreeMap<String, MergedDecision>, DecodeError> {
    let map = expect_object(value)?;
    require(map.len() <= MAX_UPDATE_DECISIONS)?;
    let mut decisions = BTreeMap::new();
    for (key, entry) in map {
        require(key.len() <= MAX_DECISION_KEY_BYTES && !key.chars().any(char::is_control))?;
        let merged = match UpdateKey::parse(key) {
            Ok(known) => MergedDecision::read(entry, minor, |v| UpdateDecision::read(v, &known), device_id)?,
            // What a decision for such a key says is kept as it came (`WU-54`).
            Err(_) if minor > 0 => MergedDecision::read(entry, minor, |_| Err(DecodeError::Invalid), device_id)?,
            Err(error) => return Err(error),
        };
        decisions.insert(key.clone(), merged);
    }
    let decided = decisions.values().flat_map(|decision| {
        let refused = decision.merged.refused.iter().map(|refused| &refused.source);
        let lock = decision.merged.lock.as_ref().map(|lock| &lock.source);
        decision.in_order().map(|(_, source)| source).chain(lock).chain(refused)
    });
    let mut places = CascadePlaces::default();
    require(policies.iter().cloned().chain(decided.map(DecisionSource::as_provenance)).all(|s| places.add(&s)))?;
    Ok(decisions)
}

impl WindowsUpdatePolicyDocument {
    /// Reads a policy.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for malformed JSON, or a name or a value that `WU-53` does not have.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::from_json_value(&json::parse(bytes, POLICY_BYTES)?)
    }

    /// Reads a policy from a `serde_json::Value` that [`crate::json::decode`] has already read.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for a number that is no integer, too deep a value, or a name or a value that `WU-53` does not have.
    pub fn from_serde_value(value: &serde_json::Value) -> Result<Self, DecodeError> {
        Self::from_json_value(&json::from_serde(value)?)
    }

    /// Checks a policy that was made in memory: it is what its own bytes say.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if it is not.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(Self::from_json_value(&self.to_json_value())? == *self)
    }

    /// The policy's canonical bytes.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the policy is not valid.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()?;
        let bytes = json::to_canonical(&self.to_json_value());
        json::parse(&bytes, POLICY_BYTES)?;
        Ok(bytes)
    }
}
