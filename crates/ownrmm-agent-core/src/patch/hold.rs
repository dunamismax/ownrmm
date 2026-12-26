//! The hold on Windows' own automatic updating (`docs/spec/patching.md`, `WU-16`, `WU-161` to `WU-171`; `P3.2d4`).
//!
//! While OwnRMM patches a PC, two policy values keep Windows from installing and restarting by itself. This module says
//! when they may be there, writes them down before it writes them, and gives them back. **A PC is never left with neither
//! OwnRMM nor Windows updating it:** no value is written before its way back exists, which needs nothing of OwnRMM
//! ([`HoldStore::set_net`]), and after 45 days in which nothing was installed the hold goes.
//!
//! The engine decides ([`UpdatingHold`]), and the thread of the Windows Update Agent does it ([`carry_out`]), one step after the
//! other over a [`HoldStore`]. Whatever is cut off is finished by the record alone.
//!
//! **A build that ships takes no hold** before `P3.2d5`: [`carry_out`] cannot take one there. Giving back is in each build.

use std::collections::BTreeMap;

use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{HoldGone, HoldReport, HoldState, HoldWait, Moment};

use super::{HOUR_MS, MAX_INT_U64, RawPolicyValue, number};
use crate::store::{open_record, seal_record};

/// How long OwnRMM may install nothing before the hold goes (`WU-164`, `Q-158`).
pub const HOLD_LIMIT_MS: u64 = 45 * DAY_MS;
const DAY_MS: u64 = 24 * HOUR_MS;
/// How long another owner has for its own policy to arrive (`WU-166`).
const OWNER_WAIT_MS: u64 = 3 * HOUR_MS;
/// The net is moved when its time is this far off (`WU-163`).
const NET_SLACK_MS: u64 = 12 * HOUR_MS;
/// The count is written down this often, which is at every look.
const SAVE_MS: u64 = HOUR_MS / 6;
/// A task scheduler that cannot be asked for this long is as good as no way back (`WU-163`).
const NET_UNREAD_MS: u64 = HOUR_MS;
/// A named day that is off by less stays as it is, so that no report says only that.
const END_SLACK_MS: u64 = 2 * HOUR_MS;

const KIND_HOLD: &str = "update_hold.v1";
const MAX_RECORD_BYTES: usize = 4 * 1024;

/// The two values of `WU-16`, and nothing else is ever written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HeldValue {
    /// `NoAutoUpdate` = 0.
    NoAutoUpdate,
    /// `AUOptions` = 2: tell somebody before anything is downloaded.
    AuOptions,
}

impl HeldValue {
    /// Both, in the order in which they are written.
    pub const ALL: [Self; 2] = [Self::NoAutoUpdate, Self::AuOptions];

    /// Its name in the registry.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoAutoUpdate => "NoAutoUpdate",
            Self::AuOptions => "AUOptions",
        }
    }

    /// What the agent writes.
    #[must_use]
    pub const fn data(self) -> u32 {
        match self {
            Self::NoAutoUpdate => 0,
            Self::AuOptions => 2,
        }
    }

    fn is_ours(self, value: Option<&RawPolicyValue>) -> bool {
        value == Some(&RawPolicyValue::Number(self.data()))
    }
}

/// Which of the two values the agent wrote.
pub type Wrote = std::collections::BTreeSet<HeldValue>;

/// Why the hold is given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldEnd {
    /// A verified policy wants none.
    Policy,
    /// Somebody else manages updates (`WU-166`).
    Owner,
    /// Taking it was cut off (`WU-161`).
    Interrupted,
    /// OwnRMM installed nothing for 45 days (`WU-164`).
    Limit,
    /// Somebody touched it, or the agent is being removed.
    Removed,
}

impl HoldEnd {
    const ALL: [(Self, &str); 5] = [
        (Self::Policy, "policy"),
        (Self::Owner, "owner"),
        (Self::Interrupted, "interrupted"),
        (Self::Limit, "limit"),
        (Self::Removed, "removed"),
    ];

    fn as_str(self) -> &'static str {
        Self::ALL.iter().find(|(why, _)| *why == self).map_or("removed", |(_, name)| name)
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, name)| *name == text).map(|(why, _)| *why)
    }
}

/// Something could not be read or written. Nothing is concluded from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldFault;

/// What Group Policy says of one of the two values (`WU-166`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupPolicyValue {
    /// It sets this number.
    Sets(u32),
    /// It names the value in another way, for example to delete it.
    Other,
}

/// The registry and the task scheduler, as far as the hold needs them. Each call is one step that is done or not.
pub trait HoldStore {
    /// The text of the record. `None` if there is none.
    fn record(&self) -> Result<Option<String>, HoldFault>;
    /// Writes the record, in one step.
    fn set_record(&mut self, text: &str) -> Result<(), HoldFault>;
    /// Deletes the record.
    fn delete_record(&mut self) -> Result<(), HoldFault>;
    /// One of the two values under the policy key. `None` if it is not there.
    fn value(&self, which: HeldValue) -> Result<Option<RawPolicyValue>, HoldFault>;
    /// Writes one of them.
    fn set_value(&mut self, which: HeldValue) -> Result<(), HoldFault>;
    /// Deletes one of them.
    fn delete_value(&mut self, which: HeldValue) -> Result<(), HoldFault>;
    /// When the safety net goes off, by the PC's clock (`WU-163`). `None` if it is not there.
    fn net(&self) -> Result<Option<u64>, HoldFault>;
    /// Makes the net, or moves it. It gives back `wrote` by itself.
    fn set_net(&mut self, at_ms: u64, wrote: &Wrote) -> Result<(), HoldFault>;
    /// Sets it off now.
    fn run_net(&mut self) -> Result<(), HoldFault>;
    /// Deletes it.
    fn delete_net(&mut self) -> Result<(), HoldFault>;
    /// What Group Policy itself says of this value. `None` if it does not name it.
    fn group_policy(&self, which: HeldValue) -> Result<Option<GroupPolicyValue>, HoldFault>;
}

/// Whether Group Policy sets just what the agent writes. Then the value is the owner's. If it says anything else, a value
/// that holds what the agent wrote is still the agent's.
fn is_theirs(store: &dyn HoldStore, which: HeldValue) -> Result<bool, HoldFault> {
    Ok(store.group_policy(which)? == Some(GroupPolicyValue::Sets(which.data())))
}

/// How far the agent has come (`WU-171`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Stage {
    /// It holds nothing.
    #[default]
    None,
    /// It has begun to take the hold.
    Taking,
    /// The hold is there.
    Held,
    /// It has begun to give it back.
    GivingBack(HoldEnd),
    /// The hold has gone, and only an install brings it back (`WU-165`).
    Gone(HoldGone, u64),
}

/// The record of the hold (`WU-171`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HoldRecord {
    stage: Stage,
    wrote: Wrote,
    counted_ms: u64,
    saved_wall_ms: u64,
    net_ms: u64,
    /// How long the agent has run while the PC's clock stood more than a day before `saved_wall_ms` (`WU-163`).
    behind_ms: u64,
}

const NAMES: [(HeldValue, &str); 2] =
    [(HeldValue::NoAutoUpdate, "no_auto_update"), (HeldValue::AuOptions, "au_options")];

impl HoldRecord {
    fn encode(&self) -> Result<String, HoldFault> {
        let text = |text: &str| Value::Str(text.to_owned());
        let wrote = NAMES.iter().filter(|(which, _)| self.wrote.contains(which)).map(|(_, name)| text(name));
        let mut members = BTreeMap::from([
            ("wrote".to_owned(), Value::Array(wrote.collect())),
            ("counted_ms".to_owned(), number(self.counted_ms)),
            ("saved_wall_ms".to_owned(), number(self.saved_wall_ms)),
            ("net_ms".to_owned(), number(self.net_ms)),
            ("behind_ms".to_owned(), number(self.behind_ms)),
        ]);
        let state = match self.stage {
            Stage::None => "none",
            Stage::Taking => "taking",
            Stage::Held => "held",
            Stage::GivingBack(why) => {
                members.insert("why".to_owned(), text(why.as_str()));
                "giving_back"
            }
            Stage::Gone(why, at_ms) => {
                members.insert("why".to_owned(), text(why.as_str()));
                members.insert("gone_wall_ms".to_owned(), number(at_ms));
                "gone"
            }
        };
        members.insert("state".to_owned(), text(state));
        let sealed = seal_record(KIND_HOLD, &json::to_canonical(&Value::Object(members)), MAX_RECORD_BYTES);
        String::from_utf8(sealed.map_err(|_| HoldFault)?).map_err(|_| HoldFault)
    }

    fn decode(raw: &str) -> Option<Self> {
        let payload = open_record(KIND_HOLD, raw.as_bytes(), MAX_RECORD_BYTES, MAX_RECORD_BYTES).ok()?;
        let Value::Object(members) = json::parse(&payload, MAX_RECORD_BYTES).ok()? else { return None };
        let uint = |name: &str| match members.get(name) {
            Some(Value::Int(value)) => u64::try_from(*value).ok(),
            _ => None,
        };
        let text = |name: &str| match members.get(name) {
            Some(Value::Str(value)) => Some(value.as_str()),
            _ => None,
        };
        let Some(Value::Array(rows)) = members.get("wrote") else { return None };
        let which = |row: &Value| {
            let Value::Str(row) = row else { return None };
            NAMES.iter().find(|(_, name)| name == row).map(|(which, _)| *which)
        };
        let stage = match text("state")? {
            "none" => Stage::None,
            "taking" => Stage::Taking,
            "held" => Stage::Held,
            "giving_back" => Stage::GivingBack(HoldEnd::parse(text("why")?)?),
            "gone" => Stage::Gone(HoldGone::parse(text("why")?)?, uint("gone_wall_ms")?),
            _ => return None,
        };
        Some(Self {
            stage,
            wrote: rows.iter().map(which).collect::<Option<_>>()?,
            counted_ms: uint("counted_ms")?,
            saved_wall_ms: uint("saved_wall_ms")?,
            net_ms: uint("net_ms")?,
            behind_ms: uint("behind_ms")?,
        })
    }
}

/// The safety net, as the task scheduler has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawNet {
    /// It is there, with this time.
    At(u64),
    /// It is not there, or switched off.
    Missing,
    /// The scheduler gave no answer.
    Unreadable,
}

/// What the agent finds when it looks at the hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RawHold {
    /// It could not be read. Nothing follows from that.
    #[default]
    Unreadable,
    /// There is no record and no net, so nothing on this PC is the agent's.
    Absent,
    /// There is a record that says nothing, or a net without a record.
    Damaged,
    /// The record, which of its values still hold what the agent wrote, and whether the net is there.
    There {
        /// What it says.
        record: HoldRecord,
        /// The values that are still the agent's.
        intact: Wrote,
        /// Those among them that Group Policy names by now, so that they are its own (`WU-166`).
        theirs: Wrote,
        /// The safety net.
        net: RawNet,
    },
}

impl RawHold {
    /// Reads the hold, and changes nothing.
    pub fn read(store: &dyn HoldStore) -> Self {
        Self::try_read(store).unwrap_or(Self::Unreadable)
    }

    fn try_read(store: &dyn HoldStore) -> Result<Self, HoldFault> {
        let net = store.net().map_or(RawNet::Unreadable, |at| at.map_or(RawNet::Missing, RawNet::At));
        let Some(text) = store.record()? else {
            return Ok(if matches!(net, RawNet::At(_)) { Self::Damaged } else { Self::Absent });
        };
        let Some(record) = HoldRecord::decode(&text) else { return Ok(Self::Damaged) };
        let (mut intact, mut theirs) = (Wrote::new(), Wrote::new());
        for which in &record.wrote {
            if which.is_ours(store.value(*which)?.as_ref()) {
                intact.insert(*which);
                if is_theirs(store, *which) == Ok(true) {
                    theirs.insert(*which);
                }
            }
        }
        Ok(Self::There { record, intact, theirs, net })
    }

    /// Whether this value of the policy key is the agent's own, so that it is nobody else's (`WU-14`).
    pub(super) fn is_ours(&self, lowercase_name: &str) -> bool {
        let Self::There { intact, .. } = self else { return false };
        intact.iter().any(|which| which.name().eq_ignore_ascii_case(lowercase_name))
    }
}

/// What is to be done with the hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOrder {
    /// Take it. Nothing is counted yet.
    Take {
        /// The PC's clock.
        wall_ms: u64,
        /// What was counted earlier (`WU-164`).
        counted_ms: u64,
    },
    /// Write the count down and move the net.
    Keep {
        /// What was counted. The net follows from it.
        counted_ms: u64,
        /// The PC's clock. `None` while it stands where it cannot be right: then neither it nor the net is written.
        wall_ms: Option<u64>,
        /// How long it has stood there.
        behind_ms: u64,
    },
    /// Give it back.
    GiveBack {
        /// Why.
        why: HoldEnd,
        /// The PC's clock.
        wall_ms: u64,
        /// What was counted.
        counted_ms: u64,
    },
    /// An install has ended `gone` (`WU-165`).
    Clear,
}

/// Does what was ordered and says what is there then. If a step fails, the next look finds how far it came.
pub fn carry_out(store: &mut dyn HoldStore, order: HoldOrder) -> RawHold {
    let _ = match order {
        HoldOrder::Take { wall_ms, counted_ms } => take(store, wall_ms, counted_ms),
        HoldOrder::Keep { counted_ms, wall_ms, behind_ms } => keep(store, counted_ms, wall_ms, behind_ms),
        HoldOrder::GiveBack { why, wall_ms, counted_ms } => give_back(store, why, wall_ms, Some(counted_ms)),
        HoldOrder::Clear => write(store, &HoldRecord::default()),
    };
    RawHold::read(store)
}

/// Gives the hold back because the agent is being removed (`WU-162`), and leaves no record if all of it went.
///
/// # Errors
///
/// [`HoldFault`] if something is still there. Then the net is as well, unless it was gone before.
pub fn remove_for_good(store: &mut dyn HoldStore, wall_ms: u64) -> Result<(), HoldFault> {
    // A net without a record is still the agent's.
    if store.record()?.is_some() || store.net() != Ok(None) {
        give_back(store, HoldEnd::Removed, wall_ms, None)?;
    }
    store.delete_record()
}

fn write(store: &mut dyn HoldStore, record: &HoldRecord) -> Result<(), HoldFault> {
    let text = record.encode()?;
    store.set_record(&text)?;
    if store.record()?.as_deref() == Some(text.as_str()) { Ok(()) } else { Err(HoldFault) }
}

fn net_time(wall_ms: u64, counted_ms: u64) -> u64 {
    wall_ms.saturating_add(HOLD_LIMIT_MS.saturating_sub(counted_ms).max(DAY_MS)).min(MAX_INT_U64)
}

/// `WU-161`: the record, the net, then for each value the record and the value, and the record.
#[cfg(any(test, feature = "lab-install"))]
fn take(store: &mut dyn HoldStore, wall_ms: u64, counted_ms: u64) -> Result<(), HoldFault> {
    let mut absent = Wrote::new();
    for which in HeldValue::ALL {
        // Somebody else speaks about it, or nobody can tell. What the agent wrote now could be theirs a moment later, and
        // nobody would take it back (`WU-166`).
        if store.group_policy(which)?.is_some() {
            return Err(HoldFault);
        }
        if store.value(which)?.is_none() {
            absent.insert(which);
        }
    }
    // Somebody else's `AUOptions` decides, whatever it says. Without it there is nothing to hold.
    if !absent.contains(&HeldValue::AuOptions) {
        return Err(HoldFault);
    }
    let net_ms = net_time(wall_ms, counted_ms);
    let mut record =
        HoldRecord { stage: Stage::Taking, counted_ms, saved_wall_ms: wall_ms, net_ms, ..HoldRecord::default() };
    write(store, &record)?;
    set_net(store, net_ms, &absent)?;
    for which in absent {
        // Named right before it is written, and only if nobody was faster. What is named and was never written could later
        // be taken for the agent's own.
        if store.value(which)?.is_some() {
            return Err(HoldFault);
        }
        record.wrote.insert(which);
        write(store, &record)?;
        store.set_value(which)?;
        if !which.is_ours(store.value(which)?.as_ref()) {
            return Err(HoldFault);
        }
    }
    write(store, &HoldRecord { stage: Stage::Held, ..record })
}

#[cfg(not(any(test, feature = "lab-install")))]
const fn take(_: &mut dyn HoldStore, _: u64, _: u64) -> Result<(), HoldFault> {
    Err(HoldFault)
}

fn read(store: &dyn HoldStore) -> Result<HoldRecord, HoldFault> {
    HoldRecord::decode(&store.record()?.ok_or(HoldFault)?).ok_or(HoldFault)
}

/// Makes the net and sees that it is there, with its time. The scheduler knows whole seconds.
fn set_net(store: &mut dyn HoldStore, at_ms: u64, wrote: &Wrote) -> Result<(), HoldFault> {
    store.set_net(at_ms, wrote)?;
    if store.net()?.is_some_and(|there| there.abs_diff(at_ms) < 1_000) { Ok(()) } else { Err(HoldFault) }
}

fn keep(store: &mut dyn HoldStore, counted_ms: u64, wall_ms: Option<u64>, behind_ms: u64) -> Result<(), HoldFault> {
    let mut record = read(store)?;
    (record.counted_ms, record.behind_ms) = (counted_ms, behind_ms);
    if let Some(wall_ms) = wall_ms {
        record.saved_wall_ms = wall_ms;
        let wanted = net_time(wall_ms, counted_ms);
        // Without an answer it stays where it is, and the count is written all the same.
        let is_off = store.net().is_ok_and(|at| at.is_some_and(|at| at.abs_diff(wanted) >= NET_SLACK_MS));
        if is_off && set_net(store, wanted, &record.wrote).is_ok() {
            record.net_ms = wanted;
        }
    }
    write(store, &record)
}

/// `WU-161`: the record, the values, the net, the record. `counted_ms` is `None` for what the record says.
///
/// A value that Group Policy names is the owner's, whatever the reason (`WU-166`). If nobody can tell, it goes only where a
/// PC would otherwise be left with neither: at the end of the 45 days, and when the agent goes.
fn give_back(store: &mut dyn HoldStore, why: HoldEnd, wall_ms: u64, counted_ms: Option<u64>) -> Result<(), HoldFault> {
    let Some(mut record) = store.record()?.as_deref().and_then(HoldRecord::decode) else {
        // Nobody knows which values are the agent's but the net (`WU-165`). It deletes itself once they are gone.
        if store.net()?.is_some() {
            store.run_net()?;
        }
        // Not before the net has begun, or nobody would know of it any more.
        return write(store, &gone(HoldGone::RecordLost, wall_ms));
    };
    record.counted_ms = counted_ms.unwrap_or(record.counted_ms);
    let must_go = matches!(why, HoldEnd::Limit | HoldEnd::Removed);
    let mut ours = Wrote::new();
    for which in record.wrote.clone() {
        if !which.is_ours(store.value(which)?.as_ref()) {
            continue;
        }
        match is_theirs(store, which) {
            Ok(true) => {}
            // It waits, and the days go on through every restart of the PC.
            Err(HoldFault) if !must_go => {
                record.saved_wall_ms = wall_ms;
                write(store, &record)?;
                return Err(HoldFault);
            }
            Ok(false) | Err(HoldFault) => drop(ours.insert(which)),
        }
    }
    // What is the owner's by now is struck out before anything is deleted, so that nobody deletes it later.
    if record.stage != Stage::GivingBack(why) || record.wrote != ours {
        (record.stage, record.wrote) = (Stage::GivingBack(why), ours);
        write(store, &record)?;
    }
    for which in record.wrote.clone() {
        store.delete_value(which)?;
        if which.is_ours(store.value(which)?.as_ref()) {
            return Err(HoldFault);
        }
    }
    store.delete_net()?;
    let end = match why {
        HoldEnd::Policy | HoldEnd::Owner | HoldEnd::Interrupted => {
            HoldRecord { counted_ms: record.counted_ms, saved_wall_ms: wall_ms, ..HoldRecord::default() }
        }
        HoldEnd::Limit => gone(HoldGone::Limit, wall_ms),
        HoldEnd::Removed => gone(HoldGone::Removed, wall_ms),
    };
    write(store, &end)
}

fn gone(why: HoldGone, wall_ms: u64) -> HoldRecord {
    HoldRecord { stage: Stage::Gone(why, wall_ms.min(MAX_INT_U64)), ..HoldRecord::default() }
}

/// What the policy says of Windows' own updating (`WU-16`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HoldWish {
    /// Nobody can tell. What is there stays, until the 45 days are over.
    #[default]
    Unknown,
    /// A verified policy wants none.
    No,
    /// It wants the hold.
    Yes,
}

/// Everything of this moment that decides about the hold.
#[derive(Debug, Clone, Copy)]
pub(super) struct HoldFacts {
    pub wish: HoldWish,
    /// Nobody else manages updates (`WU-14`).
    pub is_alone: bool,
    /// Somebody else was positively identified (`WU-166`).
    pub has_owner: bool,
    /// The PC was positively read as in no domain and in no MDM.
    pub is_free: bool,
    /// The agent is still being tried. If it goes back, the one before it may know nothing of a hold (`WU-161`).
    pub is_candidate: bool,
    pub wall_ms: u64,
    pub now: u64,
}

/// What the engine remembers of the hold between two looks.
#[derive(Debug, Clone, Default)]
pub(super) struct UpdatingHold {
    raw: RawHold,
    /// The 45 days, as far as they have passed (`WU-164`).
    counted_ms: u64,
    /// When that was last added to, by the clock that counts through sleep. `None` until the record was read.
    counted_at_ms: Option<u64>,
    /// Another owner has been there since then.
    owner_since_ms: Option<u64>,
    /// How long the PC's clock has stood more than a day before the last one (`WU-163`).
    behind_ms: u64,
    /// The task scheduler has given no answer since then.
    net_unread_since_ms: Option<u64>,
    saved_at_ms: Option<u64>,
    /// An install of OwnRMM's succeeded, and that is not written down yet (`WU-165`).
    is_earned: bool,
}

impl UpdatingHold {
    fn record(&self) -> Option<&HoldRecord> {
        if let RawHold::There { record, .. } = &self.raw { Some(record) } else { None }
    }

    fn stage(&self) -> Option<Stage> {
        self.record().map(|record| record.stage)
    }

    /// Whether a value of the agent's is there, whatever the agent was doing when it was last cut off.
    pub(super) fn is_held(&self) -> bool {
        let RawHold::There { record, intact, .. } = &self.raw else { return false };
        matches!(record.stage, Stage::Taking | Stage::Held | Stage::GivingBack(_)) && !intact.is_empty()
    }

    /// Whether there is a record and nothing in it.
    pub(super) fn is_cleared(&self) -> bool {
        self.stage() == Some(Stage::None)
    }

    /// Whether there is, or could be, something to give back.
    pub(super) fn may_hold(&self) -> bool {
        match &self.raw {
            RawHold::Unreadable | RawHold::Damaged => true,
            RawHold::Absent => false,
            RawHold::There { record, .. } => !matches!(record.stage, Stage::None | Stage::Gone(..)),
        }
    }

    /// Takes what a look has found.
    pub(super) fn found(&mut self, raw: RawHold, wall_ms: u64, now: u64) {
        // What cannot be read now is still what it was.
        if raw == RawHold::Unreadable {
            return;
        }
        self.raw = raw;
        if self.counted_at_ms.is_some() {
            return;
        }
        self.counted_at_ms = Some(now);
        if let Some(record) = self.record().cloned() {
            // `WU-164`: whatever happened since then, and however long, is a day at most.
            let off_ms = if self.is_held() { wall_ms.saturating_sub(record.saved_wall_ms).min(DAY_MS) } else { 0 };
            self.counted_ms = record.counted_ms.saturating_add(off_ms);
            self.behind_ms = record.behind_ms;
        }
    }

    /// Lets the time pass. It counts only while the hold is there.
    pub(super) fn pass(&mut self, wall_ms: u64, now: u64) {
        let Some(last) = self.counted_at_ms else { return };
        let passed_ms = now.saturating_sub(last);
        if self.is_held() {
            self.counted_ms = self.counted_ms.saturating_add(passed_ms);
        }
        let saved_ms = self.record().map_or(0, |record| record.saved_wall_ms);
        let is_behind = wall_ms.saturating_add(DAY_MS) < saved_ms;
        self.behind_ms = if is_behind { self.behind_ms.saturating_add(passed_ms) } else { 0 };
        self.counted_at_ms = Some(now);
    }

    /// A complete scan found nothing missing (`WU-164`, 1).
    pub(super) fn nothing_is_missing(&mut self) {
        self.counted_ms = 0;
    }

    /// OwnRMM installed something in scope, and a scan has verified it (`WU-164`, 2).
    pub(super) fn has_installed(&mut self) {
        (self.counted_ms, self.is_earned) = (0, true);
    }

    /// What is to be done now.
    pub(super) fn order(&mut self, facts: &HoldFacts) -> Option<HoldOrder> {
        let HoldFacts { wish, is_alone, has_owner, is_free, is_candidate, wall_ms, now } = *facts;
        self.pass(wall_ms, now);
        self.owner_since_ms = if has_owner { self.owner_since_ms.or(Some(now)) } else { None };
        let counted_ms = self.counted_ms;
        let back = |why| Some(HoldOrder::GiveBack { why, wall_ms, counted_ms });
        let may_take = cfg!(any(test, feature = "lab-install")) && wish == HoldWish::Yes && is_alone && is_free;
        let may_take = may_take && !is_candidate && counted_ms < HOLD_LIMIT_MS;
        let taking = may_take.then_some(HoldOrder::Take { wall_ms, counted_ms });
        let (record, intact, theirs, net) = match &self.raw {
            RawHold::Unreadable => return None,
            RawHold::Absent => return taking,
            RawHold::Damaged => return back(HoldEnd::Removed),
            RawHold::There { record, intact, theirs, net } => (record, intact, theirs, *net),
        };
        self.net_unread_since_ms =
            if net == RawNet::Unreadable { self.net_unread_since_ms.or(Some(now)) } else { None };
        let has_net = net != RawNet::Missing
            && self.net_unread_since_ms.is_none_or(|since| now.saturating_sub(since) < NET_UNREAD_MS);
        match record.stage {
            Stage::None => taking,
            Stage::Taking => back(HoldEnd::Interrupted),
            Stage::GivingBack(_) if counted_ms >= HOLD_LIMIT_MS && !intact.is_empty() => back(HoldEnd::Limit),
            Stage::GivingBack(why) => back(why),
            Stage::Gone(..) => self.is_earned.then_some(HoldOrder::Clear),
            Stage::Held if counted_ms >= HOLD_LIMIT_MS => back(HoldEnd::Limit),
            // Group Policy says the same by now, and what it says is its own.
            Stage::Held if !theirs.is_empty() => back(HoldEnd::Owner),
            Stage::Held if has_owner => {
                let is_time = self.owner_since_ms.is_some_and(|since| now.saturating_sub(since) >= OWNER_WAIT_MS);
                if is_time { back(HoldEnd::Owner) } else { self.keeping(wall_ms, now) }
            }
            Stage::Held if wish == HoldWish::No => back(HoldEnd::Policy),
            Stage::Held if *intact != record.wrote || !has_net => back(HoldEnd::Removed),
            Stage::Held => self.keeping(wall_ms, now),
        }
    }

    fn keeping(&self, wall_ms: u64, now: u64) -> Option<HoldOrder> {
        let RawHold::There { record, net, .. } = &self.raw else { return None };
        // `WU-163`: a clock that lost its battery starts years ago, and is soon set right. One that stays there is the PC's
        // clock from then on, also if the agent never runs for a whole day at a time.
        let is_behind = wall_ms.saturating_add(DAY_MS) < record.saved_wall_ms;
        let trusted = !is_behind || self.behind_ms >= DAY_MS;
        let wanted = net_time(wall_ms, self.counted_ms);
        let is_off = trusted && matches!(net, RawNet::At(at) if at.abs_diff(wanted) >= NET_SLACK_MS);
        let is_due =
            self.saved_at_ms.is_none_or(|at| now.saturating_sub(at) >= SAVE_MS) || self.counted_ms < record.counted_ms;
        if !(is_off || is_due) {
            return None;
        }
        let behind_ms = if trusted { 0 } else { self.behind_ms };
        Some(HoldOrder::Keep { counted_ms: self.counted_ms, wall_ms: trusted.then_some(wall_ms), behind_ms })
    }

    /// Takes what is there after an order.
    pub(super) fn done(&mut self, order: HoldOrder, raw: RawHold, wall_ms: u64, now: u64) {
        self.found(raw, wall_ms, now);
        self.saved_at_ms = Some(now);
        // Kept until the disk has it: a crash before that would lose what an install has earned.
        let is_gone = matches!(self.stage(), Some(Stage::Gone(..)));
        if order == HoldOrder::Clear && !is_gone {
            self.is_earned = false;
        }
        if is_gone || matches!(order, HoldOrder::Clear) {
            self.counted_ms = 0;
        }
    }

    /// What an install has earned counts only while the hold is gone.
    pub(super) fn settle(&mut self) {
        if self.stage().is_some_and(|stage| !matches!(stage, Stage::Gone(..))) {
            self.is_earned = false;
        }
    }

    /// What the report says (`WU-168`). `last` is what the last one said. Nothing before the first look.
    pub(super) fn say(
        &self,
        last: Option<HoldReport>,
        facts: SaidOf,
        collected: Moment,
        wall_ms: u64,
    ) -> Option<HoldReport> {
        self.counted_at_ms?;
        let nothing = HoldReport { state: HoldState::None, ends: None, gone: None };
        // Whoever wants no hold, or has another owner, misses none.
        let gone = |reason: HoldGone, at_ms: u64| {
            if !facts.is_missed {
                return nothing;
            }
            // The PC's clock then, moved to the clock of this report. What was said once stays.
            let ago_ms = wall_ms.saturating_sub(at_ms);
            let at = Moment { at_ms: collected.at_ms.saturating_sub(ago_ms), ..collected };
            let said = last.and_then(|last| last.gone).filter(|(why, _)| *why == reason);
            HoldReport { state: HoldState::Gone, ends: None, gone: said.or(Some((reason, at))) }
        };
        Some(match self.stage() {
            _ if self.is_held() => {
                let left_ms = HOLD_LIMIT_MS.saturating_sub(self.counted_ms);
                let ends_at_ms = collected.at_ms.saturating_add(left_ms).min(MAX_INT_U64);
                let said = last.and_then(|last| last.ends).map(|(at_ms, _)| at_ms);
                // Once the time is over the day stays as it was named, also while nothing can be done about it.
                let stays = |named: &u64| named.abs_diff(ends_at_ms) < END_SLACK_MS || left_ms == 0;
                let named = said.filter(stays).unwrap_or(ends_at_ms);
                let wait = if facts.is_missing { HoldWait::UpdateMissing } else { HoldWait::NoCompleteScan };
                HoldReport { state: HoldState::Held, ends: Some((named, wait)), gone: None }
            }
            Some(Stage::Gone(reason, at_ms)) => gone(reason, at_ms),
            // The values have gone, and something of the rest could not be tidied up yet.
            Some(Stage::GivingBack(HoldEnd::Limit)) => gone(HoldGone::Limit, wall_ms),
            Some(Stage::GivingBack(HoldEnd::Removed)) => gone(HoldGone::Removed, wall_ms),
            // They have gone while the agent held them, and it has not come to say so.
            Some(Stage::Held) => gone(HoldGone::Removed, wall_ms),
            _ => nothing,
        })
    }
}

/// What the report has to know beside the hold itself.
#[derive(Debug, Clone, Copy)]
pub(super) struct SaidOf {
    /// The policy may want a hold, and nobody else manages updates: then it is missed when it has gone.
    pub is_missed: bool,
    /// An update in scope was offered last.
    pub is_missing: bool,
}
