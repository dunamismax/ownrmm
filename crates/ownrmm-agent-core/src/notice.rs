//! The notice before a restart (`docs/spec/patching.md`, section 12; `P3.2c`): what passes between the service and the
//! process in a user's session, and what either side makes of it. No operating system is in here.
//!
//! That process belongs to the user, who can replace everything it does. So the service takes 24 bytes of a fixed form
//! from it and nothing else ([`Listener`]), and what it can hear is that the notice is shown, *snooze* and *restart now*
//! (`WU-87`, `WU-89`). Nothing here restarts anything: that is [`crate::restart`].

mod engine;
mod round;

use std::collections::BTreeMap;
use std::fmt;

use ownrmm_proto::encoding::{b64_decode, b64_encode};
use ownrmm_proto::json::{self, Value};

pub use engine::{Kept, NoticeEngine, NoticeOrder, Verdict, Withdrawn, verdict};
pub use round::{
    Desk, Heard, Logon, NoStart, NoticeBackend, NoticeFacts, NoticeFault, NoticeThread, Person, Round, SeatFacts,
    SeatState,
};

/// The bytes of one message (`WU-87`).
pub const MESSAGE_BYTES: usize = 24;
/// Most messages from one process (`WU-88`).
const MAX_MESSAGES: u8 = 8;
/// Most bytes of the JSON object in the command line (`WU-86`).
const MAX_ARGUMENT_BYTES: usize = 4 * 1024;
/// Most bytes of the policy's text (`WU-53`).
const MAX_MESSAGE_TEXT_BYTES: usize = 500;
/// What the handle's value stands behind in the description of the main thread (`WU-86`).
const HANDLE_PREFIX: &str = "ownrmm-notice:";
const MAGIC: [u8; 4] = *b"ONRN";
const VERSION: u8 = 1;

/// Tells one notice from every other. An answer names it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NoticeId(pub [u8; 16]);

impl fmt::Debug for NoticeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoticeId(..)")
    }
}

/// Whose restart the notice speaks of (`WU-86`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// The policy's.
    Policy,
    /// An operator asked for it (`WU-93`).
    Operator,
    /// Windows accepted it and has not done it (`WU-157`). This one has no time and no answer.
    Accepted,
}

impl NoticeKind {
    const ALL: [Self; 3] = [Self::Policy, Self::Operator, Self::Accepted];

    const fn name(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Operator => "operator",
            Self::Accepted => "accepted",
        }
    }
}

/// What a notice says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeContent {
    /// Whose restart it is.
    pub kind: NoticeKind,
    /// The policy's text. Empty: the standard text alone.
    pub message: String,
    /// The time that the person has, from 1 second to a day. 0 for one that has none.
    pub seconds: u32,
    /// How long a snooze lasts. 0: none is left, and the button is not there.
    pub snooze_minutes: u32,
}

/// The process was given something that is no notice (`WU-86`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotANotice;

impl NoticeContent {
    /// The third notice (`WU-157`). Its text is the program's own.
    #[must_use]
    pub const fn accepted() -> Self {
        Self { kind: NoticeKind::Accepted, message: String::new(), seconds: 0, snooze_minutes: 0 }
    }

    /// Whether everything is within its limits.
    fn is_valid(&self) -> bool {
        if self.kind == NoticeKind::Accepted {
            return *self == Self::accepted();
        }
        (1..=86_400).contains(&self.seconds)
            && (self.snooze_minutes == 0 || (15..=1_440).contains(&self.snooze_minutes))
            && self.message.len() <= MAX_MESSAGE_TEXT_BYTES
            && !self.message.chars().any(|c| c.is_control() && c != '\n')
    }

    /// Whether this answer can be given to it.
    #[must_use]
    pub const fn offers(&self, answer: Answer) -> bool {
        match answer {
            Answer::Snooze => self.snooze_minutes > 0,
            Answer::RestartNow => !matches!(self.kind, NoticeKind::Accepted),
        }
    }

    /// The one argument after `notice` (`WU-86`). It needs no quoting.
    ///
    /// # Errors
    ///
    /// [`NotANotice`] if something is outside its limits.
    pub fn argument(&self, id: NoticeId) -> Result<String, NotANotice> {
        if !self.is_valid() {
            return Err(NotANotice);
        }
        let text = |text: &str| Value::Str(text.to_owned());
        let object = Value::Object(BTreeMap::from([
            ("v".to_owned(), Value::Int(1)),
            ("notice_id".to_owned(), Value::Str(b64_encode(&id.0))),
            ("message".to_owned(), text(&self.message)),
            ("seconds".to_owned(), Value::Int(i64::from(self.seconds))),
            ("snooze_minutes".to_owned(), Value::Int(i64::from(self.snooze_minutes))),
            ("kind".to_owned(), text(self.kind.name())),
        ]));
        let bytes = json::to_canonical(&object);
        if bytes.len() > MAX_ARGUMENT_BYTES { Err(NotANotice) } else { Ok(b64_encode(&bytes)) }
    }

    /// Reads that argument.
    ///
    /// # Errors
    ///
    /// [`NotANotice`] for anything that [`Self::argument`] does not write.
    pub fn from_argument(argument: &str) -> Result<(NoticeId, Self), NotANotice> {
        let bytes = b64_decode(argument, MAX_ARGUMENT_BYTES).map_err(|_| NotANotice)?;
        let Ok(Value::Object(mut members)) = json::parse(&bytes, MAX_ARGUMENT_BYTES) else { return Err(NotANotice) };
        let mut take = |name: &str| members.remove(name).ok_or(NotANotice);
        let (
            Value::Int(1),
            Value::Str(id),
            Value::Str(message),
            Value::Int(seconds),
            Value::Int(snooze),
            Value::Str(kind),
        ) = (
            take("v")?,
            take("notice_id")?,
            take("message")?,
            take("seconds")?,
            take("snooze_minutes")?,
            take("kind")?,
        )
        else {
            return Err(NotANotice);
        };
        if !members.is_empty() {
            return Err(NotANotice);
        }
        let id = b64_decode(&id, 16).ok().and_then(|id| id.try_into().ok()).ok_or(NotANotice)?;
        let content = Self {
            kind: NoticeKind::ALL.into_iter().find(|known| known.name() == kind).ok_or(NotANotice)?,
            message,
            seconds: u32::try_from(seconds).map_err(|_| NotANotice)?,
            snooze_minutes: u32::try_from(snooze).map_err(|_| NotANotice)?,
        };
        if content.is_valid() { Ok((NoticeId(id), content)) } else { Err(NotANotice) }
    }
}

/// The description of the main thread that tells the process its handle (`WU-86`).
#[must_use]
pub fn handle_description(handle: u64) -> String {
    format!("{HANDLE_PREFIX}{handle:016x}")
}

/// Reads that description. Anything else, such as the name that Rust gives the thread, is not it yet.
#[must_use]
pub fn handle_from_description(text: &str) -> Option<u64> {
    let digits = text.strip_prefix(HANDLE_PREFIX)?;
    let is_hex = digits.len() == 16 && digits.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if is_hex { u64::from_str_radix(digits, 16).ok().filter(|handle| *handle != 0) } else { None }
}

// ---------------------------------------------------------------------------------------------------------
// What the process may say (WU-87 to WU-89)
// ---------------------------------------------------------------------------------------------------------

/// What a person can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Later.
    Snooze,
    /// Restart now, as far as this person is concerned.
    RestartNow,
}

/// What the process says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// The window is on the screen.
    Shown,
    /// A button was pressed.
    Answer(Answer),
}

impl Said {
    const fn kind(self) -> u8 {
        match self {
            Self::Shown => 1,
            Self::Answer(Answer::Snooze) => 2,
            Self::Answer(Answer::RestartNow) => 3,
        }
    }

    /// The bytes of the message.
    #[must_use]
    pub fn message(self, id: NoticeId) -> [u8; MESSAGE_BYTES] {
        let mut out = [0; MESSAGE_BYTES];
        let [m0, m1, m2, m3] = MAGIC;
        let head = [m0, m1, m2, m3, VERSION, self.kind(), 0, 0];
        for (slot, byte) in out.iter_mut().zip(head.into_iter().chain(id.0)) {
            *slot = byte;
        }
        out
    }
}

/// Something came that the program never sends (`WU-88`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// The service's ear on one pipe. It holds at most one message that is not complete.
#[derive(Debug)]
pub struct Listener {
    id: NoticeId,
    part: Vec<u8>,
    messages: u8,
    is_shown: bool,
}

impl Listener {
    /// For the notice with this identifier.
    #[must_use]
    pub const fn new(id: NoticeId) -> Self {
        Self { id, part: Vec::new(), messages: 0, is_shown: false }
    }

    /// Takes what was read. After an error nothing more may be read from this process.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for anything outside `WU-87`, and for a ninth message.
    pub fn take(&mut self, bytes: &[u8]) -> Result<Vec<Said>, Malformed> {
        let mut said = Vec::new();
        for byte in bytes {
            self.part.push(*byte);
            if self.part.len() == MESSAGE_BYTES {
                let known = [Said::Shown, Said::Answer(Answer::Snooze), Said::Answer(Answer::RestartNow)];
                let what = known.into_iter().find(|known| known.message(self.id) == *self.part).ok_or(Malformed)?;
                self.part.clear();
                self.messages += 1;
                // The first is *shown*, and there is no second one.
                if self.messages > MAX_MESSAGES || (what == Said::Shown) == self.is_shown {
                    return Err(Malformed);
                }
                self.is_shown = true;
                said.push(what);
            }
        }
        Ok(said)
    }

    /// Whether a part of a message waits for the rest.
    #[must_use]
    pub const fn has_part(&self) -> bool {
        !self.part.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------------------
// What the window shows (WU-132)
// ---------------------------------------------------------------------------------------------------------

/// Most marks above and below one letter. No language needs more, and a pile of them draws over other lines.
const MAX_MARKS: usize = 4;

/// Whether a character cannot be seen, or changes how others are read.
const fn is_unseen(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{34F}' | '\u{600}'..='\u{605}' | '\u{61C}' | '\u{6DD}' | '\u{70F}' | '\u{890}'..='\u{891}'
        | '\u{8E2}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}'
        | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// The policy's text as plain text: without what cannot be seen, and without piles of marks.
#[must_use]
pub fn plain_message(message: &str) -> String {
    let mut marks = 0;
    let is_seen = |c: &char| *c == '\n' || !(is_unseen(*c) || c.is_control());
    let is_no_pile = |c: &char| {
        let is_mark = matches!(*c, '\u{300}'..='\u{36F}' | '\u{483}'..='\u{489}' | '\u{591}'..='\u{5C7}'
            | '\u{610}'..='\u{61A}' | '\u{64B}'..='\u{65F}' | '\u{670}' | '\u{6D6}'..='\u{6ED}' | '\u{711}'
            | '\u{730}'..='\u{74A}' | '\u{7A6}'..='\u{7B0}' | '\u{7EB}'..='\u{7F3}' | '\u{816}'..='\u{82D}'
            | '\u{8CA}'..='\u{903}' | '\u{E31}' | '\u{E34}'..='\u{E3A}' | '\u{E47}'..='\u{E4E}' | '\u{EB1}'
            | '\u{EB4}'..='\u{EBC}' | '\u{EC8}'..='\u{ECE}' | '\u{F71}'..='\u{F87}' | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}' | '\u{20D0}'..='\u{20FF}' | '\u{3099}'..='\u{309A}' | '\u{FE20}'..='\u{FE2F}');
        marks = if is_mark { marks + 1 } else { 0 };
        marks <= MAX_MARKS
    };
    // What cannot be seen goes first, or it would part a pile into small ones.
    message.chars().filter(is_seen).filter(is_no_pile).collect::<String>().trim().to_owned()
}

/// When the window brings itself back, in seconds before the end.
const COMES_BACK_AT: [u32; 2] = [300, 60];

/// The time that is left, as the window counts it.
#[derive(Debug, Clone, Copy)]
pub struct Countdown {
    seconds: u32,
    since_ms: u64,
}

impl Countdown {
    /// Starts now, on a clock that stops while the machine sleeps (`WU-81`).
    #[must_use]
    pub const fn new(seconds: u32, now_ms: u64) -> Self {
        Self { seconds, since_ms: now_ms }
    }

    /// Seconds left, rounded up.
    #[must_use]
    pub fn left(&self, now_ms: u64) -> u32 {
        let end_ms = self.since_ms.saturating_add(u64::from(self.seconds) * 1_000);
        u32::try_from(end_ms.saturating_sub(now_ms).div_ceil(1_000)).unwrap_or(self.seconds)
    }

    /// Whether the window has to bring itself back, when it last looked at `before` seconds left and now sees `left`.
    #[must_use]
    pub fn comes_back(before: u32, left: u32) -> bool {
        COMES_BACK_AT.iter().any(|at| before > *at && left <= *at)
    }

    /// How the window says it.
    #[must_use]
    pub fn words(left: u32) -> String {
        let count = |n: u32, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
        match left {
            0 => "This PC is about to restart.".to_owned(),
            1..=59 => format!("This PC restarts in {}.", count(left, "second")),
            60..=3_599 => format!("This PC restarts in {}.", count(left.div_ceil(60), "minute")),
            _ => {
                let minutes = left.div_ceil(60);
                let (hours, minutes) = (count(minutes / 60, "hour"), minutes % 60);
                let rest = if minutes == 0 { String::new() } else { format!(" and {}", count(minutes, "minute")) };
                format!("This PC restarts in {hours}{rest}.")
            }
        }
    }
}
