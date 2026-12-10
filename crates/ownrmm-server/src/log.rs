//! Structured logs: one JSON object on one line for each event, on standard error.
//!
//! A line is `{"ts":<unix ms>,"level":"info","event":"<name>", ...}` with the event's own fields after those
//! three, in the order the caller gave them. The event's name and every field's name are fixed in the source;
//! only a field's value varies.
//!
//! What may be a value is the whole of the rule against logging secrets (AGENTS.md section 11): a caller
//! passes a number, a flag, or text it chose from a fixed set or built from one (a listener's name, a route's
//! template, an error's kind, a salted hash). Nothing from a request is logged as it arrived: no path, no
//! header, no body, no client address. A text value is cut at [`MAX_TEXT_BYTES`], so no caller can write an
//! unbounded line.

use std::fmt;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use crate::entropy::Clock;

/// The most bytes of one text value that reach a line.
pub const MAX_TEXT_BYTES: usize = 256;

/// How much an event matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// The server did what it should.
    Info,
    /// Something outside the server is wrong, and the server carried on.
    Warn,
    /// The server could not do what it should.
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// One field's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// Text, cut at [`MAX_TEXT_BYTES`].
    Text(&'a str),
    /// A count, a size, a status or a time in milliseconds.
    Number(u64),
    /// Yes or no.
    Flag(bool),
}

/// Where lines go.
trait Sink: Send + Sync {
    fn line(&self, line: &str);
}

struct Stderr;

impl Sink for Stderr {
    fn line(&self, line: &str) {
        // One write for the whole line, so two tasks' lines never interleave. If standard error is closed
        // there is nowhere to say so.
        let mut out = std::io::stderr().lock();
        let _ = out.write_all(line.as_bytes());
    }
}

/// The lines a test's server wrote, in order.
#[derive(Default)]
pub struct Captured {
    lines: Mutex<Vec<String>>,
}

impl fmt::Debug for Captured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Captured").finish_non_exhaustive()
    }
}

impl Captured {
    /// Every line so far, each without its line break.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Sink for Captured {
    fn line(&self, line: &str) {
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        // A test's capture is bounded like everything else: the oldest lines go first.
        if lines.len() >= 10_000 {
            lines.remove(0);
        }
        lines.push(line.trim_end().to_owned());
    }
}

/// The server's log. Cloning it is cheap, and every clone writes to the same place.
#[derive(Clone)]
pub struct Log {
    sink: Arc<dyn Sink>,
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Log").finish_non_exhaustive()
    }
}

impl Log {
    /// A log that writes to standard error, where systemd's journal reads it.
    #[must_use]
    pub fn stderr() -> Self {
        Self { sink: Arc::new(Stderr) }
    }

    /// A log that keeps its lines in memory, for a test to read.
    #[must_use]
    pub fn captured() -> (Self, Arc<Captured>) {
        let captured = Arc::new(Captured::default());
        (Self { sink: captured.clone() }, captured)
    }

    /// Writes one event.
    pub fn event(&self, level: Level, event: &'static str, fields: &[(&'static str, Value<'_>)]) {
        self.sink.line(&render(Clock::unix_ms(), level, event, fields));
    }

    /// Writes one event at [`Level::Info`].
    pub fn info(&self, event: &'static str, fields: &[(&'static str, Value<'_>)]) {
        self.event(Level::Info, event, fields);
    }

    /// Writes one event at [`Level::Warn`].
    pub fn warn(&self, event: &'static str, fields: &[(&'static str, Value<'_>)]) {
        self.event(Level::Warn, event, fields);
    }

    /// Writes one event at [`Level::Error`].
    pub fn error(&self, event: &'static str, fields: &[(&'static str, Value<'_>)]) {
        self.event(Level::Error, event, fields);
    }
}

/// Text as a JSON string, cut on a character boundary at [`MAX_TEXT_BYTES`].
fn json_text(text: &str) -> String {
    let mut end = text.len().min(MAX_TEXT_BYTES);
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    // Writing a `&str` as JSON cannot fail; the fallback is a valid JSON string all the same.
    serde_json::to_string(text.get(..end).unwrap_or_default()).unwrap_or_else(|_| "\"?\"".to_owned())
}

fn render(ts_ms: u64, level: Level, event: &str, fields: &[(&'static str, Value<'_>)]) -> String {
    let mut line = format!("{{\"ts\":{ts_ms},\"level\":\"{}\",\"event\":{}", level.name(), json_text(event));
    for (name, value) in fields {
        line.push(',');
        line.push_str(&json_text(name));
        line.push(':');
        match value {
            Value::Text(text) => line.push_str(&json_text(text)),
            Value::Number(number) => line.push_str(&number.to_string()),
            Value::Flag(flag) => line.push_str(if *flag { "true" } else { "false" }),
        }
    }
    line.push_str("}\n");
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_one_json_object_with_its_fields_in_order() {
        let line = render(
            1_700_000_000_123,
            Level::Warn,
            "request",
            &[("listener", Value::Text("agent")), ("status", Value::Number(404)), ("limited", Value::Flag(false))],
        );
        assert_eq!(
            line,
            "{\"ts\":1700000000123,\"level\":\"warn\",\"event\":\"request\",\"listener\":\"agent\",\"status\":404,\
             \"limited\":false}\n"
        );
    }

    #[test]
    fn text_cannot_break_out_of_its_line_or_its_string() {
        let line = render(0, Level::Info, "x", &[("v", Value::Text("a\"b\nc\u{1b}[31m\\"))]);
        assert_eq!(line.matches('\n').count(), 1, "{line}");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("one JSON object");
        assert_eq!(parsed["v"], "a\"b\nc\u{1b}[31m\\");
    }

    #[test]
    fn text_is_cut_at_its_limit_on_a_character_boundary() {
        let long = "é".repeat(MAX_TEXT_BYTES);
        assert!(long.len() > MAX_TEXT_BYTES);
        let line = render(0, Level::Info, "x", &[("v", Value::Text(&long))]);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("one JSON object");
        let kept = parsed["v"].as_str().expect("text");
        assert_eq!(kept.len(), MAX_TEXT_BYTES);
        assert!(long.starts_with(kept));
    }

    #[test]
    fn a_captured_log_keeps_each_event_as_a_line() {
        let (log, captured) = Log::captured();
        log.info("first", &[]);
        log.error("second", &[("n", Value::Number(2))]);
        let lines = captured.lines();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"level\":\"info\",\"event\":\"first\""), "{}", lines[0]);
        assert!(lines[1].ends_with("\"level\":\"error\",\"event\":\"second\",\"n\":2}"), "{}", lines[1]);
    }
}
