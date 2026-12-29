//! Pure deterministic RFC 4180 CSV formatter with `TM-36` spreadsheet formula neutralization
//! (`P3.3c`; `docs/spec/multi-tenancy.md`, `MT-301`; `docs/spec/patching.md`, `WU-109`;
//! `docs/spec/threat-model.md`, `TM-36`).
//!
//! Zero I/O, zero system clock, zero external crates, and strictly no UTF-8 BOM.

use std::fmt;

/// Error returned when an export exceeds its configured byte ceiling (`MT-299`, `MT-301`, `MT-302`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportSizeExceeded {
    /// Configured maximum byte length.
    pub max_bytes: usize,
}

impl fmt::Display for ExportSizeExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "export exceeded maximum size of {} bytes", self.max_bytes)
    }
}

impl std::error::Error for ExportSizeExceeded {}

/// Returns `true` when `ch` must be flattened to an ASCII space (`MT-301` item 3, `WU-109`).
///
/// Covers all Unicode control characters (`C0`, `DEL`, `C1`, including `\r`, `\n`, `\t`, `\0`),
/// Unicode line/paragraph separators (`U+2028`, `U+2029`), and invisible/bidirectional format
/// controls (`U+00AD`, `U+034F`, `U+061C`, `U+180E`, `U+200B..=U+200F`, `U+202A..=U+202E`,
/// `U+2060..=U+206F`, `U+FEFF`, `U+FFF9..=U+FFFB`, `U+E0000..=U+E007F`).
#[must_use]
pub fn is_flattened_export_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Flattens line breaks (`\r\n` as one space), control characters, Unicode line/paragraph
/// separators, and invisible/bidi format characters into ASCII spaces (`MT-301` item 3, `MT-302` item 4).
#[must_use]
pub fn flatten_export_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' && chars.peek() == Some(&'\n') {
            chars.next();
            out.push(' ');
        } else if is_flattened_export_char(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Sanitizes a single CSV cell value per `MT-301` items 3–4 and `TM-36`:
/// 1. Flattens line breaks, control characters, and invisible/bidi format controls to `' '`.
/// 2. If the first character after any leading Unicode whitespace is `=`, `+`, `-`, or `@`,
///    prepends an ASCII apostrophe `'` so spreadsheet software cannot interpret the cell as a formula.
#[must_use]
pub fn neutralize_csv_cell(raw: &str) -> String {
    let flat = flatten_export_text(raw);
    let first_non_ws = flat.chars().find(|ch| !ch.is_whitespace());
    if matches!(first_non_ws, Some('=' | '+' | '-' | '@')) {
        let mut prefixed = String::with_capacity(flat.len() + 1);
        prefixed.push('\'');
        prefixed.push_str(&flat);
        prefixed
    } else {
        flat
    }
}

/// Pure incremental RFC 4180 CSV builder enforcing uniform column counts, unconditional quoting,
/// `TM-36` formula neutralization, CRLF line endings, zero UTF-8 BOM, and an incremental byte cap (`MT-301`).
#[derive(Debug, Clone)]
pub struct CsvWriter {
    columns: usize,
    max_bytes: usize,
    buf: Vec<u8>,
    rows_written: usize,
}

impl CsvWriter {
    /// Creates a new CSV writer with the given fixed column header and maximum byte cap.
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if even the header row exceeds `max_bytes`.
    pub fn new(headers: &[&str], max_bytes: usize) -> Result<Self, ExportSizeExceeded> {
        let mut writer =
            Self { columns: headers.len(), max_bytes, buf: Vec::with_capacity(4096.min(max_bytes)), rows_written: 0 };
        writer.write_row(headers)?;
        Ok(writer)
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), ExportSizeExceeded> {
        if self.buf.len().saturating_add(bytes.len()) > self.max_bytes {
            return Err(ExportSizeExceeded { max_bytes: self.max_bytes });
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Writes one uniform-width CSV row with every cell unconditionally neutralized and quoted (`MT-301`).
    ///
    /// # Panics
    ///
    /// Panics if `fields.len()` differs from the fixed column count passed to [`Self::new`].
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if writing this row would exceed `max_bytes`.
    pub fn write_row<S: AsRef<str>>(&mut self, fields: &[S]) -> Result<(), ExportSizeExceeded> {
        assert_eq!(fields.len(), self.columns, "CSV row width mismatch");
        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                self.push_bytes(b",")?;
            }
            let safe = neutralize_csv_cell(field.as_ref());
            self.push_bytes(b"\"")?;
            let bytes = safe.as_bytes();
            let mut start = 0;
            for (pos, &b) in bytes.iter().enumerate() {
                if b == b'"' {
                    if pos > start {
                        self.push_bytes(&bytes[start..pos])?;
                    }
                    self.push_bytes(b"\"\"")?;
                    start = pos + 1;
                }
            }
            if start < bytes.len() {
                self.push_bytes(&bytes[start..])?;
            }
            self.push_bytes(b"\"")?;
        }
        self.push_bytes(b"\r\n")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Number of rows written so far, including the header line.
    #[must_use]
    pub const fn rows_written(&self) -> usize {
        self.rows_written
    }

    /// Current serialized byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when zero bytes have been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Finishes writing and returns the UTF-8 CSV bytes (no BOM).
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Converts Unix epoch milliseconds into Gregorian `(year, month, day, hour, minute, second, millis)`
/// in UTC using Howard Hinnant's civil-from-days algorithm (pure integer arithmetic, zero dependencies).
#[must_use]
pub fn utc_parts_from_ms(ms: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let total_secs = ms / 1_000;
    let millis = u32::try_from(ms % 1_000).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let days = i64::try_from(total_secs / 86_400).unwrap_or(i64::MAX);
    let hour = u32::try_from(secs_of_day / 3_600).unwrap_or(0);
    let minute = u32::try_from((secs_of_day % 3_600) / 60).unwrap_or(0);
    let second = u32::try_from(secs_of_day % 60).unwrap_or(0);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day, hour, minute, second, millis)
}

/// Formats Unix epoch milliseconds as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`).
#[must_use]
pub fn format_utc_iso_ms(ms: u64) -> String {
    let (y, mo, d, h, mi, s, millis) = utc_parts_from_ms(ms);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z")
}

/// Formats Unix epoch milliseconds as a compact ASCII UTC filename stamp (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn format_utc_filename_stamp(ms: u64) -> String {
    let (y, mo, d, h, mi, s, _) = utc_parts_from_ms(ms);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// Formats Unix epoch milliseconds as a PDF 1.4 date string (`D:YYYYMMDDHHmmSSZ`).
#[must_use]
pub fn format_pdf_date(ms: u64) -> String {
    let (y, mo, d, h, mi, s, _) = utc_parts_from_ms(ms);
    format!("D:{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z")
}

/// Strict RFC 4180 CSV parser used for verifying exported CSV files offline (`MT-301`).
///
/// Enforces: no UTF-8 BOM, valid UTF-8, strict quoting rules, CRLF line termination on every record,
/// zero embedded CR/LF inside quoted fields (per `WU-109` one-record-one-line), and uniform column width.
///
/// # Errors
///
/// Returns a static error description when the bytes violate RFC 4180 or `MT-301`.
pub fn parse_strict_csv(bytes: &[u8]) -> Result<Vec<Vec<String>>, &'static str> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("UTF-8 BOM is forbidden");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "CSV is not valid UTF-8")?;
    if text.is_empty() {
        return Err("CSV is empty");
    }
    let b = text.as_bytes();
    let mut pos = 0usize;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut expected_cols: Option<usize> = None;

    while pos < b.len() {
        let mut row: Vec<String> = Vec::new();
        loop {
            if pos >= b.len() || b[pos] != b'"' {
                return Err("every field must be enclosed in double quotes");
            }
            pos += 1;
            let mut field = Vec::new();
            let mut closed = false;
            while pos < b.len() {
                match b[pos] {
                    b'\r' | b'\n' => return Err("embedded CR or LF inside field"),
                    b'"' => {
                        if pos + 1 < b.len() && b[pos + 1] == b'"' {
                            field.push(b'"');
                            pos += 2;
                        } else {
                            pos += 1;
                            closed = true;
                            break;
                        }
                    }
                    other => {
                        field.push(other);
                        pos += 1;
                    }
                }
            }
            if !closed {
                return Err("unterminated quoted field");
            }
            let val = String::from_utf8(field).map_err(|_| "field is not valid UTF-8")?;
            row.push(val);
            if pos < b.len() && b[pos] == b',' {
                pos += 1;
                continue;
            }
            if pos + 1 < b.len() && b[pos] == b'\r' && b[pos + 1] == b'\n' {
                pos += 2;
                break;
            }
            return Err("row must end with CRLF");
        }
        match expected_cols {
            None => expected_cols = Some(row.len()),
            Some(cols) if row.len() != cols => return Err("jagged CSV column count"),
            Some(_) => {}
        }
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tm_36_mt_301_formula_prefixes_after_whitespace_controls_and_invisible_chars_are_escaped() {
        let cases = [
            ("=HYPERLINK(\"http://evil\")", "'=HYPERLINK(\"http://evil\")"),
            ("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"),
            ("-2+3", "'-2+3"),
            ("@SUM(1,1)", "'@SUM(1,1)"),
            ("  =HYPERLINK(\"http://evil\")", "'  =HYPERLINK(\"http://evil\")"),
            ("\t+cmd|' /C calc'!A0", "' +cmd|' /C calc'!A0"),
            ("\u{00A0}-2+3", "'\u{00A0}-2+3"),
            ("\r@SUM(1,1)", "' @SUM(1,1)"),
            ("\r\n\t\u{00A0} =1+1", "'  \u{00A0} =1+1"),
            ("\x00\x0B\x0C+1+1", "'   +1+1"),
            ("\u{200B}=1+1", "' =1+1"),
            ("\u{FEFF}@SUM(1)", "' @SUM(1)"),
            ("\u{061C}-cmd", "' -cmd"),
            ("\u{00AD}=1", "' =1"),
            ("\u{202E}=1", "' =1"),
            ("host\nline2\r\nline3\rline4", "host line2 line3 line4"),
            ("2026-06-15T12:00:00.000Z", "2026-06-15T12:00:00.000Z"),
            ("normal-host_01", "normal-host_01"),
            ("", ""),
        ];
        for (input, expected) in cases {
            assert_eq!(neutralize_csv_cell(input), expected, "input={input:?}");
        }
    }

    #[test]
    fn mt_301_strict_rfc4180_quoting_and_no_bom_and_byte_cap() {
        let mut w = CsvWriter::new(&["col_a", "col_b", "col_c"], 4096).expect("header");
        w.write_row(&["say \"hi\", world", "  =1+1", "a\r\nb\nc"]).expect("row 1");
        let bytes = w.finish();
        assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
        let parsed = parse_strict_csv(&bytes).expect("valid strict CSV");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], vec!["col_a", "col_b", "col_c"]);
        assert_eq!(parsed[1], vec!["say \"hi\", world", "'  =1+1", "a b c"]);

        // Byte cap enforced incrementally without allocating unbounded buffer.
        let mut small = CsvWriter::new(&["a", "b"], 20).expect("header fits in 20 bytes");
        let err = small.write_row(&["1234567890", "1234567890"]).expect_err("must refuse over max_bytes");
        assert_eq!(err, ExportSizeExceeded { max_bytes: 20 });
    }

    #[test]
    fn utc_formatting_is_exact() {
        // 1970-01-01T00:00:00.000Z
        assert_eq!(format_utc_iso_ms(0), "1970-01-01T00:00:00.000Z");
        // 2026-06-15T12:34:56.789Z = 20619 days since 1970-01-01
        let ms = (20_619u64 * 86_400 + 12 * 3_600 + 34 * 60 + 56) * 1_000 + 789;
        assert_eq!(format_utc_iso_ms(ms), "2026-06-15T12:34:56.789Z");
        assert_eq!(format_utc_filename_stamp(ms), "20260615T123456Z");
        assert_eq!(format_pdf_date(ms), "D:20260615123456Z");
    }
}
