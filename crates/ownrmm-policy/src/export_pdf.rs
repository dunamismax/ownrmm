//! Pure deterministic, zero-external-resource PDF 1.4 renderer
//! (`P3.3c`; `docs/spec/multi-tenancy.md`, `MT-302`; `docs/spec/patching.md`, `WU-109`).
//!
//! Emits Landscape US Letter (`792 x 612` pt) multi-page PDF 1.4 documents using ONLY Standard 14
//! built-in Type1 fonts (`/Helvetica`, `/Helvetica-Bold`, `/Courier` with `/WinAnsiEncoding`),
//! uncompressed 7-bit ASCII content streams, exact 20-byte `xref` entries, and deterministic `/Info`
//! timestamps derived solely from `eval_now_ms`. Zero external services, zero external crates, zero
//! active/external PDF features (`/URI`, `/JavaScript`, `/OpenAction`, `/EmbeddedFile`, etc.).

use std::fmt::Write as _;

use crate::export_csv::{ExportSizeExceeded, flatten_export_text, format_pdf_date, format_utc_iso_ms};

/// Landscape US Letter page width in PostScript points (`11 in * 72 pt/in`).
const PAGE_WIDTH_PT: u32 = 792;
/// Landscape US Letter page height in PostScript points (`8.5 in * 72 pt/in`).
const PAGE_HEIGHT_PT: u32 = 612;
const MARGIN_LEFT_PT: u32 = 36;
const TOP_Y_PT: u32 = 572;
const BOTTOM_Y_PT: u32 = 42;
const FOOTER_Y_PT: u32 = 22;

/// Forbidden PDF active/external dictionary tokens checked by tests (`MT-302` item 3, `WU-109`).
pub const FORBIDDEN_PDF_TOKENS: [&str; 28] = [
    "/URI",
    "/GoToR",
    "/GoToE",
    "/Launch",
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/AA",
    "/Action",
    "/Next",
    "/SubmitForm",
    "/ImportData",
    "/RichMedia",
    "/EmbeddedFile",
    "/Filespec",
    "/F ",
    "/F(",
    "/F<",
    "/FFilter",
    "/URL",
    "/Annots",
    "/AcroForm",
    "/XObject",
    "/Sound",
    "/Movie",
    "/Rendition",
    "/Thread",
    "/Encrypt",
];

/// Additional embedded/external font-stream tokens forbidden under Standard 14 Type1 policy (`MT-302`).
pub const FORBIDDEN_PDF_FONT_TOKENS: [&str; 3] = ["/FontFile", "/FontFile2", "/FontFile3"];

/// Built-in Standard 14 Type1 font selector (`MT-302` item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfFont {
    /// `/F1` — `/Helvetica`
    Regular,
    /// `/F2` — `/Helvetica-Bold`
    Bold,
    /// `/F3` — `/Courier`
    Mono,
}

impl PdfFont {
    const fn resource_name(self) -> &'static str {
        match self {
            Self::Regular => "F1",
            Self::Bold => "F2",
            Self::Mono => "F3",
        }
    }
}

/// Maps a Unicode scalar to its Windows-1252 (`WinAnsiEncoding`) byte when representable.
fn to_winansi_byte(ch: char) -> Option<u8> {
    let cp = ch as u32;
    if (0x20..=0x7E).contains(&cp) || (0xA0..=0xFF).contains(&cp) {
        return u8::try_from(cp).ok();
    }
    match ch {
        '\u{20AC}' => Some(0x80), // €
        '\u{201A}' => Some(0x82), // ‚
        '\u{0192}' => Some(0x83), // ƒ
        '\u{201E}' => Some(0x84), // „
        '\u{2026}' => Some(0x85), // …
        '\u{2020}' => Some(0x86), // †
        '\u{2021}' => Some(0x87), // ‡
        '\u{02C6}' => Some(0x88), // ˆ
        '\u{2030}' => Some(0x89), // ‰
        '\u{0160}' => Some(0x8A), // Š
        '\u{2039}' => Some(0x8B), // ‹
        '\u{0152}' => Some(0x8C), // Œ
        '\u{017D}' => Some(0x8E), // Ž
        '\u{2018}' => Some(0x91), // ‘
        '\u{2019}' => Some(0x92), // ’
        '\u{201C}' => Some(0x93), // “
        '\u{201D}' => Some(0x94), // ”
        '\u{2022}' => Some(0x95), // •
        '\u{2013}' => Some(0x96), // –
        '\u{2014}' => Some(0x97), // —
        '\u{02DC}' => Some(0x98), // ˜
        '\u{2122}' => Some(0x99), // ™
        '\u{0161}' => Some(0x9A), // š
        '\u{203A}' => Some(0x9B), // ›
        '\u{0153}' => Some(0x9C), // œ
        '\u{017E}' => Some(0x9E), // ž
        '\u{0178}' => Some(0x9F), // Ÿ
        _ => None,
    }
}

/// Encodes arbitrary text as a strictly 7-bit ASCII PDF literal string body (`MT-302` item 4).
///
/// 1. Flattens controls, newlines, and invisible/bidi characters (`MT-301` item 3).
/// 2. Escapes `\` -> `\\`, `(` -> `\(`, `)` -> `\)`, and `/` -> `\057` (valid ISO 32000-1 §7.3.4.2
///    octal escape rendering identically as `/`, guaranteeing untrusted endpoint text can never emit
///    raw `/URI`, `/JavaScript`, `/JS`, `/OpenAction`, etc. tokens anywhere in the PDF).
/// 3. Encodes WinAnsi bytes `0x80..=0xFF` as 3-digit octal escapes `\ddd` (preserving 7-bit ASCII
///    streams) and maps unsupported codepoints to `?`.
#[must_use]
pub fn encode_pdf_literal(raw: &str) -> String {
    let flat = flatten_export_text(raw);
    let mut out = String::with_capacity(flat.len());
    for ch in flat.chars() {
        match to_winansi_byte(ch) {
            Some(b'\\') => out.push_str("\\\\"),
            Some(b'(') => out.push_str("\\("),
            Some(b')') => out.push_str("\\)"),
            Some(b'/') => out.push_str("\\057"),
            Some(b) if (0x20..=0x7E).contains(&b) => out.push(char::from(b)),
            Some(b) => {
                let _ = write!(out, "\\{b:03o}");
            }
            None => out.push('?'),
        }
    }
    out
}

/// Deterministically wraps flattened text into lines of at most `max_chars` characters without
/// silently dropping any content (`MT-302` item 4, `WU-109`).
#[must_use]
pub fn wrap_lines(raw: &str, max_chars: usize) -> Vec<String> {
    let width = max_chars.max(8);
    let flat = flatten_export_text(raw);
    let chars: Vec<char> = flat.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let remaining = chars.len() - start;
        if remaining <= width {
            lines.push(chars[start..].iter().collect());
            break;
        }
        // Prefer breaking at the last space within [start + width/3 ..= start + width].
        let limit = start + width;
        let min_break = start + (width / 3);
        let break_at = (min_break..=limit).rev().find(|&i| chars[i] == ' ');
        match break_at {
            Some(sp) => {
                lines.push(chars[start..sp].iter().collect());
                start = sp + 1;
            }
            None => {
                lines.push(chars[start..limit].iter().collect());
                start = limit;
            }
        }
    }
    lines
}

/// Incremental multi-page PDF 1.4 document builder (`MT-302`).
#[derive(Debug, Clone)]
pub struct PdfBuilder {
    title: String,
    eval_now_ms: u64,
    snapshot_utc: String,
    max_bytes: usize,
    pages: Vec<String>,
    current_page: String,
    cursor_y: u32,
    approx_bytes: usize,
}

impl PdfBuilder {
    /// Starts a new Landscape US Letter PDF 1.4 document with deterministic metadata and byte cap.
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if the document header cannot fit in `max_bytes`.
    pub fn new(title: &str, eval_now_ms: u64, max_bytes: usize) -> Result<Self, ExportSizeExceeded> {
        if max_bytes < 1024 {
            return Err(ExportSizeExceeded { max_bytes });
        }
        let mut builder = Self {
            title: title.to_owned(),
            eval_now_ms,
            snapshot_utc: format_utc_iso_ms(eval_now_ms),
            max_bytes,
            pages: Vec::new(),
            current_page: String::with_capacity(4096),
            cursor_y: TOP_Y_PT,
            approx_bytes: 1024,
        };
        builder.write_banner_header()?;
        Ok(builder)
    }

    fn push_stream(&mut self, fragment: &str) -> Result<(), ExportSizeExceeded> {
        self.approx_bytes = self.approx_bytes.saturating_add(fragment.len());
        if self.approx_bytes > self.max_bytes {
            return Err(ExportSizeExceeded { max_bytes: self.max_bytes });
        }
        self.current_page.push_str(fragment);
        Ok(())
    }

    fn write_banner_header(&mut self) -> Result<(), ExportSizeExceeded> {
        let title_lit = encode_pdf_literal(&self.title);
        let snap_lit =
            encode_pdf_literal(&format!("Snapshot UTC: {} (eval_now_ms={})", self.snapshot_utc, self.eval_now_ms));
        let mut cmd = String::new();
        let _ = writeln!(cmd, "0.10 0.14 0.20 rg 36 566 720 26 re f");
        let _ = writeln!(cmd, "1 1 1 rg BT /F2 12 Tf 44 575 Td ({title_lit}) Tj ET");
        let _ = writeln!(cmd, "0.85 0.90 0.96 rg BT /F3 8 Tf 470 576 Td ({snap_lit}) Tj ET");
        let _ = writeln!(cmd, "0 0 0 rg");
        self.push_stream(&cmd)?;
        self.cursor_y = 552;
        Ok(())
    }

    fn start_new_page(&mut self) -> Result<(), ExportSizeExceeded> {
        let finished = std::mem::replace(&mut self.current_page, String::with_capacity(4096));
        self.pages.push(finished);
        // Reserve ~240 bytes per page for page/stream object wrappers and xref entries.
        self.approx_bytes = self.approx_bytes.saturating_add(240);
        if self.approx_bytes > self.max_bytes {
            return Err(ExportSizeExceeded { max_bytes: self.max_bytes });
        }
        self.cursor_y = TOP_Y_PT;
        self.write_banner_header()
    }

    fn ensure_space(&mut self, height_pt: u32) -> Result<(), ExportSizeExceeded> {
        if self.cursor_y < BOTTOM_Y_PT + height_pt {
            self.start_new_page()?;
        }
        Ok(())
    }

    /// Writes a visually distinct section heading (`SECTION: ...`) (`MT-302` item 4).
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if adding the heading exceeds `max_bytes`.
    pub fn add_section(&mut self, heading: &str) -> Result<(), ExportSizeExceeded> {
        self.ensure_space(28)?;
        self.cursor_y = self.cursor_y.saturating_sub(6);
        let box_y = self.cursor_y.saturating_sub(4);
        let text_y = self.cursor_y;
        let lit = encode_pdf_literal(heading);
        let mut cmd = String::new();
        let _ = writeln!(cmd, "0.92 0.94 0.97 rg {MARGIN_LEFT_PT} {box_y} 720 15 re f");
        let _ = writeln!(cmd, "0.10 0.14 0.20 rg BT /F2 9 Tf 42 {text_y} Td ({lit}) Tj ET 0 0 0 rg");
        self.push_stream(&cmd)?;
        self.cursor_y = self.cursor_y.saturating_sub(16);
        Ok(())
    }

    /// Writes a key-value metadata line, wrapping long values without silent truncation (`MT-302`).
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if adding the line exceeds `max_bytes`.
    pub fn add_kv(&mut self, key: &str, value: &str) -> Result<(), ExportSizeExceeded> {
        let wrapped = wrap_lines(value, 110);
        let key_lit = encode_pdf_literal(&format!("{key}:"));
        for (idx, part) in wrapped.iter().enumerate() {
            self.ensure_space(12)?;
            let y = self.cursor_y;
            let val_lit = encode_pdf_literal(part);
            let mut cmd = String::new();
            if idx == 0 {
                let _ = writeln!(cmd, "BT /F2 8 Tf {MARGIN_LEFT_PT} {y} Td ({key_lit}) Tj ET");
            }
            let _ = writeln!(cmd, "BT /F1 8 Tf 168 {y} Td ({val_lit}) Tj ET");
            self.push_stream(&cmd)?;
            self.cursor_y = self.cursor_y.saturating_sub(11);
        }
        Ok(())
    }

    /// Writes a plain informational note line, wrapped cleanly.
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if adding the line exceeds `max_bytes`.
    pub fn add_note(&mut self, text: &str) -> Result<(), ExportSizeExceeded> {
        for part in wrap_lines(text, 132) {
            self.ensure_space(11)?;
            let y = self.cursor_y;
            let lit = encode_pdf_literal(&part);
            let cmd = format!("0.25 0.25 0.25 rg BT /F1 8 Tf {MARGIN_LEFT_PT} {y} Td ({lit}) Tj ET 0 0 0 rg\n");
            self.push_stream(&cmd)?;
            self.cursor_y = self.cursor_y.saturating_sub(10);
        }
        Ok(())
    }

    /// Writes a numbered logical record (`[index] <text>`), wrapping deterministically across
    /// continuation lines with ONLY the first visual line carrying `[index] ` (`MT-302` item 4).
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if adding the record exceeds `max_bytes`.
    pub fn add_numbered_row(&mut self, index_1_based: usize, body: &str) -> Result<(), ExportSizeExceeded> {
        let prefix = format!("[{index_1_based}] ");
        // Monospace 7pt Courier fits ~170 chars across 720pt (720 / 4.2 ≈ 171). Use 158 chars for safe margins.
        let first_width = 158usize.saturating_sub(prefix.len()).max(40);
        let cont_indent = " ".repeat(prefix.len());
        let cont_width = first_width;

        let flat = flatten_export_text(body);
        let lines = wrap_lines(&flat, first_width.min(cont_width));
        for (line_idx, segment) in lines.iter().enumerate() {
            self.ensure_space(10)?;
            let y = self.cursor_y;
            let full_line =
                if line_idx == 0 { format!("{prefix}{segment}") } else { format!("{cont_indent}{segment}") };
            let lit = encode_pdf_literal(&full_line);
            let font = PdfFont::Mono.resource_name();
            let cmd = format!("BT /{font} 7 Tf {MARGIN_LEFT_PT} {y} Td ({lit}) Tj ET\n");
            self.push_stream(&cmd)?;
            self.cursor_y = self.cursor_y.saturating_sub(9);
        }
        Ok(())
    }

    /// Serializes the complete PDF 1.4 byte stream with exact `xref` offsets and incremental size checks.
    ///
    /// # Errors
    ///
    /// [`ExportSizeExceeded`] if the final serialized PDF exceeds `max_bytes`.
    pub fn finish(mut self) -> Result<Vec<u8>, ExportSizeExceeded> {
        self.pages.push(self.current_page);
        let page_count = self.pages.len();
        let total_objects = 6 + page_count * 2;
        let mut out: Vec<u8> = Vec::with_capacity(self.approx_bytes.min(self.max_bytes));
        let mut offsets: Vec<usize> = vec![0; total_objects + 1];

        let push = |buf: &mut Vec<u8>, bytes: &[u8], max_bytes: usize| -> Result<(), ExportSizeExceeded> {
            if buf.len().saturating_add(bytes.len()) > max_bytes {
                return Err(ExportSizeExceeded { max_bytes });
            }
            buf.extend_from_slice(bytes);
            Ok(())
        };

        // Raw PDF 1.4 header + 4-byte binary comment (`MT-302` item 2).
        push(&mut out, b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n", self.max_bytes)?;

        // Object 1: Catalog (no OpenAction, AA, URI, AcroForm, Names).
        offsets[1] = out.len();
        push(&mut out, b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n", self.max_bytes)?;

        // Object 2: Pages.
        offsets[2] = out.len();
        let mut kids = String::new();
        for i in 0..page_count {
            let page_obj_id = 7 + i * 2;
            if i > 0 {
                kids.push(' ');
            }
            let _ = write!(kids, "{page_obj_id} 0 R");
        }
        let pages_obj = format!("2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {page_count} >>\nendobj\n");
        push(&mut out, pages_obj.as_bytes(), self.max_bytes)?;

        // Objects 3, 4, 5: Standard 14 Type1 built-in fonts ONLY.
        offsets[3] = out.len();
        push(
            &mut out,
            b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
            self.max_bytes,
        )?;
        offsets[4] = out.len();
        push(
            &mut out,
            b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
            self.max_bytes,
        )?;
        offsets[5] = out.len();
        push(
            &mut out,
            b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
            self.max_bytes,
        )?;

        // Object 6: Deterministic Info dictionary dated strictly from `eval_now_ms`.
        offsets[6] = out.len();
        let title_lit = encode_pdf_literal(&self.title);
        let pdf_date = format_pdf_date(self.eval_now_ms);
        let info_obj = format!(
            "6 0 obj\n<< /Title ({title_lit}) /Creator (OwnRMM) /Producer (OwnRMM PDF 1.4) /CreationDate ({pdf_date}) /ModDate ({pdf_date}) >>\nendobj\n"
        );
        push(&mut out, info_obj.as_bytes(), self.max_bytes)?;

        // Page and content-stream objects (7..=total_objects).
        for (idx, mut content) in self.pages.into_iter().enumerate() {
            let page_num = idx + 1;
            let page_obj_id = 7 + idx * 2;
            let stream_obj_id = page_obj_id + 1;
            let footer_lit = encode_pdf_literal(&format!(
                "Page {page_num} of {page_count} | OwnRMM Frozen Export | Snapshot {}",
                self.snapshot_utc
            ));
            let _ = writeln!(
                content,
                "0.40 0.40 0.40 rg {MARGIN_LEFT_PT} 33 m 756 33 l 0.5 w S BT /F1 7 Tf {MARGIN_LEFT_PT} {FOOTER_Y_PT} Td ({footer_lit}) Tj ET 0 0 0 rg"
            );

            offsets[page_obj_id] = out.len();
            let page_obj = format!(
                "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH_PT} {PAGE_HEIGHT_PT}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {stream_obj_id} 0 R >>\nendobj\n"
            );
            push(&mut out, page_obj.as_bytes(), self.max_bytes)?;

            offsets[stream_obj_id] = out.len();
            let stream_bytes = content.as_bytes();
            let stream_head = format!("{stream_obj_id} 0 obj\n<< /Length {} >>\nstream\n", stream_bytes.len());
            push(&mut out, stream_head.as_bytes(), self.max_bytes)?;
            push(&mut out, stream_bytes, self.max_bytes)?;
            push(&mut out, b"endstream\nendobj\n", self.max_bytes)?;
        }

        // Exact 20-byte xref table (`MT-302` item 2).
        let xref_offset = out.len();
        let xref_head = format!("xref\n0 {}\n0000000000 65535 f \n", total_objects + 1);
        push(&mut out, xref_head.as_bytes(), self.max_bytes)?;
        for offset in &offsets[1..] {
            let entry = format!("{offset:010} 00000 n \n");
            push(&mut out, entry.as_bytes(), self.max_bytes)?;
        }

        let trailer = format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            total_objects + 1
        );
        push(&mut out, trailer.as_bytes(), self.max_bytes)?;

        Ok(out)
    }
}

/// Decoded structural inspection summary of a PDF 1.4 file produced by [`PdfBuilder`] (`MT-302`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPdf {
    /// Declared page count from the `/Pages` object.
    pub page_count: usize,
    /// Total object count in the `xref` table (including object 0).
    pub xref_size: usize,
    /// Decoded text lines extracted from all `(...) Tj` operators in page order.
    pub text_lines: Vec<String>,
}

/// Verifies PDF 1.4 header, exact `xref` byte offsets, `trailer`, zero forbidden external/active
/// tokens (`MT-302` item 3), strict 7-bit ASCII content streams, and extracts all `Tj` text offline.
///
/// # Errors
///
/// Returns an explanation if any structural or security invariant fails.
pub fn verify_and_extract_pdf(bytes: &[u8]) -> Result<ParsedPdf, String> {
    if !bytes.starts_with(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n") {
        return Err("missing PDF 1.4 header or binary comment".to_owned());
    }
    if !bytes.ends_with(b"%%EOF\n") {
        return Err("missing trailing %%EOF".to_owned());
    }
    // Check everything after the 15-byte binary header is strictly 7-bit ASCII (`MT-302` item 2).
    let body = &bytes[15..];
    if let Some(pos) = body.iter().position(|&b| b >= 0x80) {
        return Err(format!("non-ASCII byte 0x{:02X} at offset {}", body[pos], pos + 15));
    }
    let body_str = std::str::from_utf8(body).map_err(|_| "body is not UTF-8".to_owned())?;

    for forbidden in FORBIDDEN_PDF_TOKENS.iter().chain(FORBIDDEN_PDF_FONT_TOKENS.iter()) {
        if body_str.contains(forbidden) {
            return Err(format!("PDF contains forbidden token {forbidden:?}"));
        }
    }

    // Locate startxref.
    let startxref_marker = "\nstartxref\n";
    let sx_pos = body_str.rfind(startxref_marker).ok_or_else(|| "missing startxref".to_owned())?;
    let after_sx = &body_str[sx_pos + startxref_marker.len()..];
    let xref_offset_str = after_sx.lines().next().ok_or_else(|| "missing xref offset".to_owned())?;
    let xref_offset: usize = xref_offset_str.parse().map_err(|_| "invalid xref offset".to_owned())?;
    if xref_offset < 15 || xref_offset >= bytes.len() {
        return Err("xref offset out of bounds".to_owned());
    }

    let xref_slice = std::str::from_utf8(&bytes[xref_offset..]).map_err(|_| "xref not UTF-8".to_owned())?;
    let mut xref_lines = xref_slice.lines();
    if xref_lines.next() != Some("xref") {
        return Err("startxref does not point to xref".to_owned());
    }
    let range_line = xref_lines.next().ok_or_else(|| "missing xref range".to_owned())?;
    let mut range_parts = range_line.split_whitespace();
    if range_parts.next() != Some("0") {
        return Err("xref does not start at object 0".to_owned());
    }
    let xref_size: usize =
        range_parts.next().ok_or_else(|| "missing xref size".to_owned())?.parse().map_err(|_| "bad xref size")?;
    if xref_size < 7 {
        return Err("too few PDF objects".to_owned());
    }
    // Verify object 0 free entry and every object 1..xref_size points to `<id> 0 obj\n`.
    if xref_lines.next() != Some("0000000000 65535 f ") {
        return Err("invalid object 0 xref entry".to_owned());
    }
    for obj_id in 1..xref_size {
        let entry = xref_lines.next().ok_or_else(|| format!("missing xref entry {obj_id}"))?;
        if entry.len() != 19 || !entry.ends_with(" 00000 n ") {
            return Err(format!("malformed xref entry {obj_id}: {entry:?}"));
        }
        let off: usize = entry[0..10].parse().map_err(|_| format!("bad offset for object {obj_id}"))?;
        let expected = format!("{obj_id} 0 obj\n");
        if !bytes.get(off..).is_some_and(|s| s.starts_with(expected.as_bytes())) {
            return Err(format!("object {obj_id} not found at xref offset {off}"));
        }
    }

    // Parse /Count from object 2 and verify each stream's /Length matches exact byte count.
    let count_marker = "/Type /Pages /Kids [";
    let p2_idx = body_str.find(count_marker).ok_or_else(|| "missing /Pages object".to_owned())?;
    let count_key = "/Count ";
    let c_idx =
        body_str[p2_idx..].find(count_key).ok_or_else(|| "missing /Count".to_owned())? + p2_idx + count_key.len();
    let count_end = body_str[c_idx..].find(|c: char| !c.is_ascii_digit()).unwrap_or(body_str.len() - c_idx);
    let page_count: usize = body_str[c_idx..c_idx + count_end].parse().map_err(|_| "bad /Count".to_owned())?;

    // Extract every content stream and decode `(...) Tj` literals.
    let mut text_lines = Vec::new();
    let mut cursor = 0usize;
    let mut streams_found = 0usize;
    while let Some(len_pos) = body_str[cursor..].find("<< /Length ") {
        let abs_len = cursor + len_pos + "<< /Length ".len();
        let digits_end =
            body_str[abs_len..].find(" >>\nstream\n").ok_or_else(|| "malformed stream header".to_owned())?;
        let declared_len: usize = body_str[abs_len..abs_len + digits_end].parse().map_err(|_| "bad /Length")?;
        let stream_start = abs_len + digits_end + " >>\nstream\n".len();
        let stream_end =
            stream_start.checked_add(declared_len).ok_or_else(|| format!("stream /Length {declared_len} overflow"))?;
        let Some(stream_body) = body_str.get(stream_start..stream_end) else {
            return Err(format!("stream /Length {declared_len} mismatch"));
        };
        if !body_str.get(stream_end..).is_some_and(|rest| rest.starts_with("endstream\nendobj\n")) {
            return Err(format!("stream /Length {declared_len} mismatch"));
        }
        extract_tj_literals(stream_body, &mut text_lines)?;
        streams_found += 1;
        cursor = stream_end
            .checked_add("endstream\nendobj\n".len())
            .ok_or_else(|| format!("stream /Length {declared_len} overflow"))?;
    }
    if streams_found != page_count {
        return Err(format!("stream count {streams_found} != page count {page_count}"));
    }

    Ok(ParsedPdf { page_count, xref_size, text_lines })
}

fn extract_tj_literals(stream: &str, out: &mut Vec<String>) -> Result<(), String> {
    let b = stream.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'(' {
            i += 1;
            let mut decoded = Vec::new();
            let mut closed = false;
            while i < b.len() {
                match b[i] {
                    b')' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        i += 1;
                        if i >= b.len() {
                            return Err("dangling escape in PDF literal".to_owned());
                        }
                        match b[i] {
                            b'\\' | b'(' | b')' => {
                                decoded.push(b[i]);
                                i += 1;
                            }
                            b'0'..=b'7' => {
                                let mut val = u32::from(b[i] - b'0');
                                i += 1;
                                for _ in 0..2 {
                                    if i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                                        val = val * 8 + u32::from(b[i] - b'0');
                                        i += 1;
                                    } else {
                                        break;
                                    }
                                }
                                decoded.push(u8::try_from(val & 0xFF).unwrap_or(b'?'));
                            }
                            other => {
                                decoded.push(other);
                                i += 1;
                            }
                        }
                    }
                    other => {
                        decoded.push(other);
                        i += 1;
                    }
                }
            }
            if !closed {
                return Err("unterminated PDF literal string".to_owned());
            }
            if b.get(i..).is_some_and(|rest| rest.starts_with(b" Tj")) {
                // Convert WinAnsi bytes back to UTF-8 for test assertions.
                let mut text = String::with_capacity(decoded.len());
                for byte in decoded {
                    if byte < 0x80 {
                        text.push(char::from(byte));
                    } else {
                        text.push(winansi_byte_to_char(byte));
                    }
                }
                out.push(text);
                i += 3;
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn winansi_byte_to_char(byte: u8) -> char {
    match byte {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        other => char::from(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_302_pdf_is_deterministic_multi_page_and_blocks_hostile_pdf_tokens() {
        let eval_ms = (20_619u64 * 86_400 + 12 * 3_600) * 1_000;
        let build = || {
            let mut pdf = PdfBuilder::new("OwnRMM Patch Compliance Export", eval_ms, 8 * 1024 * 1024).expect("init");
            pdf.add_section("SECTION: SUMMARY").expect("sec");
            pdf.add_kv("Scope", "tenant (Tenant A)").expect("kv");
            pdf.add_kv("Hostile", "PC-1 /URI (https://evil.test) /JavaScript /JS /OpenAction /Launch \\(x\\)")
                .expect("hostile kv");
            pdf.add_section("SECTION: DEVICES (80)").expect("sec devices");
            for i in 1..=80 {
                pdf.add_numbered_row(
                    i,
                    &format!("device-{i} | /URI /EmbeddedFile /RichMedia /Action café — “ok”\r\nline2"),
                )
                .expect("row");
            }
            pdf.finish().expect("finish")
        };

        let bytes_a = build();
        let bytes_b = build();
        assert_eq!(bytes_a, bytes_b, "PDF output must be strictly byte-for-byte deterministic");

        let parsed = verify_and_extract_pdf(&bytes_a).expect("strict PDF verification");
        assert!(parsed.page_count >= 2, "80 rows should span multiple pages, got {}", parsed.page_count);
        assert!(
            parsed.text_lines.iter().any(|l| l.contains("/URI (https://evil.test) /JavaScript")),
            "escaped text must still decode faithfully in PDF viewers"
        );
        assert!(parsed.text_lines.iter().any(|l| l.contains("café — “ok” line2")));

        // Verify numbered row markers [1] .. [80] appear exactly once each.
        for i in 1..=80 {
            let marker = format!("[{i}] ");
            let hits = parsed.text_lines.iter().filter(|l| l.starts_with(&marker)).count();
            assert_eq!(hits, 1, "row marker {marker} should appear exactly once");
        }
    }

    #[test]
    fn mt_302_incremental_byte_cap_refuses_oversized_pdf() {
        let mut pdf = PdfBuilder::new("Small Cap Test", 1_780_000_000_000, 2048).expect("init");
        let mut hit_err = false;
        for i in 1..=100 {
            if pdf.add_numbered_row(i, &"x".repeat(120)).is_err() {
                hit_err = true;
                break;
            }
        }
        assert!(hit_err, "oversized PDF must abort incrementally");
    }

    #[test]
    fn tm_45_verify_and_extract_pdf_rejects_overflowing_stream_length() {
        let mut pdf = PdfBuilder::new("Overflow Test", 1_780_000_000_000, 64 * 1024).expect("init");
        pdf.add_section("SECTION: TEST").expect("sec");
        pdf.add_kv("Key", "Value").expect("kv");
        let valid = pdf.finish().expect("finish");
        let header = &valid[..15];
        let valid_str = std::str::from_utf8(&valid[15..]).expect("ascii body");

        // Replace the first stream's `/Length <n>` with `usize::MAX`, keeping xref offsets updated so the
        // parser reaches the stream length check.
        let len_marker = "<< /Length ";
        let pos = valid_str.find(len_marker).expect("stream length marker");
        let digits_start = pos + len_marker.len();
        let digits_end = valid_str[digits_start..].find(" >>\nstream\n").expect("stream header end");
        let huge = usize::MAX.to_string();
        let delta = huge.len() - digits_end;

        // Rebuild body up to `xref` with the overflowing `/Length` and adjust xref offsets for objects after it.
        let xref_pos = valid_str.rfind("\nxref\n").expect("xref") + 1;
        let mut crafted_body = String::new();
        crafted_body.push_str(&valid_str[..digits_start]);
        crafted_body.push_str(&huge);
        crafted_body.push_str(&valid_str[digits_start + digits_end..xref_pos]);

        let new_xref_offset = header.len() + crafted_body.len();
        let mut lines = valid_str[xref_pos..].lines();
        crafted_body.push_str(lines.next().expect("xref"));
        crafted_body.push('\n');
        crafted_body.push_str(lines.next().expect("range"));
        crafted_body.push('\n');
        crafted_body.push_str(lines.next().expect("obj 0"));
        crafted_body.push('\n');
        for line in lines {
            if line.len() == 19 && line.ends_with(" 00000 n ") {
                let off: usize = line[0..10].parse().expect("offset");
                let adj = if off > header.len() + digits_start { off + delta } else { off };
                crafted_body.push_str(&format!("{adj:010} 00000 n \n"));
            } else if line == "startxref" {
                crafted_body.push_str("startxref\n");
                crafted_body.push_str(&format!("{new_xref_offset}\n"));
                crafted_body.push_str("%%EOF\n");
                break;
            } else {
                crafted_body.push_str(line);
                crafted_body.push('\n');
            }
        }
        let mut crafted = Vec::with_capacity(header.len() + crafted_body.len());
        crafted.extend_from_slice(header);
        crafted.extend_from_slice(crafted_body.as_bytes());

        let err = verify_and_extract_pdf(&crafted).expect_err("overflowing /Length must error, not panic");
        assert!(err.contains("overflow") || err.contains("mismatch"), "unexpected error: {err}");

        // Also verify a wrapping `/Length` (`usize::MAX - stream_start + 1`, which wraps to 0 on release builds)
        // is rejected cleanly rather than panicking on slice bounds.
        let mut crafted_wrap = Vec::new();
        let wrap_len = (usize::MAX - (digits_start + 1) + 1).to_string();
        let wrap_delta = wrap_len.len() - digits_end;
        let mut wrap_body = String::new();
        wrap_body.push_str(&valid_str[..digits_start]);
        wrap_body.push_str(&wrap_len);
        wrap_body.push_str(&valid_str[digits_start + digits_end..xref_pos]);
        let wrap_xref_offset = header.len() + wrap_body.len();
        let mut wrap_lines = valid_str[xref_pos..].lines();
        wrap_body.push_str(wrap_lines.next().expect("xref"));
        wrap_body.push('\n');
        wrap_body.push_str(wrap_lines.next().expect("range"));
        wrap_body.push('\n');
        wrap_body.push_str(wrap_lines.next().expect("obj 0"));
        wrap_body.push('\n');
        for line in wrap_lines {
            if line.len() == 19 && line.ends_with(" 00000 n ") {
                let off: usize = line[0..10].parse().expect("offset");
                let adj = if off > header.len() + digits_start { off + wrap_delta } else { off };
                wrap_body.push_str(&format!("{adj:010} 00000 n \n"));
            } else if line == "startxref" {
                wrap_body.push_str("startxref\n");
                wrap_body.push_str(&format!("{wrap_xref_offset}\n"));
                wrap_body.push_str("%%EOF\n");
                break;
            } else {
                wrap_body.push_str(line);
                wrap_body.push('\n');
            }
        }
        crafted_wrap.extend_from_slice(header);
        crafted_wrap.extend_from_slice(wrap_body.as_bytes());
        let wrap_err = verify_and_extract_pdf(&crafted_wrap).expect_err("wrapping /Length must error, not panic");
        assert!(wrap_err.contains("overflow") || wrap_err.contains("mismatch"), "unexpected error: {wrap_err}");
    }
}
