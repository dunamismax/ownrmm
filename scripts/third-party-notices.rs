#![forbid(unsafe_code)]
//! Collects and verifies `THIRD-PARTY-NOTICES.txt` from what a Cargo build really compiled (`P5.6`).
//!
//! Pure Rust `std` only (zero external crates) so the exact same pinned `rustc` produces identical bytes on
//! Linux, macOS, Windows CI runners, `ubuntu-vm`, and the Windows build VM (`UP-43`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

// ============================================================================
// Minimal strict JSON parser
// ============================================================================

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    fn get(&self, key: &str) -> Option<&Json> {
        self.as_obj()?.get(key)
    }
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<Json, String> {
        let mut p = Self { b: input.as_bytes(), i: 0 };
        let v = p.value()?;
        p.skip_ws();
        if p.i != p.b.len() {
            return Err(format!("trailing bytes in JSON at offset {}", p.i));
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.lit(b"true", Json::Bool),
            Some(b'f') => self.lit(b"false", Json::Bool),
            Some(b'n') => self.lit(b"null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            other => Err(format!("unexpected JSON byte {other:?} at offset {}", self.i)),
        }
    }

    fn lit(&mut self, want: &[u8], val: Json) -> Result<Json, String> {
        if self.b[self.i..].starts_with(want) {
            self.i += want.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.i))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i == start {
            return Err(format!("empty JSON number at offset {start}"));
        }
        Ok(Json::Num)
    }

    fn hex4(&mut self) -> Result<u16, String> {
        if self.i + 4 > self.b.len() {
            return Err(format!("truncated \\u escape at offset {}", self.i));
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| format!("invalid UTF-8 in \\u escape at offset {}", self.i))?;
        let v = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex in \\u escape at offset {}", self.i))?;
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.i));
        }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let start = self.i;
            while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                self.i += 1;
            }
            if self.i > start {
                let chunk = std::str::from_utf8(&self.b[start..self.i])
                    .map_err(|_| format!("invalid UTF-8 in JSON string at offset {start}"))?;
                out.push_str(chunk);
            }
            if self.i >= self.b.len() {
                return Err("unterminated JSON string".to_owned());
            }
            match self.b[self.i] {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return Err("truncated JSON escape".to_owned());
                    }
                    match self.b[self.i] {
                        b'"' => {
                            out.push('"');
                            self.i += 1;
                        }
                        b'\\' => {
                            out.push('\\');
                            self.i += 1;
                        }
                        b'/' => {
                            out.push('/');
                            self.i += 1;
                        }
                        b'b' => {
                            out.push('\x08');
                            self.i += 1;
                        }
                        b'f' => {
                            out.push('\x0c');
                            self.i += 1;
                        }
                        b'n' => {
                            out.push('\n');
                            self.i += 1;
                        }
                        b'r' => {
                            out.push('\r');
                            self.i += 1;
                        }
                        b't' => {
                            out.push('\t');
                            self.i += 1;
                        }
                        b'u' => {
                            self.i += 1;
                            let code = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.b[self.i..].starts_with(b"\\u") {
                                    return Err("unpaired high surrogate in JSON string".to_owned());
                                }
                                self.i += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in JSON string".to_owned());
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| "invalid Unicode scalar".to_owned())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid Unicode scalar".to_owned())?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("unknown JSON escape '\\{}'", other as char)),
                    }
                }
                _ => unreachable!(),
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn array(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(items));
                }
                other => return Err(format!("expected ',' or ']' in JSON array, got {other:?}")),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after JSON object key at offset {}", self.i));
            }
            self.i += 1;
            let v = self.value()?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(map));
                }
                other => return Err(format!("expected ',' or '}}' in JSON object, got {other:?}")),
            }
        }
    }
}

// ============================================================================
// SPDX expression parser and evaluator
// ============================================================================

#[derive(Debug, Clone)]
enum SpdxExpr {
    Id(String),
    And(Box<SpdxExpr>, Box<SpdxExpr>),
    Or(Box<SpdxExpr>, Box<SpdxExpr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    With,
    Ident(String),
}

fn tokenize_spdx(expr: &str) -> Result<Vec<Tok>, String> {
    let mut toks = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'/' => {
                toks.push(Tok::Or);
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'/')
                {
                    i += 1;
                }
                let word = &expr[start..i];
                match word {
                    "AND" => toks.push(Tok::And),
                    "OR" => toks.push(Tok::Or),
                    "WITH" => toks.push(Tok::With),
                    _ => toks.push(Tok::Ident(word.to_owned())),
                }
            }
        }
    }
    if toks.is_empty() {
        return Err("empty SPDX license expression".to_owned());
    }
    Ok(toks)
}

struct SpdxParser<'a> {
    toks: &'a [Tok],
    i: usize,
}

impl SpdxParser<'_> {
    fn parse(expr: &str) -> Result<SpdxExpr, String> {
        let toks = tokenize_spdx(expr)?;
        let mut p = SpdxParser { toks: &toks, i: 0 };
        let node = p.parse_or()?;
        if p.i != p.toks.len() {
            return Err(format!("unexpected trailing token in SPDX expression '{expr}'"));
        }
        Ok(node)
    }
}

impl<'a> SpdxParser<'a> {

    fn parse_or(&mut self) -> Result<SpdxExpr, String> {
        let mut left = self.parse_and()?;
        while self.toks.get(self.i) == Some(&Tok::Or) {
            self.i += 1;
            let right = self.parse_and()?;
            left = SpdxExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<SpdxExpr, String> {
        let mut left = self.parse_atom()?;
        while self.toks.get(self.i) == Some(&Tok::And) {
            self.i += 1;
            let right = self.parse_atom()?;
            left = SpdxExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_atom(&mut self) -> Result<SpdxExpr, String> {
        match self.toks.get(self.i) {
            Some(Tok::LParen) => {
                self.i += 1;
                let inner = self.parse_or()?;
                if self.toks.get(self.i) != Some(&Tok::RParen) {
                    return Err("missing closing ')' in SPDX expression".to_owned());
                }
                self.i += 1;
                Ok(inner)
            }
            Some(Tok::Ident(id)) => {
                let mut full = id.clone();
                self.i += 1;
                if self.toks.get(self.i) == Some(&Tok::With) {
                    self.i += 1;
                    match self.toks.get(self.i) {
                        Some(Tok::Ident(exc)) => {
                            full.push_str(" WITH ");
                            full.push_str(exc);
                            self.i += 1;
                        }
                        _ => return Err("expected exception identifier after WITH".to_owned()),
                    }
                }
                Ok(SpdxExpr::Id(full))
            }
            other => Err(format!("unexpected SPDX token {other:?}")),
        }
    }
}

fn license_rank(id: &str) -> u32 {
    match id {
        "MIT" => 0,
        "Apache-2.0" => 1,
        "ISC" => 2,
        "BSD-3-Clause" => 3,
        "BSD-2-Clause" => 4,
        "BSD-1-Clause" => 5,
        "Zlib" => 6,
        "BSL-1.0" => 7,
        "Unlicense" => 8,
        "CDLA-Permissive-2.0" => 9,
        "Unicode-3.0" => 10,
        "CC0-1.0" => 11,
        "MIT-0" => 12,
        "Apache-2.0 WITH LLVM-exception" => 13,
        "0BSD" => 14,
        _ => 100,
    }
}

#[derive(Debug, Clone)]
struct CandidateFile {
    name: String,
    text: String,
    covers: BTreeSet<String>,
    is_notice: bool,
}

fn normalize_text(raw: &str) -> String {
    let clean = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let unified = clean.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = unified.split('\n').map(|line| line.trim_end_matches([' ', '\t'])).collect();
    // Strip leading/trailing blank lines.
    while lines.first().is_some_and(|l| l.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for raw_line in s.lines() {
        let mut line = raw_line.trim_start();
        while let Some(rest) = line
            .strip_prefix("//")
            .or_else(|| line.strip_prefix('#'))
            .or_else(|| line.strip_prefix('*'))
        {
            line = rest.trim_start();
        }
        for ch in line.chars() {
            if ch.is_whitespace() {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
                prev_space = false;
            }
        }
        if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out
}

fn classify_license_file(name: &str, text: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let norm = collapse_ws(text);
    let lower_name = name.to_ascii_lowercase();

    // MIT: standard permission clause + notice retention clause.
    if norm.contains("permission is hereby granted, free of charge")
        && norm.contains("the above copyright notice and this permission notice")
    {
        ids.insert("MIT".to_owned());
    }
    // MIT-0: permission without attribution clause, or explicit MIT No Attribution section.
    if (norm.contains("permission is hereby granted, free of charge")
        && norm.contains("without restriction")
        && !norm.contains("the above copyright notice and this permission notice"))
        || norm.contains("mit no attribution")
        || norm.contains("spdx-license-identifier: mit-0")
    {
        ids.insert("MIT-0".to_owned());
    }
    // Apache-2.0: full Apache 2.0 text or explicit Apache 2.0 notice.
    if norm.contains("apache license")
        && (norm.contains("version 2.0, january 2004")
            || norm.contains("version 2.0 (the \"license\")")
            || norm.contains("terms and conditions for use, reproduction, and distribution"))
    {
        ids.insert("Apache-2.0".to_owned());
    }
    // Apache-2.0 WITH LLVM-exception.
    if (norm.contains("llvm exceptions to the apache 2.0 license")
        || norm.contains("apache license v2.0 with llvm exceptions")
        || (norm.contains("llvm-exception") && norm.contains("runtime library exception")))
        || (lower_name.contains("llvm") && norm.contains("apache") && norm.contains("exception"))
    {
        ids.insert("Apache-2.0 WITH LLVM-exception".to_owned());
    }
    // ISC.
    if (norm.contains("permission to use, copy, modify, and/or distribute this software")
        || norm.contains("permission to use, copy, modify, and distribute this software"))
        && norm.contains("provided that the above copyright notice and this permission notice")
    {
        ids.insert("ISC".to_owned());
    }
    // 0BSD.
    if (norm.contains("permission to use, copy, modify, and/or distribute this software")
        && !norm.contains("provided that the above copyright notice and this permission notice"))
        || norm.contains("zero-clause bsd")
    {
        ids.insert("0BSD".to_owned());
    }
    // BSD family.
    if norm.contains("redistribution and use in source and binary forms") {
        if norm.contains("neither the name of")
            || norm.contains("names of its contributors may be used to endorse")
            || norm.contains("names of the copyright holders may not be used to endorse")
        {
            ids.insert("BSD-3-Clause".to_owned());
        } else if norm.contains("all advertising materials mentioning features or use of this software")
        {
            ids.insert("BSD-1-Clause".to_owned());
        } else {
            ids.insert("BSD-2-Clause".to_owned());
        }
    }
    // Unlicense.
    if norm.contains("this is free and unencumbered software released into the public domain") {
        ids.insert("Unlicense".to_owned());
    }
    // Zlib.
    if (norm.contains("this software is provided 'as-is'")
        || norm.contains("this software is provided \"as-is\"")
        || norm.contains("this software is provided ‘as-is’"))
        && norm.contains("altered source versions must be plainly marked")
    {
        ids.insert("Zlib".to_owned());
    }
    // Boost Software License 1.0.
    if norm.contains("boost software license") && norm.contains("version 1.0") {
        ids.insert("BSL-1.0".to_owned());
    }
    // Unicode-3.0.
    if norm.contains("unicode")
        && (norm.contains("unicode data files")
            || norm.contains("unicode, inc.")
            || norm.contains("permission is hereby granted, free of charge, to any person obtaining a copy of unicode"))
    {
        ids.insert("Unicode-3.0".to_owned());
    }
    // CDLA-Permissive-2.0.
    if norm.contains("community data license agreement")
        && norm.contains("permissive")
        && norm.contains("version 2.0")
    {
        ids.insert("CDLA-Permissive-2.0".to_owned());
    }
    // CC0-1.0.
    if norm.contains("cc0 1.0")
        || (norm.contains("creative commons") && norm.contains("public domain dedication"))
    {
        ids.insert("CC0-1.0".to_owned());
    }

    ids
}

fn is_candidate_license_filename(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    u.starts_with("LICENSE")
        || u.starts_with("LICENCE")
        || u.starts_with("COPYING")
        || u.starts_with("UNLICENSE")
        || u.starts_with("COPYRIGHT")
        || u.starts_with("NOTICE")
}

fn is_notice_filename(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    u.starts_with("COPYRIGHT") || u.starts_with("NOTICE")
}

/// Evaluates an SPDX expression against `files`, returning `(best_rank, chosen_indices)`.
fn satisfy_spdx(expr: &SpdxExpr, files: &[CandidateFile]) -> Result<(u32, BTreeSet<usize>), String> {
    match expr {
        SpdxExpr::Id(id) => {
            // Prefer a dedicated license file over a broad combined file when multiple match the same ID,
            // breaking ties deterministically by filename.
            let mut matches: Vec<(usize, usize)> = files
                .iter()
                .enumerate()
                .filter(|(_, f)| f.covers.contains(id))
                .map(|(idx, f)| (f.covers.len(), idx))
                .collect();
            matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| files[a.1].name.cmp(&files[b.1].name)));
            if let Some((_, idx)) = matches.first() {
                let mut set = BTreeSet::new();
                set.insert(*idx);
                Ok((license_rank(id), set))
            } else {
                Err(format!("missing license text satisfying '{id}'"))
            }
        }
        SpdxExpr::And(a, b) => {
            let (ra, mut sa) = satisfy_spdx(a, files)?;
            let (rb, sb) = satisfy_spdx(b, files)?;
            sa.extend(sb);
            Ok((ra.max(rb), sa))
        }
        SpdxExpr::Or(a, b) => match (satisfy_spdx(a, files), satisfy_spdx(b, files)) {
            (Ok((ra, sa)), Ok((rb, sb))) => {
                if (ra, sa.len()) <= (rb, sb.len()) {
                    Ok((ra, sa))
                } else {
                    Ok((rb, sb))
                }
            }
            (Ok(x), Err(_)) | (Err(_), Ok(x)) => Ok(x),
            (Err(ea), Err(eb)) => Err(format!("neither branch satisfied ({ea}; {eb})")),
        },
    }
}

fn collect_crate_license_texts(
    name: &str,
    version: &str,
    license_expr: Option<&str>,
    license_file: Option<&str>,
    crate_dir: &Path,
    texts_dir: &Path,
) -> Result<Vec<(String, String)>, String> {
    let mut raw_files: Vec<(String, PathBuf)> = Vec::new();
    if let Some(lf) = license_file {
        let p = crate_dir.join(lf);
        if !p.is_file() {
            return Err(format!("{name} {version}: declared license_file '{lf}' does not exist"));
        }
        raw_files.push((lf.to_owned(), p));
    }
    if crate_dir.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(crate_dir)
            .map_err(|e| format!("{name} {version}: cannot read {}: {e}", crate_dir.display()))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(ft) = entry.file_type() else { continue };
            let Some(fname) = entry.file_name().to_str().map(str::to_owned) else { continue };
            if ft.is_file() {
                if is_candidate_license_filename(&fname) && !raw_files.iter().any(|(n, _)| n == &fname) {
                    raw_files.push((fname, entry.path()));
                }
            } else if ft.is_dir() && fname.eq_ignore_ascii_case("LICENSES") {
                if let Ok(sub) = fs::read_dir(entry.path()) {
                    let mut sub_entries: Vec<_> = sub.filter_map(Result::ok).collect();
                    sub_entries.sort_by_key(|e| e.file_name());
                    for se in sub_entries {
                        if se.file_type().is_ok_and(|t| t.is_file())
                            && let Some(sname) = se.file_name().to_str()
                        {
                            let rel = format!("{fname}/{sname}");
                            if !raw_files.iter().any(|(n, _)| n == &rel) {
                                raw_files.push((rel, se.path()));
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback checked-in crate license text (only when the published crate itself shipped no license file).
    let mut used_fallback = false;
    if raw_files.is_empty() {
        let fallback = texts_dir.join("crates").join(format!("{name}@{version}.txt"));
        if fallback.is_file() {
            raw_files.push((format!("{name}@{version}.txt"), fallback));
            used_fallback = true;
        }
    }

    if raw_files.is_empty() {
        return Err(format!(
            "{name} {version}: no license text file found in crate directory (or {}/crates/{name}@{version}.txt)",
            texts_dir.display()
        ));
    }

    let mut candidates = Vec::new();
    for (fname, path) in raw_files {
        let bytes = fs::read(&path)
            .map_err(|e| format!("{name} {version}: cannot read license file '{fname}': {e}"))?;
        let raw_text = String::from_utf8(bytes).map_err(|_| {
            format!("{name} {version}: license file '{fname}' is not valid UTF-8")
        })?;
        let text = normalize_text(&raw_text);
        if text.is_empty() {
            return Err(format!("{name} {version}: license file '{fname}' is empty"));
        }
        let covers = classify_license_file(&fname, &text);
        let is_notice = !used_fallback && is_notice_filename(&fname);
        candidates.push(CandidateFile { name: fname, text, covers, is_notice });
    }

    let mut chosen_indices: BTreeSet<usize> = BTreeSet::new();
    if let Some(expr_str) = license_expr {
        let expr = SpdxParser::parse(expr_str)
            .map_err(|e| format!("{name} {version}: invalid SPDX expression '{expr_str}': {e}"))?;
        let (_, selected) = satisfy_spdx(&expr, &candidates)
            .map_err(|e| format!("{name} {version} ({expr_str}): {e}"))?;
        chosen_indices.extend(selected);
    } else if license_file.is_some() {
        chosen_indices.insert(0);
    } else {
        return Err(format!("{name} {version}: crate declares neither license nor license-file"));
    }

    // Always include companion COPYRIGHT / NOTICE files from the crate root so copyright holder lists
    // and Apache-2.0 NOTICE attributions are preserved.
    let mut result: Vec<(String, String)> = Vec::new();
    for (idx, c) in candidates.iter().enumerate() {
        if c.is_notice && !chosen_indices.contains(&idx) {
            result.push((c.name.clone(), c.text.clone()));
        }
    }
    for idx in chosen_indices {
        let c = &candidates[idx];
        result.push((c.name.clone(), c.text.clone()));
    }
    if result.is_empty() {
        return Err(format!("{name} {version}: no license text selected"));
    }
    Ok(result)
}

// ============================================================================
// Ledger parser (`licenses/rust-crates.md`)
// ============================================================================

#[derive(Debug, Default)]
struct Ledger {
    all_nonfuzz: BTreeMap<(String, String), String>,
    shipping: BTreeMap<(String, String), String>,
}

fn parse_ledger(path: &Path) -> Result<Ledger, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read ledger {}: {e}", path.display()))?;
    let mut ledger = Ledger::default();
    let mut h2 = String::new();
    let mut h3 = String::new();

    for (lineno, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("## ") {
            h2 = rest.trim().to_owned();
            h3.clear();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("### ") {
            h3 = rest.trim().to_owned();
            continue;
        }
        if h2 == "Runtime and primary-source notices" || h3 == "The fuzz harness" {
            continue;
        }
        if !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        // Format: "" | `<name>` | `<version>` | <license> | ... | ""
        if cols.len() < 5 {
            continue;
        }
        let name_col = cols[1];
        let ver_col = cols[2];
        let lic_col = cols[3];
        if name_col == "Crate" || name_col.starts_with("---") {
            continue;
        }
        let Some(ver) = ver_col.strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            continue;
        };
        let names = extract_backticked(name_col);
        if names.is_empty() {
            return Err(format!("{}:{}: crate row has no backticked crate name", path.display(), lineno + 1));
        }
        let is_test_only = h3 == "Tests and code generation only";
        for name in names {
            let key = (name, ver.to_owned());
            if let Some(prev) = ledger.all_nonfuzz.get(&key)
                && prev != lic_col
            {
                return Err(format!(
                    "{}:{}: conflicting licenses for {} {}: '{}' vs '{}'",
                    path.display(),
                    lineno + 1,
                    key.0,
                    key.1,
                    prev,
                    lic_col
                ));
            }
            ledger.all_nonfuzz.insert(key.clone(), lic_col.to_owned());
            if !is_test_only {
                ledger.shipping.insert(key, lic_col.to_owned());
            }
        }
    }
    if ledger.all_nonfuzz.is_empty() {
        return Err(format!("ledger {} contains no crate rows", path.display()));
    }
    Ok(ledger)
}

fn extract_backticked(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(a) = rest.find('`') {
        rest = &rest[a + 1..];
        let Some(b) = rest.find('`') else { break };
        let item = rest[..b].trim();
        if !item.is_empty() {
            out.push(item.to_owned());
        }
        rest = &rest[b + 1..];
    }
    out
}

// ============================================================================
// Cargo metadata & tree helpers
// ============================================================================

#[derive(Debug, Clone)]
struct PkgInfo {
    name: String,
    version: String,
    license: Option<String>,
    license_file: Option<String>,
    manifest_dir: PathBuf,
    is_proc_macro_only: bool,
}

struct Metadata {
    workspace_members: BTreeSet<String>,
    packages: BTreeMap<String, PkgInfo>,
    by_name_ver: BTreeMap<(String, String), String>,
    /// Normal (non-dev, non-build) dependency edges in `resolve.nodes`.
    normal_deps: BTreeMap<String, Vec<String>>,
}

fn load_metadata(path: Option<&Path>) -> Result<Metadata, String> {
    let text = match path {
        Some(p) => fs::read_to_string(p)
            .map_err(|e| format!("cannot read metadata {}: {e}", p.display()))?,
        None => run_cargo(&["metadata", "--locked", "--format-version", "1"])?,
    };
    let root = JsonParser::parse(&text).map_err(|e| format!("invalid cargo metadata JSON: {e}"))?;

    let mut workspace_members = BTreeSet::new();
    for m in root
        .get("workspace_members")
        .and_then(Json::as_arr)
        .ok_or("cargo metadata missing workspace_members")?
    {
        if let Some(s) = m.as_str() {
            workspace_members.insert(s.to_owned());
        }
    }

    let mut packages = BTreeMap::new();
    let mut by_name_ver = BTreeMap::new();
    for p in root
        .get("packages")
        .and_then(Json::as_arr)
        .ok_or("cargo metadata missing packages")?
    {
        let id = p.get("id").and_then(Json::as_str).ok_or("package missing id")?.to_owned();
        let name = p.get("name").and_then(Json::as_str).ok_or("package missing name")?.to_owned();
        let version =
            p.get("version").and_then(Json::as_str).ok_or("package missing version")?.to_owned();
        let license = p.get("license").and_then(Json::as_str).map(str::to_owned);
        let license_file = p.get("license_file").and_then(Json::as_str).map(str::to_owned);
        let manifest_path = p
            .get("manifest_path")
            .and_then(Json::as_str)
            .ok_or("package missing manifest_path")?;
        let manifest_dir = Path::new(manifest_path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        let mut has_lib = false;
        let mut has_proc_macro = false;
        if let Some(targets) = p.get("targets").and_then(Json::as_arr) {
            for t in targets {
                if let Some(kinds) = t.get("kind").and_then(Json::as_arr) {
                    for k in kinds {
                        match k.as_str() {
                            Some("proc-macro") => has_proc_macro = true,
                            Some("lib" | "rlib" | "staticlib" | "cdylib" | "dylib") => has_lib = true,
                            _ => {}
                        }
                    }
                }
            }
        }
        let is_proc_macro_only = has_proc_macro && !has_lib;

        if !workspace_members.contains(&id) {
            by_name_ver.insert((name.clone(), version.clone()), id.clone());
        }
        packages.insert(
            id,
            PkgInfo { name, version, license, license_file, manifest_dir, is_proc_macro_only },
        );
    }

    let mut normal_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(nodes) = root.get("resolve").and_then(|r| r.get("nodes")).and_then(Json::as_arr) {
        for node in nodes {
            let Some(id) = node.get("id").and_then(Json::as_str) else { continue };
            let mut edges = Vec::new();
            if let Some(deps) = node.get("deps").and_then(Json::as_arr) {
                for dep in deps {
                    let Some(pkg) = dep.get("pkg").and_then(Json::as_str) else { continue };
                    let is_normal = match dep.get("dep_kinds").and_then(Json::as_arr) {
                        Some(kinds) if !kinds.is_empty() => kinds
                            .iter()
                            .any(|dk| matches!(dk.get("kind"), None | Some(Json::Null))),
                        _ => true,
                    };
                    if is_normal {
                        edges.push(pkg.to_owned());
                    }
                }
            }
            normal_deps.insert(id.to_owned(), edges);
        }
    }

    Ok(Metadata { workspace_members, packages, by_name_ver, normal_deps })
}

fn run_cargo(args: &[&str]) -> Result<String, String> {
    let out = Command::new("cargo")
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute cargo {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("cargo {} failed ({}): {}", args.join(" "), out.status, stderr.trim()));
    }
    String::from_utf8(out.stdout).map_err(|_| "cargo output is not valid UTF-8".to_owned())
}

fn parse_cargo_tree_output(text: &str, workspace_names: &BTreeSet<String>) -> BTreeSet<(String, String)> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(ver_tok) = parts.next() else { continue };
        let Some(ver) = ver_tok.strip_prefix('v') else { continue };
        if workspace_names.contains(name) {
            continue;
        }
        set.insert((name.to_owned(), ver.to_owned()));
    }
    set
}

fn load_workspace_trees(
    meta: &Metadata,
    all_path: Option<&Path>,
    nodev_path: Option<&Path>,
) -> Result<(BTreeSet<(String, String)>, BTreeSet<(String, String)>), String> {
    let ws_names: BTreeSet<String> = meta
        .workspace_members
        .iter()
        .filter_map(|id| meta.packages.get(id).map(|p| p.name.clone()))
        .collect();

    let all_text = match all_path {
        Some(p) => fs::read_to_string(p)
            .map_err(|e| format!("cannot read workspace tree {}: {e}", p.display()))?,
        None => run_cargo(&[
            "tree",
            "--workspace",
            "--all-features",
            "--target",
            "all",
            "--locked",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])?,
    };
    let nodev_text = match nodev_path {
        Some(p) => fs::read_to_string(p)
            .map_err(|e| format!("cannot read workspace no-dev tree {}: {e}", p.display()))?,
        None => run_cargo(&[
            "tree",
            "--workspace",
            "-e",
            "no-dev",
            "--target",
            "all",
            "--locked",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])?,
    };
    Ok((
        parse_cargo_tree_output(&all_text, &ws_names),
        parse_cargo_tree_output(&nodev_text, &ws_names),
    ))
}

fn reconcile_ledger(
    ledger: &Ledger,
    meta: &Metadata,
    ws_all: &BTreeSet<(String, String)>,
    ws_nodev: &BTreeSet<(String, String)>,
) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();

    let ledger_all_keys: BTreeSet<(String, String)> = ledger.all_nonfuzz.keys().cloned().collect();
    let ledger_ship_keys: BTreeSet<(String, String)> = ledger.shipping.keys().cloned().collect();

    for extra in ledger_all_keys.difference(ws_all) {
        errors.push(format!("extra crate in ledger not in workspace tree: {} {}", extra.0, extra.1));
    }
    for missing in ws_all.difference(&ledger_all_keys) {
        errors.push(format!("workspace crate missing from ledger: {} {}", missing.0, missing.1));
    }
    for extra in ledger_ship_keys.difference(ws_nodev) {
        errors.push(format!(
            "crate listed in shipping section of ledger but only in dev/test tree (or absent): {} {}",
            extra.0, extra.1
        ));
    }
    for missing in ws_nodev.difference(&ledger_ship_keys) {
        errors.push(format!(
            "non-dev crate missing from shipping sections of ledger: {} {}",
            missing.0, missing.1
        ));
    }

    for (key, ledger_lic) in &ledger.all_nonfuzz {
        if let Some(pkg_id) = meta.by_name_ver.get(key)
            && let Some(pkg) = meta.packages.get(pkg_id)
        {
            let meta_lic = pkg.license.as_deref().unwrap_or("<none>");
            if ledger_lic != meta_lic {
                errors.push(format!(
                    "license mismatch for {} {}: ledger says '{}', Cargo metadata says '{}'",
                    key.0, key.1, ledger_lic, meta_lic
                ));
            }
        }
    }

    if !errors.is_empty() {
        return Err(format!("ledger verification failed:\n  - {}", errors.join("\n  - ")));
    }
    Ok(())
}

// ============================================================================
// Build log reader (`cargo build --message-format=json-render-diagnostics`)
// ============================================================================

fn parse_build_logs(logs: &[PathBuf], meta: &Metadata) -> Result<Vec<PkgInfo>, String> {
    let mut built_roots: BTreeSet<String> = BTreeSet::new();
    let mut compiled_libs: BTreeSet<String> = BTreeSet::new();

    for path in logs {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("cannot read build log {}: {e}", path.display()))?;
        for (lineno, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                continue;
            }
            let obj = JsonParser::parse(trimmed).map_err(|e| {
                format!("{}:{}: invalid JSON line in build log: {e}", path.display(), lineno + 1)
            })?;
            if obj.get("reason").and_then(Json::as_str) != Some("compiler-artifact") {
                continue;
            }
            let Some(pkg_id) = obj.get("package_id").and_then(Json::as_str) else { continue };
            let kinds: Vec<&str> = obj
                .get("target")
                .and_then(|t| t.get("kind"))
                .and_then(Json::as_arr)
                .map(|arr| arr.iter().filter_map(Json::as_str).collect())
                .unwrap_or_default();

            if meta.workspace_members.contains(pkg_id) {
                if kinds.iter().any(|k| matches!(*k, "bin" | "lib" | "rlib" | "staticlib" | "cdylib")) {
                    built_roots.insert(pkg_id.to_owned());
                }
            } else {
                let is_linkable_lib = kinds
                    .iter()
                    .any(|k| matches!(*k, "lib" | "rlib" | "staticlib" | "cdylib" | "dylib"));
                let is_build_or_macro = kinds.iter().any(|k| matches!(*k, "proc-macro" | "custom-build"));
                if is_linkable_lib && !is_build_or_macro {
                    compiled_libs.insert(pkg_id.to_owned());
                }
            }
        }
    }

    if built_roots.is_empty() {
        return Err("build log contains no compiled workspace artifacts".to_owned());
    }

    // Walk ONLY normal (runtime) dependencies from the workspace packages actually built, skipping
    // proc-macro crates so build-script and macro-only transitive dependencies are excluded.
    let mut reachable: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = built_roots.iter().cloned().collect();
    while let Some(cur) = queue.pop_front() {
        if !reachable.insert(cur.clone()) {
            continue;
        }
        if let Some(edges) = meta.normal_deps.get(&cur) {
            for dep in edges {
                if let Some(pkg) = meta.packages.get(dep)
                    && pkg.is_proc_macro_only
                {
                    continue;
                }
                if !reachable.contains(dep) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }

    let mut linked: Vec<PkgInfo> = Vec::new();
    for pkg_id in compiled_libs {
        if !reachable.contains(&pkg_id) {
            continue;
        }
        let pkg = meta
            .packages
            .get(&pkg_id)
            .ok_or_else(|| format!("compiled package '{pkg_id}' not found in cargo metadata"))?;
        linked.push(pkg.clone());
    }
    linked.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    if linked.is_empty() {
        return Err("build log resolved zero linked third-party crates".to_owned());
    }
    Ok(linked)
}

// ============================================================================
// Output assembly
// ============================================================================

fn read_required_text(path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("missing required notice text {}: {e}", path.display()))?;
    let norm = normalize_text(&raw);
    if norm.is_empty() {
        return Err(format!("required notice text {} is empty", path.display()));
    }
    Ok(norm)
}

fn format_notices(
    program: &str,
    target: &str,
    texts_dir: &Path,
    crates: &[(PkgInfo, Vec<(String, String)>)],
) -> Result<String, String> {
    let sep = format!("\n{}\n\n", "-".repeat(80));
    let mut sections: Vec<String> = Vec::new();

    sections.push(format!(
        "OwnRMM is free software under the MIT License: https://github.com/dunamismax/ownrmm\n\n\
         This file lists the third-party software notices and license texts for {program}\n\
         built for {target}."
    ));

    // 1. Rust standard library primary-source notice + verbatim MIT & Unicode-3.0 texts.
    let stdlib_file = if target.contains("-windows-") {
        "rust-stdlib-windows.txt"
    } else {
        "rust-stdlib-unix.txt"
    };
    let stdlib_notice = read_required_text(&texts_dir.join(stdlib_file))?;
    let mit_text = read_required_text(&texts_dir.join("MIT.txt"))?;
    let unicode_text = read_required_text(&texts_dir.join("Unicode-3.0.txt"))?;
    sections.push(format!(
        "{stdlib_notice}\n\n--- MIT License (The Rust Standard Library) ---\n\n{mit_text}\n\n\
         --- Unicode-3.0 License (library/core/src/unicode) ---\n\n{unicode_text}"
    ));

    // 2. Microsoft Windows C Runtime notice (statically linked MSVC CRT + UCRT on *-windows-msvc).
    if target.contains("-windows-msvc") {
        let crt_notice = read_required_text(&texts_dir.join("windows-crt.txt"))?;
        sections.push(crt_notice);
    }

    // 3. Every third-party crate compiled into this target build, in deterministic sorted order.
    for (pkg, files) in crates {
        let lic = pkg.license.as_deref().unwrap_or("see license file");
        let mut block = format!("{} {} ({lic})", pkg.name, pkg.version);
        for (fname, body) in files {
            if files.len() > 1 {
                block.push_str(&format!("\n\n--- {fname} ---\n\n{body}"));
            } else {
                block.push_str(&format!("\n\n{body}"));
            }
        }
        sections.push(block);
    }

    let mut out = sections.join(&sep);
    out.push('\n');
    Ok(out)
}

// ============================================================================
// CLI entry point
// ============================================================================

struct Args {
    build_logs: Vec<PathBuf>,
    metadata: Option<PathBuf>,
    workspace_tree: Option<PathBuf>,
    workspace_nodev_tree: Option<PathBuf>,
    ledger: PathBuf,
    texts_dir: PathBuf,
    target: String,
    program: String,
    out: Option<PathBuf>,
    check_ledger_only: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        build_logs: Vec::new(),
        metadata: None,
        workspace_tree: None,
        workspace_nodev_tree: None,
        ledger: PathBuf::from("licenses/rust-crates.md"),
        texts_dir: PathBuf::from("licenses/texts"),
        target: String::new(),
        program: String::new(),
        out: None,
        check_ledger_only: false,
    };

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--build-log" => args.build_logs.push(PathBuf::from(it.next().ok_or("--build-log requires a path")?)),
            "--metadata" => args.metadata = Some(PathBuf::from(it.next().ok_or("--metadata requires a path")?)),
            "--workspace-tree" => {
                args.workspace_tree = Some(PathBuf::from(it.next().ok_or("--workspace-tree requires a path")?))
            }
            "--workspace-nodev-tree" => {
                args.workspace_nodev_tree =
                    Some(PathBuf::from(it.next().ok_or("--workspace-nodev-tree requires a path")?))
            }
            "--ledger" => args.ledger = PathBuf::from(it.next().ok_or("--ledger requires a path")?),
            "--texts-dir" => args.texts_dir = PathBuf::from(it.next().ok_or("--texts-dir requires a path")?),
            "--target" => args.target = it.next().ok_or("--target requires a target triple")?,
            "--program" => args.program = it.next().ok_or("--program requires a label")?,
            "--out" => args.out = Some(PathBuf::from(it.next().ok_or("--out requires a path")?)),
            "--check-ledger-only" => args.check_ledger_only = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    if !args.check_ledger_only {
        if args.build_logs.is_empty() {
            return Err("at least one --build-log is required (or pass --check-ledger-only)".to_owned());
        }
        if args.target.is_empty() {
            return Err("--target is required".to_owned());
        }
        if args.program.is_empty() {
            return Err("--program is required".to_owned());
        }
        if args.out.is_none() {
            return Err("--out is required".to_owned());
        }
    }
    Ok(args)
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let ledger = parse_ledger(&args.ledger)?;
    let meta = load_metadata(args.metadata.as_deref())?;
    let (ws_all, ws_nodev) =
        load_workspace_trees(&meta, args.workspace_tree.as_deref(), args.workspace_nodev_tree.as_deref())?;

    // Always verify exact parity between licenses/rust-crates.md and the workspace dependency tree.
    reconcile_ledger(&ledger, &meta, &ws_all, &ws_nodev)?;

    // Also verify all primary-source runtime notice texts exist and are non-empty.
    for required in ["rust-stdlib-windows.txt", "rust-stdlib-unix.txt", "MIT.txt", "Unicode-3.0.txt", "windows-crt.txt"] {
        let _ = read_required_text(&args.texts_dir.join(required))?;
    }

    if args.check_ledger_only {
        // Verify every non-dev crate present in Cargo's cache satisfies its SPDX license expression.
        let mut checked = 0usize;
        let mut errors = Vec::new();
        for key in &ws_nodev {
            let Some(pkg_id) = meta.by_name_ver.get(key) else {
                errors.push(format!("{} {}: missing from cargo metadata", key.0, key.1));
                continue;
            };
            let pkg = &meta.packages[pkg_id];
            // Skip platform-only crates that cargo fetch did not unpack for this host if absent;
            // every unpacked crate MUST pass strict SPDX satisfaction.
            if !pkg.manifest_dir.is_dir() {
                continue;
            }
            // Skip crates that are only on targets OwnRMM does not build (e.g., *-gnu, UEFI r-efi).
            if matches!(
                pkg.name.as_str(),
                "r-efi" | "winapi-i686-pc-windows-gnu" | "winapi-x86_64-pc-windows-gnu"
            ) {
                continue;
            }
            match collect_crate_license_texts(
                &pkg.name,
                &pkg.version,
                pkg.license.as_deref(),
                pkg.license_file.as_deref(),
                &pkg.manifest_dir,
                &args.texts_dir,
            ) {
                Ok(_) => checked += 1,
                Err(e) => errors.push(e),
            }
        }
        if !errors.is_empty() {
            return Err(format!("crate license text verification failed:\n  - {}", errors.join("\n  - ")));
        }
        println!(
            "Ledger verified OK: {} workspace crates ({} non-dev), {} unpacked non-dev crate license sets satisfied.",
            ws_all.len(),
            ws_nodev.len(),
            checked
        );
        return Ok(());
    }

    let linked = parse_build_logs(&args.build_logs, &meta)?;
    let mut errors: Vec<String> = Vec::new();
    let mut collected: Vec<(PkgInfo, Vec<(String, String)>)> = Vec::new();

    for pkg in linked {
        let key = (pkg.name.clone(), pkg.version.clone());
        match ledger.shipping.get(&key) {
            None => {
                errors.push(format!(
                    "compiled crate {} {} is not listed in the shipping sections of {}",
                    pkg.name,
                    pkg.version,
                    args.ledger.display()
                ));
                continue;
            }
            Some(ledger_lic) => {
                let meta_lic = pkg.license.as_deref().unwrap_or("<none>");
                if ledger_lic != meta_lic {
                    errors.push(format!(
                        "compiled crate {} {} license '{}' disagrees with ledger '{}'",
                        pkg.name, pkg.version, meta_lic, ledger_lic
                    ));
                    continue;
                }
            }
        }
        match collect_crate_license_texts(
            &pkg.name,
            &pkg.version,
            pkg.license.as_deref(),
            pkg.license_file.as_deref(),
            &pkg.manifest_dir,
            &args.texts_dir,
        ) {
            Ok(files) => collected.push((pkg, files)),
            Err(e) => errors.push(e),
        }
    }

    if !errors.is_empty() {
        return Err(format!("third-party notices failed:\n  - {}", errors.join("\n  - ")));
    }

    let text = format_notices(&args.program, &args.target, &args.texts_dir, &collected)?;
    let out_path = args.out.as_ref().expect("--out checked");
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create parent directory {}: {e}", parent.display()))?;
    }
    let mut f = fs::File::create(out_path)
        .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", out_path.display()))?;
    println!(
        "Notices of {} compiled crates written to {} ({} bytes).",
        collected.len(),
        out_path.display(),
        text.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
