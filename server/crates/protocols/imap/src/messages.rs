//! FETCH, SEARCH, STORE and UID (#344): a port of frozen Go's `handleFetch`,
//! `handleSearch`, `handleStore` and `handleUID` over the selected tag. The wire
//! contract is Go's bytes, quirks included (see DOX.md "Mirrored Go quirks").
use crate::session::{query_vanished_uids_in_tx, Session};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::{CommandOutcome, MailboxTx, Param, ReadOnly, ReadWrite, StatementFailure, Type};
use sha2::{Digest as _, Sha256};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};

/// Bound for the one STORE transaction (Go bounds it only by the pool).
const STORE_DEADLINE: Duration = Duration::from_secs(30);
const STAR: i64 = -1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Range {
    pub(crate) lo: i64,
    pub(crate) hi: i64,
}

/// `parseSeqSet`: commas, ranges and `*`; invalid tokens are dropped; anything
/// from the first `(` is ignored.
pub(crate) fn parse_seq_set(seq: &str) -> Vec<Range> {
    let seq = match seq.find('(') {
        Some(i) => seq[..i].trim(),
        None => seq,
    };
    let atom = |s: &str| -> Option<i64> {
        let s = s.trim();
        if s == "*" {
            return Some(STAR);
        }
        match s.parse::<i64>() {
            Ok(n) if n >= 1 => Some(n),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for part in seq.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once(':') {
            None => {
                if let Some(n) = atom(part) {
                    out.push(Range { lo: n, hi: n });
                }
            }
            Some((lo, hi)) => {
                if let (Some(lo), Some(hi)) = (atom(lo), atom(hi)) {
                    out.push(Range { lo, hi });
                }
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Msg {
    pub(crate) id: i64,
    pub(crate) uid: i64,
    pub(crate) seq: i64,
    pub(crate) read: bool,
    pub(crate) flagged: bool,
    pub(crate) answered: bool,
    pub(crate) draft: bool,
    pub(crate) deleted: bool,
    pub(crate) modseq: i64,
}

pub(crate) fn uid_in_ranges(uid: i64, ranges: &[Range], star: i64) -> bool {
    let resolve = |v: i64| if v == STAR { star.max(uid) } else { v };
    for r in ranges {
        let (mut lo, mut hi) = (resolve(r.lo), resolve(r.hi));
        if lo > hi {
            std::mem::swap(&mut lo, &mut hi);
        }
        if uid >= lo && uid <= hi {
            return true;
        }
    }
    false
}

/// Format a sorted slice of positive sequence numbers or UIDs into compact RFC 3501/7162
/// sequence-set notation (e.g. `[1, 2, 3, 7, 9, 10]` -> `"1:3,7,9:10"`).
pub(crate) fn format_uid_set(uids: &[i64]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &u in &sorted[1..] {
        if u == prev + 1 {
            prev = u;
        } else {
            if start == prev {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}:{prev}"));
            }
            start = u;
            prev = u;
        }
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}:{prev}"));
    }
    parts.join(",")
}

/// Strict sequence-set parser forbidding `*` and rejecting any malformed token
/// (RFC 7162 §3.2.5.2 `known-uids` / `seq-match-data`).
pub(crate) fn parse_uid_set_strict_no_star(seq: &str) -> Option<Vec<Range>> {
    let seq = seq.trim();
    if seq.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in seq.split(',') {
        let part = part.trim();
        if part.is_empty() || part.contains('*') {
            return None;
        }
        match part.split_once(':') {
            None => {
                let n = part.parse::<i64>().ok()?;
                if n < 1 {
                    return None;
                }
                out.push(Range { lo: n, hi: n });
            }
            Some((lo_s, hi_s)) => {
                if hi_s.contains(':') {
                    return None;
                }
                let lo = lo_s.trim().parse::<i64>().ok()?;
                let hi = hi_s.trim().parse::<i64>().ok()?;
                if lo < 1 || hi < 1 {
                    return None;
                }
                out.push(Range { lo, hi });
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// RFC 7162 §3.2.5.2 strict ascending sequence/UID set parser (no `*`):
/// every item must be `<n>` or `<lo>:<hi>` with strictly ASCII-digit `u32`
/// values `1 <= lo <= hi`, items must be strictly ascending (`lo > prev_hi`),
/// and returns `(ranges, exact_cardinality)`.
pub(crate) fn parse_strict_ascending_set_no_star(s: &str) -> Option<(Vec<Range>, u64)> {
    let parse_nz_u32 = |tok: &str| -> Option<i64> {
        if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n = tok.parse::<u32>().ok()?;
        (n >= 1).then_some(i64::from(n))
    };
    let s = s.trim();
    if s.is_empty() || s.contains('*') {
        return None;
    }
    let mut out = Vec::new();
    let mut prev_hi: i64 = 0;
    let mut total: u64 = 0;
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        let (lo, hi) = match part.split_once(':') {
            None => {
                let n = parse_nz_u32(part)?;
                (n, n)
            }
            Some((lo_s, hi_s)) => {
                if hi_s.contains(':') {
                    return None;
                }
                let lo = parse_nz_u32(lo_s.trim())?;
                let hi = parse_nz_u32(hi_s.trim())?;
                (lo, hi)
            }
        };
        if lo < 1 || hi < lo || lo <= prev_hi {
            return None;
        }
        let span = u64::try_from(hi.checked_sub(lo)?).ok()?.checked_add(1)?;
        total = total.checked_add(span)?;
        prev_hi = hi;
        out.push(Range { lo, hi });
    }
    (!out.is_empty()).then_some((out, total))
}

/// RFC 7162 §3.2.5.2 `seq-match-data` lower-UID bounding: walks `(seq, uid)`
/// pairs in lockstep from `seq_ranges` and `uid_ranges` (which must be strictly
/// ascending and equal-cardinality) while `seq <= rows.len()` and
/// `rows[seq - 1].msg.uid == uid`. Returns the highest aligned UID (or `0` if
/// the first pair already mismatched); vanished UIDs `<= aligned_floor` are
/// guaranteed already absent from the client's view and may be skipped.
pub(crate) fn compute_qresync_aligned_uid_floor(
    seq_ranges: &[Range],
    uid_ranges: &[Range],
    rows: &[FetchRow],
) -> i64 {
    let mut si = 0usize;
    let mut ui = 0usize;
    let mut s_off: i64 = 0;
    let mut u_off: i64 = 0;
    let mut aligned_floor: i64 = 0;
    let row_count = rows.len() as i64;
    while si < seq_ranges.len() && ui < uid_ranges.len() {
        let seq = seq_ranges[si].lo.saturating_add(s_off);
        let uid = uid_ranges[ui].lo.saturating_add(u_off);
        if seq < 1 || seq > row_count {
            break;
        }
        if rows[(seq - 1) as usize].msg.uid != uid {
            break;
        }
        aligned_floor = uid;
        if seq >= seq_ranges[si].hi {
            si += 1;
            s_off = 0;
        } else {
            s_off += 1;
        }
        if uid >= uid_ranges[ui].hi {
            ui += 1;
            u_off = 0;
        } else {
            u_off += 1;
        }
    }
    aligned_floor
}

/// Format sorted, disjoint closed UID intervals `(lo, hi)` into RFC 3501/7162
/// sequence-set notation (e.g. `[(1, 3), (7, 7), (9, 10)]` -> `"1:3,7,9:10"`).
pub(crate) fn format_uid_ranges(ranges: &[(i64, i64)]) -> String {
    ranges
        .iter()
        .filter(|&&(lo, hi)| lo > 0 && hi >= lo)
        .map(|&(lo, hi)| {
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}:{hi}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Exact O(R + M) range subtraction `known \ live_uids` returning sorted, merged
/// closed intervals — handles arbitrarily large UID spans with zero expansion cap.
pub(crate) fn subtract_live_from_ranges(
    known: &[Range],
    rows: &[FetchRow],
    star_uid: i64,
) -> Vec<(i64, i64)> {
    let mut intervals: Vec<(i64, i64)> = known
        .iter()
        .filter_map(|r| {
            let mut lo = if r.lo == STAR { star_uid } else { r.lo };
            let mut hi = if r.hi == STAR { star_uid } else { r.hi };
            if lo <= 0 || hi <= 0 {
                return None;
            }
            if lo > hi {
                std::mem::swap(&mut lo, &mut hi);
            }
            Some((lo, hi))
        })
        .collect();
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(intervals.len());
    for (lo, hi) in intervals {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1.saturating_add(1) {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        merged.push((lo, hi));
    }
    let mut live: Vec<i64> = rows.iter().map(|r| r.msg.uid).filter(|&u| u > 0).collect();
    live.sort_unstable();
    live.dedup();

    let mut out = Vec::new();
    let mut li = 0usize;
    for (lo, hi) in merged {
        while li < live.len() && live[li] < lo {
            li += 1;
        }
        let mut cur = lo;
        while li < live.len() && live[li] <= hi {
            let u = live[li];
            if u > cur {
                out.push((cur, u - 1));
            }
            cur = u.saturating_add(1);
            li += 1;
        }
        if cur <= hi {
            out.push((cur, hi));
        }
    }
    out
}

pub(crate) fn flag_names_joined(m: &Msg) -> String {
    flag_names(m).join(" ")
}

/// `resolveSeqSet`: `msgs` ascend by UID (NULLS LAST) and carry their 1-based position.
pub(crate) fn resolve_seq_set(ranges: &[Range], msgs: &[Msg], is_uid: bool) -> Vec<Msg> {
    if msgs.is_empty() {
        return Vec::new();
    }
    let star = if is_uid {
        let max_uid = msgs.iter().map(|m| m.uid).max().unwrap_or(0);
        if max_uid <= 0 {
            return Vec::new();
        }
        max_uid
    } else {
        msgs.len() as i64
    };
    let resolve = |v: i64| if v == STAR { star } else { v };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for m in msgs {
        if is_uid && m.uid <= 0 {
            continue;
        }
        let key = if is_uid { m.uid } else { m.seq };
        for r in ranges {
            let (mut lo, mut hi) = (resolve(r.lo), resolve(r.hi));
            if lo > hi {
                std::mem::swap(&mut lo, &mut hi);
            }
            if key >= lo && key <= hi {
                if seen.insert(m.id) {
                    out.push(m.clone());
                }
                break;
            }
        }
    }
    out
}

#[derive(Default)]
struct Delta {
    add: bool,
    remove: bool,
    replace: bool,
    seen: bool,
    flagged: bool,
    answered: bool,
    draft: bool,
    deleted: bool,
}

/// `parseStoreFlags`: returns the delta and whether `.SILENT` was given,
/// rejecting unknown STORE operators with `BAD` (#227).
fn parse_store_flags(op: &str, flags: &str) -> Result<(Delta, bool), &'static str> {
    let op = op.to_uppercase();
    let silent = op.ends_with(".SILENT");
    let op = op.strip_suffix(".SILENT").unwrap_or(&op);
    let mut d = Delta::default();
    match op {
        "+FLAGS" => d.add = true,
        "-FLAGS" => d.remove = true,
        "FLAGS" => d.replace = true,
        _ => return Err("BAD Unknown STORE operator"),
    }
    for f in flags
        .trim_matches(|c| c == '(' || c == ')')
        .split_whitespace()
    {
        match f.to_uppercase().as_str() {
            "\\SEEN" => d.seen = true,
            "\\FLAGGED" => d.flagged = true,
            "\\ANSWERED" => d.answered = true,
            "\\DRAFT" => d.draft = true,
            "\\DELETED" => d.deleted = true,
            _ => {}
        }
    }
    Ok((d, silent))
}

fn apply_delta(m: &Msg, d: &Delta) -> Msg {
    let set = |cur: bool, mentioned: bool| {
        if d.replace {
            mentioned
        } else if d.add {
            mentioned || cur
        } else if d.remove {
            !mentioned && cur
        } else {
            cur
        }
    };
    Msg {
        read: set(m.read, d.seen),
        flagged: set(m.flagged, d.flagged),
        answered: set(m.answered, d.answered),
        draft: set(m.draft, d.draft),
        deleted: set(m.deleted, d.deleted),
        ..m.clone()
    }
}

fn flag_names(m: &Msg) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (on, name) in [
        (m.read, "\\Seen"),
        (m.flagged, "\\Flagged"),
        (m.answered, "\\Answered"),
        (m.draft, "\\Draft"),
        (m.deleted, "\\Deleted"),
    ] {
        if on {
            out.push(name);
        }
    }
    out
}

/// `quoteIMAP`: empty is NIL; otherwise a quoted string with `\` and `"` escaped.
fn quote(s: &str) -> String {
    if s.is_empty() {
        return "NIL".into();
    }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn split_address(addr: &str) -> (&str, &str) {
    match addr.rfind('@') {
        Some(i) => (&addr[..i], &addr[i + 1..]),
        None => (addr, ""),
    }
}

/// `parseAddrTuple`.
fn address_tuple(addr: &str) -> String {
    if addr.is_empty() {
        return "NIL".into();
    }
    let (local, host) = split_address(addr);
    format!("((NIL NIL {} {}))", quote(local), quote(host))
}

/// `formatAddrTuples`.
fn address_tuples(addrs: &[String]) -> String {
    if addrs.is_empty() {
        return "NIL".into();
    }
    let parts: Vec<String> = addrs
        .iter()
        .map(|a| {
            let (local, host) = split_address(a);
            format!("(NIL NIL {} {})", quote(local), quote(host))
        })
        .collect();
    format!("({})", parts.join(" "))
}

/// Leniently decode a jsonb address array: SQL/JSON null or malformed value
/// yields an empty list, and non-string elements are skipped so one corrupted
/// row never makes the entire mailbox unreadable (#227).
fn decode_addresses(text: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| match item {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Null => Some(String::new()),
            _ => None,
        })
        .collect()
}

/// Go's `%q` (strconv.Quote) for the ESEARCH tag.
fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if c == ' ' || !(c.is_control() || c.is_whitespace() || is_format(c)) => out.push(c),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

/// The common Unicode format (Cf) and private-use characters Go does not print.
fn is_format(c: char) -> bool {
    matches!(c as u32,
        0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x180e | 0x200b..=0x200f
        | 0x202a..=0x202e | 0x2060..=0x2064 | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb
        | 0xe000..=0xf8ff | 0xf0000..=0x10ffff)
}

/// Escape PostgreSQL `ILIKE` metacharacters (`\`, `%`, `_`) so user search
/// terms match literally when paired with `ESCAPE '\'` (#227).
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SearchTok {
    LParen,
    RParen,
    Atom(String),
    Quoted(String),
}

impl SearchTok {
    fn as_str(&self) -> Option<&str> {
        match self {
            SearchTok::Atom(s) | SearchTok::Quoted(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn tokenize_search(args: &str) -> Result<Vec<SearchTok>, &'static str> {
    let bytes = args.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'(' => {
                out.push(SearchTok::LParen);
                i += 1;
            }
            b')' => {
                out.push(SearchTok::RParen);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 1;
                        let Some(ch) = args[i..].chars().next() else {
                            break;
                        };
                        s.push(ch);
                        i += ch.len_utf8();
                    } else if bytes[i] == b'"' {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        let Some(ch) = args[i..].chars().next() else {
                            break;
                        };
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("BAD Unterminated quoted string in SEARCH");
                }
                out.push(SearchTok::Quoted(s));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'('
                    && bytes[i] != b')'
                {
                    i += 1;
                }
                out.push(SearchTok::Atom(args[start..i].to_string()));
            }
        }
    }
    Ok(out)
}

/// Parse an IMAP SEARCH date (`[D]D-Mon-YYYY`, RFC 3501 §9) into ISO `YYYY-MM-DD`.
fn parse_imap_date(raw: &str) -> Option<String> {
    let mut parts = raw.trim().split('-');
    let day_s = parts.next()?;
    let mon_s = parts.next()?;
    let year_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let day: u32 = day_s.parse().ok()?;
    let year: u32 = year_s.parse().ok()?;
    if !(1..=31).contains(&day) || !(1900..=9999).contains(&year) {
        return None;
    }
    let month: u32 = match mon_s.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let max_day = match month {
        2 => {
            let leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

/// Strict sequence-set parser for SEARCH `<sequence-set>` / `UID <uid-set>`.
fn parse_search_seq_set(raw: &str) -> Option<Vec<Range>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let atom = |s: &str| -> Option<i64> {
        if s == "*" {
            return Some(STAR);
        }
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n = s.parse::<i64>().ok()?;
        (n >= 1).then_some(n)
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        if part.is_empty() {
            return None;
        }
        match part.split_once(':') {
            None => {
                let n = atom(part)?;
                out.push(Range { lo: n, hi: n });
            }
            Some((lo, hi)) => {
                if hi.contains(':') {
                    return None;
                }
                out.push(Range {
                    lo: atom(lo)?,
                    hi: atom(hi)?,
                });
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn seq_ranges_sql(col: &str, star_col: &str, ranges: &[Range]) -> String {
    let mut parts = Vec::with_capacity(ranges.len());
    for r in ranges {
        let lo = if r.lo == STAR {
            star_col.to_string()
        } else {
            r.lo.to_string()
        };
        let hi = if r.hi == STAR {
            star_col.to_string()
        } else {
            r.hi.to_string()
        };
        if lo == hi {
            parts.push(format!("{col} = {lo}"));
        } else {
            parts.push(format!(
                "{col} BETWEEN LEAST({lo}, {hi}) AND GREATEST({lo}, {hi})"
            ));
        }
    }
    format!("({})", parts.join(" OR "))
}

const MAX_SEARCH_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchReturnOpts {
    all: bool,
    min: bool,
    max: bool,
    count: bool,
}

impl Default for SearchReturnOpts {
    fn default() -> Self {
        Self {
            all: true,
            min: false,
            max: false,
            count: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedSearch {
    clause: String,
    params: Vec<String>,
    has_modseq: bool,
    return_opts: SearchReturnOpts,
}

struct SearchParser {
    tokens: Vec<SearchTok>,
    pos: usize,
    next_param: usize,
    params: Vec<String>,
    has_modseq: bool,
    depth: usize,
}

impl SearchParser {
    fn push_param(&mut self, value: String) -> usize {
        let idx = self.next_param;
        self.next_param += 1;
        self.params.push(value);
        idx
    }

    fn next_string(&mut self) -> Result<String, &'static str> {
        let Some(tok) = self.tokens.get(self.pos) else {
            return Err("BAD Missing SEARCH argument");
        };
        let Some(s) = tok.as_str() else {
            return Err("BAD Expected string argument in SEARCH");
        };
        self.pos += 1;
        Ok(s.to_string())
    }

    fn parse_and_list(&mut self, stop_at_rparen: bool) -> Result<String, &'static str> {
        let mut clauses = Vec::new();
        while let Some(tok) = self.tokens.get(self.pos) {
            if matches!(tok, SearchTok::RParen) {
                if stop_at_rparen {
                    break;
                }
                return Err("BAD Unexpected ')' in SEARCH");
            }
            clauses.push(self.parse_key()?);
        }
        if clauses.is_empty() {
            return Err("BAD Empty SEARCH criteria");
        }
        if clauses.len() == 1 {
            clauses.pop().ok_or("BAD Empty SEARCH criteria")
        } else {
            Ok(clauses.join(" AND "))
        }
    }

    fn parse_key(&mut self) -> Result<String, &'static str> {
        if self.depth >= MAX_SEARCH_DEPTH {
            return Err("BAD SEARCH expression too deeply nested");
        }
        self.depth += 1;
        let result = self.parse_key_inner();
        self.depth -= 1;
        result
    }

    fn parse_key_inner(&mut self) -> Result<String, &'static str> {
        let Some(tok) = self.tokens.get(self.pos).cloned() else {
            return Err("BAD Missing SEARCH key");
        };
        self.pos += 1;
        match tok {
            SearchTok::LParen => {
                let inner = self.parse_and_list(true)?;
                if !matches!(self.tokens.get(self.pos), Some(SearchTok::RParen)) {
                    return Err("BAD Unterminated '(' in SEARCH");
                }
                self.pos += 1;
                Ok(format!("({inner})"))
            }
            SearchTok::RParen => Err("BAD Unexpected ')' in SEARCH"),
            SearchTok::Quoted(_) => Err("BAD Unexpected string where SEARCH key expected"),
            SearchTok::Atom(atom) => {
                let key = atom.to_ascii_uppercase();
                match key.as_str() {
                    "ALL" | "OLD" => Ok("TRUE".into()),
                    "SEEN" => Ok("m.is_read = TRUE".into()),
                    "UNSEEN" | "NEW" => Ok("m.is_read = FALSE".into()),
                    "DELETED" => Ok("m.is_deleted = TRUE".into()),
                    "UNDELETED" => Ok("m.is_deleted = FALSE".into()),
                    "ANSWERED" => Ok("m.is_answered = TRUE".into()),
                    "UNANSWERED" => Ok("m.is_answered = FALSE".into()),
                    "FLAGGED" => Ok("m.is_flagged = TRUE".into()),
                    "UNFLAGGED" => Ok("m.is_flagged = FALSE".into()),
                    "DRAFT" => Ok("m.is_draft = TRUE".into()),
                    "UNDRAFT" => Ok("m.is_draft = FALSE".into()),
                    "RECENT" => Ok("FALSE".into()),
                    "NOT" => {
                        let inner = self.parse_key()?;
                        Ok(format!("NOT ({inner})"))
                    }
                    "OR" => {
                        let left = self.parse_key()?;
                        let right = self.parse_key()?;
                        Ok(format!("(({left}) OR ({right}))"))
                    }
                    "FROM" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!("COALESCE(m.from_addr, '') ILIKE ${n} ESCAPE '\\'"))
                    }
                    "TO" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!(
                            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(m.to_addrs, '[]'::jsonb)) AS a WHERE a ILIKE ${n} ESCAPE '\\')"
                        ))
                    }
                    "CC" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!(
                            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(m.cc_addrs, '[]'::jsonb)) AS a WHERE a ILIKE ${n} ESCAPE '\\')"
                        ))
                    }
                    "BCC" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!(
                            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(m.bcc_addrs, '[]'::jsonb)) AS a WHERE a ILIKE ${n} ESCAPE '\\')"
                        ))
                    }
                    "SUBJECT" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!("COALESCE(m.subject, '') ILIKE ${n} ESCAPE '\\'"))
                    }
                    "BODY" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!(
                            "(COALESCE(m.body_text, '') ILIKE ${n} ESCAPE '\\' OR COALESCE(m.body_html, '') ILIKE ${n} ESCAPE '\\')"
                        ))
                    }
                    "TEXT" => {
                        let val = self.next_string()?;
                        let n = self.push_param(format!("%{}%", escape_like(&val)));
                        Ok(format!(
                            "(COALESCE(m.subject, '') ILIKE ${n} ESCAPE '\\' OR COALESCE(m.from_addr, '') ILIKE ${n} ESCAPE '\\' OR COALESCE(m.body_text, '') ILIKE ${n} ESCAPE '\\' OR COALESCE(m.body_html, '') ILIKE ${n} ESCAPE '\\')"
                        ))
                    }
                    "HEADER" => {
                        let field = self.next_string()?.to_ascii_uppercase();
                        let val = self.next_string()?;
                        match field.as_str() {
                            "MESSAGE-ID" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!("COALESCE(m.message_id, '') ILIKE ${n} ESCAPE '\\'"))
                            }
                            "SUBJECT" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!("COALESCE(m.subject, '') ILIKE ${n} ESCAPE '\\'"))
                            }
                            "FROM" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!("COALESCE(m.from_addr, '') ILIKE ${n} ESCAPE '\\'"))
                            }
                            "TO" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!(
                                    "EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(m.to_addrs, '[]'::jsonb)) AS a WHERE a ILIKE ${n} ESCAPE '\\')"
                                ))
                            }
                            "CC" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!(
                                    "EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(m.cc_addrs, '[]'::jsonb)) AS a WHERE a ILIKE ${n} ESCAPE '\\')"
                                ))
                            }
                            "IN-REPLY-TO" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!(
                                    "COALESCE(m.in_reply_to, '') ILIKE ${n} ESCAPE '\\'"
                                ))
                            }
                            "REFERENCES" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!(
                                    "COALESCE(m.references_hdr, '') ILIKE ${n} ESCAPE '\\'"
                                ))
                            }
                            "REPLY-TO" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!("COALESCE(m.reply_to, '') ILIKE ${n} ESCAPE '\\'"))
                            }
                            _ => Ok("FALSE".into()),
                        }
                    }
                    "KEYWORD" | "UNKEYWORD" => {
                        let kw = self.next_string()?;
                        let n = self.push_param(kw);
                        // Mailbox-scoped KEYWORD subquery with partition key (#227, R1).
                        let exists = format!(
                            "EXISTS (SELECT 1 FROM message_tags mt2 JOIN tags t2 ON t2.id = mt2.tag_id \
                             WHERE mt2.message_id = m.id AND mt2.received_at = m.received_at \
                               AND t2.mailbox_id = $2 AND t2.name = ${n})"
                        );
                        if key == "UNKEYWORD" {
                            Ok(format!("NOT ({exists})"))
                        } else {
                            Ok(exists)
                        }
                    }
                    "LARGER" | "SMALLER" => {
                        let raw = self.next_string()?;
                        let Ok(sz) = raw.parse::<i64>() else {
                            return Err("BAD Invalid size in SEARCH");
                        };
                        if sz < 0 {
                            return Err("BAD Invalid size in SEARCH");
                        }
                        let n = self.push_param(sz.to_string());
                        let op = if key == "LARGER" { ">" } else { "<" };
                        Ok(format!("COALESCE(m.size_bytes, 0) {op} ${n}::bigint"))
                    }
                    "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" => {
                        let raw = self.next_string()?;
                        let Some(iso) = parse_imap_date(&raw) else {
                            return Err("BAD Invalid date in SEARCH");
                        };
                        let n = self.push_param(iso);
                        let col = if key.starts_with("SENT") {
                            "(COALESCE(m.sent_at, m.received_at) AT TIME ZONE 'UTC')::date"
                        } else {
                            "(m.received_at AT TIME ZONE 'UTC')::date"
                        };
                        let op = if key.ends_with("BEFORE") {
                            "<"
                        } else if key.ends_with("ON") {
                            "="
                        } else {
                            ">="
                        };
                        Ok(format!("{col} {op} ${n}::date"))
                    }
                    "UID" => {
                        let raw = self.next_string()?;
                        let Some(ranges) = parse_search_seq_set(&raw) else {
                            return Err("BAD Invalid UID set in SEARCH");
                        };
                        let cond = seq_ranges_sql("m.effective_uid", "m.max_uid", &ranges);
                        Ok(format!("(m.effective_uid > 0 AND {cond})"))
                    }
                    "MODSEQ" => {
                        // RFC 7162 §3.1.5: MODSEQ [<entry-name> <entry-type-req>] <mod-sequence-valzer>
                        self.has_modseq = true;
                        let first_arg = self.next_string()?;
                        let val = if let Ok(v) = first_arg.parse::<i64>() {
                            v
                        } else {
                            let _entry_type = self.next_string()?;
                            let val_s = self.next_string()?;
                            val_s
                                .parse::<i64>()
                                .map_err(|_| "BAD Invalid MODSEQ value in SEARCH")?
                        };
                        if val < 0 {
                            return Err("BAD Invalid MODSEQ value in SEARCH");
                        }
                        let n = self.push_param(val.to_string());
                        Ok(format!("COALESCE(m.imap_modseq, 1) >= ${n}::bigint"))
                    }
                    _ => {
                        if let Some(ranges) = parse_search_seq_set(&atom) {
                            Ok(seq_ranges_sql("m.seq_num", "m.max_seq", &ranges))
                        } else {
                            Err("BAD Unsupported or invalid SEARCH key")
                        }
                    }
                }
            }
        }
    }
}

/// RFC 3501 / RFC 9051 / RFC 7162 recursive-descent SEARCH parser (#227).
/// Placeholders start at `$first`; every parameter is bound as TEXT.
fn parse_search_query(args: &str, first: usize) -> Result<ParsedSearch, &'static str> {
    let tokens = tokenize_search(args)?;
    let mut parser = SearchParser {
        tokens,
        pos: 0,
        next_param: first,
        params: Vec::new(),
        has_modseq: false,
        depth: 0,
    };
    let mut return_opts = SearchReturnOpts::default();
    // Optional RFC 4731 / RFC 9051 `RETURN (...)` clause.
    if matches!(
        parser.tokens.get(parser.pos),
        Some(SearchTok::Atom(a)) if a.eq_ignore_ascii_case("RETURN")
    ) {
        parser.pos += 1;
        if !matches!(parser.tokens.get(parser.pos), Some(SearchTok::LParen)) {
            return Err("BAD Invalid RETURN option in SEARCH");
        }
        parser.pos += 1;
        let mut opts = SearchReturnOpts {
            all: false,
            min: false,
            max: false,
            count: false,
        };
        let mut closed = false;
        while let Some(tok) = parser.tokens.get(parser.pos) {
            if matches!(tok, SearchTok::RParen) {
                parser.pos += 1;
                closed = true;
                break;
            }
            let Some(opt) = tok.as_str() else {
                return Err("BAD Invalid RETURN option in SEARCH");
            };
            match opt.to_ascii_uppercase().as_str() {
                "ALL" => opts.all = true,
                "MIN" => opts.min = true,
                "MAX" => opts.max = true,
                "COUNT" => opts.count = true,
                _ => return Err("BAD Unsupported RETURN option in SEARCH"),
            }
            parser.pos += 1;
        }
        if !closed {
            return Err("BAD Unterminated RETURN option in SEARCH");
        }
        if !opts.all && !opts.min && !opts.max && !opts.count {
            opts.all = true;
        }
        return_opts = opts;
    }
    // Optional `CHARSET <charset>` prefix.
    if matches!(
        parser.tokens.get(parser.pos),
        Some(SearchTok::Atom(a)) if a.eq_ignore_ascii_case("CHARSET")
    ) {
        parser.pos += 1;
        let charset = parser.next_string()?;
        if !charset.eq_ignore_ascii_case("UTF-8") && !charset.eq_ignore_ascii_case("US-ASCII") {
            return Err("NO [BADCHARSET (UTF-8 US-ASCII)] Unsupported charset");
        }
    }
    let clause = parser.parse_and_list(false)?;
    Ok(ParsedSearch {
        clause,
        params: parser.params,
        has_modseq: parser.has_modseq,
        return_opts,
    })
}

fn format_esearch_response(
    tag: &str,
    is_uid: bool,
    opts: SearchReturnOpts,
    nums: &[i64],
    has_modseq: bool,
    max_modseq: Option<i64>,
) -> String {
    let mut response = format!("ESEARCH (TAG {})", go_quote(tag));
    if is_uid {
        response.push_str(" UID");
    }
    if opts.min {
        if let Some(&first) = nums.first() {
            response.push_str(&format!(" MIN {first}"));
        }
    }
    if opts.max {
        if let Some(&last) = nums.last() {
            response.push_str(&format!(" MAX {last}"));
        }
    }
    if opts.all && !nums.is_empty() {
        response.push_str(" ALL ");
        for (i, n) in nums.iter().enumerate() {
            if i > 0 {
                response.push(',');
            }
            response.push_str(&n.to_string());
        }
    }
    if opts.count {
        response.push_str(&format!(" COUNT {}", nums.len()));
    }
    if has_modseq && !nums.is_empty() {
        if let Some(m) = max_modseq {
            response.push_str(&format!(" MODSEQ {m}"));
        }
    }
    response
}

pub(crate) fn failure(message: &str) -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        message: message.into(),
        hint: None,
    }
}

/// Operation IDs only need to be unique per attempt and non-zero.
pub(crate) fn operation_id(user: i64) -> OperationId {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hash = Sha256::new();
    hash.update(nanos.to_be_bytes());
    hash.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    hash.update(user.to_be_bytes());
    hash.update(std::process::id().to_be_bytes());
    let digest: [u8; 32] = hash.finalize().into();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    OperationId(id)
}

impl Session {
    pub(crate) fn selected_mailbox(&self) -> bool {
        self.authed && !self.selected.is_empty()
    }

    pub(crate) fn uid_column(&self) -> &'static str {
        if self.use_membership_uid {
            "mt.imap_uid"
        } else {
            "m.imap_uid"
        }
    }

    /// `auditLog`: after the reply, best effort, only with a resolved mailbox.
    pub(crate) async fn audit(&self, action: &str) {
        if self.mailbox_id <= 0 {
            return;
        }
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            return;
        };
        let mailbox = mutate_cap.mailbox().get();
        let actor = mutate_cap.actor().get();
        let message: Option<i64> = None;
        let envelope = self.mailbox_envelope(&mutate_cap, action.as_bytes());
        let _ = tx_factory
            .run_mailbox_write_pipelined(
                &mutate_cap,
                &envelope,
                Instant::now() + Duration::from_secs(5),
                "INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id) \
                 VALUES ($1, $2, $3, $4)",
                &[
                    (&mailbox, Type::INT8),
                    (&actor, Type::INT8),
                    (&action, Type::TEXT),
                    (&message, Type::INT8),
                ],
                None,
                |_| Ok(()),
            )
            .await;
    }

    pub(crate) async fn uid_command(&mut self, tag: &str, args: &str) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        let parts: Vec<&str> = args.split_whitespace().collect();
        if parts.len() < 2 {
            self.reply(tag, "BAD Missing arguments");
            return;
        }
        let rest = parts[1..].join(" ");
        match parts[0].to_uppercase().as_str() {
            "FETCH" => self.fetch(tag, &rest, true).await,
            "SEARCH" => self.search(tag, true, &rest).await,
            "STORE" => self.store(tag, true, &rest).await,
            "COPY" => self.transfer(tag, &rest, true, false).await,
            "MOVE" => self.transfer(tag, &rest, true, true).await,
            _ => self.reply(tag, "BAD Unknown UID command"),
        }
    }

    pub(crate) async fn fetch(&mut self, tag: &str, args: &str, is_uid: bool) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        let req = match parse_fetch_args(args, is_uid) {
            Ok(req) => req,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        if req.vanished && !self.qresync_enabled {
            self.reply(tag, "BAD VANISHED requires ENABLE QRESYNC");
            return;
        }
        let ranges = parse_seq_set(&req.seq_set);
        if ranges.is_empty() {
            self.reply(tag, "BAD Invalid sequence number");
            return;
        }
        if req.wants_modseq || req.changed_since.is_some() {
            self.activate_condstore().await;
        }
        let (mut rows, vanished_str) = if let (true, Some(since)) =
            (req.vanished, req.changed_since)
        {
            let (Some(tx_factory), Some(read_cap)) = (self.tx_factory(), self.read_cap()) else {
                self.reply(tag, "NO Server error");
                return;
            };
            let (tag_id, mailbox_id, uid_col, membership) = (
                self.tag_id,
                read_cap.mailbox().get(),
                self.uid_column(),
                self.use_membership_uid,
            );
            let Ok(mut tx) = tx_factory.begin_mailbox_read_repeatable(&read_cap).await else {
                self.reply(tag, "NO Server error");
                return;
            };
            let snap: Result<(Vec<FetchRow>, String), StatementFailure> = async {
                let rows = read_fetch_rows_in_tx(&mut tx, tag_id, mailbox_id, uid_col).await?;
                let uid_bounds = tx
                    .query(
                        "SELECT COALESCE(t.imap_uid_next, 1)::bigint, \
                         GREATEST( \
                           COALESCE((SELECT MAX(t2.imap_uid_next) FROM tags t2 WHERE t2.mailbox_id = t.mailbox_id), 1) - 1, \
                           COALESCE((SELECT MAX(m2.imap_uid) FROM messages m2 WHERE m2.mailbox_id = t.mailbox_id), 0), \
                           COALESCE((SELECT MAX(j.imap_uid) FROM jmap_changes_journal j WHERE j.mailbox_id = t.mailbox_id AND j.datatype = 'email'), 0) \
                         )::bigint \
                         FROM tags t WHERE t.id = $1 AND t.mailbox_id = $2",
                        &[(&tag_id, Type::INT8), (&mailbox_id, Type::INT8)],
                    )
                    .await?;
                let next_uid = uid_bounds
                    .first()
                    .and_then(|r| r.try_get::<_, i64>(0).ok())
                    .unwrap_or(1)
                    .max(1);
                let mailbox_max_uid = uid_bounds
                    .first()
                    .and_then(|r| r.try_get::<_, i64>(1).ok())
                    .unwrap_or(0)
                    .max(0);
                let max_active_uid = rows.iter().map(|r| r.msg.uid).max().unwrap_or(0);
                let legacy_bound = if membership { 0 } else { mailbox_max_uid };
                let star_uid = max_active_uid
                    .max(next_uid.saturating_sub(1))
                    .max(legacy_bound);
                let (vanished, resync_required) = query_vanished_uids_in_tx(
                    &mut tx,
                    mailbox_id,
                    tag_id,
                    since,
                    membership,
                    Some(&ranges),
                    star_uid,
                )
                .await?;
                let formatted = if resync_required {
                    format_uid_ranges(&subtract_live_from_ranges(&ranges, &rows, star_uid))
                } else {
                    format_uid_set(&vanished)
                };
                Ok((rows, formatted))
            }
            .await;
            let _ = tx.finish().await;
            let Ok((rows, formatted)) = snap else {
                self.reply(tag, "NO Server error");
                return;
            };
            (rows, (!formatted.is_empty()).then_some(formatted))
        } else {
            let Some(rows) = self.read_fetch_rows().await else {
                self.reply(tag, "NO Server error");
                return;
            };
            (rows, None)
        };
        if let Some(formatted) = vanished_str {
            self.reply("*", &format!("VANISHED (EARLIER) {formatted}"));
        }
        let all: Vec<Msg> = rows.iter().map(|r| r.msg.clone()).collect();
        let include_modseq =
            req.wants_modseq || req.changed_since.is_some() || self.condstore_enabled;
        let sets_seen = !self.read_only && req.items.iter().any(FetchItem::sets_seen);
        let mut matched: Vec<(Msg, usize)> = Vec::new();
        for target in resolve_seq_set(&ranges, &all, is_uid) {
            if let Some(since) = req.changed_since {
                if target.modseq <= since {
                    continue;
                }
            }
            let idx = usize::try_from(target.seq - 1)
                .ok()
                .filter(|&i| rows.get(i).is_some_and(|r| r.msg.id == target.id));
            if let Some(idx) = idx {
                matched.push((target, idx));
            }
        }
        if req.items.iter().any(FetchItem::needs_body)
            && !matched.is_empty()
            && !self.load_fetch_bodies(&mut rows, &matched).await
        {
            self.reply(tag, "NO Server error");
            return;
        }
        // RFC 3501 §6.4.5: non-PEEK BODY[...]/RFC822/RFC822.TEXT implicitly set
        // \Seen on fetched unread messages (when selected read-write) through the
        // jmap_email_set_update reducer so state/counters/MODSEQ stay consistent.
        let mut seen_marked = std::collections::HashSet::<i64>::new();
        let mut updated_modseqs = std::collections::HashMap::<i64, i64>::new();
        if sets_seen {
            let unread_ids: Vec<i64> = matched
                .iter()
                .filter(|(t, _)| !t.read)
                .map(|(t, _)| t.id)
                .collect();
            if !unread_ids.is_empty() {
                if let Some(ms_map) = self.mark_fetched_seen(&unread_ids).await {
                    for id in unread_ids {
                        seen_marked.insert(id);
                    }
                    updated_modseqs = ms_map;
                }
            }
        }
        for (mut target, idx) in matched {
            if seen_marked.contains(&target.id) {
                target.read = true;
                if let Some(&ms) = updated_modseqs.get(&target.id) {
                    target.modseq = ms;
                }
            }
            let row = &rows[idx];
            let mut render_items = req.items.clone();
            if is_uid && !render_items.iter().any(|i| matches!(i, FetchItem::Uid)) {
                render_items.insert(0, FetchItem::Uid);
            }
            if seen_marked.contains(&target.id)
                && !render_items.iter().any(|i| matches!(i, FetchItem::Flags))
            {
                render_items.push(FetchItem::Flags);
            }
            if include_modseq && !render_items.iter().any(|i| matches!(i, FetchItem::Modseq)) {
                render_items.push(FetchItem::Modseq);
            }
            self.out
                .extend_from_slice(format!("* {} FETCH (", target.seq).as_bytes());
            for (pos, item) in render_items.iter().enumerate() {
                if pos > 0 {
                    self.out.push(b' ');
                }
                render_fetch_item(&mut self.out, &target, row, item);
            }
            self.out.extend_from_slice(b")\r\n");
            if include_modseq {
                self.selected_highest_modseq = Some(
                    self.selected_highest_modseq
                        .map_or(target.modseq, |seen| seen.max(target.modseq)),
                );
            }
        }
        self.reply(tag, "OK FETCH completed");
        self.audit("imap_fetch").await;
    }

    async fn mark_fetched_seen(&self, ids: &[i64]) -> Option<std::collections::HashMap<i64, i64>> {
        let (tx_factory, mutate_cap) = (self.tx_factory()?, self.mutate_cap()?);
        let mailbox = mutate_cap.mailbox().get();
        let mut patch = serde_json::Map::new();
        for &id in ids {
            patch.insert(
                id.to_string(),
                serde_json::json!({ "keywords": { "$seen": true } }),
            );
        }
        let patch_str = serde_json::Value::Object(patch).to_string();
        let envelope = self.mailbox_envelope(&mutate_cap, patch_str.as_bytes());
        let ids_vec = ids.to_vec();
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + STORE_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| -> Result<std::collections::HashMap<i64, i64>, StatementFailure> {
                    tx.execute(
                        "SELECT id FROM mailboxes WHERE id = $1 FOR UPDATE",
                        &[(&mailbox, Type::INT8)],
                    )
                    .await?;
                    tx.execute(
                        "SELECT jmap_email_set_update($1, $2::jsonb)",
                        &[(&mailbox, Type::INT8), (&patch_str, Type::TEXT)],
                    )
                    .await?;
                    let rows = tx
                        .query(
                            "SELECT id, COALESCE(imap_modseq, 1)::bigint FROM messages \
                             WHERE id = ANY($1) AND mailbox_id = $2",
                            &[(&ids_vec, Type::INT8_ARRAY), (&mailbox, Type::INT8)],
                        )
                        .await?;
                    let mut map = std::collections::HashMap::with_capacity(rows.len());
                    for row in &rows {
                        if let (Ok(id), Ok(ms)) =
                            (row.try_get::<_, i64>(0), row.try_get::<_, i64>(1))
                        {
                            map.insert(id, ms.max(1));
                        }
                    }
                    Ok(map)
                },
            )
            .await;
        match outcome {
            CommandOutcome::Committed(map) => Some(map),
            _ => None,
        }
    }

    async fn load_fetch_bodies(&self, rows: &mut [FetchRow], matched: &[(Msg, usize)]) -> bool {
        let (Some(tx_factory), Some(read_cap)) = (self.tx_factory(), self.read_cap()) else {
            return false;
        };
        let mailbox = read_cap.mailbox().get();
        let ids: Vec<i64> = matched.iter().map(|(m, _)| m.id).collect();
        let Ok(body_rows) = tx_factory
            .run_mailbox_read_pipelined(
                &read_cap,
                "SELECT id, body_text, body_html, raw_ref FROM messages \
                 WHERE id = ANY($1) AND mailbox_id = $2",
                &[(&ids, Type::INT8_ARRAY), (&mailbox, Type::INT8)],
            )
            .await
        else {
            return false;
        };
        let mut by_id = std::collections::HashMap::with_capacity(body_rows.len());
        for row in &body_rows {
            if let Ok(id) = row.try_get::<_, i64>(0) {
                by_id.insert(
                    id,
                    (
                        row.try_get::<_, Option<String>>(1)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                        row.try_get::<_, Option<String>>(2)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                        row.try_get::<_, Option<String>>(3)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    ),
                );
            }
        }
        for &(ref target, idx) in matched {
            if let Some((body_text, body_html, raw_ref)) = by_id.remove(&target.id) {
                rows[idx].body_text = body_text;
                rows[idx].body_html = body_html;
                rows[idx].raw_ref = raw_ref;
            }
        }
        true
    }

    pub(crate) async fn read_fetch_rows(&self) -> Option<Vec<FetchRow>> {
        let tx_factory = self.tx_factory()?;
        let read_cap = self.read_cap()?;
        let mailbox = read_cap.mailbox().get();
        let sql = fetch_rows_sql(self.use_membership_uid);
        let rows = tx_factory
            .run_mailbox_read_pipelined(
                &read_cap,
                sql,
                &[(&self.tag_id, Type::INT8), (&mailbox, Type::INT8)],
            )
            .await
            .ok()?;
        Some(decode_fetch_rows(&rows))
    }

    pub(crate) async fn search(&mut self, tag: &str, is_uid: bool, args: &str) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        let parsed = match parse_search_query(args, 3) {
            Ok(p) => p,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        if parsed.has_modseq {
            self.activate_condstore().await;
        }
        let Some((matches, max_modseq)) = self.read_search_matches(&parsed).await else {
            self.reply(tag, "NO Server error");
            return;
        };
        let nums: Vec<i64> = matches
            .iter()
            .filter_map(|&(uid, seq)| {
                if is_uid {
                    (uid > 0).then_some(uid)
                } else {
                    Some(seq)
                }
            })
            .collect();
        let response = format_esearch_response(
            tag,
            is_uid,
            parsed.return_opts,
            &nums,
            parsed.has_modseq,
            max_modseq,
        );
        self.reply("*", &response);
        self.reply(tag, "OK SEARCH completed");
    }

    /// Returns `(uid, real_mailbox_seq_num)` pairs and max MODSEQ over the
    /// selected folder (#227: real 1-based mailbox sequence numbers, includes
    /// `\Deleted` messages for SEARCH DELETED, tolerates NULL `imap_uid`).
    async fn read_search_matches(
        &self,
        parsed: &ParsedSearch,
    ) -> Option<(Vec<(i64, i64)>, Option<i64>)> {
        let tx_factory = self.tx_factory()?;
        let read_cap = self.read_cap()?;
        let mailbox = read_cap.mailbox().get();
        let uid = self.uid_column();
        let sql = format!(
            "SELECT m.effective_uid, m.seq_num, COALESCE(m.imap_modseq, 1)::bigint \
             FROM ( \
               SELECT m.id, m.mailbox_id, m.received_at, m.sent_at, m.subject, m.from_addr, \
                      m.to_addrs, m.cc_addrs, m.bcc_addrs, m.message_id, m.in_reply_to, \
                      m.references_hdr, m.reply_to, m.body_text, m.body_html, m.size_bytes, \
                      m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
                      m.imap_modseq, \
                      COALESCE({uid}, 0)::bigint AS effective_uid, \
                      ROW_NUMBER() OVER (ORDER BY {uid} NULLS LAST, m.id)::bigint AS seq_num, \
                      COUNT(*) OVER ()::bigint AS max_seq, \
                      COALESCE(MAX({uid}) OVER (), 0)::bigint AS max_uid \
               FROM messages m \
               JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
               WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE \
             ) m \
             WHERE ({clause}) \
             ORDER BY m.seq_num",
            clause = parsed.clause
        );
        let mut params: Vec<Param<'_>> = vec![(&self.tag_id, Type::INT8), (&mailbox, Type::INT8)];
        for value in &parsed.params {
            params.push((value, Type::TEXT));
        }
        let mut tx = tx_factory.begin_mailbox_read(&read_cap).await.ok()?;
        let rows = tx.query(&sql, &params).await.ok()?;
        tx.finish().await.ok()?;
        let mut out = Vec::with_capacity(rows.len());
        let mut max_modseq: Option<i64> = None;
        for row in &rows {
            let row_uid = row.try_get::<_, Option<i64>>(0).ok().flatten().unwrap_or(0);
            let row_seq = row.try_get::<_, i64>(1).ok()?;
            let ms = row.try_get::<_, i64>(2).unwrap_or(1).max(1);
            out.push((row_uid, row_seq));
            max_modseq = Some(max_modseq.map_or(ms, |cur| cur.max(ms)));
        }
        Some((out, max_modseq))
    }

    pub(crate) async fn store(&mut self, tag: &str, is_uid: bool, args: &str) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        if self.read_only {
            self.reply(tag, "NO [READ-ONLY] Mailbox selected as read-only");
            return;
        }
        let req = match parse_store_args(args) {
            Ok(req) => req,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        let ranges = parse_seq_set(&req.seq_set);
        if ranges.is_empty() {
            self.reply(tag, "BAD Invalid sequence number");
            return;
        }
        let (delta, silent) = match parse_store_flags(&req.op, &req.flags) {
            Ok(parsed) => parsed,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        if req.unchanged_since.is_some() {
            self.activate_condstore().await;
        }
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            self.reply(tag, "NO Store failed");
            return;
        };
        let envelope = self.mailbox_envelope(&mutate_cap, args.as_bytes());
        let (tag_id, mailbox, uid_column) =
            (self.tag_id, mutate_cap.mailbox().get(), self.uid_column());
        let unchanged_since = req.unchanged_since;
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + STORE_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| {
                    store_in_tx(
                        tx,
                        tag_id,
                        mailbox,
                        uid_column,
                        &ranges,
                        &delta,
                        is_uid,
                        unchanged_since,
                    )
                    .await
                },
            )
            .await;
        let CommandOutcome::Committed(result) = outcome else {
            self.reply(tag, "NO Store failed");
            return;
        };
        if result.after_modseq > 0
            && self
                .selected_highest_modseq
                .is_some_and(|seen| result.before_modseq <= seen)
        {
            self.selected_highest_modseq = Some(result.after_modseq);
        }
        let include_modseq = req.unchanged_since.is_some() || self.condstore_enabled;
        if !silent {
            for m in &result.updated {
                let line = if include_modseq {
                    format!(
                        "* {} FETCH (UID {} FLAGS ({}) MODSEQ ({}))\r\n",
                        m.seq,
                        m.uid,
                        flag_names(m).join(" "),
                        m.modseq
                    )
                } else {
                    format!(
                        "* {} FETCH (UID {} FLAGS ({}))\r\n",
                        m.seq,
                        m.uid,
                        flag_names(m).join(" ")
                    )
                };
                self.out.extend_from_slice(line.as_bytes());
            }
        } else if req.unchanged_since.is_some() {
            // RFC 7162 §3.1.3: STORE (UNCHANGEDSINCE n) ... .SILENT MUST still
            // return untagged FETCH with MODSEQ for every modified message.
            for m in &result.updated {
                let line = format!(
                    "* {} FETCH (UID {} MODSEQ ({}))\r\n",
                    m.seq, m.uid, m.modseq
                );
                self.out.extend_from_slice(line.as_bytes());
            }
        }
        if !result.modified.is_empty() {
            self.reply(
                tag,
                &format!(
                    "OK [MODIFIED {}] Conditional STORE failed",
                    format_uid_set(&result.modified)
                ),
            );
        } else {
            self.reply(tag, "OK STORE completed");
        }
        self.audit("imap_store").await;
    }
}

/// Metadata-only folder snapshot for FETCH / QRESYNC; bodies (`body_text`,
/// `body_html`, `raw_ref`) are fetched lazily only for matched rows when
/// `FetchItem::needs_body` is true.
fn fetch_rows_sql(use_membership_uid: bool) -> &'static str {
    if use_membership_uid {
        "SELECT m.id, mt.imap_uid, m.subject, m.from_addr, m.to_addrs::text, m.cc_addrs::text, \
                m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
                m.size_bytes, \
                to_char(m.received_at AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS') || ' +0000', \
                COALESCE(m.imap_modseq, 1)::bigint, \
                to_char(m.received_at AT TIME ZONE 'UTC', 'DD-Mon-YYYY HH24:MI:SS') || ' +0000', \
                m.message_id, m.in_reply_to, m.references_hdr, m.reply_to \
         FROM messages m \
         JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
         WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE \
         ORDER BY mt.imap_uid NULLS LAST, m.id"
    } else {
        "SELECT m.id, m.imap_uid, m.subject, m.from_addr, m.to_addrs::text, m.cc_addrs::text, \
                m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
                m.size_bytes, \
                to_char(m.received_at AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS') || ' +0000', \
                COALESCE(m.imap_modseq, 1)::bigint, \
                to_char(m.received_at AT TIME ZONE 'UTC', 'DD-Mon-YYYY HH24:MI:SS') || ' +0000', \
                m.message_id, m.in_reply_to, m.references_hdr, m.reply_to \
         FROM messages m \
         JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
         WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE \
         ORDER BY m.imap_uid NULLS LAST, m.id"
    }
}

/// Decode FETCH rows tolerantly so a single NULL `subject`, NULL `imap_uid`,
/// or malformed address element never renders the mailbox unreadable (#227).
pub(crate) fn decode_fetch_rows(rows: &[setjoin_pg::Row]) -> Vec<FetchRow> {
    let mut out = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let Ok(id) = row.try_get::<_, i64>(0) else {
            continue;
        };
        let to_raw = row
            .try_get::<_, Option<String>>(4)
            .ok()
            .flatten()
            .unwrap_or_default();
        let cc_raw = row
            .try_get::<_, Option<String>>(5)
            .ok()
            .flatten()
            .unwrap_or_default();
        out.push(FetchRow {
            msg: Msg {
                id,
                uid: row.try_get::<_, Option<i64>>(1).ok().flatten().unwrap_or(0),
                seq: i as i64 + 1,
                read: row
                    .try_get::<_, Option<bool>>(6)
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                flagged: row
                    .try_get::<_, Option<bool>>(7)
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                answered: row
                    .try_get::<_, Option<bool>>(8)
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                draft: row
                    .try_get::<_, Option<bool>>(9)
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                deleted: row
                    .try_get::<_, Option<bool>>(10)
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                modseq: row.try_get::<_, i64>(13).unwrap_or(1).max(1),
            },
            subject: row
                .try_get::<_, Option<String>>(2)
                .ok()
                .flatten()
                .unwrap_or_default(),
            from: row
                .try_get::<_, Option<String>>(3)
                .ok()
                .flatten()
                .unwrap_or_default(),
            to: decode_addresses(&to_raw),
            cc: decode_addresses(&cc_raw),
            size: row
                .try_get::<_, Option<i64>>(11)
                .ok()
                .flatten()
                .unwrap_or(0),
            date: row
                .try_get::<_, Option<String>>(12)
                .ok()
                .flatten()
                .unwrap_or_default(),
            internal_date: row
                .try_get::<_, Option<String>>(14)
                .ok()
                .flatten()
                .unwrap_or_default(),
            message_id: row
                .try_get::<_, Option<String>>(15)
                .ok()
                .flatten()
                .unwrap_or_default(),
            in_reply_to: row
                .try_get::<_, Option<String>>(16)
                .ok()
                .flatten()
                .unwrap_or_default(),
            references_hdr: row
                .try_get::<_, Option<String>>(17)
                .ok()
                .flatten()
                .unwrap_or_default(),
            reply_to: row
                .try_get::<_, Option<String>>(18)
                .ok()
                .flatten()
                .unwrap_or_default(),
            body_text: String::new(),
            body_html: String::new(),
            raw_ref: String::new(),
        });
    }
    out
}

pub(crate) async fn read_fetch_rows_in_tx(
    tx: &mut MailboxTx<ReadOnly>,
    tag_id: i64,
    mailbox_id: i64,
    uid_col: &str,
) -> Result<Vec<FetchRow>, StatementFailure> {
    let sql = fetch_rows_sql(uid_col == "mt.imap_uid");
    let rows = tx
        .query(sql, &[(&tag_id, Type::INT8), (&mailbox_id, Type::INT8)])
        .await?;
    Ok(decode_fetch_rows(&rows))
}

#[derive(Default)]
pub(crate) struct FetchRow {
    pub(crate) msg: Msg,
    subject: String,
    from: String,
    to: Vec<String>,
    cc: Vec<String>,
    size: i64,
    date: String,
    internal_date: String,
    message_id: String,
    in_reply_to: String,
    references_hdr: String,
    reply_to: String,
    body_text: String,
    body_html: String,
    raw_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BodySectionSpec {
    All,
    Header,
    Text,
    HeaderFields(Vec<String>),
    HeaderFieldsNot(Vec<String>),
    Part(usize),
    PartMime(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FetchItem {
    Uid,
    Flags,
    InternalDate,
    Rfc822Size,
    Envelope,
    BodyStructure,
    BodySummary,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    BodySection {
        section: BodySectionSpec,
        label: String,
        peek: bool,
        partial: Option<(usize, usize)>,
    },
    Modseq,
}

impl FetchItem {
    fn sets_seen(&self) -> bool {
        matches!(
            self,
            FetchItem::Rfc822 | FetchItem::Rfc822Text | FetchItem::BodySection { peek: false, .. }
        )
    }

    fn needs_body(&self) -> bool {
        matches!(
            self,
            FetchItem::BodyStructure
                | FetchItem::BodySummary
                | FetchItem::Rfc822
                | FetchItem::Rfc822Header
                | FetchItem::Rfc822Text
                | FetchItem::BodySection { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FetchRequest {
    seq_set: String,
    items: Vec<FetchItem>,
    wants_modseq: bool,
    changed_since: Option<i64>,
    vanished: bool,
}

fn normalize_crlf(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_cr = false;
    for ch in s.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r');
        }
        out.push(ch);
        prev_cr = ch == '\r';
    }
    out
}

/// Synthesize canonical RFC 5322 `(headers_lines, body_bytes)` for IMAP BODY /
/// RFC822 downloads (#227). Appended raw RFC 5322 messages preserve their
/// header/body split verbatim.
fn synthesize_rfc822(row: &FetchRow) -> (Vec<(String, String)>, Vec<u8>) {
    if row.raw_ref.starts_with("append-")
        && row.from.is_empty()
        && row.subject == "(appended)"
        && !row.body_text.is_empty()
    {
        let norm = normalize_crlf(&row.body_text);
        if let Some(split) = norm.find("\r\n\r\n") {
            let hdr_block = &norm[..split];
            let first_line = hdr_block.lines().next().unwrap_or("");
            if first_line.contains(':') {
                let mut headers = Vec::new();
                for line in hdr_block.split("\r\n") {
                    if let Some((name, val)) = line.split_once(':') {
                        headers.push((name.trim().to_string(), val.trim_start().to_string()));
                    } else if let Some(last) = headers.last_mut() {
                        last.1.push_str("\r\n");
                        last.1.push_str(line);
                    }
                }
                if !headers.is_empty() {
                    return (headers, norm.as_bytes()[split + 4..].to_vec());
                }
            }
        }
    }
    let mut headers = Vec::new();
    if !row.date.is_empty() {
        headers.push(("Date".into(), row.date.clone()));
    }
    if !row.from.is_empty() {
        headers.push(("From".into(), row.from.clone()));
    }
    if !row.to.is_empty() {
        headers.push(("To".into(), row.to.join(", ")));
    }
    if !row.cc.is_empty() {
        headers.push(("Cc".into(), row.cc.join(", ")));
    }
    if !row.subject.is_empty() {
        headers.push(("Subject".into(), row.subject.clone()));
    }
    if !row.message_id.is_empty() {
        headers.push(("Message-ID".into(), row.message_id.clone()));
    }
    if !row.in_reply_to.is_empty() {
        headers.push(("In-Reply-To".into(), row.in_reply_to.clone()));
    }
    if !row.references_hdr.is_empty() {
        headers.push(("References".into(), row.references_hdr.clone()));
    }
    if !row.reply_to.is_empty() {
        headers.push(("Reply-To".into(), row.reply_to.clone()));
    }
    headers.push(("MIME-Version".into(), "1.0".into()));
    let body = if !row.body_text.is_empty() && !row.body_html.is_empty() {
        let boundary = "setjoin-alt-boundary";
        headers.push((
            "Content-Type".into(),
            format!("multipart/alternative; boundary=\"{boundary}\""),
        ));
        format!(
            "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{}\r\n--{boundary}--\r\n",
            normalize_crlf(&row.body_text),
            normalize_crlf(&row.body_html)
        )
        .into_bytes()
    } else if !row.body_html.is_empty() {
        headers.push(("Content-Type".into(), "text/html; charset=utf-8".into()));
        normalize_crlf(&row.body_html).into_bytes()
    } else {
        headers.push(("Content-Type".into(), "text/plain; charset=utf-8".into()));
        normalize_crlf(&row.body_text).into_bytes()
    };
    (headers, body)
}

fn format_headers_block(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, val) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn render_body_section_bytes(row: &FetchRow, spec: &BodySectionSpec) -> Vec<u8> {
    let (headers, body) = synthesize_rfc822(row);
    match spec {
        BodySectionSpec::All => {
            let mut full = format_headers_block(&headers);
            full.extend_from_slice(&body);
            full
        }
        BodySectionSpec::Header => format_headers_block(&headers),
        BodySectionSpec::Text => body,
        BodySectionSpec::HeaderFields(wanted) => {
            let filtered: Vec<(String, String)> = headers
                .into_iter()
                .filter(|(k, _)| wanted.iter().any(|w| k.eq_ignore_ascii_case(w)))
                .collect();
            format_headers_block(&filtered)
        }
        BodySectionSpec::HeaderFieldsNot(excluded) => {
            let filtered: Vec<(String, String)> = headers
                .into_iter()
                .filter(|(k, _)| !excluded.iter().any(|w| k.eq_ignore_ascii_case(w)))
                .collect();
            format_headers_block(&filtered)
        }
        BodySectionSpec::Part(1) => {
            if !row.body_text.is_empty() || row.body_html.is_empty() {
                normalize_crlf(&row.body_text).into_bytes()
            } else {
                normalize_crlf(&row.body_html).into_bytes()
            }
        }
        BodySectionSpec::Part(2) => {
            if !row.body_text.is_empty() && !row.body_html.is_empty() {
                normalize_crlf(&row.body_html).into_bytes()
            } else {
                Vec::new()
            }
        }
        BodySectionSpec::Part(_) => Vec::new(),
        BodySectionSpec::PartMime(1) => {
            let ct = if !row.body_text.is_empty() || row.body_html.is_empty() {
                "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            } else {
                "Content-Type: text/html; charset=utf-8\r\n\r\n"
            };
            ct.as_bytes().to_vec()
        }
        BodySectionSpec::PartMime(2) if !row.body_text.is_empty() && !row.body_html.is_empty() => {
            b"Content-Type: text/html; charset=utf-8\r\n\r\n".to_vec()
        }
        BodySectionSpec::PartMime(_) => b"\r\n".to_vec(),
    }
}

fn render_bodystructure(row: &FetchRow) -> String {
    let lines_of = |s: &str| s.bytes().filter(|&b| b == b'\n').count().max(1);
    if !row.body_text.is_empty() && !row.body_html.is_empty() {
        let t = normalize_crlf(&row.body_text);
        let h = normalize_crlf(&row.body_html);
        format!(
            "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {})(\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {}) \"ALTERNATIVE\")",
            t.len(),
            lines_of(&t),
            h.len(),
            lines_of(&h)
        )
    } else if !row.body_html.is_empty() {
        let h = normalize_crlf(&row.body_html);
        format!(
            "(\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {})",
            h.len(),
            lines_of(&h)
        )
    } else {
        let t = normalize_crlf(&row.body_text);
        format!(
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {})",
            t.len(),
            lines_of(&t)
        )
    }
}

fn push_literal(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
}

fn render_fetch_item(out: &mut Vec<u8>, target: &Msg, row: &FetchRow, item: &FetchItem) {
    match item {
        FetchItem::Uid => {
            out.extend_from_slice(format!("UID {}", target.uid).as_bytes());
        }
        FetchItem::Flags => {
            out.extend_from_slice(format!("FLAGS ({})", flag_names(target).join(" ")).as_bytes());
        }
        FetchItem::InternalDate => {
            let d = if row.internal_date.is_empty() {
                "NIL".to_string()
            } else {
                quote(&row.internal_date)
            };
            out.extend_from_slice(format!("INTERNALDATE {d}").as_bytes());
        }
        FetchItem::Rfc822Size => {
            out.extend_from_slice(format!("RFC822.SIZE {}", row.size).as_bytes());
        }
        FetchItem::Envelope => {
            let from = address_tuple(&row.from);
            let reply_to = if row.reply_to.is_empty() {
                from.clone()
            } else {
                address_tuple(&row.reply_to)
            };
            let to = match address_tuples(&row.to) {
                t if t == "NIL" => "NIL".to_string(),
                t => t,
            };
            let date = if row.date.is_empty() {
                "NIL".to_string()
            } else {
                quote(&row.date)
            };
            let in_reply_to = quote(&row.in_reply_to);
            let message_id = quote(&row.message_id);
            out.extend_from_slice(
                format!(
                    "ENVELOPE ({date} {} {from} {from} {reply_to} {to} {} NIL {in_reply_to} {message_id})",
                    quote(&row.subject),
                    address_tuples(&row.cc),
                )
                .as_bytes(),
            );
        }
        FetchItem::BodyStructure => {
            out.extend_from_slice(
                format!("BODYSTRUCTURE {}", render_bodystructure(row)).as_bytes(),
            );
        }
        FetchItem::BodySummary => {
            out.extend_from_slice(format!("BODY {}", render_bodystructure(row)).as_bytes());
        }
        FetchItem::Rfc822 => {
            let data = render_body_section_bytes(row, &BodySectionSpec::All);
            out.extend_from_slice(b"RFC822 ");
            push_literal(out, &data);
        }
        FetchItem::Rfc822Header => {
            let data = render_body_section_bytes(row, &BodySectionSpec::Header);
            out.extend_from_slice(b"RFC822.HEADER ");
            push_literal(out, &data);
        }
        FetchItem::Rfc822Text => {
            let data = render_body_section_bytes(row, &BodySectionSpec::Text);
            out.extend_from_slice(b"RFC822.TEXT ");
            push_literal(out, &data);
        }
        FetchItem::BodySection {
            section,
            label,
            partial,
            ..
        } => {
            let full = render_body_section_bytes(row, section);
            if let Some((origin, count)) = *partial {
                let start = origin.min(full.len());
                let end = start.saturating_add(count).min(full.len());
                out.extend_from_slice(format!("BODY[{label}]<{origin}> ").as_bytes());
                push_literal(out, &full[start..end]);
            } else {
                out.extend_from_slice(format!("BODY[{label}] ").as_bytes());
                push_literal(out, &full);
            }
        }
        FetchItem::Modseq => {
            out.extend_from_slice(format!("MODSEQ ({})", target.modseq).as_bytes());
        }
    }
}

fn parse_body_section(raw_inside: &str) -> Result<BodySectionSpec, &'static str> {
    let trimmed = raw_inside.trim();
    if trimmed.is_empty() {
        return Ok(BodySectionSpec::All);
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "HEADER" {
        return Ok(BodySectionSpec::Header);
    }
    if upper == "TEXT" {
        return Ok(BodySectionSpec::Text);
    }
    if upper.starts_with("HEADER.FIELDS.NOT") || upper.starts_with("HEADER.FIELDS") {
        let is_not = upper.starts_with("HEADER.FIELDS.NOT");
        let after = if is_not {
            trimmed["HEADER.FIELDS.NOT".len()..].trim()
        } else {
            trimmed["HEADER.FIELDS".len()..].trim()
        };
        if !after.starts_with('(') || !after.ends_with(')') {
            return Err("BAD Invalid HEADER.FIELDS syntax");
        }
        let fields: Vec<String> = after[1..after.len() - 1]
            .split_whitespace()
            .map(|f| f.trim_matches('"').to_string())
            .filter(|f| !f.is_empty())
            .collect();
        if fields.is_empty() {
            return Err("BAD Empty HEADER.FIELDS list");
        }
        return Ok(if is_not {
            BodySectionSpec::HeaderFieldsNot(fields)
        } else {
            BodySectionSpec::HeaderFields(fields)
        });
    }
    if let Some(num_s) = upper.strip_suffix(".MIME") {
        if let Ok(n) = num_s.parse::<usize>() {
            if n >= 1 {
                return Ok(BodySectionSpec::PartMime(n));
            }
        }
    }
    if let Ok(n) = upper.parse::<usize>() {
        if n >= 1 {
            return Ok(BodySectionSpec::Part(n));
        }
    }
    if let Some(prefix) = upper.strip_suffix(".TEXT") {
        if let Ok(n) = prefix.parse::<usize>() {
            if n >= 1 {
                return Ok(BodySectionSpec::Part(n));
            }
        }
    }
    if let Some(prefix) = upper.strip_suffix(".HEADER") {
        if let Ok(n) = prefix.parse::<usize>() {
            if n >= 1 {
                return Ok(BodySectionSpec::Header);
            }
        }
    }
    Err("BAD Unsupported BODY section")
}

fn parse_fetch_items(items_part: &str) -> Result<Vec<FetchItem>, &'static str> {
    let mut s = items_part.trim();
    if s.is_empty() {
        return Err("BAD Missing FETCH items");
    }
    if s.starts_with('(') && s.ends_with(')') {
        // Only strip outer parens if the opening '(' matches the final ')'.
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (idx, ch) in s.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx < s.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = s[1..s.len() - 1].trim();
        }
    }
    if s.is_empty() {
        return Err("BAD Missing FETCH items");
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        // Scan atom up to whitespace or '['.
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'[' {
            i += 1;
        }
        let head = &s[start..i];
        let head_upper = head.to_ascii_uppercase();
        if i < bytes.len() && bytes[i] == b'[' {
            let peek = match head_upper.as_str() {
                "BODY" => false,
                "BODY.PEEK" => true,
                _ => return Err("BAD Invalid FETCH data item"),
            };
            // Find matching ']' (brackets inside section don't nest, parens do).
            let sec_start = i + 1;
            let Some(rel_close) = s[sec_start..].find(']') else {
                return Err("BAD Unterminated BODY section");
            };
            let sec_end = sec_start + rel_close;
            let inside = &s[sec_start..sec_end];
            let section = parse_body_section(inside)?;
            i = sec_end + 1;
            let partial = if i < bytes.len() && bytes[i] == b'<' {
                let p_start = i + 1;
                let Some(rel_gt) = s[p_start..].find('>') else {
                    return Err("BAD Unterminated BODY partial range");
                };
                let p_end = p_start + rel_gt;
                let range_str = &s[p_start..p_end];
                let Some((orig_s, cnt_s)) = range_str.split_once('.') else {
                    return Err("BAD Invalid BODY partial range");
                };
                let (Ok(origin), Ok(count)) = (orig_s.parse::<usize>(), cnt_s.parse::<usize>())
                else {
                    return Err("BAD Invalid BODY partial range");
                };
                i = p_end + 1;
                Some((origin, count))
            } else {
                None
            };
            out.push(FetchItem::BodySection {
                section,
                label: inside.trim().to_string(),
                peek,
                partial,
            });
            continue;
        }
        match head_upper.as_str() {
            "ALL" => out.extend([
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Rfc822Size,
                FetchItem::Envelope,
            ]),
            "FAST" => out.extend([
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Rfc822Size,
            ]),
            "FULL" => out.extend([
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Rfc822Size,
                FetchItem::Envelope,
                FetchItem::BodySummary,
            ]),
            "UID" => out.push(FetchItem::Uid),
            "FLAGS" => out.push(FetchItem::Flags),
            "INTERNALDATE" => out.push(FetchItem::InternalDate),
            "RFC822.SIZE" => out.push(FetchItem::Rfc822Size),
            "ENVELOPE" => out.push(FetchItem::Envelope),
            "BODYSTRUCTURE" => out.push(FetchItem::BodyStructure),
            "BODY" => out.push(FetchItem::BodySummary),
            "RFC822" => out.push(FetchItem::Rfc822),
            "RFC822.HEADER" => out.push(FetchItem::Rfc822Header),
            "RFC822.TEXT" => out.push(FetchItem::Rfc822Text),
            "MODSEQ" => out.push(FetchItem::Modseq),
            _ => return Err("BAD Invalid FETCH data item"),
        }
    }
    if out.is_empty() {
        return Err("BAD Missing FETCH items");
    }
    Ok(out)
}

fn parse_fetch_args(args: &str, is_uid: bool) -> Result<FetchRequest, &'static str> {
    let args = args.trim_start();
    let Some(first) = args.split_whitespace().next() else {
        return Err("BAD Missing arguments");
    };
    if parse_seq_set(first).is_empty() {
        return Err("BAD Invalid sequence number");
    }
    let rest = args.get(first.len()..).unwrap_or("").trim();
    // Look for a trailing parenthesized FETCH modifier list containing CHANGEDSINCE
    // and/or VANISHED in any order (RFC 7162 §3.1.4 & §3.2.6).
    let mut items_part = rest;
    let mut changed_since: Option<i64> = None;
    let mut vanished = false;
    if let Some(open) = rest.rfind('(') {
        if rest.ends_with(')') && open < rest.len() - 1 {
            let candidate = rest[open + 1..rest.len() - 1].trim();
            let mods: Vec<&str> = candidate.split_whitespace().collect();
            let is_mod_list = mods.first().is_some_and(|tok| {
                tok.eq_ignore_ascii_case("CHANGEDSINCE") || tok.eq_ignore_ascii_case("VANISHED")
            });
            if is_mod_list {
                let mut idx = 0usize;
                while idx < mods.len() {
                    if mods[idx].eq_ignore_ascii_case("CHANGEDSINCE") {
                        if changed_since.is_some() {
                            return Err("BAD Duplicate CHANGEDSINCE modifier");
                        }
                        let Some(raw_val) = mods.get(idx + 1) else {
                            return Err("BAD Invalid CHANGEDSINCE modifier");
                        };
                        let Ok(val) = raw_val.parse::<i64>() else {
                            return Err("BAD Invalid CHANGEDSINCE modifier");
                        };
                        // RFC 7162 §3.1.4: mod-sequence-value MUST be >= 1.
                        if val < 1 {
                            return Err("BAD Invalid CHANGEDSINCE modifier");
                        }
                        changed_since = Some(val);
                        idx += 2;
                    } else if mods[idx].eq_ignore_ascii_case("VANISHED") {
                        if vanished {
                            return Err("BAD Duplicate VANISHED modifier");
                        }
                        vanished = true;
                        idx += 1;
                    } else {
                        return Err("BAD Invalid FETCH modifier");
                    }
                }
                if vanished && changed_since.is_none() {
                    return Err("BAD VANISHED requires CHANGEDSINCE");
                }
                if vanished && !is_uid {
                    return Err("BAD VANISHED requires UID FETCH");
                }
                items_part = rest[..open].trim();
                if items_part.is_empty() {
                    return Err("BAD Missing FETCH items");
                }
            }
        }
    }
    let items = parse_fetch_items(items_part)?;
    let wants_modseq = items.iter().any(|i| matches!(i, FetchItem::Modseq));
    Ok(FetchRequest {
        seq_set: first.to_string(),
        items,
        wants_modseq,
        changed_since,
        vanished,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoreRequest {
    seq_set: String,
    unchanged_since: Option<i64>,
    op: String,
    flags: String,
}

fn parse_store_args(args: &str) -> Result<StoreRequest, &'static str> {
    let parts: Vec<&str> = args.split_whitespace().collect();
    if parts.len() < 3 {
        return Err("BAD Missing arguments");
    }
    let seq_set = parts[0].to_string();
    let mut idx = 1usize;
    let mut unchanged_since = None;
    if parts[idx].starts_with('(') {
        let mut combined = String::new();
        let mut closed = false;
        while idx < parts.len() {
            if !combined.is_empty() {
                combined.push(' ');
            }
            combined.push_str(parts[idx]);
            let ends = parts[idx].ends_with(')');
            idx += 1;
            if ends {
                closed = true;
                break;
            }
        }
        if !closed {
            return Err("BAD Invalid STORE modifier");
        }
        let inner = combined.trim_matches(|c| c == '(' || c == ')').trim();
        let mod_parts: Vec<&str> = inner.split_whitespace().collect();
        if mod_parts.len() == 2 && mod_parts[0].eq_ignore_ascii_case("UNCHANGEDSINCE") {
            let Ok(val) = mod_parts[1].parse::<i64>() else {
                return Err("BAD Invalid UNCHANGEDSINCE modifier");
            };
            if val < 0 {
                return Err("BAD Invalid UNCHANGEDSINCE modifier");
            }
            unchanged_since = Some(val);
        } else {
            return Err("BAD Invalid STORE modifier");
        }
    }
    if parts.len() < idx + 2 {
        return Err("BAD Missing arguments");
    }
    Ok(StoreRequest {
        seq_set,
        unchanged_since,
        op: parts[idx].to_string(),
        flags: parts[idx + 1..].join(" "),
    })
}

struct StoreOutcome {
    updated: Vec<Msg>,
    modified: Vec<i64>,
    before_modseq: i64,
    after_modseq: i64,
}

/// One scoped transaction: ordered view, optional RFC 7162 UNCHANGEDSINCE guard,
/// keyword patch via the reducer, then the `\Deleted` writes with their state
/// pushes (Go's `handleStore` body + CONDSTORE single-currency MODSEQ).
#[allow(clippy::too_many_arguments)]
async fn store_in_tx(
    tx: &mut MailboxTx<ReadWrite>,
    tag_id: i64,
    mailbox: i64,
    uid_column: &str,
    ranges: &[Range],
    delta: &Delta,
    is_uid: bool,
    unchanged_since: Option<i64>,
) -> Result<StoreOutcome, StatementFailure> {
    // Canonical #481 lock order: lock mailboxes BEFORE locking messages so
    // concurrent JMAP/IMAP writes serialize cleanly with zero deadlock inversion.
    let mb_rows = tx
        .query(
            "SELECT (COALESCE(jmap_email_state, 0) + 1)::bigint FROM mailboxes WHERE id = $1 FOR UPDATE",
            &[(&mailbox, Type::INT8)],
        )
        .await?;
    let before_modseq = mb_rows
        .first()
        .and_then(|r| r.try_get::<_, i64>(0).ok())
        .unwrap_or(1)
        .max(1);
    let sql = format!(
        "SELECT m.id, {uid_column}, m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
                COALESCE(m.imap_modseq, 1)::bigint \
         FROM messages m \
         JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
         WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE \
         ORDER BY {uid_column} NULLS LAST, m.id"
    );
    let rows = tx
        .query(&sql, &[(&tag_id, Type::INT8), (&mailbox, Type::INT8)])
        .await?;
    let mut msgs = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        // Tolerate NULL imap_uid (decodes as 0) so one bad row never bricks STORE (#227).
        let scan = || -> Option<Msg> {
            Some(Msg {
                id: row.try_get(0).ok()?,
                uid: row.try_get::<_, Option<i64>>(1).ok().flatten().unwrap_or(0),
                seq: i as i64 + 1,
                read: row.try_get(2).ok()?,
                flagged: row.try_get(3).ok()?,
                answered: row.try_get(4).ok()?,
                draft: row.try_get(5).ok()?,
                deleted: row.try_get(6).ok()?,
                modseq: row.try_get::<_, i64>(7).unwrap_or(1).max(1),
            })
        };
        msgs.push(scan().ok_or_else(|| failure("row scan failed"))?);
    }
    let targets = resolve_seq_set(ranges, &msgs, is_uid);
    if targets.is_empty() {
        return Ok(StoreOutcome {
            updated: Vec::new(),
            modified: Vec::new(),
            before_modseq,
            after_modseq: before_modseq,
        });
    }
    // Lock target message rows in ascending id order BEFORE evaluating
    // UNCHANGEDSINCE and mutating, eliminating any check-then-write race.
    let target_ids: Vec<i64> = targets.iter().map(|m| m.id).collect();
    let locked_rows = tx
        .query(
            "SELECT id, is_read, is_flagged, is_answered, is_draft, is_deleted, \
                    COALESCE(imap_modseq, 1)::bigint \
               FROM messages \
              WHERE id = ANY($1) AND mailbox_id = $2 \
              ORDER BY id \
              FOR UPDATE",
            &[(&target_ids, Type::INT8_ARRAY), (&mailbox, Type::INT8)],
        )
        .await?;
    let mut locked_by_id = std::collections::HashMap::with_capacity(locked_rows.len());
    for row in &locked_rows {
        let scan_locked = || -> Option<(i64, bool, bool, bool, bool, bool, i64)> {
            Some((
                row.try_get(0).ok()?,
                row.try_get(1).ok()?,
                row.try_get(2).ok()?,
                row.try_get(3).ok()?,
                row.try_get(4).ok()?,
                row.try_get(5).ok()?,
                row.try_get::<_, i64>(6).ok()?.max(1),
            ))
        };
        if let Some((id, read, flagged, answered, draft, deleted, modseq)) = scan_locked() {
            locked_by_id.insert(id, (read, flagged, answered, draft, deleted, modseq));
        }
    }
    let mut eligible = Vec::with_capacity(targets.len());
    let mut modified = Vec::new();
    for mut m in targets {
        let Some(&(read, flagged, answered, draft, deleted, modseq)) = locked_by_id.get(&m.id)
        else {
            continue;
        };
        m.read = read;
        m.flagged = flagged;
        m.answered = answered;
        m.draft = draft;
        m.deleted = deleted;
        m.modseq = modseq;
        if let Some(limit) = unchanged_since {
            if m.modseq > limit {
                modified.push(if is_uid { m.uid } else { m.seq });
                continue;
            }
        }
        eligible.push(m);
    }
    if eligible.is_empty() {
        return Ok(StoreOutcome {
            updated: Vec::new(),
            modified,
            before_modseq,
            after_modseq: before_modseq,
        });
    }
    let mut patch = serde_json::Map::new();
    let (mut delete_ids, mut restore_ids) = (Vec::<i64>::new(), Vec::<i64>::new());
    let mut post = Vec::with_capacity(eligible.len());
    for m in &eligible {
        let np = apply_delta(m, delta);
        let mut kw = serde_json::Map::new();
        for (key, current, next) in [
            ("$seen", m.read, np.read),
            ("$flagged", m.flagged, np.flagged),
            ("$answered", m.answered, np.answered),
            ("$draft", m.draft, np.draft),
        ] {
            if delta.replace || current != next {
                kw.insert(key.into(), next.into());
            }
        }
        if !kw.is_empty() {
            patch.insert(m.id.to_string(), serde_json::json!({ "keywords": kw }));
        }
        if np.deleted != m.deleted {
            if np.deleted {
                &mut delete_ids
            } else {
                &mut restore_ids
            }
            .push(m.id);
        }
        post.push(np);
    }
    if !patch.is_empty() {
        let patch = serde_json::Value::Object(patch).to_string();
        tx.execute(
            "SELECT jmap_email_set_update($1, $2::jsonb)",
            &[(&mailbox, Type::INT8), (&patch, Type::TEXT)],
        )
        .await?;
    }
    // \Deleted is the expunge mark (messages.is_deleted); the reducer's keyword
    // path does not own it. Ownership is re-asserted in the same WHERE (R3).
    if !delete_ids.is_empty() || !restore_ids.is_empty() {
        tx.execute(
            "SELECT 1 FROM mailboxes WHERE id = $1 FOR KEY SHARE",
            &[(&mailbox, Type::INT8)],
        )
        .await?;
    }
    for (ids, value, operation) in [
        (&delete_ids, true, "destroyed"),
        (&restore_ids, false, "created"),
    ] {
        if ids.is_empty() {
            continue;
        }
        tx.execute(
            "UPDATE messages SET is_deleted = $3 WHERE id = ANY($1) AND mailbox_id = $2",
            &[
                (ids, Type::INT8_ARRAY),
                (&mailbox, Type::INT8),
                (&value, Type::BOOL),
            ],
        )
        .await?;
        for id in ids {
            tx.execute(
                "SELECT notify_state_change($1, NULL::BIGINT, $2, $3)",
                &[
                    (&mailbox, Type::INT8),
                    (id, Type::INT8),
                    (&operation, Type::TEXT),
                ],
            )
            .await?;
        }
    }
    if !post.is_empty() {
        let ids: Vec<i64> = post.iter().map(|m| m.id).collect();
        let modseq_rows = tx
            .query(
                "SELECT id, COALESCE(imap_modseq, 1)::bigint FROM messages \
                 WHERE id = ANY($1) AND mailbox_id = $2",
                &[(&ids, Type::INT8_ARRAY), (&mailbox, Type::INT8)],
            )
            .await?;
        let mut by_id = std::collections::HashMap::with_capacity(modseq_rows.len());
        for row in &modseq_rows {
            if let (Ok(id), Ok(ms)) = (row.try_get::<_, i64>(0), row.try_get::<_, i64>(1)) {
                by_id.insert(id, ms.max(1));
            }
        }
        for m in &mut post {
            if let Some(&ms) = by_id.get(&m.id) {
                m.modseq = ms;
            }
        }
    }
    let after_rows = tx
        .query(
            "SELECT (COALESCE(jmap_email_state, 0) + 1)::bigint FROM mailboxes WHERE id = $1",
            &[(&mailbox, Type::INT8)],
        )
        .await?;
    let after_modseq = after_rows
        .first()
        .and_then(|r| r.try_get::<_, i64>(0).ok())
        .unwrap_or(before_modseq)
        .max(1);
    Ok(StoreOutcome {
        updated: post,
        modified,
        before_modseq,
        after_modseq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(lo: i64, hi: i64) -> Range {
        Range { lo, hi }
    }

    #[test]
    fn seq_set_matches_go_parse_seq_set() {
        assert_eq!(
            parse_seq_set("1,3:5,*"),
            vec![r(1, 1), r(3, 5), r(STAR, STAR)]
        );
        assert_eq!(parse_seq_set("3(FLAGS)"), vec![r(3, 3)]);
        assert_eq!(parse_seq_set(" 2 : 4 "), vec![r(2, 4)]);
        for bad in ["", "abc", "0", "-1", "1:abc", "1:*:3", "1:", ":2"] {
            assert!(parse_seq_set(bad).is_empty(), "{bad}");
        }
        assert_eq!(parse_seq_set("+2"), vec![r(2, 2)]);
    }

    fn msgs(uids: &[i64]) -> Vec<Msg> {
        uids.iter()
            .enumerate()
            .map(|(i, &uid)| Msg {
                id: uid * 10,
                uid,
                seq: i as i64 + 1,
                ..Msg::default()
            })
            .collect()
    }

    fn ids(found: Vec<Msg>) -> Vec<i64> {
        found.into_iter().map(|m| m.id).collect()
    }

    #[test]
    fn resolve_honours_uid_vs_sequence_stars_and_reversal() {
        let m = msgs(&[10, 20, 30, 40]);
        assert_eq!(
            ids(resolve_seq_set(&parse_seq_set("2:3"), &m, false)),
            [200, 300]
        );
        assert_eq!(ids(resolve_seq_set(&parse_seq_set("*"), &m, false)), [400]);
        assert_eq!(
            ids(resolve_seq_set(&parse_seq_set("3:2"), &m, false)),
            [200, 300]
        );
        assert!(resolve_seq_set(&parse_seq_set("2"), &m, true).is_empty());
        assert_eq!(
            ids(resolve_seq_set(&parse_seq_set("15:25"), &m, true)),
            [200]
        );
        assert_eq!(
            ids(resolve_seq_set(&parse_seq_set("1:3,2:4"), &m, false)),
            [100, 200, 300, 400]
        );
        assert!(resolve_seq_set(&parse_seq_set("1:*"), &[], false).is_empty());
    }

    #[test]
    fn replace_clears_unmentioned_flags_and_unknown_operator_is_rejected() {
        let m = Msg {
            read: true,
            flagged: true,
            ..Msg::default()
        };
        let (d, silent) = parse_store_flags("flags.silent", "(\\Answered)").unwrap();
        assert!(silent && d.replace);
        let n = apply_delta(&m, &d);
        assert!(!n.read && !n.flagged && n.answered);
        let (d, _) = parse_store_flags("-FLAGS", "(\\Seen)").unwrap();
        let n = apply_delta(&m, &d);
        assert!(!n.read && n.flagged);
        assert!(parse_store_flags("BOGUS", "(\\Seen)").is_err());
    }

    #[test]
    fn go_percent_q_escapes_like_strconv_quote() {
        assert_eq!(go_quote("a1"), "\"a1\"");
        assert_eq!(go_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(go_quote("t\u{1}\u{7f}"), "\"t\\x01\\x7f\"");
        assert_eq!(go_quote("\u{e9}\u{200b}"), "\"\u{e9}\\u200b\"");
    }

    #[test]
    fn search_parser_handles_boolean_dates_sizes_escaping_and_rejects_unknown() {
        let p = parse_search_query("NOT SEEN", 3).unwrap();
        assert_eq!(p.clause, "NOT (m.is_read = TRUE)");
        assert!(p.params.is_empty());

        let p = parse_search_query("OR SEEN (FLAGGED LARGER 1000)", 3).unwrap();
        assert_eq!(
            p.clause,
            "((m.is_read = TRUE) OR ((m.is_flagged = TRUE AND COALESCE(m.size_bytes, 0) > $3::bigint)))"
        );
        assert_eq!(p.params, ["1000"]);

        let p = parse_search_query("CHARSET UTF-8 SINCE 5-Mar-2025 FROM \"e%_\\\\x\"", 3).unwrap();
        assert!(p.clause.contains("::date >= $3::date"));
        assert!(p.clause.contains("ILIKE $4 ESCAPE '\\'"));
        assert_eq!(p.params, ["2025-03-05", "%e\\%\\_\\\\x%"]);

        let p = parse_search_query("KEYWORD Label UID 3:5 1:2", 3).unwrap();
        assert!(p.clause.contains("t2.mailbox_id = $2 AND t2.name = $3"));
        assert!(p
            .clause
            .contains("m.effective_uid BETWEEN LEAST(3, 5) AND GREATEST(3, 5)"));
        assert!(p
            .clause
            .contains("m.seq_num BETWEEN LEAST(1, 2) AND GREATEST(1, 2)"));
        assert_eq!(p.params, ["Label"]);

        assert!(parse_search_query("", 3).is_err());
        assert!(parse_search_query("FOOBAR", 3).is_err());
        assert!(parse_search_query("SINCE not-a-date", 3).is_err());
        assert!(parse_search_query("FROM", 3).is_err());
        assert!(parse_search_query("CHARSET ISO-8859-1 ALL", 3).is_err());

        // Recursion-depth DoS cap (Blocker #2): deep '(' and 'NOT' nesting rejected cleanly.
        let deep_parens = format!("{}ALL{}", "(".repeat(80), ")".repeat(80));
        assert_eq!(
            parse_search_query(&deep_parens, 3).unwrap_err(),
            "BAD SEARCH expression too deeply nested"
        );
        let deep_not = format!("{}ALL", "NOT ".repeat(80));
        assert_eq!(
            parse_search_query(&deep_not, 3).unwrap_err(),
            "BAD SEARCH expression too deeply nested"
        );

        // RFC 4731 RETURN (...) options parsing & ESEARCH formatting (Blocker #4).
        let p_cnt = parse_search_query("RETURN (COUNT) ALL", 3).unwrap();
        assert_eq!(
            p_cnt.return_opts,
            SearchReturnOpts {
                all: false,
                min: false,
                max: false,
                count: true,
            }
        );
        assert_eq!(
            format_esearch_response("t1", false, p_cnt.return_opts, &[2, 5, 9], false, None),
            "ESEARCH (TAG \"t1\") COUNT 3"
        );
        assert_eq!(
            format_esearch_response("t2", false, p_cnt.return_opts, &[], false, None),
            "ESEARCH (TAG \"t2\") COUNT 0"
        );
        let p_mm = parse_search_query("RETURN (MIN MAX) SEEN", 3).unwrap();
        assert_eq!(
            format_esearch_response("t3", true, p_mm.return_opts, &[10, 20, 30], true, Some(7)),
            "ESEARCH (TAG \"t3\") UID MIN 10 MAX 30 MODSEQ 7"
        );
        assert_eq!(
            format_esearch_response("t4", true, p_mm.return_opts, &[], true, Some(7)),
            "ESEARCH (TAG \"t4\") UID"
        );
        let p_empty = parse_search_query("RETURN () ALL", 3).unwrap();
        assert_eq!(p_empty.return_opts, SearchReturnOpts::default());
        assert_eq!(
            format_esearch_response("t5", false, p_empty.return_opts, &[1, 3], false, None),
            "ESEARCH (TAG \"t5\") ALL 1,3"
        );
        assert!(parse_search_query("RETURN (COUNT ALL", 3).is_err());
    }

    #[test]
    fn resolve_seq_set_handles_null_uid_rows_without_breaking_star_ranges() {
        let msgs = vec![
            Msg {
                id: 1,
                uid: 3,
                seq: 1,
                ..Msg::default()
            },
            Msg {
                id: 2,
                uid: 10,
                seq: 2,
                ..Msg::default()
            },
            Msg {
                id: 3,
                uid: 0, // NULL imap_uid sorted NULLS LAST
                seq: 3,
                ..Msg::default()
            },
        ];
        // UID 1:* must match UIDs 3 and 10 and skip uid==0.
        let got: Vec<i64> = resolve_seq_set(&parse_seq_set("1:*"), &msgs, true)
            .into_iter()
            .map(|m| m.uid)
            .collect();
        assert_eq!(got, vec![3, 10]);
        // UID * must match max non-zero UID (10), not uid==0.
        let got_star: Vec<i64> = resolve_seq_set(&parse_seq_set("*"), &msgs, true)
            .into_iter()
            .map(|m| m.uid)
            .collect();
        assert_eq!(got_star, vec![10]);
        // Sequence 1:* still returns all 3 rows by sequence number.
        let got_seq: Vec<i64> = resolve_seq_set(&parse_seq_set("1:*"), &msgs, false)
            .into_iter()
            .map(|m| m.seq)
            .collect();
        assert_eq!(got_seq, vec![1, 2, 3]);
        // Mailbox with ONLY NULL-UID rows matches nothing in UID mode.
        let only_null = vec![Msg {
            id: 9,
            uid: 0,
            seq: 1,
            ..Msg::default()
        }];
        assert!(resolve_seq_set(&parse_seq_set("1:*"), &only_null, true).is_empty());
        assert!(resolve_seq_set(&parse_seq_set("*"), &only_null, true).is_empty());
    }

    #[test]
    fn fetch_parser_handles_body_sections_macros_and_partials() {
        let req = parse_fetch_args(
            "1:2 (UID FLAGS BODY.PEEK[HEADER.FIELDS (From Subject)] BODY[]<0.64> RFC822.TEXT)",
            false,
        )
        .unwrap();
        assert_eq!(req.items.len(), 5);
        assert!(matches!(req.items[0], FetchItem::Uid));
        assert!(matches!(req.items[1], FetchItem::Flags));
        assert!(matches!(
            &req.items[2],
            FetchItem::BodySection {
                section: BodySectionSpec::HeaderFields(f),
                peek: true,
                partial: None,
                ..
            } if f == &vec!["From".to_string(), "Subject".to_string()]
        ));
        assert!(matches!(
            &req.items[3],
            FetchItem::BodySection {
                section: BodySectionSpec::All,
                peek: false,
                partial: Some((0, 64)),
                ..
            }
        ));
        assert!(matches!(req.items[4], FetchItem::Rfc822Text));
        assert!(parse_fetch_args("1", false).is_err());
        assert!(parse_fetch_args("1 (BOGUS)", false).is_err());
        assert!(parse_fetch_args("1 (BODY[0.HEADER])", false).is_err());
        let leading = parse_fetch_args("  1:2 (FLAGS)", false).unwrap();
        assert_eq!(leading.seq_set, "1:2");
        assert_eq!(leading.items, vec![FetchItem::Flags]);
        assert!(!leading.items.iter().any(FetchItem::needs_body));
    }

    #[test]
    fn envelope_addresses_tolerate_null_and_malformed_elements() {
        assert_eq!(address_tuple(""), "NIL");
        assert_eq!(address_tuple("nohost"), "((NIL NIL \"nohost\" NIL))");
        assert_eq!(address_tuple("a@b@c"), "((NIL NIL \"a@b\" \"c\"))");
        assert_eq!(address_tuples(&[]), "NIL");
        assert_eq!(
            decode_addresses("[\"a@x\",null]"),
            vec!["a@x".to_string(), String::new()]
        );
        assert_eq!(decode_addresses("[1,\"b@y\"]"), vec!["b@y".to_string()]);
        assert_eq!(decode_addresses("null"), Vec::<String>::new());
    }

    #[test]
    fn rfc7162_parsers_handle_modseq_changedsince_unchangedsince_and_uid_sets() {
        assert_eq!(format_uid_set(&[]), "");
        assert_eq!(format_uid_set(&[5, 1, 2, 3, 5, 9, 10]), "1:3,5,9:10");

        let f = parse_fetch_args("1:* (FLAGS MODSEQ) (CHANGEDSINCE 7 VANISHED)", true).unwrap();
        assert_eq!(f.seq_set, "1:*");
        assert!(f.wants_modseq);
        assert_eq!(f.changed_since, Some(7));
        assert!(f.vanished);
        let f_rev = parse_fetch_args("1:* (FLAGS MODSEQ) (VANISHED CHANGEDSINCE 7)", true).unwrap();
        assert_eq!(f_rev, f);
        assert!(parse_fetch_args("1:* (FLAGS) (CHANGEDSINCE 7 VANISHED)", false).is_err());
        assert!(parse_fetch_args("1:* (FLAGS) (VANISHED)", true).is_err());
        assert!(parse_fetch_args("1:* (FLAGS) (CHANGEDSINCE 0)", true).is_err());
        assert!(parse_fetch_args("1:* (FLAGS) (CHANGEDSINCE -1)", true).is_err());

        // Exact interval subtraction handles huge ranges without truncation.
        let live_rows = vec![
            FetchRow {
                msg: Msg {
                    uid: 10,
                    ..Msg::default()
                },
                ..FetchRow::default()
            },
            FetchRow {
                msg: Msg {
                    uid: 50_000,
                    ..Msg::default()
                },
                ..FetchRow::default()
            },
        ];
        assert_eq!(
            format_uid_ranges(&subtract_live_from_ranges(
                &[r(1, 100_000)],
                &live_rows,
                100_000
            )),
            "1:9,11:49999,50001:100000"
        );

        let s = parse_store_args("1:3 (UNCHANGEDSINCE 9) +FLAGS (\\Seen)").unwrap();
        assert_eq!(s.seq_set, "1:3");
        assert_eq!(s.unchanged_since, Some(9));
        assert_eq!(s.op, "+FLAGS");
        assert_eq!(s.flags, "(\\Seen)");
        assert!(parse_store_args("1 (UNCHANGEDSINCE nope) +FLAGS (\\Seen)").is_err());

        let p = parse_search_query("MODSEQ 12", 3).unwrap();
        assert_eq!(p.clause, "COALESCE(m.imap_modseq, 1) >= $3::bigint");
        assert_eq!(p.params, ["12"]);
        assert!(p.has_modseq);
        let p = parse_search_query("MODSEQ \"/flags/\\seen\" all 15", 3).unwrap();
        assert_eq!(p.clause, "COALESCE(m.imap_modseq, 1) >= $3::bigint");
        assert_eq!(p.params, ["15"]);
        assert!(p.has_modseq);

        // RFC 7162 §3.2.5.2 strict ascending seq-match-data & lower-UID bounding
        assert_eq!(
            parse_strict_ascending_set_no_star("1:3,5,8:9"),
            Some((vec![r(1, 3), r(5, 5), r(8, 9)], 6))
        );
        for bad in [
            "",
            "1:*",
            "3:1",
            "2,1",
            "1:3,3:5",
            "0",
            "1,1",
            "+1",
            "-1",
            "1:+2",
            "4294967296",
        ] {
            assert!(
                parse_strict_ascending_set_no_star(bad).is_none(),
                "must reject {bad:?}"
            );
        }
        let aligned_rows: Vec<FetchRow> = [10, 20, 40]
            .iter()
            .enumerate()
            .map(|(i, &uid)| FetchRow {
                msg: Msg {
                    id: uid,
                    uid,
                    seq: i as i64 + 1,
                    ..Msg::default()
                },
                ..FetchRow::default()
            })
            .collect();
        assert_eq!(
            compute_qresync_aligned_uid_floor(
                &[r(1, 3)],
                &[r(10, 10), r(20, 20), r(30, 30)],
                &aligned_rows,
            ),
            20
        );
        assert_eq!(
            compute_qresync_aligned_uid_floor(&[r(1, 2)], &[r(5, 5), r(10, 10)], &aligned_rows,),
            0
        );
    }
}

#[cfg(test)]
mod proptest_parser_tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn cfg() -> ProptestConfig {
        ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0015),
            ..ProptestConfig::default()
        }
    }

    #[test]
    fn search_tokenizer_handles_escaped_multibyte_utf8_without_panic() {
        // Regression from proptest shrunk counterexample: "\"\\\u{d81}" (byte-split panic).
        assert!(parse_search_query("\"\\\u{d81}", 1).is_err());
        let parsed = parse_search_query("SUBJECT \"\\\u{d81}\"", 1)
            .expect("closed quoted UTF-8 escape must parse");
        assert_eq!(parsed.params, vec!["%\u{d81}%".to_string()]);
    }

    proptest! {
        #![proptest_config(cfg())]

        #[test]
        fn imap_message_command_parsers_never_panic_on_arbitrary_strings(
            raw in "\\PC{0,256}",
            is_uid in any::<bool>(),
        ) {
            let _ = parse_search_query(&raw, 1);
            let _ = parse_fetch_args(&raw, is_uid);
            let _ = parse_store_args(&raw);
            let _ = parse_body_section(&raw);
            let _ = parse_imap_date(&raw);
        }
    }
}
