//! FETCH, SEARCH, STORE and UID commands over the selected tag (#344).
use crate::fetch_body_budget_guard::{MAX_MIME_DEPTH, MAX_SECTIONS, MAX_WINDOW_BYTES};
use crate::session::{query_vanished_uids_in_tx, BlobReader, Session};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::{CommandOutcome, MailboxTx, Param, ReadOnly, ReadWrite, StatementFailure, Type};
use sha2::{Digest as _, Sha256};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};

/// Bound for the one STORE transaction.
const STORE_DEADLINE: Duration = Duration::from_secs(30);
const STAR: i64 = -1;
const MAX_WIRE: usize = crate::connection_budget::MAX_LITERAL_BYTES as usize;
const MAX_FETCH: usize = MAX_WINDOW_BYTES as usize;
const MAX_HEADER: usize = 64 * 1024;
const MAX_PARTS: usize = 1024;
const MAX_PROJECTED_ROWS: usize = 100_000;
const MAX_STORE_TARGETS: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Range {
    pub(crate) lo: i64,
    pub(crate) hi: i64,
}

pub(crate) fn valid_uid(value: i64) -> bool {
    (1..=i64::from(u32::MAX)).contains(&value)
}

/// IMAP nz-number excludes signs and leading zeroes even in a range.
pub(crate) fn parse_nz_u32(token: &str) -> Option<i64> {
    if token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<u32>().ok().map(i64::from)
}

pub(crate) fn parse_number64(token: &str) -> Option<i64> {
    if !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

/// All commands share one sequence-set grammar. Rejecting the entire
/// selection prevents partial STORE, MOVE or COPY on malformed input.
pub(crate) fn parse_seq_set(seq: &str) -> Vec<Range> {
    sequence_set(seq).unwrap_or_default()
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
    if seq.contains('*') {
        return None;
    }
    sequence_set(seq)
}

/// RFC 7162 §3.2.5.2 strict ascending sequence/UID set parser (no `*`):
/// every item must be `<n>` or `<lo>:<hi>` with strictly ASCII-digit `u32`
/// values `1 <= lo <= hi`, items must be strictly ascending (`lo > prev_hi`),
/// and returns `(ranges, exact_cardinality)`.
pub(crate) fn parse_strict_ascending_set_no_star(s: &str) -> Option<(Vec<Range>, u64)> {
    let out = parse_uid_set_strict_no_star(s)?;
    let mut prev_hi: i64 = 0;
    let mut total: u64 = 0;
    for &Range { lo, hi } in &out {
        if hi < lo || lo <= prev_hi {
            return None;
        }
        let span = u64::try_from(hi.checked_sub(lo)?).ok()?.checked_add(1)?;
        total = total.checked_add(span)?;
        prev_hi = hi;
    }
    Some((out, total))
}

/// RFC 7162 §3.2.5.2 `seq-match-data` lower-UID bounding: walks `(seq, uid)`
/// pairs in lockstep from `seq_ranges` and `uid_ranges` (which must be strictly
/// ascending and equal-cardinality) against the projected sequence positions.
/// Returns the highest aligned UID or zero if the first pair mismatched.
/// Vanished UIDs through this floor were already absent from the client view.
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
    let mut projected = rows.iter();
    while si < seq_ranges.len() && ui < uid_ranges.len() {
        let seq = seq_ranges[si].lo.saturating_add(s_off);
        let uid = uid_ranges[ui].lo.saturating_add(u_off);
        let Some(row) = projected.find(|row| row.msg.seq >= seq) else {
            break;
        };
        if row.msg.seq != seq || row.msg.uid != uid {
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

/// Subtract live UIDs from requested intervals within the allocation boundary.
/// A pruned journal cannot make future UIDs count as expunged.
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
            hi = hi.min(star_uid);
            (lo <= hi).then_some((lo, hi))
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

pub(crate) fn range_membership(ranges: &[Range], star: i64) -> impl Fn(i64) -> bool {
    let resolve = |v: i64| if v == STAR { star } else { v };
    // Normalize once. A long sequence set must not rescan every range
    // for each message in a large mailbox.
    let mut intervals: Vec<_> = ranges
        .iter()
        .map(|r| {
            let (lo, hi) = (resolve(r.lo), resolve(r.hi));
            (lo.min(hi), lo.max(hi))
        })
        .collect();
    intervals.sort_unstable();
    let mut high = 0;
    for (_, end) in &mut intervals {
        high = high.max(*end);
        *end = high;
    }
    move |key| {
        let pos = intervals.partition_point(|&(lo, _)| lo <= key);
        pos > 0 && key <= intervals[pos - 1].1
    }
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
    let contains = range_membership(ranges, star);
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for m in msgs {
        if is_uid && m.uid <= 0 {
            continue;
        }
        let key = if is_uid { m.uid } else { m.seq };
        if contains(key) && seen.insert(m.id) {
            out.push(m.clone());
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
    let op = op.to_ascii_uppercase();
    let silent = op.ends_with(".SILENT");
    let op = op.strip_suffix(".SILENT").unwrap_or(&op);
    let mut d = Delta::default();
    match op {
        "+FLAGS" => d.add = true,
        "-FLAGS" => d.remove = true,
        "FLAGS" => d.replace = true,
        _ => return Err("BAD Unknown STORE operator"),
    }
    let flags = if let Some(inner) = flags.strip_prefix('(') {
        inner.strip_suffix(')').ok_or("BAD Invalid flag list")?
    } else {
        flags
    };
    if flags.contains(['(', ')']) || flags.starts_with(' ') || flags.ends_with(' ') {
        return Err("BAD Invalid flag list");
    }
    for f in flags.split_ascii_whitespace() {
        match f.to_ascii_uppercase().as_str() {
            "\\SEEN" => d.seen = true,
            "\\FLAGGED" => d.flagged = true,
            "\\ANSWERED" => d.answered = true,
            "\\DRAFT" => d.draft = true,
            "\\DELETED" => d.deleted = true,
            _ => return Err("BAD Unsupported flag"),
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
    let s = s.replace(['\r', '\n'], " ");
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
    let (_, parsed) = setjoin_mime::parse_from(addr.as_bytes());
    let value = std::str::from_utf8(&parsed)
        .ok()
        .filter(|address| !address.is_empty())
        .unwrap_or(addr);
    let (local, host) = split_address(value);
    format!("((NIL NIL {} {}))", quote(local), quote(host))
}

#[derive(Debug, PartialEq, Eq)]
struct Recipient {
    email: String,
    name: String,
}

// Only phrase and text fields can carry RFC 2047 encoded words. IMAP4rev1
// quoted strings are seven-bit, even when storage holds decoded UTF-8.
fn envelope_text(value: &str, rev2_enabled: bool) -> String {
    if rev2_enabled || value.is_ascii() {
        return quote(value);
    }
    let clean = value.replace(['\r', '\n'], " ");
    let mut rest = clean.as_str();
    let mut encoded = String::from("\"");
    while !rest.is_empty() {
        // RFC 2047 §§2 and 5 limit a word to 75 characters and forbid
        // splitting a character. 45 octets give 60 Base64 bytes plus 12
        // delimiters and charset bytes. Unfold adjacent words with one SP.
        let (word, tail) = rest.split_at(rest.floor_char_boundary(45));
        encoded.push_str("=?UTF-8?B?");
        STANDARD.encode_string(word, &mut encoded);
        encoded.push_str("?=");
        if !tail.is_empty() {
            encoded.push(' ');
        }
        rest = tail;
    }
    encoded.push('"');
    encoded
}

fn envelope_address(name: &str, email: &str, rev2_enabled: bool) -> String {
    let (local, host) = split_address(email);
    format!(
        "({} NIL {} {})",
        envelope_text(name, rev2_enabled),
        quote(local),
        quote(host)
    )
}

fn address_tuples(addrs: &[Recipient], rev2_enabled: bool) -> String {
    if addrs.is_empty() {
        return "NIL".into();
    }
    let mut out = String::from("(");
    for addr in addrs {
        out.push_str(&envelope_address(&addr.name, &addr.email, rev2_enabled));
    }
    out.push(')');
    out
}

// Cache-only messages have always used bare addresses in their synthetic
// headers. Display names belong to ENVELOPE and must not shift BODY offsets.
fn recipient_emails(recipients: &[Recipient]) -> String {
    recipients
        .iter()
        .map(|recipient| recipient.email.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Preserve legacy strings and null slots alongside named recipient objects.
/// Skip malformed elements without losing the other recipients (#227).
fn decode_addresses(text: &str) -> Vec<Recipient> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let (email, name) = match item {
                serde_json::Value::String(s) => (s.as_str(), None),
                serde_json::Value::Object(o) => (
                    o.get("email")?.as_str()?,
                    o.get("name").and_then(serde_json::Value::as_str),
                ),
                serde_json::Value::Null => ("", None),
                _ => return None,
            };
            let name = name.filter(|s| !email.is_empty() && !s.chars().any(char::is_control));
            Some(Recipient {
                email: email.to_owned(),
                name: name.unwrap_or_default().to_owned(),
            })
        })
        .collect()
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
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i].is_ascii_control() {
            return Err("BAD Invalid SEARCH separator");
        }
        if i > 0 && !matches!(bytes[i - 1], b' ' | b'(') && bytes[i] != b')' {
            return Err(if bytes[i] == b'"' {
                "BAD Unexpected string where SEARCH key expected"
            } else {
                "BAD Invalid SEARCH separator"
            });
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
                    && !bytes[i].is_ascii_control()
                    && !matches!(bytes[i], b' ' | b'(' | b')' | b'"')
                {
                    i += 1;
                }
                out.push(SearchTok::Atom(args[start..i].to_string()));
            }
        }
    }
    Ok(out)
}

/// Parse an IMAP calendar date (`[D]D-Mon-YYYY`, RFC 9051 §9) into ISO `YYYY-MM-DD`.
pub(crate) fn parse_imap_date(raw: &str, min_year: u32) -> Option<String> {
    let mut parts = raw.split('-');
    let day_s = parts.next()?;
    let mon_s = parts.next()?;
    let year_s = parts.next()?;
    if parts.next().is_some()
        || !(1..=2).contains(&day_s.len())
        || year_s.len() != 4
        || !day_s
            .bytes()
            .chain(year_s.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let day: u32 = day_s.parse().ok()?;
    let year: u32 = year_s.parse().ok()?;
    if !(1..=31).contains(&day) || !(min_year..=9999).contains(&year) {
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

/// RFC 9051 sequence-set with positive numbers and the wildcard.
fn sequence_set(raw: &str) -> Option<Vec<Range>> {
    if raw.is_empty() {
        return None;
    }
    let atom = |s: &str| -> Option<i64> {
        if s == "*" {
            return Some(STAR);
        }
        parse_nz_u32(s)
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

mod search_headers;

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
    headers: Option<search_headers::Plan>,
    params: Vec<String>,
    has_modseq: bool,
    // An explicit RETURN () requests ESEARCH ALL even on a rev1 connection.
    return_opts: Option<SearchReturnOpts>,
}

struct SearchParser {
    tokens: Vec<SearchTok>,
    headers: search_headers::Plan,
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

    fn next_atom(&mut self) -> Result<&str, &'static str> {
        let Some(SearchTok::Atom(atom)) = self.tokens.get(self.pos) else {
            return Err("BAD Expected atom in SEARCH");
        };
        self.pos += 1;
        Ok(atom)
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
            self.headers.and(clauses.len());
            Ok(clauses.join(" AND "))
        }
    }

    fn parse_key(&mut self) -> Result<String, &'static str> {
        if self.depth >= MAX_SEARCH_DEPTH {
            return Err("BAD SEARCH expression too deeply nested");
        }
        self.depth += 1;
        let before = self.headers.len();
        let result = self.parse_key_inner();
        self.depth -= 1;
        let clause = result?;
        // Groups, operators and reply fields already recorded their inputs.
        if before == self.headers.len() {
            self.headers.sql(&clause);
        }
        Ok(clause)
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
                    "UNSEEN" => Ok("m.is_read = FALSE".into()),
                    "DELETED" => Ok("m.is_deleted = TRUE".into()),
                    "UNDELETED" => Ok("m.is_deleted = FALSE".into()),
                    "ANSWERED" => Ok("m.is_answered = TRUE".into()),
                    "UNANSWERED" => Ok("m.is_answered = FALSE".into()),
                    "FLAGGED" => Ok("m.is_flagged = TRUE".into()),
                    "UNFLAGGED" => Ok("m.is_flagged = FALSE".into()),
                    "DRAFT" => Ok("m.is_draft = TRUE".into()),
                    "UNDRAFT" => Ok("m.is_draft = FALSE".into()),
                    // RFC 3501 §6.4.4 defines NEW as RECENT AND UNSEEN.
                    "RECENT" | "NEW" => Ok("FALSE".into()),
                    "NOT" => {
                        let inner = self.parse_key()?;
                        self.headers.not();
                        Ok(format!("NOT ({inner})"))
                    }
                    "OR" => {
                        let left = self.parse_key()?;
                        let right = self.parse_key()?;
                        self.headers.or();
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
                        // An empty HEADER term matches even a stored empty value.
                        // Coalesce the match so NOT includes rows with no such field.
                        match field.as_str() {
                            "MESSAGE-ID" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!("COALESCE(m.message_id, '') ILIKE ${n} ESCAPE '\\'"))
                            }
                            "SUBJECT" => {
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!("COALESCE(m.subject ILIKE ${n} ESCAPE '\\', FALSE)"))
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
                            "IN-REPLY-TO" | "REFERENCES" | "REPLY-TO" => {
                                let column = match field.as_str() {
                                    "IN-REPLY-TO" => "m.in_reply_to",
                                    "REFERENCES" => "m.references_hdr",
                                    _ => "m.reply_to",
                                };
                                self.headers.header(field, &val);
                                let n = self.push_param(format!("%{}%", escape_like(&val)));
                                Ok(format!(
                                    "CASE WHEN m.original IS NULL THEN \
                                       COALESCE({column} ILIKE ${n} ESCAPE '\\', FALSE) END"
                                ))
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
                        let Some(sz) = parse_number64(self.next_atom()?) else {
                            return Err("BAD Invalid size in SEARCH");
                        };
                        let n = self.push_param(sz.to_string());
                        let op = if key == "LARGER" { ">" } else { "<" };
                        Ok(format!("COALESCE(m.size_bytes, 0) {op} ${n}::bigint"))
                    }
                    "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" => {
                        let raw = self.next_string()?;
                        let (col, min_year) = if key.starts_with("SENT") {
                            (
                                "(COALESCE(m.sent_at, m.received_at) AT TIME ZONE 'UTC')::date",
                                1900,
                            )
                        } else {
                            (
                                "COALESCE(m.imap_internal_date, m.received_at AT TIME ZONE 'UTC')::date",
                                1,
                            )
                        };
                        let Some(iso) = parse_imap_date(&raw, min_year) else {
                            return Err("BAD Invalid date in SEARCH");
                        };
                        let n = self.push_param(iso);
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
                        let Some(ranges) = sequence_set(self.next_atom()?) else {
                            return Err("BAD Invalid UID set in SEARCH");
                        };
                        self.headers.ranges += ranges.len();
                        let cond = seq_ranges_sql("m.effective_uid", "m.max_uid", &ranges);
                        Ok(format!("(m.effective_uid > 0 AND {cond})"))
                    }
                    "MODSEQ" => {
                        // RFC 7162 §3.1.5: MODSEQ [<entry-name> <entry-type-req>] <mod-sequence-valzer>
                        self.has_modseq = true;
                        if matches!(self.tokens.get(self.pos), Some(SearchTok::Quoted(_))) {
                            self.pos += 1;
                            let kind = self.next_atom()?.to_ascii_uppercase();
                            if !matches!(kind.as_str(), "ALL" | "PRIV" | "SHARED") {
                                return Err("BAD Invalid MODSEQ entry type");
                            }
                        }
                        let Some(val) = parse_number64(self.next_atom()?) else {
                            return Err("BAD Invalid MODSEQ value in SEARCH");
                        };
                        let n = self.push_param(val.to_string());
                        Ok(format!("COALESCE(m.imap_modseq, 1) >= ${n}::bigint"))
                    }
                    _ => {
                        if let Some(ranges) = sequence_set(&atom) {
                            self.headers.ranges += ranges.len();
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
        headers: search_headers::Plan::default(),
        pos: 0,
        next_param: first,
        params: Vec::new(),
        has_modseq: false,
        depth: 0,
    };
    let mut return_opts = None;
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
            let SearchTok::Atom(opt) = tok else {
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
        return_opts = Some(opts);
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
        headers: parser.headers.finish()?,
        params: parser.params,
        has_modseq: parser.has_modseq,
        return_opts,
    })
}

fn format_search_response(
    tag: &str,
    is_uid: bool,
    opts: Option<SearchReturnOpts>,
    nums: &[i64],
    max_modseq: Option<i64>,
) -> String {
    let max_modseq = max_modseq.filter(|_| !nums.is_empty());
    let Some(opts) = opts else {
        let mut response = String::from("SEARCH");
        for n in nums {
            response.push(' ');
            response.push_str(&n.to_string());
        }
        if let Some(m) = max_modseq {
            response.push_str(&format!(" (MODSEQ {m})"));
        }
        return response;
    };
    let mut response = format!("ESEARCH (TAG {})", quote(tag));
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
    if let Some(m) = max_modseq {
        response.push_str(&format!(" MODSEQ {m}"));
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
                |_| Ok(()),
            )
            .await;
    }

    pub(crate) async fn uid_command(&mut self, tag: &str, args: &str) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        // Only peel off the subcommand. Whitespace inside quoted mailbox
        // names and search values belongs to the command-specific parser.
        let Some((command, rest)) = args.split_once(' ') else {
            self.reply(tag, "BAD Missing arguments");
            return;
        };
        let rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            self.reply(tag, "BAD Missing arguments");
            return;
        }
        match command.to_ascii_uppercase().as_str() {
            "FETCH" => self.fetch(tag, rest, true).await,
            "SEARCH" => self.search(tag, true, rest).await,
            "STORE" => self.store(tag, true, rest).await,
            "COPY" => self.transfer(tag, rest, true, false).await,
            "MOVE" => self.transfer(tag, rest, true, true).await,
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
        let activate_condstore =
            !self.condstore_enabled && (req.wants_modseq || req.changed_since.is_some());
        let (Some(tx_factory), Some(read_cap)) = (self.tx_factory(), self.read_cap()) else {
            self.reply(tag, "NO Server error");
            return;
        };
        let (tag_id, mailbox_id, membership) = (
            self.tag_id,
            read_cap.mailbox().get(),
            self.use_membership_uid,
        );
        let Ok(mut tx) = tx_factory.begin_mailbox_read_repeatable(&read_cap).await else {
            self.reply(tag, "NO Server error");
            return;
        };
        let snapshot = async {
            require_live_folder(&mut tx, tag_id).await?;
            let highest = if activate_condstore {
                let rows = tx
                    .query(
                        "SELECT imap_mailbox_highestmodseq($1)::bigint",
                        &[(&mailbox_id, Type::INT8)],
                    )
                    .await?;
                let row = rows.first().ok_or_else(|| failure("missing HIGHESTMODSEQ"))?;
                let state = row
                    .try_get::<_, i64>(0)
                    .map_err(|_| failure("invalid HIGHESTMODSEQ"))?;
                Some(state.max(1))
            } else {
                None
            };
            let mut fallback_star = None;
            let mut vanished = if let (true, Some(since)) = (req.vanished, req.changed_since) {
                let uid_bounds = tx
                    .query(
                        "SELECT GREATEST(COALESCE(t.imap_uid_next, 1) - 1, \
                           COALESCE((SELECT MAX(mt.imap_uid) FROM message_tags mt \
                            WHERE mt.tag_id = t.id AND mt.is_primary), 0))::bigint, \
                         GREATEST( \
                           COALESCE((SELECT MAX(t2.imap_uid_next) FROM tags t2 WHERE t2.mailbox_id = t.mailbox_id), 1) - 1, \
                           COALESCE((SELECT MAX(m2.imap_uid) FROM messages m2 WHERE m2.mailbox_id = t.mailbox_id), 0), \
                           COALESCE((SELECT MAX(j.imap_uid) FROM jmap_changes_journal j WHERE j.mailbox_id = t.mailbox_id AND j.datatype = 'email'), 0) \
                         )::bigint \
                         FROM tags t WHERE t.id = $1 AND t.mailbox_id = $2",
                        &[(&tag_id, Type::INT8), (&mailbox_id, Type::INT8)],
                    )
                    .await?;
                let bounds = uid_bounds.first().ok_or_else(|| failure("missing UID bounds"))?;
                let tag_max_uid = bounds.try_get::<_, i64>(0)
                    .map_err(|_| failure("invalid next UID"))?.max(0);
                let mailbox_max_uid = bounds.try_get::<_, i64>(1)
                    .map_err(|_| failure("invalid maximum UID"))?.max(0);
                let star_uid = tag_max_uid.max(if membership { 0 } else { mailbox_max_uid });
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
                if resync_required {
                    fallback_star = Some(star_uid);
                    None
                } else {
                    (!vanished.is_empty()).then(|| format_uid_set(&vanished))
                }
            } else {
                None
            };
            // A pruned journal needs only the live UIDs in the requested
            // intervals. The ordinary path projects actual changes directly.
            let mut matched = read_fetch_rows_in_tx(
                &mut tx,
                tag_id,
                membership,
                Some(&ranges),
                is_uid,
                req.changed_since.filter(|_| fallback_star.is_none()),
            )
            .await?;
            if let Some(star_uid) = fallback_star {
                let missing = subtract_live_from_ranges(&ranges, &matched, star_uid);
                vanished = (!missing.is_empty()).then(|| format_uid_ranges(&missing));
                matched.retain(|row| req.changed_since.is_none_or(|since| row.msg.modseq > since));
            }
            let body = req.items.iter().any(FetchItem::needs_body);
            let sections = req.items.iter().filter(|item| item.needs_body()).count();
            if sections.saturating_mul(matched.len()) > MAX_SECTIONS
                || req.items.len().saturating_mul(matched.len()) > MAX_PROJECTED_ROWS * 8
            {
                return Err(failure("too many FETCH body sections"));
            }
            let bodies = if !matched.is_empty()
                && (body || req.items.iter().any(FetchItem::needs_headers))
            {
                read_fetch_bodies(&mut tx, mailbox_id, tag_id, &mut matched, body).await?
            } else {
                Vec::new()
            };
            Ok::<_, StatementFailure>((matched, bodies, vanished, highest))
        }
        .await;
        let (Ok((mut matched, bodies, vanished, highest)), Ok(())) = (snapshot, tx.finish().await)
        else {
            self.reply(tag, "NO Server error");
            return;
        };
        // Release the database connection before object I/O. A failed read
        // must still precede every implicit \Seen write and every reply.
        if !bodies.is_empty() {
            let load = load_fetch_bodies(self.server.blob_reader.as_deref(), &mut matched, bodies);
            if !matches!(
                tokio::time::timeout(Duration::from_secs(30), load).await,
                Ok(Ok(()))
            ) {
                self.reply(tag, "NO Server error");
                return;
            }
        }
        let include_modseq =
            req.wants_modseq || req.changed_since.is_some() || self.condstore_enabled;
        // Prepare *every* byte before the implicit write. During preparation a
        // pending MODSEQ gets its maximum decimal width, compacted after commit.
        let mut reply = FetchReply::new(MAX_FETCH, self.rev2_enabled);
        if let Some(hms) = highest {
            reply.append(format!("* OK [HIGHESTMODSEQ {hms}] Highest\r\n").as_bytes());
        }
        if let Some(formatted) = vanished {
            reply.append(format!("* VANISHED (EARLIER) {formatted}\r\n").as_bytes());
        }
        let mut items = req.items;
        if is_uid && !items.contains(&FetchItem::Uid) {
            items.insert(0, FetchItem::Uid);
        }
        let mut unread = Vec::new();
        for row in &matched {
            let set_seen = !self.read_only
                && !row.msg.read
                && items.iter().any(|item| item.sets_seen(&row.mime));
            if set_seen {
                unread.push(row.msg.clone());
            }
            if reply.row(row, &items, set_seen, include_modseq).is_err() {
                self.reply(tag, "NO FETCH response too large");
                return;
            }
        }
        reply.append(format!("{tag} OK FETCH completed\r\n").as_bytes());
        if reply.overflow {
            self.reply(tag, "NO FETCH response too large");
            return;
        }
        let seen = if unread.is_empty() {
            std::collections::HashMap::new()
        } else if let Some(updated) = self.mark_fetched_seen(unread).await {
            updated
        } else {
            self.reply(tag, "NO Server error");
            return;
        };
        if let Some(hms) = highest {
            self.condstore_enabled = true;
            self.selected_highest_modseq = Some(hms);
        }
        if include_modseq {
            for row in &matched {
                let state = seen.get(&row.msg.id).unwrap_or(&row.msg).modseq;
                self.selected_highest_modseq = Some(
                    self.selected_highest_modseq
                        .map_or(state, |old| old.max(state)),
                );
            }
        }
        let Some(bytes) = reply.finish(&seen) else {
            self.reply(tag, "NO Server error");
            return;
        };
        if self.out.is_empty() {
            self.out = bytes;
        } else {
            self.out.extend_from_slice(&bytes);
        }
        self.audit("imap_fetch").await;
    }

    async fn mark_fetched_seen(
        &self,
        mut unread: Vec<Msg>,
    ) -> Option<std::collections::HashMap<i64, Msg>> {
        let (tx_factory, mutate_cap) = (self.tx_factory()?, self.mutate_cap()?);
        let mailbox = mutate_cap.mailbox().get();
        let tag_id = self.tag_id;
        let mut patch = serde_json::Map::new();
        for msg in &mut unread {
            msg.read = true;
            patch.insert(
                msg.id.to_string(),
                serde_json::json!({ "keywords": { "$seen": true } }),
            );
        }
        let patch = serde_json::Value::Object(patch);
        let envelope = self.mailbox_envelope(&mutate_cap, patch.to_string().as_bytes());
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + STORE_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| {
                    tx.execute(
                        "SELECT id FROM mailboxes WHERE id = $1 FOR UPDATE",
                        &[(&mailbox, Type::INT8)],
                    )
                    .await?;
                    crate::hierarchy::Tree::write(tx).await?.selected(tag_id)?;
                    let locked = locked_flags(tx, mailbox, tag_id, &unread).await?;
                    if locked
                        .iter()
                        .zip(&unread)
                        .any(|(now, old)| now.modseq != old.modseq)
                    {
                        return Err(failure("stale FETCH selection"));
                    }
                    update_keywords(tx, mailbox, &patch).await?;
                    verify_stored_flags(tx, mailbox, tag_id, &mut unread).await
                },
            )
            .await;
        match outcome {
            CommandOutcome::Committed(()) => Some(unread.into_iter().map(|m| (m.id, m)).collect()),
            _ => None,
        }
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
        let Some((nums, max_modseq)) = self.read_search_matches(&parsed, is_uid).await else {
            self.reply(tag, "NO Server error");
            return;
        };
        if parsed.has_modseq {
            self.activate_condstore().await;
        }
        let response = format_search_response(
            tag,
            is_uid,
            parsed
                .return_opts
                .or_else(|| self.rev2_enabled.then(SearchReturnOpts::default)),
            &nums,
            max_modseq.filter(|_| parsed.has_modseq),
        );
        self.reply("*", &response);
        self.reply(tag, "OK SEARCH completed");
    }

    /// Compute MODSEQ over exactly the returned UIDs or sequence numbers.
    async fn read_search_matches(
        &self,
        parsed: &ParsedSearch,
        is_uid: bool,
    ) -> Option<(Vec<i64>, Option<i64>)> {
        let tx_factory = self.tx_factory()?;
        let read_cap = self.read_cap()?;
        let mailbox = read_cap.mailbox().get();
        let uid = self.uid_column();
        let folder = format!(
            "SELECT m.id, m.mailbox_id, m.received_at, m.sent_at, m.subject, m.from_addr, m.raw_ref, \
                    m.imap_internal_date, m.to_addrs, m.cc_addrs, m.bcc_addrs, \
                    COALESCE(m.imap_append_message_id, m.message_id) AS message_id, m.in_reply_to, \
                    m.references_hdr, m.reply_to, m.body_text, m.body_html, m.size_bytes, \
                    m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
                    m.imap_modseq, \
                    COALESCE({uid}, 0)::bigint AS effective_uid, \
                    ROW_NUMBER() OVER (ORDER BY {uid} NULLS LAST, m.id)::bigint AS seq_num, \
                    COUNT(*) OVER ()::bigint AS max_seq, \
                    COALESCE(MAX({uid}) OVER (), 0)::bigint AS max_uid \
             FROM messages m \
             JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
             WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE"
        );
        let sql = match &parsed.headers {
            Some(plan) => plan.query(&folder, &parsed.clause, is_uid, MAX_FETCH),
            None => format!(
                "SELECT m.effective_uid, m.seq_num, COALESCE(m.imap_modseq, 1)::bigint \
                 FROM ({folder}) m WHERE ({clause}) ORDER BY m.seq_num",
                clause = parsed.clause
            ),
        };
        let mut params: Vec<Param<'_>> = vec![(&self.tag_id, Type::INT8), (&mailbox, Type::INT8)];
        for value in &parsed.params {
            params.push((value, Type::TEXT));
        }
        let mut tx = tx_factory
            .begin_mailbox_read_repeatable(&read_cap)
            .await
            .ok()?;
        let snapshot = async {
            require_live_folder(&mut tx, self.tag_id).await?;
            tx.query(&sql, &params).await
        }
        .await;
        tx.finish().await.ok()?;
        let rows = snapshot.ok()?;
        // As in FETCH, release the snapshot before reading verified objects.
        // Never publish a prefix of the result on a late read failure.
        let resolve = async {
            let mut out = Vec::with_capacity(rows.len());
            let mut max_modseq: Option<i64> = None;
            let mut first_modseq = None;
            let mut last_modseq = None;
            let mut remaining = MAX_FETCH;
            for row in &rows {
                let row_uid = row.try_get::<_, i64>(0).ok()?;
                if is_uid && row_uid <= 0 {
                    continue;
                }
                let row_seq = row.try_get::<_, i64>(1).ok()?;
                let ms = row.try_get::<_, i64>(2).ok()?.max(1);
                if let Some(plan) = &parsed.headers {
                    if !plan
                        .matches(row, self.server.blob_reader.as_deref(), &mut remaining)
                        .await?
                    {
                        continue;
                    }
                }
                out.push(if is_uid { row_uid } else { row_seq });
                first_modseq.get_or_insert(ms);
                last_modseq = Some(ms);
                max_modseq = Some(max_modseq.map_or(ms, |cur| cur.max(ms)));
            }
            // RFC 4731: without ALL or COUNT only the returned endpoints contribute.
            if let Some(opts) = parsed.return_opts.filter(|o| !o.all && !o.count) {
                max_modseq = first_modseq
                    .filter(|_| opts.min)
                    .max(last_modseq.filter(|_| opts.max));
            }
            Some((out, max_modseq))
        };
        tokio::time::timeout(Duration::from_secs(30), resolve)
            .await
            .ok()?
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
        let activate_condstore = req.unchanged_since.is_some() && !self.condstore_enabled;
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
        if activate_condstore {
            let hms = result.before_modseq;
            self.condstore_enabled = true;
            self.selected_highest_modseq = Some(hms);
            self.reply("*", &format!("OK [HIGHESTMODSEQ {hms}] Highest"));
        }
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

// Membership and actor must both still be live in this repeatable snapshot.
// In particular a stale ReadCapability or a send-only grant cannot authorize
// the VANISHED journal, SEARCH, message metadata or an object-store read.
pub(crate) async fn require_live_folder(
    tx: &mut MailboxTx<ReadOnly>,
    tag: i64,
) -> Result<(), StatementFailure> {
    crate::hierarchy::Tree::require_selected_read(tx, tag).await
}

// Number the complete folder (including unexpunged marks) and resolve both
// forms of '*' before applying ranges or CHANGEDSINCE. Only the selected,
// ordered rows and one overflow sentinel cross the database boundary.
// The tag and requested spans are constant for this snapshot. Scalar
// subqueries keep PostgreSQL from rebuilding the ranges per numbered row.
const FOLDER_SNAPSHOT_SQL: &str = "\
    SELECT * FROM ( \
    WITH folder AS ( \
      SELECT m.id, m.received_at, CASE WHEN $3 THEN mt.imap_uid ELSE m.imap_uid END AS uid, \
             m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
             GREATEST(COALESCE(m.imap_modseq,1),1)::bigint AS modseq \
      FROM messages m \
      JOIN message_tags mt ON (mt.message_id,mt.received_at)=(m.id,m.received_at) \
      WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary \
        AND EXISTS (SELECT 1 FROM tags t WHERE t.id = $1 AND t.mailbox_id = $2 AND t.imap_expose) \
    ), numbered AS MATERIALIZED ( \
      SELECT *, row_number() OVER (ORDER BY uid NULLS LAST, id, received_at) AS seq \
      FROM folder \
    ), last_position AS MATERIALIZED ( \
      SELECT MAX(CASE WHEN $4 THEN uid ELSE seq END) AS star FROM numbered \
    ), bounds AS ( \
      SELECT COALESCE(NULLIF(r.lo,-1),(SELECT star FROM last_position)) AS lo, \
             COALESCE(NULLIF(r.hi,-1),(SELECT star FROM last_position)) AS hi \
      FROM unnest($5::bigint[], $6::bigint[]) r(lo,hi) \
    ), requested AS ( \
      SELECT range_agg(int8range(least(lo,hi),greatest(lo,hi),'[]')) AS spans FROM bounds \
    ) \
    SELECT n.id,n.uid,n.is_read,n.is_flagged,n.is_answered,n.is_draft,n.is_deleted,n.modseq,n.seq \
    FROM numbered n \
    WHERE (NOT $4 OR n.uid > 0) \
      AND (cardinality($5::bigint[]) = 0 OR (CASE WHEN $4 THEN n.uid ELSE n.seq END) <@ (SELECT spans FROM requested)) \
      AND ($7::bigint IS NULL OR n.modseq > $7) \
    ) AS projected ORDER BY projected.seq LIMIT $8";

fn decode_snapshot(rows: &[setjoin_pg::Row], limit: usize) -> Result<Vec<Msg>, StatementFailure> {
    if rows.len() > limit {
        return Err(failure("IMAP projection too large"));
    }
    let mut ids = std::collections::HashSet::with_capacity(rows.len());
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let bad = |_| failure("invalid IMAP row");
        let id = row.try_get(0).map_err(bad)?;
        if !ids.insert(id) {
            return Err(failure("ambiguous IMAP identity"));
        }
        out.push(Msg {
            id,
            uid: row.try_get::<_, Option<i64>>(1).map_err(bad)?.unwrap_or(0),
            seq: row.try_get(8).map_err(bad)?,
            read: row.try_get(2).map_err(bad)?,
            flagged: row.try_get(3).map_err(bad)?,
            answered: row.try_get(4).map_err(bad)?,
            draft: row.try_get(5).map_err(bad)?,
            deleted: row.try_get(6).map_err(bad)?,
            modseq: row.try_get(7).map_err(bad)?,
        });
    }
    Ok(out)
}

pub(crate) async fn read_fetch_rows_in_tx(
    tx: &mut MailboxTx<ReadOnly>,
    tag_id: i64,
    membership: bool,
    ranges: Option<&[Range]>,
    is_uid: bool,
    changed_since: Option<i64>,
) -> Result<Vec<FetchRow>, StatementFailure> {
    let mailbox_id = tx.mailbox().get();
    let (lo, hi): (Vec<_>, Vec<_>) = ranges
        .unwrap_or_default()
        .iter()
        .map(|r| (r.lo, r.hi))
        .unzip();
    let rows = tx
        .query(
            FOLDER_SNAPSHOT_SQL,
            &[
                (&tag_id, Type::INT8),
                (&mailbox_id, Type::INT8),
                (&membership, Type::BOOL),
                (&is_uid, Type::BOOL),
                (&lo, Type::INT8_ARRAY),
                (&hi, Type::INT8_ARRAY),
                (&changed_since, Type::INT8),
                (&(MAX_PROJECTED_ROWS as i64 + 1), Type::INT8),
            ],
        )
        .await?;
    Ok(decode_snapshot(&rows, MAX_PROJECTED_ROWS)?
        .into_iter()
        .map(|msg| FetchRow {
            msg,
            ..FetchRow::default()
        })
        .collect())
}

#[derive(Default)]
pub(crate) struct FetchRow {
    pub(crate) msg: Msg,
    subject: String,
    from: String,
    to: Vec<Recipient>,
    cc: Vec<Recipient>,
    sender: String,
    date: String,
    internal_date: String,
    message_id: String,
    in_reply_to: String,
    references_hdr: String,
    reply_to: String,
    wire: Vec<u8>,
    mime: MimePart,
}

// Guard octet lengths in PostgreSQL before the driver buffers variable-width
// fields. Body and attachment rows share the selected tag and MVCC snapshot.
const FETCH_BODIES_SQL: &str = "\
    SELECT * FROM ( \
    WITH sizes AS MATERIALIZED ( \
      SELECT m.id, m.received_at, \
             octet_length(m.from_addr)::bigint + COALESCE(octet_length(m.sender_addr),0) \
               + COALESCE(octet_length(m.subject),0) + octet_length(m.to_addrs::text) \
               + octet_length(m.cc_addrs::text) + octet_length(COALESCE(m.imap_append_message_id, m.message_id)) \
               + COALESCE(octet_length(m.references_hdr),0) + COALESCE(octet_length(m.in_reply_to),0) \
               + COALESCE(octet_length(m.reply_to),0) AS headers, \
             CASE WHEN $4 THEN octet_length(m.raw_ref)::bigint \
               + COALESCE(octet_length(m.body_text),0) + COALESCE(octet_length(m.body_html),0) \
               ELSE 0 END AS sources, \
             CASE WHEN $4 THEN GREATEST(octet_length(m.raw_ref),octet_length(m.body_text), \
                                        octet_length(m.body_html)) ELSE 0 END AS largest \
      FROM messages m \
      JOIN message_tags mt ON (mt.message_id,mt.received_at) = (m.id,m.received_at) \
      JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = m.mailbox_id AND t.imap_expose \
      WHERE m.id = ANY($1) AND m.mailbox_id = $2 AND mt.tag_id = $3 AND mt.is_primary \
    ) \
    SELECT m.id, CASE WHEN $4 THEN m.body_text END, CASE WHEN $4 THEN m.body_html END, \
           CASE WHEN $4 THEN m.raw_ref END, \
           COALESCE(m.crypto_type, 'none') IN ('smime-encrypted', 'pgp-encrypted'), \
           m.has_attachments, m.subject, m.from_addr, m.to_addrs::text, m.cc_addrs::text, \
           m.sender_addr, \
           to_char(m.received_at AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS') || ' +0000', \
           to_char(COALESCE(m.imap_internal_date, m.received_at AT TIME ZONE 'UTC'), \
                   'DD-Mon-YYYY HH24:MI:SS') || ' ' || COALESCE(m.imap_internal_zone, '+0000'), \
           COALESCE(m.imap_append_message_id, m.message_id), m.in_reply_to, m.references_hdr, m.reply_to, \
           COALESCE(m.crypto_type, 'none') IN ('smime-signed', 'pgp-signed'), m.size_bytes, \
           s.headers + s.sources \
    FROM sizes s JOIN messages m ON (m.id,m.received_at) = (s.id,s.received_at) \
    WHERE m.mailbox_id = $2 AND s.headers <= $5 AND s.largest <= $6 \
      AND (SELECT sum(headers + sources) FROM sizes) <= $7 \
    ) AS selected_bodies";

const FETCH_ATTACHMENTS_SQL: &str = "\
    SELECT m.id, CASE WHEN octet_length(a.blob_sha256) = 64 THEN a.blob_sha256 END, \
           CASE WHEN octet_length(a.content_type) <= 256 THEN a.content_type END, \
           CASE WHEN octet_length(a.disposition) <= 16 THEN a.disposition END, \
           CASE WHEN COALESCE(octet_length(a.filename),0) <= 1024 THEN COALESCE(a.filename,'') END, \
           CASE WHEN COALESCE(octet_length(a.content_id),0) <= 256 THEN COALESCE(a.content_id,'') END, \
           a.size_bytes \
    FROM messages m JOIN message_tags mt ON (mt.message_id,mt.received_at) = (m.id,m.received_at) \
    JOIN message_attachments a ON (a.message_id,a.received_at) = (m.id,m.received_at) \
    WHERE m.id = ANY($1) AND m.mailbox_id = $2 AND mt.tag_id = $3 AND mt.is_primary \
    ORDER BY m.id, a.id LIMIT $4";

struct FetchBody {
    source: setjoin_pg::Row,
    attachments: Vec<Attachment>,
}

struct Attachment {
    digest: String,
    content_type: String,
    disposition: String,
    filename: String,
    content_id: String,
    size: usize,
}

async fn read_fetch_bodies(
    tx: &mut MailboxTx<ReadOnly>,
    mailbox: i64,
    tag_id: i64,
    matched: &mut [FetchRow],
    body: bool,
) -> Result<Vec<FetchBody>, StatementFailure> {
    let ids: Vec<i64> = matched.iter().map(|row| row.msg.id).collect();
    let rows = tx
        .query(
            FETCH_BODIES_SQL,
            &[
                (&ids, Type::INT8_ARRAY),
                (&mailbox, Type::INT8),
                (&tag_id, Type::INT8),
                (&body, Type::BOOL),
                (&(MAX_HEADER as i64), Type::INT8),
                (&(MAX_WIRE as i64), Type::INT8),
                (&(MAX_FETCH as i64), Type::INT8),
            ],
        )
        .await?;
    let rows = reconcile_rows(
        &ids,
        rows.into_iter().map(|row| {
            let id = row.try_get(0).map_err(|_| failure("invalid body ID"))?;
            Ok((id, row))
        }),
    )?;
    let mut parts = std::collections::HashMap::<i64, Vec<Attachment>>::new();
    if body {
        let attachments = tx
            .query(
                FETCH_ATTACHMENTS_SQL,
                &[
                    (&ids, Type::INT8_ARRAY),
                    (&mailbox, Type::INT8),
                    (&tag_id, Type::INT8),
                    (&(MAX_PARTS as i64 + 1), Type::INT8),
                ],
            )
            .await?;
        if attachments.len() > MAX_PARTS {
            return Err(failure("too many FETCH attachments"));
        }
        for part in attachments {
            let bad = |_| failure("invalid FETCH attachment");
            let id = part.try_get(0).map_err(bad)?;
            let size = usize::try_from(part.try_get::<_, i64>(6).map_err(bad)?)
                .map_err(|_| failure("invalid attachment size"))?;
            parts.entry(id).or_default().push(Attachment {
                digest: part.try_get(1).map_err(bad)?,
                content_type: part.try_get(2).map_err(bad)?,
                disposition: part.try_get(3).map_err(bad)?,
                filename: part.try_get(4).map_err(bad)?,
                content_id: part.try_get(5).map_err(bad)?,
                size,
            });
        }
    }
    let mut result = Vec::new();
    for (target, row) in matched.iter_mut().zip(rows) {
        let text = |i: usize| {
            row.try_get::<_, Option<String>>(i)
                .map(Option::unwrap_or_default)
                .map_err(|_| failure("invalid FETCH header"))
        };
        target.subject = text(6)?;
        target.from = text(7)?;
        target.to = decode_addresses(&text(8)?);
        target.cc = decode_addresses(&text(9)?);
        target.sender = text(10)?;
        target.date = text(11)?;
        target.internal_date = text(12)?;
        target.message_id = text(13)?;
        target.in_reply_to = text(14)?;
        target.references_hdr = text(15)?;
        target.reply_to = text(16)?;
        if body {
            result.push(FetchBody {
                source: row,
                attachments: parts.remove(&target.msg.id).unwrap_or_default(),
            });
        }
    }
    if !parts.is_empty() {
        return Err(failure("unmatched FETCH attachment"));
    }
    Ok(result)
}

fn charge(remaining: &mut usize, bytes: usize) -> Result<(), StatementFailure> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or_else(|| failure("FETCH byte limit exceeded"))?;
    Ok(())
}

async fn load_fetch_bodies(
    reader: Option<&BlobReader>,
    matched: &mut [FetchRow],
    bodies: Vec<FetchBody>,
) -> Result<(), StatementFailure> {
    if bodies.len() != matched.len() {
        return Err(failure("incomplete FETCH body snapshot"));
    }
    let mut sources = MAX_FETCH;
    let mut wires = MAX_FETCH;
    for (row, body) in matched.iter_mut().zip(bodies) {
        let bad = |_| failure("invalid FETCH body");
        let raw = &body.source;
        let raw_ref = raw.try_get::<_, &str>(3).map_err(bad)?;
        let encrypted: bool = raw.try_get(4).map_err(bad)?;
        let has_parts: bool = raw.try_get(5).map_err(bad)?;
        let signed: bool = raw.try_get(17).map_err(bad)?;
        let loaded = usize::try_from(raw.try_get::<_, i64>(19).map_err(bad)?)
            .map_err(|_| failure("invalid FETCH size"))?;
        charge(&mut sources, loaded)?;
        let count = body.attachments.len().max(usize::from(has_parts)) as i64;
        let limit = MAX_WIRE.min(wires);
        if let Some(wire) = read_raw_blob(reader, raw_ref, limit.min(sources)).await? {
            charge(&mut sources, wire.len())?;
            row.install_wire(wire, count)?;
        } else if !encrypted
            && !signed
            && !body.attachments.is_empty()
            && is_detached_draft(raw_ref)?
        {
            let expected = raw.try_get::<_, i64>(18).map_err(bad)?;
            let wire = assemble_detached(
                reader,
                raw_ref,
                &body.attachments,
                expected,
                limit,
                &mut sources,
            )
            .await?;
            row.install_wire(wire, count)?;
        } else {
            row.prepare_wire(
                raw.try_get(1).map_err(bad)?,
                raw.try_get(2).map_err(bad)?,
                raw_ref,
                encrypted || signed,
                count,
                limit,
            )?;
        }
        charge(&mut wires, row.wire.len())?;
    }
    Ok(())
}

// SMTP delivery, submission, migration and JMAP signing use these content-addressed
// namespaces. Never pass an inline document or arbitrary path to the store.
async fn read_raw_blob(
    reader: Option<&BlobReader>,
    key: &str,
    remaining: usize,
) -> Result<Option<Vec<u8>>, StatementFailure> {
    let reference = key
        .strip_prefix("inbound/")
        .or_else(|| key.strip_prefix("blobs/"));
    let digest = reference.unwrap_or(key);
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        if reference.is_some() {
            return Err(failure("malformed MIME reference"));
        }
        return Ok(None);
    }
    let read = reader.ok_or_else(|| failure("object store unavailable"))?;
    let limit = remaining.min(MAX_WIRE);
    if limit == 0 {
        return Err(failure("FETCH blob limit exceeded"));
    }
    let bytes = read(key.to_owned(), limit)
        .await
        .map_err(|_| failure("original MIME unavailable"))?;
    if bytes.len() > limit || format!("{:x}", Sha256::digest(&bytes)) != digest {
        return Err(failure("invalid original MIME"));
    }
    Ok(Some(bytes))
}

// JMAP stores the draft's text entity inline. Complete signed, encrypted
// and multipart/mixed originals already contain their attachment bytes.
fn is_detached_draft(raw: &str) -> Result<bool, StatementFailure> {
    if !raw.contains('\n') {
        return Ok(false);
    }
    let end = header_end(raw.as_bytes())?;
    let value = setjoin_mime::header_value(&raw.as_bytes()[..end], "Content-Type");
    let (media, _) = setjoin_mime::parse_media_type(&value)
        .map_err(|_| failure("invalid draft Content-Type"))?;
    Ok(matches!(
        media.as_slice(),
        b"text/plain" | b"text/html" | b"multipart/alternative"
    ))
}

impl Attachment {
    fn header(&self, boundary: &str) -> Result<String, StatementFailure> {
        let (media, _) = setjoin_mime::parse_media_type(self.content_type.as_bytes())
            .map_err(|_| failure("invalid attachment type"))?;
        if media.starts_with(b"multipart/")
            || self.content_type.chars().any(char::is_control)
            || !matches!(self.disposition.as_str(), "attachment" | "inline")
            || self.filename.chars().any(char::is_control)
            || self
                .content_id
                .bytes()
                .any(|c| !c.is_ascii_graphic() || matches!(c, b'<' | b'>'))
        {
            return Err(failure("invalid attachment metadata"));
        }
        let mut header = format!(
            "\r\n--{boundary}\r\nContent-Type: {}\r\nContent-Transfer-Encoding: base64\r\n\
             Content-Disposition: {}",
            self.content_type, self.disposition
        );
        if !self.filename.is_empty() {
            if self.filename.is_ascii() {
                header.push_str("; filename=");
                header.push_str(&quote(&self.filename));
            } else {
                header.push_str("; filename*=utf-8''");
                for byte in self.filename.bytes() {
                    if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                        header.push(char::from(byte));
                    } else {
                        header.push_str(&format!("%{byte:02X}"));
                    }
                }
            }
        }
        if !self.content_id.is_empty() {
            header.push_str(&format!("\r\nContent-ID: <{}>", self.content_id));
        }
        header.push_str("\r\n\r\n");
        Ok(header)
    }
}

// Preflight the entire encoded image (including line wrapping) before opening
// the first object. The boundary uses '-' so no encoded part can collide.
async fn assemble_detached(
    reader: Option<&BlobReader>,
    raw: &str,
    parts: &[Attachment],
    expected: i64,
    limit: usize,
    sources: &mut usize,
) -> Result<Vec<u8>, StatementFailure> {
    let boundary = format!("sj-{:x}", Sha256::digest(raw.as_bytes()));
    let split = header_end(raw.as_bytes())?;
    if raw.contains(&boundary) || parts.is_empty() || parts.len() > 100 {
        return Err(failure("invalid detached draft"));
    }
    let (headers, body) = raw.split_at(split);
    let (mut top, mut entity) = (String::new(), String::new());
    let mut current = None;
    for line in headers.lines().take_while(|line| !line.is_empty()) {
        if !line.starts_with([' ', '\t']) {
            let (name, _) = line
                .split_once(':')
                .ok_or_else(|| failure("invalid draft header"))?;
            current = if name.eq_ignore_ascii_case("MIME-Version") {
                None
            } else {
                Some(name.to_ascii_lowercase().starts_with("content-"))
            };
        }
        if let Some(is_content) = current {
            let field = if is_content { &mut entity } else { &mut top };
            field.push_str(line);
            field.push_str("\r\n");
        }
    }
    let preamble = format!(
        "{top}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\n{entity}\r\n"
    );
    let closing = format!("\r\n--{boundary}--\r\n");
    let mut available = limit;
    charge(&mut available, preamble.len())?;
    charge(&mut available, body.len())?;
    charge(&mut available, closing.len())?;
    let mut declared = usize::try_from(expected).map_err(|_| failure("invalid draft size"))?;
    charge(&mut declared, raw.len())?;
    let mut part_headers = Vec::with_capacity(parts.len());
    for part in parts {
        if part.size > MAX_WIRE || part.digest.len() != 64 {
            return Err(failure("invalid attachment reference"));
        }
        charge(&mut declared, part.size)?;
        charge(sources, part.size)?;
        let header = part.header(&boundary)?;
        charge(&mut available, header.len())?;
        charge(&mut available, part.size.div_ceil(3) * 4)?;
        charge(&mut available, part.size.div_ceil(57).saturating_sub(1) * 2)?;
        part_headers.push(header);
    }
    if declared != 0 {
        return Err(failure("missing detached data"));
    }
    let mut out = Vec::with_capacity(limit - available);
    out.extend_from_slice(preamble.as_bytes());
    out.extend_from_slice(body.as_bytes());
    for (part, header) in parts.iter().zip(part_headers) {
        let bytes = read_raw_blob(reader, &part.digest, part.size.max(1))
            .await?
            .filter(|bytes| bytes.len() == part.size)
            .ok_or_else(|| failure("invalid detached object"))?;
        out.extend_from_slice(header.as_bytes());
        let mut line = [0u8; 76];
        for (index, chunk) in bytes.chunks(57).enumerate() {
            if index != 0 {
                out.extend_from_slice(b"\r\n");
            }
            let length = STANDARD
                .encode_slice(chunk, &mut line)
                .map_err(|_| failure("invalid attachment transfer"))?;
            out.extend_from_slice(&line[..length]);
        }
    }
    out.extend_from_slice(closing.as_bytes());
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BodySectionSpec {
    All,
    Part(Vec<usize>),
    PartMime(Vec<usize>),
    Message(Vec<usize>, MessageSection),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MessageSection {
    Header,
    Text,
    Fields { names: Vec<String>, exclude: bool },
}

impl BodySectionSpec {
    // A numbered HEADER or TEXT describes the enclosed message. MIME
    // describes its wrapper. An absent section is distinct from zero bytes.
    fn target<'a>(&self, root: &'a MimePart) -> Option<&'a MimePart> {
        match self {
            Self::All => Some(root),
            Self::Part(path) | Self::PartMime(path) => root.part(path),
            Self::Message(path, _) if path.is_empty() => Some(root),
            Self::Message(path, _) => match &root.part(path)?.content {
                MimeContent::Message { inner, .. } => Some(inner),
                _ => None,
            },
        }
    }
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
    fn sets_seen(&self, root: &MimePart) -> bool {
        match self {
            Self::Rfc822 | Self::Rfc822Text => true,
            Self::BodySection {
                section,
                peek: false,
                ..
            } => section.target(root).is_some(),
            _ => false,
        }
    }

    fn needs_headers(&self) -> bool {
        matches!(self, FetchItem::Envelope | FetchItem::InternalDate)
    }

    fn needs_body(&self) -> bool {
        matches!(
            self,
            FetchItem::Rfc822Size
                | FetchItem::BodyStructure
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

// Insert CR only when synthesizing a cache-only message. Imported, signed,
// encrypted and APPEND documents always retain the supplied bytes.
fn append_text(wire: &mut String, text: &str, limit: usize) -> Result<(), StatementFailure> {
    for line in text.split_inclusive('\n') {
        let add_cr = line.ends_with('\n') && !line.ends_with("\r\n");
        if wire.len() + line.len() + usize::from(add_cr) > limit {
            return Err(failure("synthesized MIME too large"));
        }
        if add_cr {
            wire.push_str(&line[..line.len() - 1]);
            wire.push_str("\r\n");
        } else {
            wire.push_str(line);
        }
    }
    Ok(())
}

impl FetchRow {
    fn prepare_wire(
        &mut self,
        text: Option<&str>,
        html: Option<&str>,
        raw_ref: &str,
        protected: bool,
        attachments: i64,
        limit: usize,
    ) -> Result<(), StatementFailure> {
        // PST/import and composed mail can store the RFC 5322 document inline.
        // APPEND keeps the document in body_text and uses raw_ref for identity.
        let wire = if raw_ref.contains('\n') {
            if raw_ref.len() > limit {
                return Err(failure("inline MIME too large"));
            }
            raw_ref.to_owned()
        } else if raw_ref.starts_with("append-") && self.from.is_empty() {
            let raw = text.ok_or_else(|| failure("missing APPEND literal"))?;
            if raw.len() > limit {
                return Err(failure("APPEND MIME too large"));
            }
            if header_end(raw.as_bytes()).is_ok() {
                raw.to_owned()
            } else if protected || attachments != 0 {
                return Err(failure("original MIME unavailable"));
            } else {
                synthesize_rfc822(self, raw, "", limit)?
            }
        } else {
            // Only plaintext without detached parts can use the body cache.
            if protected || attachments != 0 || (text.is_none() && html.is_none()) {
                return Err(failure("original MIME unavailable"));
            }
            synthesize_rfc822(
                self,
                text.unwrap_or_default(),
                html.unwrap_or_default(),
                limit,
            )?
        };
        self.install_wire(wire.into_bytes(), attachments)
    }

    fn install_wire(&mut self, wire: Vec<u8>, attachments: i64) -> Result<(), StatementFailure> {
        if wire.len() > MAX_WIRE {
            return Err(failure("MIME too large"));
        }
        let end = header_end(&wire)?;
        if !self.sender.is_empty() {
            let (_, expected) = setjoin_mime::parse_from(self.sender.as_bytes());
            if expected.is_empty() {
                return Err(failure("invalid Sender"));
            }
            let headers = setjoin_mime::unfold_headers(&wire[..end]);
            let mut seen = false;
            for line in headers.split(|&c| c == b'\n') {
                let Some(colon) = line.iter().position(|&c| c == b':') else {
                    continue;
                };
                if line[..colon].eq_ignore_ascii_case(b"Sender") {
                    let (_, addr) = setjoin_mime::parse_from(&line[colon + 1..]);
                    if seen || !expected.eq_ignore_ascii_case(&addr) {
                        return Err(failure("conflicting Sender"));
                    }
                    seen = true;
                }
            }
        }
        // Original bytes are immutable, even when delegated sender metadata
        // lives only in the envelope. Synthesis emits its own Sender field.
        let mut remaining = MAX_PARTS;
        let mime = MimePart::parse(&wire, 0, 1, &mut remaining, MimeSource::Root)?;
        if mime.attachments < attachments && !mime.opaque {
            return Err(failure("missing MIME attachment"));
        }
        self.wire = wire;
        self.mime = mime;
        Ok(())
    }
}

fn synthesize_rfc822(
    row: &FetchRow,
    text: &str,
    html: &str,
    limit: usize,
) -> Result<String, StatementFailure> {
    let mut wire = String::new();
    for (name, value) in [
        ("Date", row.date.as_str()),
        ("From", &row.from),
        ("Sender", &row.sender),
        ("To", &recipient_emails(&row.to)),
        ("Cc", &recipient_emails(&row.cc)),
        ("Subject", &row.subject),
        ("Message-ID", &row.message_id),
        ("In-Reply-To", &row.in_reply_to),
        ("References", &row.references_hdr),
        ("Reply-To", &row.reply_to),
        ("MIME-Version", "1.0"),
    ] {
        if !value.is_empty() {
            wire.push_str(&format!("{name}: {}\r\n", value.replace(['\r', '\n'], " ")));
        }
    }
    if !text.is_empty() && !html.is_empty() {
        let mut boundary = "setjoin-alt-boundary".to_string();
        if text.contains(&boundary) || html.contains(&boundary) {
            let digest = Sha256::new()
                .chain_update(text.as_bytes())
                .chain_update(html.as_bytes())
                .finalize();
            boundary = format!("{digest:x}");
        }
        wire.push_str(&format!(
            "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n\
             --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        ));
        append_text(&mut wire, text, limit)?;
        wire.push_str(&format!(
            "\r\n--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        ));
        append_text(&mut wire, html, limit)?;
        wire.push_str(&format!("\r\n--{boundary}--\r\n"));
    } else {
        let (kind, body) = if html.is_empty() {
            ("plain", text)
        } else {
            ("html", html)
        };
        wire.push_str(&format!("Content-Type: text/{kind}; charset=utf-8\r\n\r\n"));
        append_text(&mut wire, body, limit)?;
    }
    if wire.len() > limit {
        return Err(failure("synthesized MIME too large"));
    }
    Ok(wire)
}

pub(crate) fn header_end(wire: &[u8]) -> Result<usize, StatementFailure> {
    let mut end = 0;
    for line in wire[..wire.len().min(MAX_HEADER)].split_inclusive(|&b| b == b'\n') {
        end += line.len();
        if line == b"\r\n" || line == b"\n" {
            return Ok(end);
        }
        if line.contains(&0) || line.trim_ascii_end().contains(&b'\r') {
            return Err(failure("invalid MIME header"));
        }
    }
    Err(failure("invalid or oversized MIME headers"))
}

type MimeParameters = std::collections::BTreeMap<Vec<u8>, Vec<u8>>;

fn render_parameters(params: &MimeParameters) -> String {
    if params.is_empty() {
        return "NIL".into();
    }
    let fields: Vec<_> = params
        .iter()
        .map(|(key, value)| {
            let name = String::from_utf8_lossy(key).to_ascii_uppercase();
            format!(
                "{} {}",
                quote(&name),
                quote(&String::from_utf8_lossy(value))
            )
        })
        .collect();
    format!("({})", fields.join(" "))
}

// Only the fields of this embedded message can supply its envelope. Keep
// unfolded values, not an expanded address list for every raw-only FETCH.
struct NestedEnvelope([String; 10]);

impl NestedEnvelope {
    fn parse(headers: &[u8]) -> Result<Self, StatementFailure> {
        const NAMES: [&str; 10] = [
            "Date",
            "Subject",
            "From",
            "Sender",
            "Reply-To",
            "To",
            "Cc",
            "Bcc",
            "In-Reply-To",
            "Message-ID",
        ];
        let unfolded = setjoin_mime::unfold_headers(headers);
        let unfolded =
            std::str::from_utf8(&unfolded).map_err(|_| failure("invalid embedded headers"))?;
        let mut values = [None; NAMES.len()];
        for line in unfolded.lines() {
            let (name, value) = line
                .split_once(':')
                .filter(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or_else(|| failure("invalid embedded header"))?;
            if let Some(i) = NAMES.iter().position(|key| key.eq_ignore_ascii_case(name)) {
                if values[i].replace(value.trim()).is_some() {
                    return Err(failure("duplicate embedded header"));
                }
            }
        }
        Ok(Self(
            values.map(|value| value.unwrap_or_default().to_owned()),
        ))
    }

    fn addresses(value: &str, rev2_enabled: bool) -> String {
        let Ok(list) = setjoin_mime::parse_address_list_raw(value.as_bytes()) else {
            return "NIL".into();
        };
        if list.is_empty() {
            return "NIL".into();
        }
        let mut out = String::from("(");
        for addr in list {
            out.push_str(&envelope_address(
                &String::from_utf8_lossy(&addr.name),
                &String::from_utf8_lossy(&addr.address),
                rev2_enabled,
            ));
        }
        out.push(')');
        out
    }

    fn render(&self, out: &mut FetchReply) {
        let [date, subject, from, sender, reply, to, cc, bcc, parent, id] = &self.0;
        let from = Self::addresses(from, out.rev2_enabled);
        out.append(b"(");
        out.append(quote(date).as_bytes());
        out.append(b" ");
        out.append(envelope_text(subject, out.rev2_enabled).as_bytes());
        out.append(b" ");
        out.append(from.as_bytes());
        for field in [sender, reply] {
            out.append(b" ");
            if field.is_empty() {
                out.append(from.as_bytes());
            } else {
                out.append(Self::addresses(field, out.rev2_enabled).as_bytes());
            }
        }
        for field in [to, cc, bcc] {
            out.append(b" ");
            out.append(Self::addresses(field, out.rev2_enabled).as_bytes());
        }
        out.append(b" ");
        out.append(quote(parent).as_bytes());
        out.append(b" ");
        out.append(quote(id).as_bytes());
        out.append(b")");
    }
}

#[derive(Clone, Copy)]
enum MimeSource {
    Root,
    Part { digest: bool },
    Embedded { delimited: bool },
}

#[derive(Default)]
enum MimeContent {
    #[default]
    Leaf,
    Multipart(Vec<MimePart>),
    Message {
        envelope: Box<NestedEnvelope>,
        inner: Box<MimePart>,
        lines: usize,
    },
}

// Byte offsets into one canonical wire image. Part bodies stay transfer encoded.
#[derive(Default)]
struct MimePart {
    start: usize,
    body: usize,
    end: usize,
    content: MimeContent,
    message_root: bool,
    opaque: bool,
    fields: String,
    extension: String,
    attachments: i64,
}

impl MimePart {
    fn parse(
        wire: &[u8],
        start: usize,
        depth: usize,
        remaining: &mut usize,
        source: MimeSource,
    ) -> Result<Self, StatementFailure> {
        if depth > MAX_MIME_DEPTH || *remaining == 0 {
            return Err(failure("MIME limit exceeded"));
        }
        *remaining -= 1;
        let split = header_end(wire)?;
        let (headers, raw_body) = wire.split_at(split);
        // A multipart delimiter owns one preceding newline. Wait until
        // after the innermost header separator to trim it, even for empty
        // bodies and a message/rfc822 nested inside another message/rfc822.
        let delimited = matches!(
            source,
            MimeSource::Part { .. } | MimeSource::Embedded { delimited: true }
        );
        let mut body = if delimited {
            raw_body
                .strip_suffix(b"\r\n")
                .or_else(|| raw_body.strip_suffix(b"\n"))
                .unwrap_or(raw_body)
        } else {
            raw_body
        };
        let unfolded = setjoin_mime::unfold_headers(headers);
        let unfolded =
            std::str::from_utf8(&unfolded).map_err(|_| failure("invalid MIME headers"))?;
        let header = |key: &str| -> Result<Option<&str>, StatementFailure> {
            let mut values = unfolded.lines().filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case(key).then(|| value.trim())
            });
            let value = values.next();
            if values.next().is_some() {
                return Err(failure("duplicate MIME header"));
            }
            Ok(value)
        };
        // RFC 2046 §5.1.5 only changes the default of a direct digest member.
        let default_type = if matches!(source, MimeSource::Part { digest: true }) {
            "message/rfc822"
        } else {
            "text/plain"
        };
        let (media, params) = setjoin_mime::parse_media_type(
            header("Content-Type")?.unwrap_or(default_type).as_bytes(),
        )
        .map_err(|_| failure("invalid MIME type"))?;
        let media = std::str::from_utf8(&media).map_err(|_| failure("invalid MIME type"))?;
        let (kind, subtype) = media
            .split_once('/')
            .ok_or_else(|| failure("invalid MIME type"))?;
        let (disposition, attributes) = match header("Content-Disposition")? {
            Some(field) => setjoin_mime::parse_content_disposition(field.as_bytes())
                .map_err(|_| failure("invalid MIME disposition"))?,
            None => Default::default(),
        };
        let disposition =
            std::str::from_utf8(&disposition).map_err(|_| failure("invalid MIME disposition"))?;
        let disp = if disposition.is_empty() {
            "NIL".into()
        } else {
            format!(
                "({} {})",
                quote(&disposition.to_ascii_uppercase()),
                render_parameters(&attributes)
            )
        };
        let mut part = Self {
            start,
            body: start + split,
            end: start + split + body.len(),
            message_root: !matches!(source, MimeSource::Part { .. }),
            opaque: media.eq_ignore_ascii_case("application/pkcs7-mime")
                || media.eq_ignore_ascii_case("application/x-pkcs7-mime")
                || media.eq_ignore_ascii_case("multipart/encrypted"),
            ..Self::default()
        };
        let parameters = render_parameters(&params);
        if kind.eq_ignore_ascii_case("multipart") {
            let mut children = Vec::new();
            let source = MimeSource::Part {
                digest: subtype.eq_ignore_ascii_case("digest"),
            };
            let boundary = params
                .get(b"boundary".as_slice())
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .filter(|value| !value.is_empty() && value.len() <= 70 && value.is_ascii())
                .ok_or_else(|| failure("missing MIME boundary"))?;
            let marker = format!("--{boundary}");
            let mut offset = 0;
            let mut child_start = None;
            for line in body.split_inclusive(|&byte| byte == b'\n') {
                let pos = offset;
                offset += line.len();
                let Some(suffix) = line.strip_prefix(marker.as_bytes()) else {
                    continue;
                };
                let suffix = suffix.trim_ascii_end();
                if !suffix.is_empty() && suffix != b"--" {
                    continue;
                }
                if let Some(begin) = child_start {
                    let raw: &[u8] = &body[begin..pos];
                    let child = Self::parse(raw, part.body + begin, depth + 1, remaining, source)?;
                    part.attachments += child.attachments;
                    children.push(child);
                }
                if suffix == b"--" {
                    if children.is_empty() {
                        return Err(failure("empty multipart body"));
                    }
                    part.content = MimeContent::Multipart(children);
                    part.fields = format!(" {}", quote(&subtype.to_ascii_uppercase()));
                    part.extension = format!(" {parameters} {disp}");
                    return Ok(part);
                }
                child_start = Some(offset);
            }
            return Err(failure("incomplete multipart body"));
        }
        let encoding = header("Content-Transfer-Encoding")?.unwrap_or("7BIT");
        let id = header("Content-ID")?.unwrap_or_default();
        let description = header("Content-Description")?.unwrap_or_default();
        let (kind, subtype) = if media.eq_ignore_ascii_case("message/rfc822") {
            if encoding.is_empty() {
                return Err(failure("missing message transfer encoding"));
            }
            if setjoin_mime::TransferEncoding::parse(encoding.as_bytes())
                == Ok(setjoin_mime::TransferEncoding::Identity)
            {
                let inner = Self::parse(
                    raw_body,
                    part.body,
                    depth + 1,
                    remaining,
                    MimeSource::Embedded { delimited },
                )?;
                part.end = inner.end;
                body = &raw_body[..part.end - part.body];
                let inner_headers = &body[..inner.body - part.body];
                let envelope = NestedEnvelope::parse(inner_headers)?;
                // The message line count includes the enclosed headers.
                // Avoid rescanning the entire payload for chains of wrappers.
                let lines = match &inner.content {
                    MimeContent::Message { lines, .. } => {
                        inner_headers.split_inclusive(|&c| c == b'\n').count() + lines
                    }
                    _ => body.split_inclusive(|&c| c == b'\n').count(),
                };
                part.content = MimeContent::Message {
                    envelope: Box::new(envelope),
                    inner: Box::new(inner),
                    lines,
                };
                (kind, subtype)
            } else {
                // RFC 2046 §5.2.1 forbids encoded wrappers. Preserve legacy
                // detached files as downloadable bytes without interpreting
                // encoded text as headers or emitting a partial body-type-msg.
                ("application", "octet-stream")
            }
        } else {
            (kind, subtype)
        };
        part.fields = format!(
            "{} {} {parameters} {} {} {} {}",
            quote(&kind.to_ascii_uppercase()),
            quote(&subtype.to_ascii_uppercase()),
            quote(id),
            quote(description),
            quote(&encoding.to_ascii_uppercase()),
            body.len()
        );
        if kind.eq_ignore_ascii_case("text") {
            let lines = body.split_inclusive(|&byte| byte == b'\n').count();
            part.fields.push_str(&format!(" {lines}"));
        }
        part.extension = format!(" NIL {disp}");
        if disposition.eq_ignore_ascii_case("attachment")
            || !kind.eq_ignore_ascii_case("text")
            || !id.is_empty()
            || params.contains_key(b"name".as_slice())
            || attributes.contains_key(b"filename".as_slice())
        {
            part.attachments = 1;
        }
        Ok(part)
    }

    // RFC 9051 section-part numbers the body of each message starting
    // at 1. The root of an enclosed multipart consumes no extra number.
    fn part(&self, path: &[usize]) -> Option<&Self> {
        let mut part = self;
        for (index, &number) in path.iter().enumerate() {
            let container = match (&part.content, index) {
                (_, 0) | (MimeContent::Multipart(_), _) => part,
                (MimeContent::Message { inner, .. }, _) => inner.as_ref(),
                (MimeContent::Leaf, _) => return None,
            };
            part = match &container.content {
                MimeContent::Multipart(children) => children.get(number.checked_sub(1)?)?,
                _ if number == 1 => container,
                _ => return None,
            };
        }
        Some(part)
    }

    fn structure(&self, extended: bool, out: &mut FetchReply) {
        out.append(b"(");
        if let MimeContent::Multipart(children) = &self.content {
            for child in children {
                child.structure(extended, out);
                if out.overflow {
                    return;
                }
            }
        }
        out.append(self.fields.as_bytes());
        if let MimeContent::Message {
            envelope,
            inner,
            lines,
        } = &self.content
        {
            out.append(b" ");
            envelope.render(out);
            out.append(b" ");
            inner.structure(extended, out);
            out.append(format!(" {lines}").as_bytes());
        }
        if extended {
            out.append(self.extension.as_bytes());
        }
        out.append(b")");
    }
}

fn filtered_headers(headers: &[u8], keep: impl Fn(&str) -> bool) -> Vec<u8> {
    let mut result = Vec::new();
    let mut include = false;
    for line in headers.split_inclusive(|&byte| byte == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            result.extend_from_slice(line);
            break;
        }
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            include = std::str::from_utf8(line)
                .ok()
                .and_then(|line| line.split_once(':'))
                .is_some_and(|(key, _)| keep(key));
        }
        if include {
            result.extend_from_slice(line);
        }
    }
    result
}

fn render_body_section_bytes<'a>(
    row: &'a FetchRow,
    spec: &BodySectionSpec,
) -> Option<std::borrow::Cow<'a, [u8]>> {
    let wire = row.wire.as_slice();
    let part = spec.target(&row.mime)?;
    let headers = &wire[part.start..part.body];
    Some(match spec {
        BodySectionSpec::All => wire.into(),
        BodySectionSpec::Part(_) | BodySectionSpec::Message(_, MessageSection::Text) => {
            (&wire[part.body..part.end]).into()
        }
        BodySectionSpec::PartMime(_) if part.message_root => {
            // A single-part message has no separate MIME header block.
            // Exclude envelope and trace fields at every such root.
            filtered_headers(headers, |key| {
                key.get(..8)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("content-"))
            })
            .into()
        }
        BodySectionSpec::PartMime(_) | BodySectionSpec::Message(_, MessageSection::Header) => {
            headers.into()
        }
        BodySectionSpec::Message(_, MessageSection::Fields { names, exclude }) => {
            filtered_headers(headers, |key| {
                names.iter().any(|name| key.eq_ignore_ascii_case(name)) != *exclude
            })
            .into()
        }
    })
}

// The byte allowance includes all literals, repeated items, implicit flags,
// UID/MODSEQ, unsolicited metadata and the final tagged completion.
struct FetchReply {
    bytes: Vec<u8>,
    pending: Vec<(usize, i64)>,
    limit: usize,
    overflow: bool,
    rev2_enabled: bool,
}

impl FetchReply {
    const SLOT: usize = 19; // i64::MAX

    fn new(limit: usize, rev2_enabled: bool) -> Self {
        Self {
            bytes: Vec::new(),
            pending: Vec::new(),
            limit,
            overflow: false,
            rev2_enabled,
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        if self.overflow || bytes.len() > self.limit - self.bytes.len() {
            self.overflow = true;
            return;
        }
        self.bytes.extend_from_slice(bytes);
    }

    fn row(
        &mut self,
        row: &FetchRow,
        items: &[FetchItem],
        set_seen: bool,
        modseq: bool,
    ) -> Result<(), StatementFailure> {
        let mut target = row.msg.clone();
        target.read |= set_seen;
        self.append(format!("* {} FETCH (", target.seq).as_bytes());
        let flags = (set_seen && !items.contains(&FetchItem::Flags)).then_some(FetchItem::Flags);
        let state = (modseq && !items.contains(&FetchItem::Modseq)).then_some(FetchItem::Modseq);
        for (i, item) in items.iter().chain(&flags).chain(&state).enumerate() {
            if i > 0 {
                self.append(b" ");
            }
            if set_seen && *item == FetchItem::Modseq {
                self.append(b"MODSEQ (");
                self.pending.push((self.bytes.len(), target.id));
                self.append(&[b'0'; Self::SLOT]);
                self.append(b")");
            } else {
                render_fetch_item(self, &target, row, item);
            }
            if self.overflow {
                return Err(failure("FETCH response too large"));
            }
        }
        self.append(b")\r\n");
        Ok(())
    }

    // All pending IDs were acknowledged and read back by verify_stored_flags.
    // Compact the reserved slots in one pass, never duplicating the body buffer.
    fn finish(mut self, seen: &std::collections::HashMap<i64, Msg>) -> Option<Vec<u8>> {
        if self.overflow {
            return None;
        }
        let mut read = 0;
        let mut write = 0;
        for (offset, id) in self.pending {
            self.bytes.copy_within(read..offset, write);
            write += offset - read;
            let digits = seen.get(&id)?.modseq.to_string();
            self.bytes[write..write + digits.len()].copy_from_slice(digits.as_bytes());
            write += digits.len();
            read = offset + Self::SLOT;
        }
        if read > 0 {
            self.bytes.copy_within(read.., write);
            self.bytes.truncate(write + self.bytes.len() - read);
        }
        Some(self.bytes)
    }
}

fn push_literal(out: &mut FetchReply, data: &[u8]) {
    out.append(format!("{{{}}}\r\n", data.len()).as_bytes());
    out.append(data);
}

fn render_fetch_item(out: &mut FetchReply, target: &Msg, row: &FetchRow, item: &FetchItem) {
    match item {
        FetchItem::Uid => {
            out.append(format!("UID {}", target.uid).as_bytes());
        }
        FetchItem::Flags => {
            out.append(format!("FLAGS ({})", flag_names(target).join(" ")).as_bytes());
        }
        FetchItem::InternalDate => {
            let d = if row.internal_date.is_empty() {
                "NIL".to_string()
            } else {
                quote(&row.internal_date)
            };
            out.append(format!("INTERNALDATE {d}").as_bytes());
        }
        FetchItem::Rfc822Size => {
            out.append(format!("RFC822.SIZE {}", row.wire.len()).as_bytes());
        }
        FetchItem::Envelope => {
            let from = address_tuple(&row.from);
            let sender = if row.sender.is_empty() {
                from.clone()
            } else {
                address_tuple(&row.sender)
            };
            let reply_to = if row.reply_to.is_empty() {
                from.clone()
            } else {
                address_tuple(&row.reply_to)
            };
            let to = address_tuples(&row.to, out.rev2_enabled);
            let date = if row.date.is_empty() {
                "NIL".to_string()
            } else {
                quote(&row.date)
            };
            let in_reply_to = quote(&row.in_reply_to);
            let message_id = quote(&row.message_id);
            out.append(
                format!(
                    "ENVELOPE ({date} {} {from} {sender} {reply_to} {to} {} NIL {in_reply_to} {message_id})",
                    envelope_text(&row.subject, out.rev2_enabled),
                    address_tuples(&row.cc, out.rev2_enabled),
                )
                .as_bytes(),
            );
        }
        FetchItem::BodyStructure | FetchItem::BodySummary => {
            let extended = matches!(item, FetchItem::BodyStructure);
            out.append(if extended {
                b"BODYSTRUCTURE "
            } else {
                b"BODY "
            });
            row.mime.structure(extended, out);
        }
        FetchItem::Rfc822 => {
            out.append(b"RFC822 ");
            push_literal(out, &row.wire);
        }
        FetchItem::Rfc822Header => {
            out.append(b"RFC822.HEADER ");
            push_literal(out, &row.wire[..row.mime.body]);
        }
        FetchItem::Rfc822Text => {
            out.append(b"RFC822.TEXT ");
            push_literal(out, &row.wire[row.mime.body..]);
        }
        FetchItem::BodySection {
            section,
            label,
            partial,
            ..
        } => {
            if let Some((origin, _)) = *partial {
                out.append(format!("BODY[{label}]<{origin}> ").as_bytes());
            } else {
                out.append(format!("BODY[{label}] ").as_bytes());
            }
            let Some(full) = render_body_section_bytes(row, section) else {
                out.append(b"NIL");
                return;
            };
            let (origin, count) = partial.unwrap_or((0, full.len()));
            let start = origin.min(full.len());
            let end = start.saturating_add(count).min(full.len());
            push_literal(out, &full[start..end]);
        }
        FetchItem::Modseq => {
            out.append(format!("MODSEQ ({})", target.modseq).as_bytes());
        }
    }
}

fn parse_body_section(raw_inside: &str) -> Result<BodySectionSpec, &'static str> {
    // Parse part numbers before the suffix. Dots in a header field name
    // are data, never part separators.
    let mut suffix = raw_inside;
    if suffix.is_empty() {
        return Ok(BodySectionSpec::All);
    }
    let mut path = Vec::new();
    while suffix.starts_with(|c: char| c.is_ascii_digit()) {
        let (component, rest) = suffix.split_once('.').unwrap_or((suffix, ""));
        if path.len() == MAX_MIME_DEPTH || component.starts_with('0') {
            return Err("BAD Unsupported BODY section");
        }
        let number = component
            .parse::<u32>()
            .map_err(|_| "BAD Unsupported BODY section")?;
        path.push(number as usize);
        if component.len() == suffix.len() {
            return Ok(BodySectionSpec::Part(path));
        }
        suffix = rest;
    }
    if !path.is_empty() && suffix.eq_ignore_ascii_case("MIME") {
        return Ok(BodySectionSpec::PartMime(path));
    }
    let section = if suffix.eq_ignore_ascii_case("HEADER") {
        MessageSection::Header
    } else if suffix.eq_ignore_ascii_case("TEXT") {
        MessageSection::Text
    } else {
        let (kind, list) = suffix
            .split_once(' ')
            .ok_or("BAD Unsupported BODY section")?;
        let exclude = kind.eq_ignore_ascii_case("HEADER.FIELDS.NOT");
        if !exclude && !kind.eq_ignore_ascii_case("HEADER.FIELDS") {
            return Err("BAD Unsupported BODY section");
        }
        let fields = list
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or("BAD Invalid HEADER.FIELDS syntax")?;
        if fields.is_empty() {
            return Err("BAD Empty HEADER.FIELDS list");
        }
        let mut names = Vec::new();
        for token in fields.split(' ') {
            let name = token
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(token);
            if names.len() == 128
                || name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"(){}[]%*\":\\".contains(&b))
            {
                return Err("BAD Invalid HEADER.FIELDS list");
            }
            names.push(name.to_owned());
        }
        MessageSection::Fields { names, exclude }
    };
    Ok(BodySectionSpec::Message(path, section))
}

fn parse_fetch_items(items_part: &str) -> Result<Vec<FetchItem>, &'static str> {
    let mut s = items_part.trim();
    if s.is_empty() {
        return Err("BAD Missing FETCH items");
    }
    let mut list = false;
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
            list = true;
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
        if !list && !out.is_empty() {
            return Err("BAD Invalid FETCH data item");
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
                let (Ok(origin), Ok(count)) = (orig_s.parse::<u32>(), cnt_s.parse::<u32>()) else {
                    return Err("BAD Invalid BODY partial range");
                };
                if !orig_s
                    .bytes()
                    .chain(cnt_s.bytes())
                    .all(|b| b.is_ascii_digit())
                    || cnt_s.starts_with('0')
                    || count as usize > MAX_WIRE
                    || origin.checked_add(count).is_none()
                {
                    return Err("BAD Invalid BODY partial range");
                }
                i = p_end + 1;
                Some((origin as usize, count as usize))
            } else {
                None
            };
            if i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                return Err("BAD Invalid FETCH data item");
            }
            out.push(FetchItem::BodySection {
                section,
                label: inside.to_string(),
                peek,
                partial,
            });
            continue;
        }
        match head_upper.as_str() {
            "ALL" | "FAST" | "FULL" if list => return Err("BAD Invalid FETCH data item"),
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
    if out.len() > MAX_SECTIONS {
        return Err("BAD Too many FETCH items");
    }
    if out.is_empty() {
        return Err("BAD Missing FETCH items");
    }
    Ok(out)
}

fn parse_fetch_args(args: &str, is_uid: bool) -> Result<FetchRequest, &'static str> {
    if args.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return Err("BAD Invalid FETCH arguments");
    }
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
            // A HEADER.FIELDS list closes before the enclosing FETCH list.
            if is_mod_list && !candidate.contains(')') {
                if open > 0 && !rest[..open].ends_with(' ') {
                    return Err("BAD Invalid FETCH modifier");
                }
                let mut idx = 0usize;
                while idx < mods.len() {
                    if mods[idx].eq_ignore_ascii_case("CHANGEDSINCE") {
                        if changed_since.is_some() {
                            return Err("BAD Duplicate CHANGEDSINCE modifier");
                        }
                        let Some(raw_val) = mods.get(idx + 1) else {
                            return Err("BAD Invalid CHANGEDSINCE modifier");
                        };
                        let Some(val) = parse_number64(raw_val) else {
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
    if args.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return Err("BAD Invalid STORE arguments");
    }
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
        let inner = combined
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or("BAD Invalid STORE modifier")?;
        let mod_parts: Vec<&str> = inner.split_whitespace().collect();
        if mod_parts.len() == 2 && mod_parts[0].eq_ignore_ascii_case("UNCHANGEDSINCE") {
            let val = parse_number64(mod_parts[1]).ok_or("BAD Invalid UNCHANGEDSINCE modifier")?;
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

/// Require an exact match before using any part of a second projection.
fn reconcile_rows<T>(
    ids: &[i64],
    rows: impl IntoIterator<Item = Result<(i64, T), StatementFailure>>,
) -> Result<Vec<T>, StatementFailure> {
    let mut by_id = std::collections::HashMap::with_capacity(ids.len());
    for row in rows {
        let (id, data) = row?;
        if by_id.insert(id, data).is_some() {
            return Err(failure("duplicate message row"));
        }
    }
    if by_id.len() != ids.len() {
        return Err(failure("incomplete message result"));
    }
    ids.iter()
        .map(|id| by_id.remove(id).ok_or_else(|| failure("missing message")))
        .collect()
}

fn validate_keyword_result(
    mailbox: i64,
    patch: &serde_json::Value,
    result: &str,
) -> Result<(), StatementFailure> {
    let invalid = || failure("keyword update refused or incomplete");
    let result: serde_json::Value =
        setjoin_contracts::json::parse_json(result.as_bytes()).map_err(|_| invalid())?;
    let expected = patch.as_object().ok_or_else(invalid)?;
    let updated = result["updated"].as_object().ok_or_else(invalid)?;
    let refused = result["notUpdated"].as_object().ok_or_else(invalid)?;
    let account_id = mailbox.to_string();
    if result["accountId"].as_str() != Some(account_id.as_str())
        || !refused.is_empty()
        || updated.len() != expected.len()
        || !expected
            .keys()
            .all(|id| updated.get(id).is_some_and(serde_json::Value::is_null))
    {
        return Err(invalid());
    }
    Ok(())
}

async fn update_keywords(
    tx: &mut MailboxTx<ReadWrite>,
    mailbox: i64,
    patch: &serde_json::Value,
) -> Result<(), StatementFailure> {
    let rows = tx
        .query(
            "SELECT jmap_email_set_update($1, $2::jsonb)::text",
            &[(&mailbox, Type::INT8), (&patch.to_string(), Type::TEXT)],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err(failure("missing keyword update result"));
    };
    let result: &str = row
        .try_get(0)
        .map_err(|_| failure("invalid keyword result"))?;
    validate_keyword_result(mailbox, patch, result)
}

async fn locked_flags(
    tx: &mut MailboxTx<ReadWrite>,
    mailbox: i64,
    tag_id: i64,
    targets: &[Msg],
) -> Result<Vec<Msg>, StatementFailure> {
    let ids: Vec<i64> = targets.iter().map(|m| m.id).collect();
    let actor = tx.actor().get();
    let rows = tx
        .query(
            "SELECT m.id, m.is_read, m.is_flagged, m.is_answered, m.is_draft, m.is_deleted, \
                    COALESCE(m.imap_modseq, 1)::bigint \
             FROM messages m \
             JOIN message_tags mt ON (mt.message_id,mt.received_at) = (m.id,m.received_at) \
             JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = m.mailbox_id AND t.imap_expose \
             JOIN mailboxes mb ON mb.id = m.mailbox_id AND mb.enabled \
             JOIN users u ON u.id = $4 AND u.enabled \
             WHERE m.id = ANY($1) AND m.mailbox_id = $2 AND mt.tag_id = $3 AND mt.is_primary \
               AND mailbox_lifecycle_access_allowed(mb.id) \
               AND (mb.user_id = u.id OR rls_mailbox_delegate_for_current_user( \
                      mb.id, ARRAY['full_access'])) \
             ORDER BY m.id, m.received_at FOR UPDATE OF m, mt",
            &[
                (&ids, Type::INT8_ARRAY),
                (&mailbox, Type::INT8),
                (&tag_id, Type::INT8),
                (&actor, Type::INT8),
            ],
        )
        .await?;
    reconcile_rows(
        &ids,
        rows.iter().map(|row| {
            let bad = |_| failure("invalid stored flags");
            let id = row.try_get(0).map_err(bad)?;
            let flags = Msg {
                id,
                read: row.try_get(1).map_err(bad)?,
                flagged: row.try_get(2).map_err(bad)?,
                answered: row.try_get(3).map_err(bad)?,
                draft: row.try_get(4).map_err(bad)?,
                deleted: row.try_get(5).map_err(bad)?,
                modseq: row.try_get::<_, i64>(6).map_err(bad)?.max(1),
                ..Msg::default()
            };
            Ok((id, flags))
        }),
    )
}

async fn verify_stored_flags(
    tx: &mut MailboxTx<ReadWrite>,
    mailbox: i64,
    tag_id: i64,
    expected: &mut [Msg],
) -> Result<(), StatementFailure> {
    let stored = locked_flags(tx, mailbox, tag_id, expected).await?;
    for (msg, actual) in expected.iter_mut().zip(stored) {
        if msg.read != actual.read
            || msg.flagged != actual.flagged
            || msg.answered != actual.answered
            || msg.draft != actual.draft
            || msg.deleted != actual.deleted
        {
            return Err(failure("stored flags do not match update"));
        }
        msg.modseq = actual.modseq;
    }
    Ok(())
}

fn verify_quota_change(
    before: i64,
    after: i64,
    bytes: i64,
    deleted: bool,
) -> Result<(), StatementFailure> {
    let expected = if deleted {
        before.checked_sub(bytes).map(|n| n.max(0))
    } else {
        before.checked_add(bytes)
    };
    if bytes < 0 || before < 0 || expected != Some(after) {
        return Err(failure("inconsistent deletion accounting"));
    }
    Ok(())
}

struct StoreOutcome {
    updated: Vec<Msg>,
    modified: Vec<i64>,
    before_modseq: i64,
    after_modseq: i64,
}

/// One scoped transaction: ordered view, optional RFC 7162 UNCHANGEDSINCE guard,
/// keyword patch via the reducer, then the `\Deleted` writes with their state
/// pushes with CONDSTORE MODSEQ.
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
    let actor = tx.actor().get();
    let mb_rows = tx
        .query(
            "SELECT (COALESCE(mb.jmap_email_state, 0) + 1)::bigint, mb.used_bytes \
             FROM mailboxes mb JOIN users u ON u.id = $2 AND u.enabled \
             WHERE mb.id = $1 AND mb.enabled AND mailbox_lifecycle_access_allowed(mb.id) \
               AND (mb.user_id = u.id OR rls_mailbox_delegate_for_current_user( \
                     mb.id, ARRAY['full_access'])) FOR UPDATE OF mb",
            &[(&mailbox, Type::INT8), (&actor, Type::INT8)],
        )
        .await?;
    let mb = mb_rows.first().ok_or_else(|| failure("missing mailbox"))?;
    crate::hierarchy::Tree::write(tx).await?.selected(tag_id)?;
    let bad = |_| failure("invalid mailbox state");
    let before_modseq = mb.try_get::<_, i64>(0).map_err(bad)?.max(1);
    let mut used = mb.try_get::<_, i64>(1).map_err(bad)?;
    let (lo, hi): (Vec<_>, Vec<_>) = ranges.iter().map(|r| (r.lo, r.hi)).unzip();
    let rows = tx
        .query(
            FOLDER_SNAPSHOT_SQL,
            &[
                (&tag_id, Type::INT8),
                (&mailbox, Type::INT8),
                (&(uid_column == "mt.imap_uid"), Type::BOOL),
                (&is_uid, Type::BOOL),
                (&lo, Type::INT8_ARRAY),
                (&hi, Type::INT8_ARRAY),
                (&None::<i64>, Type::INT8),
                (&(MAX_STORE_TARGETS as i64 + 1), Type::INT8),
            ],
        )
        .await?;
    let targets = decode_snapshot(&rows, MAX_STORE_TARGETS)?;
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
    let locked = locked_flags(tx, mailbox, tag_id, &targets).await?;
    let mut eligible = Vec::with_capacity(targets.len());
    let mut modified = Vec::new();
    for (target, mut m) in targets.into_iter().zip(locked) {
        m.uid = target.uid;
        m.seq = target.seq;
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
        update_keywords(tx, mailbox, &serde_json::Value::Object(patch)).await?;
    }
    for (ids, value) in [(&delete_ids, true), (&restore_ids, false)] {
        if ids.is_empty() {
            continue;
        }
        let charged = tx
            .query(
                "SELECT changed_count, charged_bytes, used_after \
                 FROM public.imap_store_deleted($1, $2, $3, $4)",
                &[
                    (&mailbox, Type::INT8),
                    (&tag_id, Type::INT8),
                    (ids, Type::INT8_ARRAY),
                    (&value, Type::BOOL),
                ],
            )
            .await?;
        let [receipt] = charged.as_slice() else {
            return Err(failure("deletion or quota update refused"));
        };
        let changed: i64 = receipt.try_get(0).map_err(bad)?;
        if usize::try_from(changed).ok() != Some(ids.len()) {
            return Err(failure("incomplete deletion update"));
        }
        let bytes = receipt.try_get(1).map_err(bad)?;
        let after = receipt.try_get(2).map_err(bad)?;
        verify_quota_change(used, after, bytes, value)?;
        used = after;
    }
    verify_stored_flags(tx, mailbox, tag_id, &mut post).await?;
    let after_rows = tx
        .query(
            "SELECT (COALESCE(jmap_email_state, 0) + 1)::bigint FROM mailboxes WHERE id = $1",
            &[(&mailbox, Type::INT8)],
        )
        .await?;
    let after_modseq = after_rows
        .first()
        .ok_or_else(|| failure("missing mailbox state"))?
        .try_get::<_, i64>(0)
        .map_err(bad)?
        .max(1);
    Ok(StoreOutcome {
        updated: post,
        modified,
        before_modseq,
        after_modseq,
    })
}

#[cfg(test)]
mod forwarded_fetch_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_snapshot_queries_pass_read_only_admission() {
        for sql in [FOLDER_SNAPSHOT_SQL, FETCH_BODIES_SQL, FETCH_ATTACHMENTS_SQL] {
            assert_eq!(setjoin_pg::statement::admit_select(sql), Ok(()));
        }
    }

    fn r(lo: i64, hi: i64) -> Range {
        Range { lo, hi }
    }

    #[test]
    fn deleted_releases_quota_once_and_restore_recharges_the_same_bytes() {
        let (delete, _) = parse_store_flags("+FLAGS", "(\\Deleted)").unwrap();
        let (restore, _) = parse_store_flags("-FLAGS", "(\\Deleted)").unwrap();
        let original = Msg::default();
        let deleted = apply_delta(&original, &delete);
        assert!(deleted.deleted);
        assert!(verify_quota_change(150, 90, 60, deleted.deleted).is_ok());
        assert!(verify_quota_change(150, 150, 60, deleted.deleted).is_err());
        assert_eq!(apply_delta(&deleted, &delete).deleted, deleted.deleted);
        let restored = apply_delta(&deleted, &restore);
        assert!(!restored.deleted);
        assert!(verify_quota_change(90, 150, 60, restored.deleted).is_ok());
        assert!(verify_quota_change(90, 210, 60, restored.deleted).is_err());
        assert!(verify_quota_change(150, 150, 0, true).is_ok());
        assert!(verify_quota_change(150, 150, 0, false).is_ok());
        assert!(verify_quota_change(10, 0, 60, true).is_ok());
        assert!(verify_quota_change(i64::MAX, 0, 1, false).is_err());
    }

    #[test]
    fn store_and_implicit_seen_require_exact_reducer_acknowledgements() {
        let patch = serde_json::json!({
            "4": {"keywords": {"$seen": true}},
            "9": {"keywords": {"$flagged": false}}
        });
        let validate = |s| validate_keyword_result(7, &patch, s);
        assert!(
            validate(r#"{"accountId":"7","updated":{"9":null,"4":null},"notUpdated":{}}"#).is_ok()
        );
        for bad in [
            r#"{"accountId":"7","updated":{"4":null},"notUpdated":{"9":{"type":"notFound"}}}"#,
            r#"{"accountId":"7","updated":{"4":null,"9":null},"notUpdated":{"9":{}}}"#,
            r#"{"accountId":"7","updated":{"4":null},"notUpdated":{}}"#,
            r#"{"accountId":"7","updated":{"4":null,"8":null},"notUpdated":{}}"#,
            r#"{"accountId":"7","updated":{"4":null,"9":false},"notUpdated":{}}"#,
            r#"{"accountId":"8","updated":{"4":null,"9":null},"notUpdated":{}}"#,
            r#"{"accountId":7,"updated":{"4":null,"9":null},"notUpdated":{}}"#,
            r#"{"accountId":"07","updated":{"4":null,"9":null},"notUpdated":{}}"#,
            r#"{"updated":{"4":null,"9":null},"notUpdated":{}}"#,
            r#"{"accountId":"7","updated":{"4":null,"9":null}}"#,
            r#"{"updated":[], "notUpdated":null}"#,
            "invalid",
        ] {
            assert!(validate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fetch_snapshot_requires_exactly_one_body_per_target() {
        let ids = [7, 3];
        let first = || Ok((7, "first"));
        let second = || Ok((3, "second"));
        assert_eq!(
            reconcile_rows(&ids, [second(), first()]).unwrap(),
            ["first", "second"]
        );
        assert!(reconcile_rows(&ids, [first()]).is_err());
        assert!(reconcile_rows(&ids, [first(), first(), second()]).is_err());
        assert!(reconcile_rows(&ids, [first(), Ok((8, "foreign"))]).is_err());
        assert!(reconcile_rows(&ids, [first(), Err(failure("bad body"))]).is_err());
        assert!(FetchItem::Rfc822Size.needs_body());
        assert!(!FetchItem::Flags.needs_body());
    }

    fn fetch_item(row: &FetchRow, item: FetchItem) -> String {
        let mut out = FetchReply::new(MAX_FETCH, false);
        render_fetch_item(&mut out, &row.msg, row, &item);
        assert!(!out.overflow);
        String::from_utf8(out.bytes).unwrap()
    }

    #[test]
    fn only_unprotected_plaintext_can_use_the_body_cache() {
        assert!(FETCH_BODIES_SQL
            .contains("COALESCE(m.crypto_type, 'none') IN ('smime-encrypted', 'pgp-encrypted')"));
        let mut row = FetchRow::default();
        row.prepare_wire(Some("plain"), None, "legacy/key", false, 0, MAX_WIRE)
            .unwrap();
        assert!(row.wire.ends_with(b"\r\n\r\nplain"));
        assert!(row
            .prepare_wire(Some("plain"), None, "legacy/key", true, 0, MAX_WIRE)
            .is_err());
    }

    #[tokio::test]
    async fn blob_fetch_preserves_original_binary_mime_and_bounds_reads() {
        const RAW: &[u8] = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
            --b\r\nContent-Type: text/plain\r\n\r\noriginal\r\n\
            --b\r\nContent-Type: application/octet-stream\r\n\
            Content-Disposition: attachment\r\nContent-Transfer-Encoding: binary\r\n\r\n\
            \xff\0\x80\r\n--b--\r\n";
        let digest = format!("{:x}", Sha256::digest(RAW));
        for prefix in ["inbound/", "blobs/", ""] {
            let key = format!("{prefix}{digest}");
            let expected = key.clone();
            let read: &BlobReader = &move |requested, maximum| {
                assert_eq!(requested, expected);
                assert_eq!(maximum, RAW.len());
                Box::pin(async { Ok(RAW.to_vec()) })
            };
            let wire = read_raw_blob(Some(read), &key, RAW.len())
                .await
                .unwrap()
                .unwrap();
            let mut row = FetchRow::default();
            row.install_wire(wire, 1).unwrap();
            assert_eq!(row.wire, RAW);
            let section = parse_fetch_items("BODY.PEEK[2]").unwrap().remove(0);
            let mut reply = FetchReply::new(MAX_FETCH, false);
            render_fetch_item(&mut reply, &row.msg, &row, &section);
            assert_eq!(reply.bytes, b"BODY[2] {3}\r\n\xff\0\x80");
            assert!(fetch_item(&row, FetchItem::BodyStructure).contains("\"BINARY\" 3"));
        }
    }

    #[tokio::test]
    async fn blob_fetch_rejects_store_errors_corruption_and_oversize_objects() {
        let key = format!("inbound/{:x}", Sha256::digest(b"original"));
        let missing: &BlobReader = &|_, _| Box::pin(async { Err("missing".into()) });
        let wrong: &BlobReader = &|_, _| Box::pin(async { Ok(b"altered".to_vec()) });
        let large: &BlobReader = &|_, _| Box::pin(async { Ok(b"original".to_vec()) });
        assert!(read_raw_blob(None, &key, 64).await.is_err());
        assert!(read_raw_blob(Some(missing), &key, 64).await.is_err());
        assert!(read_raw_blob(Some(wrong), &key, 64).await.is_err());
        assert!(read_raw_blob(Some(large), &key, 7).await.is_err());
        assert!(read_raw_blob(Some(large), &key, 0).await.is_err());
        assert!(read_raw_blob(Some(missing), "inbound/../other", 64)
            .await
            .is_err());
        for local in ["append-1-2-3", "Subject: local\r\n\r\nhi"] {
            assert!(read_raw_blob(Some(missing), local, 64)
                .await
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn append_message_id_is_shared_by_synthetic_headers_and_envelope() {
        let mut row = FetchRow {
            message_id: "<Exact.Case@Example.test>".into(),
            ..FetchRow::default()
        };
        row.prepare_wire(Some("bare text"), None, "append-1-2-3", false, 0, MAX_WIRE)
            .unwrap();
        assert!(row
            .wire
            .starts_with(b"Message-ID: <Exact.Case@Example.test>\r\n"));
        assert!(fetch_item(&row, FetchItem::Envelope).ends_with("\"<Exact.Case@Example.test>\")"));
    }

    #[test]
    fn delegated_sender_is_distinct_from_from_and_default_reply_to() {
        let mut row = FetchRow {
            from: "team@example.org".into(),
            sender: "actor@example.org".into(),
            ..FetchRow::default()
        };
        row.prepare_wire(Some("hello"), None, "", false, 0, MAX_WIRE)
            .unwrap();
        let team = address_tuple(&row.from);
        let actor = address_tuple(&row.sender);
        assert!(fetch_item(&row, FetchItem::Envelope).contains(&format!("{team} {actor} {team}")));
        let wire = String::from_utf8(row.wire.clone()).unwrap();
        assert!(wire.contains("From: team@example.org\r\nSender: actor@example.org\r\n"));
        row.prepare_wire(None, None, &wire, false, 0, MAX_WIRE)
            .unwrap();
        assert_eq!(row.wire, wire.as_bytes());
        let raw = "From: team@example.org\r\n\r\nhello";
        row.prepare_wire(None, None, raw, false, 0, MAX_WIRE)
            .unwrap();
        assert_eq!(row.wire, raw.as_bytes());
        let conflict = format!("Sender: other@example.org\r\n{raw}");
        assert!(row
            .prepare_wire(None, None, &conflict, false, 0, MAX_WIRE)
            .is_err());
        row.sender.clear();
        row.prepare_wire(Some("hello"), None, "", false, 0, MAX_WIRE)
            .unwrap();
        assert!(fetch_item(&row, FetchItem::Envelope).contains(&format!("{team} {team} {team}")));
        assert!(!std::str::from_utf8(&row.wire).unwrap().contains("Sender:"));
    }

    #[test]
    fn inline_import_and_append_share_wire_sections_structure_and_size() {
        let raw = concat!(
            "Subject: imported\r\n\tcontinued: here\r\n",
            "Content-Type: multipart/mixed;\r\n boundary=\"outer\"\r\n\r\n",
            "preamble\r\n--outer\r\nContent-Type: multipart/alternative; boundary=alt\r\n\r\n",
            "--alt\r\nContent-Type: text/plain\r\n\r\ncafé\r\n--alt--\r\n",
            "--outer\r\nContent-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"a;b.bin\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--outer--\r\nepilogue"
        );
        let mut row = FetchRow::default();
        row.prepare_wire(Some("stale"), None, raw, false, 1, MAX_WIRE)
            .unwrap();
        assert_eq!(
            fetch_item(&row, FetchItem::Rfc822),
            format!("RFC822 {{{}}}\r\n{raw}", raw.len())
        );
        assert_eq!(
            fetch_item(&row, FetchItem::Rfc822Size),
            format!("RFC822.SIZE {}", raw.len())
        );
        let section = |s| {
            render_body_section_bytes(&row, &parse_body_section(s).unwrap())
                .unwrap()
                .into_owned()
        };
        assert_eq!(section("1.1"), "café".as_bytes());
        assert_eq!(section("2"), b"YWJj");
        assert!(section("2.MIME").ends_with(b"Content-Transfer-Encoding: base64\r\n\r\n"));
        assert_eq!(
            section("HEADER.FIELDS (Subject)"),
            b"Subject: imported\r\n\tcontinued: here\r\n\r\n"
        );
        assert_eq!(
            [section("HEADER"), section("TEXT")].concat(),
            raw.as_bytes()
        );
        let structure = fetch_item(&row, FetchItem::BodyStructure);
        assert!(structure.contains(r#""APPLICATION" "OCTET-STREAM" NIL NIL NIL "BASE64" 4"#));
        assert!(structure.contains(r#""ATTACHMENT" ("FILENAME" "a;b.bin")"#));
        assert!(structure.contains(r#""MIXED" ("BOUNDARY" "outer")"#));
        let partial = parse_fetch_items("BODY.PEEK[2]<1.2>").unwrap().remove(0);
        assert_eq!(fetch_item(&row, partial), "BODY[2]<1> {2}\r\nWJ");
        for subject in ["(appended)", "imported continued: here"] {
            row.subject = subject.into();
            row.prepare_wire(Some(raw), None, "append-1-2-3", false, 0, MAX_WIRE)
                .unwrap();
            assert_eq!(row.wire, raw.as_bytes());
            assert_eq!(fetch_item(&row, FetchItem::BodyStructure), structure);
        }
    }

    #[test]
    fn nested_mime_body_and_bodystructure_enclose_the_wire_envelope_in_order() {
        // RFC 9051 body-type-msg = media-message SP body-fields SP envelope
        // SP body SP body-fld-lines. Neither BODY object contains outer mail fields.
        let wrapper = concat!(
            "Content-Type: Message/RFC822\r\n",
            "Content-Transfer-Encoding: 8bit\r\n",
            "Content-Disposition: attachment; filename=note.eml\r\n\r\n"
        );
        let mime = concat!(
            "Content-Type: text/plain; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        );
        let headers = format!(
            "Date: Tue, 13 Oct 2026 12:00:00 +0000\r\n\
             Subject: inner\r\n\t\"only\"\r\n\
             From: \"Doe, Pat\" <pat@inner.test>\r\n\
             Sender: delegate@sender.test\r\n\
             Reply-To: reply@other.test\r\n\
             To: one@to.test,\r\n\ttwo@to.test\r\n\
             Cc: copy@cc.test\r\nBcc: blind@bcc.test\r\n\
             In-Reply-To: <first@example.test>\r\nMessage-ID: <inner@example.test>\r\n{mime}"
        );
        let text = "caf=C3=A9\r\nz";
        let inner = format!("{headers}{text}");
        let raw = format!("Subject: outer\r\n{wrapper}{inner}");
        let mut row = FetchRow {
            subject: "DB subject".into(),
            message_id: "<other@outer.test>".into(),
            ..FetchRow::default()
        };
        row.install_wire(raw.as_bytes().to_vec(), 1).unwrap();
        let envelope = concat!(
            r#"("Tue, 13 Oct 2026 12:00:00 +0000" "inner \"only\"""#,
            r#" (("Doe, Pat" NIL "pat" "inner.test")) ((NIL NIL "delegate" "sender.test"))"#,
            r#" ((NIL NIL "reply" "other.test")) ((NIL NIL "one" "to.test")(NIL NIL "two" "to.test"))"#,
            r#" ((NIL NIL "copy" "cc.test")) ((NIL NIL "blind" "bcc.test"))"#,
            r#" "<first@example.test>" "<inner@example.test>")"#
        );
        // 12 physical envelope lines, two MIME lines, separator, two text lines.
        let message = format!(
            r#""MESSAGE" "RFC822" NIL NIL NIL "8BIT" {} {envelope}"#,
            inner.len()
        );
        let leaf = r#""TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "QUOTED-PRINTABLE" 12 2"#;
        assert_eq!(
            fetch_item(&row, FetchItem::BodySummary),
            format!("BODY ({message} ({leaf}) 17)")
        );
        let structure = format!(
            r#"BODYSTRUCTURE ({message} ({leaf} NIL NIL) 17 NIL ("ATTACHMENT" ("FILENAME" "note.eml")))"#
        );
        assert_eq!(fetch_item(&row, FetchItem::BodyStructure), structure);
        let mut under = FetchReply::new(structure.len() - 1, false);
        render_fetch_item(&mut under, &row.msg, &row, &FetchItem::BodyStructure);
        assert!(under.finish(&Default::default()).is_none());
        for (label, expected) in [
            ("1", inner.as_str()),
            ("1.MIME", wrapper),
            ("1.HEADER", headers.as_str()),
            ("1.TEXT", text),
            ("1.1", text),
            ("1.1.MIME", mime),
            (
                "1.header.fields (\"sUbJeCt\")",
                "Subject: inner\r\n\t\"only\"\r\n\r\n",
            ),
            ("1.HEADER.FIELDS (X-Missing)", "\r\n"),
        ] {
            let item = parse_fetch_items(&format!("BODY.PEEK[{label}]"))
                .unwrap()
                .remove(0);
            assert!(!item.sets_seen(&row.mime));
            assert_eq!(
                fetch_item(&row, item),
                format!("BODY[{label}] {{{}}}\r\n{expected}", expected.len())
            );
        }
        let partial = parse_fetch_items("BODY[1.1]<3.6>").unwrap().remove(0);
        assert!(partial.sets_seen(&row.mime));
        assert_eq!(fetch_item(&row, partial), "BODY[1.1]<3> {6}\r\n=C3=A9");
        assert_eq!(row.wire, raw.as_bytes());
    }

    #[test]
    fn nested_mime_numbering_never_crosses_wrappers_siblings_or_leaf_parts() {
        // RFC 9051's nested multipart example uses e.g. 4.2.1 for the first
        // inner part of a wrapper at 4.2, with no phantom multipart number.
        let inside = concat!(
            "From: inside@inner.test\r\nSubject: inner\r\nX.Fold: yes\r\n\tfold\r\n",
            "Content-Type: multipart/mixed; boundary=i\r\n\r\n"
        );
        let body = concat!(
            "preamble\r\n--i\r\nContent-Type: text/plain\r\n\r\none\r\n",
            "--i\r\nContent-Type: message/rfc822\r\n\r\n",
            "Subject: deeper\r\nContent-Type: text/html\r\n\r\nlast\r\n\r\n",
            "--i--\r\nepilogue"
        );
        let raw = format!(
            "Subject: outer\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nSubject: sibling\r\n\r\nleft\r\n\
             --b\r\nContent-Type: message/rfc822\r\nContent-ID: <attached>\r\n\r\n{inside}{body}\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nright\r\n--b--\r\n"
        );
        let mut row = FetchRow::default();
        row.install_wire(raw.as_bytes().to_vec(), 1).unwrap();
        // A file inside an attached message is not a second outer attachment.
        assert!(row.install_wire(raw.into_bytes(), 2).is_err());
        let section =
            |label| render_body_section_bytes(&row, &parse_body_section(label).unwrap()).unwrap();
        assert_eq!(&*section("1"), b"left");
        assert_eq!(&*section("3"), b"right");
        assert_eq!(
            &*section("2.MIME"),
            b"Content-Type: message/rfc822\r\nContent-ID: <attached>\r\n\r\n"
        );
        assert_eq!(&*section("2.HEADER"), inside.as_bytes());
        assert_eq!(&*section("2.TEXT"), body.as_bytes());
        assert_eq!(&*section("2.1"), b"one");
        assert_eq!(&*section("2.1.MIME"), b"Content-Type: text/plain\r\n\r\n");
        assert_eq!(
            &*section("2.2.MIME"),
            b"Content-Type: message/rfc822\r\n\r\n"
        );
        assert_eq!(
            &*section("2.2.HEADER"),
            b"Subject: deeper\r\nContent-Type: text/html\r\n\r\n"
        );
        assert_eq!(&*section("2.2.1.MIME"), b"Content-Type: text/html\r\n\r\n");
        assert_eq!(&*section("2.2.1"), b"last\r\n");
        assert_eq!(
            &*section("2.HEADER.FIELDS.NOT (Subject x.fold)"),
            b"From: inside@inner.test\r\nContent-Type: multipart/mixed; boundary=i\r\n\r\n"
        );
        let fields = parse_fetch_items("BODY.PEEK[2.HEADER.FIELDS (X.Fold)]<8.9>")
            .unwrap()
            .remove(0);
        assert_eq!(
            fetch_item(&row, fields),
            "BODY[2.HEADER.FIELDS (X.Fold)]<8> {9}\r\nyes\r\n\tfol"
        );
        for bad in [
            "1.HEADER",
            "1.TEXT",
            "1.1",
            "2.1.1",
            "2.1.HEADER.FIELDS (Subject)",
            "2.2.2",
            "2.3",
            "2.3.MIME",
            "3.1",
            "4294967295",
        ] {
            let item = parse_fetch_items(&format!("BODY[{bad}]"))
                .unwrap()
                .remove(0);
            assert!(!item.sets_seen(&row.mime));
            assert_eq!(fetch_item(&row, item), format!("BODY[{bad}] NIL"));
        }
        let from = r#"((NIL NIL "inside" "inner.test"))"#;
        assert!(fetch_item(&row, FetchItem::BodySummary).contains(&format!(
            "(NIL \"inner\" {from} {from} {from} NIL NIL NIL NIL NIL) ((\"TEXT\""
        )));
    }

    #[test]
    fn nested_mime_empty_headers_and_text_retain_separators_and_zero_length_literals() {
        for eol in ["\r\n", "\n"] {
            let raw = format!(
                "Content-Type: multipart/digest; boundary=b{eol}{eol}\
                 --b{eol}{eol}Subject: empty{eol}{eol}\
                 --b{eol}Content-Type: message/rfc822{eol}{eol}{eol}{eol}\
                 --b{eol}Content-Type: text/plain{eol}{eol}leaf{eol}--b--{eol}"
            );
            let mut row = FetchRow::default();
            row.install_wire(raw.into_bytes(), 2).unwrap();
            let section = |label| {
                render_body_section_bytes(&row, &parse_body_section(label).unwrap()).unwrap()
            };
            assert_eq!(
                &*section("1"),
                format!("Subject: empty{eol}{eol}").as_bytes()
            );
            for label in [
                "1.MIME",
                "1.1.MIME",
                "2.HEADER",
                "2.HEADER.FIELDS.NOT (Subject)",
                "2.1.MIME",
            ] {
                assert_eq!(&*section(label), eol.as_bytes());
            }
            assert_eq!(&*section("3"), b"leaf");
            for label in ["1.1", "1.TEXT", "2.1", "2.TEXT"] {
                let item = parse_fetch_items(&format!("BODY[{label}]"))
                    .unwrap()
                    .remove(0);
                assert!(item.sets_seen(&row.mime));
                assert_eq!(fetch_item(&row, item), format!("BODY[{label}] {{0}}\r\n"));
            }
            let summary = fetch_item(&row, FetchItem::BodySummary);
            assert!(summary.contains(r#"(NIL "empty" NIL NIL NIL NIL NIL NIL NIL NIL) ("TEXT" "PLAIN" NIL NIL NIL "7BIT" 0 0) 2)"#));
            assert!(summary.contains(r#"(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) ("TEXT" "PLAIN" NIL NIL NIL "7BIT" 0 0) 1)"#));
        }
    }

    #[test]
    fn nested_mime_binary_message_partial_preserves_octets_and_stops_at_boundary() {
        let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
            --b\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: BINARY\r\n\r\n\
            Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n\
            \0\xff\x80\r\n--b\r\n\r\ndecoy\r\n--b--\r\n";
        let mut row = FetchRow::default();
        row.install_wire(raw.to_vec(), 1).unwrap();
        for (request, expected) in [
            (
                "BODY.PEEK[1.1]<1.20>",
                b"BODY[1.1]<1> {2}\r\n\xff\x80".as_slice(),
            ),
            (
                "BODY.PEEK[1.TEXT]<0.3>",
                b"BODY[1.TEXT]<0> {3}\r\n\0\xff\x80",
            ),
            ("BODY.PEEK[1.1]<3.1>", b"BODY[1.1]<3> {0}\r\n"),
            ("BODY.PEEK[1.2]<3.1>", b"BODY[1.2]<3> NIL"),
        ] {
            let item = parse_fetch_items(request).unwrap().remove(0);
            let mut reply = FetchReply::new(expected.len(), false);
            render_fetch_item(&mut reply, &row.msg, &row, &item);
            assert_eq!(reply.finish(&Default::default()).unwrap(), expected);
        }
    }

    #[test]
    fn fetch_named_multipart_beyond_inbound_nesting_limit_requires_zero_files() {
        // Same 21 containers and empty text leaf as the SMTP listener fixture.
        let mut deep = String::from(concat!(
            "From: Sender <sender@remote.test>\r\nTo: Alice <alice@smtp1.test>\r\n",
            "Date: Tue, 10 Nov 2026 12:00:00 +0000\r\nMIME-Version: 1.0\r\n",
            "Message-Id: <deep@remote.test>\r\nSubject: Named container\r\n",
            "Content-Type: multipart/mixed; boundary=d00; name=archive.mime\r\n\r\n--d00\r\n"
        ));
        for n in 1..=20 {
            deep.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=d{n:02}\r\n\r\n--d{n:02}\r\n"
            ));
        }
        deep.push_str("Content-Type: text/plain\r\n\r\n\r\n");
        for n in (0..=20).rev() {
            deep.push_str(&format!("--d{n:02}--\r\n"));
        }
        let mut row = FetchRow::default();
        row.install_wire(deep.as_bytes().to_vec(), 0).unwrap();
        let full = parse_fetch_items("BODY.PEEK[]").unwrap().remove(0);
        assert_eq!(
            fetch_item(&row, full),
            format!("BODY[] {{{}}}\r\n{deep}", deep.len())
        );
        let path = ["1"; 21].join(".");
        let leaf = parse_fetch_items(&format!("BODY.PEEK[{path}]"))
            .unwrap()
            .remove(0);
        assert_eq!(fetch_item(&row, leaf), format!("BODY[{path}] {{0}}\r\n"));
        assert!(row.install_wire(deep.into_bytes(), 1).is_err());
    }

    #[test]
    fn nested_mime_shares_depth_entity_and_header_limits_before_publication() {
        const WRAPPER: &str = "Content-Type: message/rfc822\r\n\r\n";
        let mut row = FetchRow::default();
        let exact = format!(
            "{}Subject: last\r\n\r\nz",
            WRAPPER.repeat(MAX_MIME_DEPTH - 1)
        );
        row.install_wire(exact.as_bytes().to_vec(), 1).unwrap();
        let path = vec!["1"; MAX_MIME_DEPTH].join(".");
        let item = parse_fetch_items(&format!("BODY.PEEK[{path}]"))
            .unwrap()
            .remove(0);
        assert_eq!(fetch_item(&row, item), format!("BODY[{path}] {{1}}\r\nz"));
        assert!(parse_fetch_items(&format!("BODY[{path}.1.HEADER.FIELDS (To)]")).is_err());
        assert!(row
            .install_wire(format!("{WRAPPER}{exact}").into_bytes(), 1)
            .is_err());
        assert_eq!(row.wire, exact.as_bytes());

        // Root + 511 pairs (wrapper and message) + one ordinary part.
        let pairs = (MAX_PARTS - 2) / 2;
        let siblings = format!("--b\r\n{WRAPPER}Subject: attached\r\n\r\nx\r\n").repeat(pairs);
        let tree = |n| {
            format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\r\n{siblings}{}--b--\r\n",
                "--b\r\n\r\nend\r\n".repeat(n)
            )
        };
        row.install_wire(tree(1).into_bytes(), pairs as i64)
            .unwrap();
        assert!(row
            .install_wire(tree(2).into_bytes(), pairs as i64)
            .is_err());
        let section = parse_body_section(&(pairs + 1).to_string()).unwrap();
        assert_eq!(&*render_body_section_bytes(&row, &section).unwrap(), b"end");

        let header = |limit| format!("{WRAPPER}X: {}\r\n\r\nbody", "x".repeat(limit - 7));
        row.install_wire(header(MAX_HEADER).into_bytes(), 1)
            .unwrap();
        assert!(row
            .install_wire(header(MAX_HEADER + 1).into_bytes(), 1)
            .is_err());
        for inner in [
            "",
            "no terminator",
            "Subject: unterminated\r\n",
            "not a header\r\n\r\nbody",
            "Subject: a\r\nSubject: b\r\n\r\nbody",
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nbroken",
            "Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nbody",
            "Content-Type: message/rfc822\r\nContent-Transfer-Encoding:\r\n\r\n\r\n",
        ] {
            let raw = format!("{WRAPPER}{inner}");
            assert!(
                row.prepare_wire(Some("cache"), None, &raw, false, 0, MAX_WIRE)
                    .is_err(),
                "{inner:?}"
            );
        }
        assert_eq!(row.wire, header(MAX_HEADER).as_bytes());
    }

    #[test]
    fn nested_mime_invalid_section_and_partial_syntax_refuse_the_entire_fetch() {
        for section in [
            " ",
            " HEADER",
            "1.TEXT ",
            "1.",
            "1..1",
            "1.00",
            "1.0.HEADER",
            "1.+1",
            "1.4294967296.MIME",
            "1.HEADER.FIELDS.NOT ()",
            "1.HEADER.FIELDS(To)",
            "1.HEADER.FIELDS (\"To)",
            "1.HEADER.FIELDS (\"\")",
            "1.HEADER.FIELDS (From:)",
            "1.HEADER.FIELDS (To\tFrom)",
            "1.HEADER.FIELDS (To)(Cc)",
            "1.HEADER.MIME",
            "1.1]<4294967295.1> BODY[1..2",
        ] {
            assert!(
                parse_fetch_args(&format!("1 (BODY[] BODY[{section}])"), false).is_err(),
                "{section}"
            );
        }
        for partial in ["<1.0>", "<4294967295.1>", "<+2.1>", "<0.50000001>"] {
            assert!(parse_fetch_args(&format!("1 (BODY[] BODY[1.1]{partial})"), true).is_err());
        }
        let fields = |n| format!("1.HEADER.FIELDS.NOT ({})", vec!["Subject"; n].join(" "));
        assert!(parse_body_section(&fields(128)).is_ok());
        assert!(parse_body_section(&fields(129)).is_err());
    }

    #[tokio::test]
    async fn nested_mime_encoded_detached_message_remains_a_downloadable_leaf() {
        // Existing detached JMAP assembly uses base64 for every file. It is
        // not legal to parse those encoded octets as an embedded RFC 5322 header.
        let draft = "Content-Type: text/plain\r\n\r\nbody";
        const FILE: &[u8] = b"Subject: forwarded\r\n\r\nabc";
        let file = Attachment {
            digest: format!("{:x}", Sha256::digest(FILE)),
            content_type: "message/rfc822".into(),
            disposition: "attachment".into(),
            filename: "file.eml".into(),
            content_id: String::new(),
            size: FILE.len(),
        };
        let reader: &BlobReader = &|_, _| Box::pin(async { Ok(FILE.to_vec()) });
        let mut budget = FILE.len();
        let wire = assemble_detached(
            Some(reader),
            draft,
            &[file],
            (draft.len() + FILE.len()) as i64,
            MAX_WIRE,
            &mut budget,
        )
        .await
        .unwrap();
        let mut row = FetchRow::default();
        row.install_wire(wire, 1).unwrap();
        let encoded = STANDARD.encode(FILE);
        let item = parse_fetch_items("BODY[2]").unwrap().remove(0);
        assert!(item.sets_seen(&row.mime));
        assert_eq!(
            fetch_item(&row, item),
            format!("BODY[2] {{{}}}\r\n{encoded}", encoded.len())
        );
        let structure = fetch_item(&row, FetchItem::BodyStructure);
        assert!(structure.contains(r#""APPLICATION" "OCTET-STREAM" NIL NIL NIL "BASE64""#));
        assert!(structure.contains(r#"("ATTACHMENT" ("FILENAME" "file.eml"))"#));
        for label in [
            "2.HEADER",
            "2.HEADER.FIELDS (Subject)",
            "2.TEXT",
            "2.1",
            "2.1.MIME",
        ] {
            let item = parse_fetch_items(&format!("BODY[{label}]"))
                .unwrap()
                .remove(0);
            assert!(!item.sets_seen(&row.mime));
            assert_eq!(fetch_item(&row, item), format!("BODY[{label}] NIL"));
        }
    }

    #[test]
    fn missing_detached_or_incomplete_mime_fails_instead_of_serving_the_cache() {
        let mut row = FetchRow::default();
        for raw in [
            "blobs/missing",
            "Content-Type: text/plain\r\n\r\npartial",
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nincomplete",
            "Content-Type: application/data\r\nContent-Type: application/data\r\n\r\nambiguous",
            "Content-Type: application/data; name=a; name=b\r\n\r\nambiguous",
        ] {
            assert!(row
                .prepare_wire(Some("cache"), None, raw, false, 1, MAX_WIRE)
                .is_err());
        }
        assert!(row
            .prepare_wire(None, None, "missing", false, 0, MAX_WIRE)
            .is_err());
        assert!(row
            .prepare_wire(Some("cache"), None, "missing", true, 0, MAX_WIRE)
            .is_err());
    }

    #[test]
    fn signed_original_keeps_sender_spelling_and_every_octet() {
        let mut row = FetchRow {
            from: "team@example.org".into(),
            sender: "Actor <actor@example.org>".into(),
            ..FetchRow::default()
        };
        let raw = concat!(
            "From: Team <team@example.org>\r\n",
            "Sender: \"Different, Display\"\r\n <ACTOR@EXAMPLE.ORG>\r\n",
            "Content-Type: application/pkcs7-mime\r\n\r\n",
            "not a cache\ntrailing space \r\n"
        );
        row.prepare_wire(Some("cache"), None, raw, true, 2, MAX_WIRE)
            .unwrap();
        assert_eq!(row.wire, raw.as_bytes());
        let envelope = fetch_item(&row, FetchItem::Envelope);
        assert!(envelope.contains(r#"((NIL NIL "actor" "example.org"))"#));
        for bad in [
            raw.replace("ACTOR@", "OTHER@"),
            format!("Sender: actor@example.org\r\n{raw}"),
        ] {
            assert!(row
                .prepare_wire(None, None, &bad, true, 0, MAX_WIRE)
                .is_err());
        }
        assert_eq!(row.wire, raw.as_bytes());
    }

    #[test]
    fn inline_cache_and_repeated_literals_share_the_remaining_budget() {
        let mut row = FetchRow::default();
        let raw = "Subject: source\r\n\r\nbody";
        assert!(row
            .prepare_wire(None, None, raw, false, 0, raw.len() - 1)
            .is_err());
        row.prepare_wire(None, None, raw, false, 0, raw.len())
            .unwrap();
        let mut remaining = raw.len() + 7;
        charge(&mut remaining, row.wire.len()).unwrap();
        assert!(row
            .prepare_wire(Some("text"), None, "", false, 0, remaining)
            .is_err());
        let one = parse_fetch_items("BODY[]").unwrap();
        let twice = parse_fetch_items("(BODY[] BODY[])").unwrap();
        let mut exact = FetchReply::new(MAX_FETCH, false);
        exact.row(&row, &one, true, false).unwrap();
        let mut refused = FetchReply::new(exact.bytes.len(), false);
        assert!(refused.row(&row, &twice, true, false).is_err());
        assert!(refused.finish(&Default::default()).is_none());
        let mut framed = FetchReply::new(exact.bytes.len(), false);
        framed.row(&row, &one, true, false).unwrap();
        framed.append(b"tag OK FETCH completed\r\n");
        assert!(framed.finish(&Default::default()).is_none());
        assert!(!row.msg.read);
        for bad in [
            "BODY[1]<0.0>",
            "BODY[]<1.+2>",
            "BODY[]<4294967295.1>",
            "BODY[01]",
            "BODY[]<0.50000001>",
            "BODY[HEADER.FIELDS (bad:)]",
            "BODY[]BODY[]",
        ] {
            assert!(parse_fetch_items(bad).is_err(), "{bad}");
        }
        assert!(parse_fetch_items(&"BODY[] ".repeat(MAX_SECTIONS + 1)).is_err());
    }

    #[test]
    fn compacted_modseq_slots_keep_all_literal_data_and_order() {
        let mut row = FetchRow::default();
        row.msg.seq = 2;
        row.msg.id = 7;
        row.prepare_wire(None, None, "\r\nbody", false, 0, MAX_WIRE)
            .unwrap();
        let items = parse_fetch_items("(MODSEQ BODY[TEXT] MODSEQ)").unwrap();
        let mut reply = FetchReply::new(MAX_FETCH, false);
        reply.row(&row, &items, true, true).unwrap();
        reply.append(b"done\r\n");
        let seen = std::collections::HashMap::from([(
            7,
            Msg {
                read: true,
                modseq: 123,
                ..row.msg
            },
        )]);
        assert_eq!(
            reply.finish(&seen).unwrap(),
            b"* 2 FETCH (MODSEQ (123) BODY[TEXT] {4}\r\nbody MODSEQ (123) FLAGS (\\Seen))\r\ndone\r\n"
        );
    }

    #[tokio::test]
    async fn detached_parts_check_every_byte_and_header_before_reading() {
        let raw = "Content-Type: text/plain\r\n\r\ntext";
        let part = |filename: &str| Attachment {
            digest: format!("{:x}", Sha256::digest(b"abc")),
            content_type: "application/octet-stream".into(),
            disposition: "attachment".into(),
            filename: filename.into(),
            content_id: String::new(),
            size: 3,
        };
        let reader: &BlobReader = &|_, _| Box::pin(async { Ok(b"abc".to_vec()) });
        let parts = [part("one"), part("two")];
        let size = (raw.len() + 6) as i64;
        let mut budget = 6;
        let wire = assemble_detached(Some(reader), raw, &parts, size, MAX_WIRE, &mut budget)
            .await
            .unwrap();
        assert_eq!(budget, 0);
        let mut row = FetchRow::default();
        let len = wire.len();
        row.install_wire(wire, 2).unwrap();
        assert_eq!(
            &*render_body_section_bytes(&row, &BodySectionSpec::Part(vec![2])).unwrap(),
            b"YWJj"
        );
        assert_eq!(
            &*render_body_section_bytes(&row, &BodySectionSpec::Part(vec![3])).unwrap(),
            b"YWJj"
        );
        for (expected, limit, mut remaining) in
            [(size, len - 1, 6), (size + 1, len, 6), (size, len, 5)]
        {
            assert!(
                assemble_detached(Some(reader), raw, &parts, expected, limit, &mut remaining)
                    .await
                    .is_err()
            );
        }
        let mut budget = 6;
        let malicious = [part("one"), part("bad\r\nInjected: true")];
        assert!(
            assemble_detached(Some(reader), raw, &malicious, size, MAX_WIRE, &mut budget)
                .await
                .is_err()
        );
    }

    #[test]
    fn search_dates_require_unsigned_day_and_four_digit_year() {
        for date in [
            "+1-Mar-2025",
            "001-Mar-2025",
            "1-Mar-+2025",
            "1-Mar-02025",
            " 1-Mar-2025",
        ] {
            let query = format!(r#"ON "{date}""#);
            assert_eq!(
                parse_search_query(&query, 3).unwrap_err(),
                "BAD Invalid date in SEARCH"
            );
        }
        assert!(parse_search_query(r#"SINCE 1-Mar-2025 SENTON "01-Mar-2025""#, 3).is_ok());
    }

    #[test]
    fn search_internal_dates_cover_append_years_without_changing_sent_dates() {
        let parsed =
            parse_search_query("ON 1-Jan-0001 BEFORE 31-Dec-9999 SINCE 29-fEb-1600", 3).unwrap();
        assert_eq!(parsed.params, ["0001-01-01", "9999-12-31", "1600-02-29"]);
        assert!(parse_search_query("SENTON 1-Jan-1900", 3).is_ok());
        for query in [
            "ON 1-Jan-0000",
            "BEFORE 29-Feb-1700",
            "SINCE 31-Apr-1899",
            "SENTON 1-Jan-0001",
            "SENTBEFORE 31-Dec-1899",
            "SENTSINCE 29-Feb-1600",
        ] {
            assert_eq!(
                parse_search_query(query, 3).unwrap_err(),
                "BAD Invalid date in SEARCH",
                "{query}"
            );
        }
    }

    #[test]
    fn search_requires_spaces_between_tokens_outside_quotes() {
        for query in [
            "RETURN(COUNT) ALL",
            "RETURN (COUNT)MODSEQ 1",
            "OR (SEEN)(UNSEEN)",
            "UID\t1:3",
            r#"SUBJECT "a"SEEN"#,
            r#"HEADER "Subject""a""#,
            r#"SUBJECT a"b"#,
        ] {
            assert!(parse_search_query(query, 3).is_err(), "{query}");
        }
        let parsed = parse_search_query("OR ((SEEN)) (SUBJECT \"a\t(b)\")", 3).unwrap();
        assert_eq!(parsed.params, ["%a\t(b)%"]);
    }

    #[test]
    fn search_requires_unquoted_numbers_and_uid_sets() {
        for query in [
            r#"UID "1:*""#,
            "UID \u{a0}1:*",
            r#"LARGER "1""#,
            r#"SMALLER "1""#,
            r#"MODSEQ "/flags/test" "all" 1"#,
            r#"MODSEQ "/flags/test" all "1""#,
        ] {
            assert!(parse_search_query(query, 3).is_err(), "{query}");
        }
        assert!(parse_search_query(r#"UID 1:* SMALLER 10 MODSEQ "/flags/test" all 1"#, 3).is_ok());
    }

    #[test]
    fn numeric_arguments_reject_invalid_members_and_signed_cursors() {
        for set in ["01", "3,05", "1:02", "1,4294967296", "4294967296:*", "3,+5"] {
            assert!(parse_seq_set(set).is_empty(), "{set}");
            assert!(parse_fetch_args(&format!("{set} FLAGS"), true).is_err());
            assert!(parse_search_query(&format!("UID {set}"), 3).is_err());
        }
        assert_eq!(
            parse_seq_set("4294967295:1,*"),
            [r(4294967295, 1), r(STAR, STAR)]
        );
        for token in ["+1", "-0", "9223372036854775808"] {
            let fetch = format!("1 FLAGS (CHANGEDSINCE {token})");
            let store = format!("1 (UNCHANGEDSINCE {token}) FLAGS ()");
            assert!(parse_fetch_args(&fetch, true).is_err());
            assert!(parse_store_args(&store).is_err());
            assert!(parse_search_query(&format!("MODSEQ {token}"), 3).is_err());
            assert!(parse_search_query(&format!("LARGER {token}"), 3).is_err());
        }
        assert!(parse_store_args("1 ((UNCHANGEDSINCE 1)) FLAGS ()").is_err());
        assert!(parse_store_args("1 (UNCHANGEDSINCE 1)) FLAGS ()").is_err());
        assert!(parse_store_args("1 (UNCHANGEDSINCE 0) FLAGS ()").is_ok());
        assert!(parse_search_query("MODSEQ 0", 3).is_ok());
        assert!(parse_search_query("MODSEQ bogus all 1", 3).is_err());
        assert!(parse_search_query("MODSEQ \"/flags/test\" invalid 1", 3).is_err());
    }

    #[test]
    fn sequence_sets_reject_malformed_members_as_a_unit() {
        assert_eq!(
            parse_seq_set("1,3:5,*"),
            vec![r(1, 1), r(3, 5), r(STAR, STAR)]
        );
        for bad in [
            "", "abc", "0", "-1", "1:abc", "1:*:3", "1:", ":2", "3(FLAGS)", " 2 : 4 ", "+2",
            "1,x,3", "1,,2",
        ] {
            assert!(parse_seq_set(bad).is_empty(), "{bad}");
        }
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
    fn esearch_quotes_use_imap_string_escapes() {
        assert_eq!(quote("a1"), "\"a1\"");
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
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

        let plain = parse_search_query("ALL", 3).unwrap();
        assert_eq!(plain.return_opts, None);
        assert_eq!(
            format_search_response("t", false, plain.return_opts, &[1, 3], None),
            "SEARCH 1 3"
        );
        assert_eq!(
            format_search_response("t", true, None, &[10, 14], Some(7)),
            "SEARCH 10 14 (MODSEQ 7)"
        );
        assert_eq!(
            format_search_response("t", true, None, &[], Some(7)),
            "SEARCH"
        );

        // RFC 4731 RETURN (...) options parsing & ESEARCH formatting (Blocker #4).
        let p_cnt = parse_search_query("RETURN (COUNT) ALL", 3).unwrap();
        assert_eq!(
            p_cnt.return_opts,
            Some(SearchReturnOpts {
                all: false,
                min: false,
                max: false,
                count: true,
            })
        );
        assert_eq!(
            format_search_response("t1", false, p_cnt.return_opts, &[2, 5, 9], None),
            "ESEARCH (TAG \"t1\") COUNT 3"
        );
        assert_eq!(
            format_search_response("t2", false, p_cnt.return_opts, &[], None),
            "ESEARCH (TAG \"t2\") COUNT 0"
        );
        let p_mm = parse_search_query("RETURN (MIN MAX) SEEN", 3).unwrap();
        assert_eq!(
            format_search_response("t3", true, p_mm.return_opts, &[10, 20, 30], Some(7)),
            "ESEARCH (TAG \"t3\") UID MIN 10 MAX 30 MODSEQ 7"
        );
        assert_eq!(
            format_search_response("t4", true, p_mm.return_opts, &[], Some(7)),
            "ESEARCH (TAG \"t4\") UID"
        );
        let p_empty = parse_search_query("RETURN () ALL", 3).unwrap();
        assert_eq!(p_empty.return_opts, Some(SearchReturnOpts::default()));
        assert_eq!(
            format_search_response("t5", false, p_empty.return_opts, &[1, 3], None),
            "ESEARCH (TAG \"t5\") ALL 1,3"
        );
        assert!(parse_search_query("RETURN (COUNT ALL", 3).is_err());
        assert!(parse_search_query(r#"RETURN ("COUNT") ALL"#, 3).is_err());
        assert!(parse_search_query("RETURN ()", 3).is_err());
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
    fn fetch_requires_a_single_item_or_a_list_and_separate_modifiers() {
        for args in [
            "1 BODY[] FLAGS",
            "1 (FULL BODY[])",
            "1 BODY[](CHANGEDSINCE 1)",
            "1 (BODY[] FLAGS)(CHANGEDSINCE 1)",
            "1\tBODY[]",
            "1 (FLAGS\tBODY[])",
        ] {
            assert!(parse_fetch_args(args, true).is_err(), "{args}");
        }
        for args in ["1 FULL", "1 BODY[] (CHANGEDSINCE 1)", "1 (BODY[] FLAGS)"] {
            assert!(parse_fetch_args(args, true).is_ok(), "{args}");
        }
    }

    #[test]
    fn fetch_header_names_do_not_activate_modifiers() {
        for field in ["VANISHED", "CHANGEDSINCE"] {
            let args = format!("1 (UID BODY.PEEK[HEADER.FIELDS ({field} Subject)])");
            let plain = parse_fetch_args(&args, true).unwrap();
            assert!(!plain.vanished);
            assert_eq!(plain.changed_since, None);
            let changed = parse_fetch_args(&format!("{args} (CHANGEDSINCE 7)"), true).unwrap();
            assert_eq!(changed.items, plain.items);
            assert_eq!(changed.changed_since, Some(7));
        }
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
                section: BodySectionSpec::Message(path, MessageSection::Fields { names: f, exclude: false }),
                peek: true,
                partial: None,
                ..
            } if path.is_empty() && f == &vec!["From".to_string(), "Subject".to_string()]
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
        assert_eq!(address_tuples(&[], false), "NIL");
        let unnamed = |email: &str| Recipient {
            email: email.into(),
            name: String::new(),
        };
        assert_eq!(
            decode_addresses("[\"a@x\",null]"),
            vec![unnamed("a@x"), unnamed("")]
        );
        assert_eq!(decode_addresses("[1,\"b@y\"]"), vec![unnamed("b@y")]);
        assert_eq!(decode_addresses("null"), Vec::<Recipient>::new());
    }

    #[test]
    fn pruned_journal_never_reports_future_uids_as_vanished() {
        let live = [FetchRow {
            msg: Msg {
                uid: 9,
                ..Msg::default()
            },
            ..FetchRow::default()
        }];
        for set in ["11:4294967295", "20:11", "11"] {
            assert!(subtract_live_from_ranges(&parse_seq_set(set), &live, 10).is_empty());
        }
        for set in ["8:4294967295", "12:8", "8:*,11:20"] {
            assert_eq!(
                subtract_live_from_ranges(&parse_seq_set(set), &live, 10),
                [(8, 8), (10, 10)],
                "{set}"
            );
        }
        assert!(subtract_live_from_ranges(&parse_seq_set("1:5"), &[], 0).is_empty());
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
        let sparse_anchor = FetchRow {
            msg: Msg {
                id: 7,
                seq: 100_001,
                uid: 200_002,
                ..Msg::default()
            },
            ..FetchRow::default()
        };
        assert_eq!(
            compute_qresync_aligned_uid_floor(
                &[r(100_001, 100_001)],
                &[r(200_002, 200_002)],
                &[sparse_anchor],
            ),
            200_002
        );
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
            let _ = parse_imap_date(&raw, 1900);
            let _ = parse_imap_date(&raw, 1);
            let _ = crate::multiappend_batch_plan::parse_internal_date(&raw);
        }
    }
}
