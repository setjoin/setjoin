//! E02 synthetic preflight. Reuse the HTTP envelope and canonical page codec.
//! This is a source-to-source comparison, with no live page reads or writes.
//! Keep one ledger per verified owner across batches. Only a confirmed create
//! advances it. A planned create is never evidence that a page exists.
#![forbid(unsafe_code)]

use super::{check_json, validate, Action, IMPORT_BODY_LIMIT, MAX_ITEMS, MAX_RECORD_BYTES};
use crate::canonical;
use crate::conflict_merge_plan::PlannedPage;
pub use crate::onenote_import::Origin;
use crate::uuid_text;
use serde_json::Value;
use setjoin_contracts::go_time::parse_rfc3339_jiff;
use setjoin_contracts::ids::parse_nonzero_uuid;
use setjoin_contracts::json::parse_json;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    QuickNotes,
    Section {
        notebook: [u8; 16],
        section: [u8; 16],
    },
}

/// Fresh trusted decisions for this actor. Supply an owned target only with
/// live import permission. Source grants are exact (account key, item ID) pairs.
pub struct Access<'a> {
    pub scope: Scope,
    pub actor_id: i64,
    pub owned_target: Option<Target>,
    pub private_originals: &'a [(&'a str, &'a str)],
    pub shared_copies: &'a [(&'a str, &'a str)],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    InvalidPackage,
    InvalidOrdinal,
    NotCorrectable,
    BadReplacement(Failure),
    NotPending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    MissingIdentity,
    InvalidRecord,
    InvalidTimestamp,
    MailReference,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Source {
    pub account: String,
    pub item: String,
}

type Grants<'a> = BTreeSet<(&'a str, &'a str)>;

impl Source {
    fn readable(&self, grants: &Grants<'_>) -> bool {
        grants.contains(&(self.account.as_str(), self.item.as_str()))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Note {
    pub source: Source,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub page: PlannedPage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Diff {
    pub title: bool,
    pub content: bool,
    pub categories: bool,
    pub color: bool,
    /// Incoming modification time relative to the last import at PostgreSQL
    /// microsecond precision, if both are known.
    pub modified: Option<Ordering>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Decision<'a> {
    Pending(&'a Note),
    /// An earlier row owns the proposed create. Replan after confirmation.
    WaitingFor(usize),
    Imported,
    Duplicate,
    Conflict(Diff),
    Correct(Failure),
    Denied,
    LedgerFull,
}

fn valid_id(id: &str) -> bool {
    (1..=512).contains(&id.len())
        && !id.trim().is_empty()
        && id == id.trim_matches(' ')
        && !id.chars().any(char::is_control)
}

impl Access<'_> {
    fn check(&self, scope: Scope, target: Target) -> Result<(), Error> {
        if self.scope != scope
            || scope.tenant_id <= 0
            || scope.owner_id <= 0
            || self.actor_id != scope.owner_id
            || self.owned_target != Some(target)
        {
            return Err(Error::Denied);
        }
        for grants in [self.private_originals, self.shared_copies] {
            if grants.len() > MAX_ITEMS || grants.iter().any(|(a, i)| !valid_id(a) || !valid_id(i))
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    fn grants(&self, origin: Origin) -> Grants<'_> {
        let grants = match origin {
            Origin::PrivateOriginal => self.private_originals,
            Origin::SharedCopy => self.shared_copies,
        };
        grants.iter().copied().collect()
    }
}

fn check_target(body: &Value, target: Target) -> Result<(), Error> {
    let matches_id = |key: &str, bytes| {
        body.get(key)
            .and_then(Value::as_str)
            .and_then(parse_nonzero_uuid)
            .is_some_and(|id| id == uuid_text(bytes))
    };
    match (body.get("targetMode").and_then(Value::as_str), target) {
        (Some("quick_notes"), Target::QuickNotes) => Ok(()),
        (Some("section"), Target::Section { notebook, section })
            if matches_id("targetNotebookId", notebook)
                && matches_id("targetSectionId", section) =>
        {
            Ok(())
        }
        _ => Err(Error::Denied),
    }
}

fn identity(value: Option<&Value>) -> Result<String, Failure> {
    let id = match value {
        None | Some(Value::Null) => return Err(Failure::MissingIdentity),
        Some(v) => v.as_str().ok_or(Failure::InvalidRecord)?.trim_matches(' '),
    };
    if id.is_empty() {
        return Err(Failure::MissingIdentity);
    }
    if !valid_id(id) {
        return Err(Failure::InvalidRecord);
    }
    Ok(id.to_owned())
}

fn optional_text(value: Option<&Value>) -> Result<Option<&str>, Failure> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or(Failure::InvalidRecord),
    }
}

fn timestamp(value: Option<&Value>) -> Result<Option<String>, Failure> {
    let Some(raw) = optional_text(value).map_err(|_| Failure::InvalidTimestamp)? else {
        return Ok(None);
    };
    // PostgreSQL rejects year zero and numeric offsets of 16 hours or more.
    if raw.len() > 35
        || raw.starts_with("0000-")
        || parse_rfc3339_jiff(raw)
            .is_none_or(|(_, offset, _)| offset.seconds().unsigned_abs() >= 57_600)
    {
        return Err(Failure::InvalidTimestamp);
    }
    Ok(Some(raw.to_owned()))
}

// Same tag-like display text quarantine as V021. The envelope already bounds
// every traversal to depth 16 and each record to 256 KiB, including replacements.
fn has_markup(value: &Value) -> bool {
    match value {
        Value::String(s) => s.split('<').skip(1).any(|part| {
            matches!(
                part.as_bytes().first(),
                Some(b'!' | b'?' | b'/' | b'A'..=b'Z' | b'a'..=b'z')
            ) && part.contains('>')
        }),
        Value::Array(values) => values.iter().any(has_markup),
        Value::Object(map) => map.values().any(has_markup),
        _ => false,
    }
}

fn normalize(raw: &Value) -> Result<Note, Failure> {
    use Failure::InvalidRecord;
    let fields = raw.as_object().ok_or(InvalidRecord)?;
    for (key, value) in fields {
        match key.as_str() {
            "sourceAccountKey" | "sourceItemId" | "sourceCreatedAt" | "sourceModifiedAt" => {}
            "title" | "content" | "categories" | "color" if !has_markup(value) => {}
            "mailRefs" | "emailRefs" | "mailRef" | "mailboxId" | "messageId" | "receivedAt"
            | "sourceMailboxId" | "sourceMessageId" => return Err(Failure::MailReference),
            _ => return Err(InvalidRecord),
        }
    }
    let source = Source {
        account: identity(fields.get("sourceAccountKey"))?,
        item: identity(fields.get("sourceItemId"))?,
    };
    let title = match fields.get("title") {
        None => "",
        Some(v) => v.as_str().ok_or(InvalidRecord)?,
    };
    let mut categories = Vec::new();
    if let Some(value) = fields.get("categories") {
        let items = value.as_array().ok_or(InvalidRecord)?;
        if items.len() > canonical::CATEGORY_MAX {
            return Err(InvalidRecord);
        }
        for item in items {
            categories.push(item.as_str().ok_or(InvalidRecord)?.to_owned());
        }
    }
    let content = fields.get("content").ok_or(InvalidRecord)?;
    canonical::validate_content(content).map_err(|_| InvalidRecord)?;
    canonical::search_text(content).map_err(|_| InvalidRecord)?;
    let mut content = content.clone();
    content.sort_all_objects();
    let color = optional_text(fields.get("color"))?;
    Ok(Note {
        source,
        created_at: timestamp(fields.get("sourceCreatedAt"))?,
        modified_at: timestamp(fields.get("sourceModifiedAt"))?,
        page: PlannedPage {
            title: canonical::normalize_title(title).map_err(|_| InvalidRecord)?,
            content,
            categories: canonical::normalize_categories(&categories).map_err(|_| InvalidRecord)?,
            color: canonical::validate_color(color).map_err(|_| InvalidRecord)?,
        },
    })
}

// Only the body needs a compact fingerprint. The reducer computes its own
// jsonb digest. Neither timestamp participates in duplicate detection.
struct Receipt {
    origin: Origin,
    title: String,
    content: [u8; 32],
    categories: Vec<String>,
    color: Option<String>,
    modified_at: Option<String>,
}

fn body_digest(page: &PlannedPage) -> [u8; 32] {
    Sha256::digest(page.content.to_string().as_bytes()).into()
}

fn postgres_micros(raw: &str) -> Option<i128> {
    let (_, _, time) = parse_rfc3339_jiff(raw)?;
    // PostgreSQL parses the fractional second as a double and rounds it with
    // rint. Keep whole seconds exact and the fraction nonnegative before 1970.
    let nanos = time.as_nanosecond();
    let seconds = nanos.div_euclid(1_000_000_000);
    let fraction = nanos.rem_euclid(1_000_000_000) as f64 / 1_000_000_000.0;
    Some(seconds * 1_000_000 + (fraction * 1_000_000.0).round_ties_even() as i128)
}

impl Receipt {
    fn difference(&self, note: &Note) -> Option<Diff> {
        let title = self.title != note.page.title;
        let content = self.content != body_digest(&note.page);
        let categories = self.categories != note.page.categories;
        let color = self.color != note.page.color;
        if !(title || content || categories || color) {
            return None;
        }
        let modified = note
            .modified_at
            .as_deref()
            .and_then(postgres_micros)
            .zip(self.modified_at.as_deref().and_then(postgres_micros))
            .map(|(new, old)| new.cmp(&old));
        Some(Diff {
            title,
            content,
            categories,
            color,
            modified,
        })
    }
}

/// At most 500 distinct committed identities. Never evict a receipt on overflow.
pub struct Ledger {
    scope: Scope,
    committed: BTreeMap<Source, Receipt>,
}

enum State {
    Ready(Box<Note>),
    Failed(Failure),
    Imported(Source),
}

struct Row {
    state: State,
    bytes: usize,
}

/// Only one batch at a time can borrow this ledger.
pub struct Batch<'a> {
    ledger: &'a mut Ledger,
    origin: Origin,
    target: Target,
    rows: Vec<Row>,
    bytes: usize,
}

impl Ledger {
    pub fn new(scope: Scope) -> Result<Self, Error> {
        if scope.tenant_id <= 0 || scope.owner_id <= 0 {
            return Err(Error::Denied);
        }
        Ok(Self {
            scope,
            committed: BTreeMap::new(),
        })
    }

    /// The host determines the package origin independently of its JSON.
    pub fn stage(
        &mut self,
        access: &Access<'_>,
        origin: Origin,
        raw: &[u8],
    ) -> Result<Batch<'_>, Error> {
        let target = access.owned_target.ok_or(Error::Denied)?;
        access.check(self.scope, target)?;
        let body = validate(Action::BatchCreate, raw).map_err(|_| Error::InvalidPackage)?;
        check_target(&body, target)?;
        let items = body
            .get("items")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidPackage)?;
        let mut rows = Vec::with_capacity(items.len());
        let mut bytes = 0usize;
        for raw in items {
            let size = raw.to_string().len();
            bytes = bytes.checked_add(size).ok_or(Error::InvalidPackage)?;
            let state = match normalize(raw) {
                Ok(note) => State::Ready(Box::new(note)),
                Err(reason) => State::Failed(reason),
            };
            rows.push(Row { state, bytes: size });
        }
        Ok(Batch {
            ledger: self,
            origin,
            target,
            rows,
            bytes,
        })
    }
}

fn index(ordinal: usize) -> Result<usize, Error> {
    ordinal.checked_sub(1).ok_or(Error::InvalidOrdinal)
}

impl Batch<'_> {
    // Reserve each free receipt slot for the first eligible row only. Checking
    // one confirmation need not rehash all other bodies or render their diffs.
    fn pending(&self, grants: &Grants<'_>) -> Result<BTreeMap<&Source, usize>, Error> {
        let mut first = BTreeMap::new();
        let room = MAX_ITEMS
            .checked_sub(self.ledger.committed.len())
            .ok_or(Error::InvalidPackage)?;
        for (ordinal, row) in (1..=MAX_ITEMS).zip(&self.rows) {
            if first.len() >= room {
                break;
            }
            if let State::Ready(note) = &row.state {
                if note.source.readable(grants) && !self.ledger.committed.contains_key(&note.source)
                {
                    first.entry(&note.source).or_insert(ordinal);
                }
            }
        }
        Ok(first)
    }

    /// Results are in package order. Ordinals start at one, as in V021.
    pub fn plan(&self, access: &Access<'_>) -> Result<Vec<Decision<'_>>, Error> {
        access.check(self.ledger.scope, self.target)?;
        let grants = access.grants(self.origin);
        let first = self.pending(&grants)?;
        let mut results = Vec::with_capacity(self.rows.len());
        for (ordinal, row) in (1..=MAX_ITEMS).zip(&self.rows) {
            let decision = match &row.state {
                State::Failed(reason) => Decision::Correct(*reason),
                State::Imported(source) if source.readable(&grants) => Decision::Imported,
                State::Ready(note) if note.source.readable(&grants) => {
                    if let Some(receipt) = self.ledger.committed.get(&note.source) {
                        if receipt.origin != self.origin {
                            Decision::Denied
                        } else {
                            receipt
                                .difference(note)
                                .map_or(Decision::Duplicate, Decision::Conflict)
                        }
                    } else {
                        match first.get(&note.source) {
                            Some(&prior) if prior == ordinal => Decision::Pending(note),
                            Some(&prior) => Decision::WaitingFor(prior),
                            None => Decision::LedgerFull,
                        }
                    }
                }
                _ => Decision::Denied,
            };
            results.push(decision);
        }
        Ok(results)
    }

    /// Call only after the create for this batch and ordinal is confirmed.
    /// On interruption or an unknown outcome, reconcile before retrying.
    pub fn record_committed(&mut self, access: &Access<'_>, ordinal: usize) -> Result<(), Error> {
        access.check(self.ledger.scope, self.target)?;
        let idx = index(ordinal)?;
        if idx >= self.rows.len() {
            return Err(Error::InvalidOrdinal);
        }
        if !self
            .pending(&access.grants(self.origin))?
            .values()
            .any(|&n| n == ordinal)
        {
            return Err(Error::NotPending);
        }
        let row = self.rows.get_mut(idx).ok_or(Error::InvalidOrdinal)?;
        let State::Ready(note) = &row.state else {
            return Err(Error::NotPending);
        };
        let remaining = self
            .bytes
            .checked_sub(row.bytes)
            .ok_or(Error::InvalidPackage)?;
        let receipt = Receipt {
            origin: self.origin,
            title: note.page.title.clone(),
            content: body_digest(&note.page),
            categories: note.page.categories.clone(),
            color: note.page.color.clone(),
            modified_at: note.modified_at.clone(),
        };
        self.ledger.committed.insert(note.source.clone(), receipt);
        row.state = State::Imported(note.source.clone());
        self.bytes = remaining;
        row.bytes = 0;
        Ok(())
    }

    /// Supply one replacement record. Failure leaves the old row and budget intact.
    pub fn correct(
        &mut self,
        access: &Access<'_>,
        ordinal: usize,
        raw: &[u8],
    ) -> Result<(), Error> {
        access.check(self.ledger.scope, self.target)?;
        let row = self
            .rows
            .get_mut(index(ordinal)?)
            .ok_or(Error::InvalidOrdinal)?;
        if !matches!(row.state, State::Failed(_)) {
            return Err(Error::NotCorrectable);
        }
        if raw.len() > MAX_RECORD_BYTES {
            return Err(Error::InvalidPackage);
        }
        let mut value: Value = parse_json(raw).map_err(|_| Error::InvalidPackage)?;
        check_json(&value, 3).map_err(|_| Error::InvalidPackage)?;
        super::prepare_record(&mut value, false).map_err(|_| Error::InvalidPackage)?;
        let size = value.to_string().len();
        let bytes = self
            .bytes
            .checked_sub(row.bytes)
            .and_then(|n| n.checked_add(size))
            .filter(|&n| n <= IMPORT_BODY_LIMIT && size <= MAX_RECORD_BYTES)
            .ok_or(Error::InvalidPackage)?;
        let note = normalize(&value).map_err(Error::BadReplacement)?;
        if !note.source.readable(&access.grants(self.origin))
            || self
                .ledger
                .committed
                .get(&note.source)
                .is_some_and(|receipt| receipt.origin != self.origin)
        {
            return Err(Error::Denied);
        }
        *row = Row {
            state: State::Ready(Box::new(note)),
            bytes: size,
        };
        self.bytes = bytes;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn multiline_correction_matches_staged_size_and_digest() -> Result<(), Error> {
    use serde_json::json;

    let access = Access {
        scope: Scope {
            tenant_id: 7,
            owner_id: 11,
        },
        actor_id: 11,
        owned_target: Some(Target::QuickNotes),
        private_originals: &[("A", "1")],
        shared_copies: &[],
    };
    let record = json!({
        "sourceAccountKey":"A", "sourceItemId":"1",
        "content":{"type":"doc","content":[{"type":"paragraph","content":[
            {"type":"text","text":"First\r\n\tSecond"}
        ]}]}
    });
    let mut split = record.clone();
    split["content"]["content"][0]["content"] = json!([
        {"type":"text","text":"First\r"},
        {"type":"text","text":"\n\tSecond"}
    ]);
    let raw = json!({"targetMode":"quick_notes","items":[{},record]}).to_string();
    let mut ledger = Ledger::new(access.scope)?;
    let mut batch = ledger.stage(&access, Origin::PrivateOriginal, raw.as_bytes())?;
    batch.correct(&access, 1, split.to_string().as_bytes())?;
    assert_eq!(batch.rows[0].bytes, batch.rows[1].bytes);
    let decisions = batch.plan(&access)?;
    let [Decision::Pending(note), Decision::WaitingFor(1)] = decisions.as_slice() else {
        return Err(Error::NotPending);
    };
    let lines = &note.page.content["content"];
    assert_eq!(lines[0]["content"][0]["text"], "First");
    assert_eq!(lines[1]["content"][0]["text"], "    Second");
    batch.record_committed(&access, 1)?;
    assert_eq!(
        batch.plan(&access)?,
        [Decision::Imported, Decision::Duplicate]
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn conflict_direction_matches_postgres_microseconds() -> Result<(), Error> {
    use serde_json::json;
    use Ordering::{Equal, Greater, Less};

    let access = Access {
        scope: Scope {
            tenant_id: 7,
            owner_id: 11,
        },
        actor_id: 11,
        owned_target: Some(Target::QuickNotes),
        private_originals: &[("A", "1")],
        shared_copies: &[],
    };
    let record = |title: &str, modified: &str| {
        json!({
            "sourceAccountKey": "A", "sourceItemId": "1",
            "title": title, "content": canonical::empty_document(),
            "sourceModifiedAt": modified
        })
    };
    for (old, new, expected) in [
        (
            "2026-01-01T12:00:00.0000001Z",
            "2026-01-01T12:00:00.0000002Z",
            Equal,
        ),
        (
            "2026-01-01T12:00:00.0000005Z",
            "2026-01-01T12:00:00.0000006Z",
            Greater,
        ),
        (
            "2026-01-01T12:00:00.0000015Z",
            "2026-01-01T12:00:00.0000014Z",
            Less,
        ),
        (
            "1969-12-31T23:59:59.9999996Z",
            "1970-01-01T01:00:00+01:00",
            Equal,
        ),
    ] {
        let mut ledger = Ledger::new(access.scope)?;
        let raw = json!({
            "targetMode": "quick_notes",
            "items": [record("Original", old), record("Renamed", new)]
        })
        .to_string();
        let mut batch = ledger.stage(&access, Origin::PrivateOriginal, raw.as_bytes())?;
        batch.record_committed(&access, 1)?;
        let decisions = batch.plan(&access)?;
        let [Decision::Imported, Decision::Conflict(diff)] = decisions.as_slice() else {
            return Err(Error::NotPending);
        };
        assert!(diff.title);
        assert_eq!(diff.modified, Some(expected), "{old} -> {new}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
