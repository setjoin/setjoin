//! Cell annotations and offline, three-way comparison of immutable XLSX revisions.
//! No live merge, persistence, authentication or clock access.

use std::collections::BTreeMap;

use crate::{CellAddr, Error, Result, Sheet, Workbook};

mod compare;
pub(crate) mod package;

pub use compare::{
    compare, Classification, Comparison, Conflict, Edit, EditKind, Region, Revision,
};

/// Separate per-worksheet limits for threads and legacy notes.
pub const MAX_THREADS: usize = 256;
pub const MAX_NOTES: usize = 256;
pub const MAX_REPLIES: usize = 64;
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
pub const MAX_AUTHOR_BYTES: usize = 256;
pub const MAX_MESSAGES: usize = 1024;
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub author: String,
    /// Calendar day in YYYY-MM-DD form. No synthetic local clock or timezone.
    pub timestamp: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadedComment {
    pub root: Message,
    /// Ordered direct replies only. A reply cannot own another reply.
    pub replies: Vec<Message>,
    pub resolved: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyNote {
    pub body: Message,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Annotations {
    threads: BTreeMap<CellAddr, ThreadedComment>,
    notes: BTreeMap<CellAddr, LegacyNote>,
}

fn limit(exceeded: bool, what: &str) -> Result<()> {
    if exceeded {
        return Err(Error::LimitExceeded(format!("collaboration {what}")));
    }
    Ok(())
}

fn validate_author(author: &str) -> Result<()> {
    limit(author.len() > MAX_AUTHOR_BYTES, "author bytes")?;
    if author.is_empty()
        || author.trim() != author
        || author.chars().any(char::is_control)
        || !crate::value::is_xml_safe_text(author)
    {
        return Err(Error::Invalid(
            "invalid annotation or revision author".into(),
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Budget {
    messages: usize,
    bytes: usize,
}

impl Budget {
    fn charge(&mut self, msg: &Message) -> Result<()> {
        validate_author(&msg.author)?;
        limit(msg.text.len() > MAX_TEXT_BYTES, "text bytes")?;
        if msg.text.trim().is_empty()
            || !crate::value::is_xml_safe_text(&msg.text)
            || msg.timestamp.len() != 10
            || crate::date::parse_iso_date(&msg.timestamp).is_none()
        {
            return Err(Error::Invalid(
                "invalid annotation text or calendar day".into(),
            ));
        }
        self.messages += 1;
        self.bytes += msg.author.len() + msg.text.len() + msg.timestamp.len();
        limit(
            self.messages > MAX_MESSAGES || self.bytes > MAX_PAYLOAD_BYTES,
            "worksheet messages or bytes",
        )
    }
}

impl Annotations {
    fn validate(&self) -> Result<()> {
        limit(
            self.threads.len() > MAX_THREADS || self.notes.len() > MAX_NOTES,
            "worksheet thread or note count",
        )?;
        let mut budget = Budget::default();
        for thread in self.threads.values() {
            limit(thread.replies.len() > MAX_REPLIES, "reply count")?;
            budget.charge(&thread.root)?;
            for reply in &thread.replies {
                budget.charge(reply)?;
            }
        }
        for note in self.notes.values() {
            budget.charge(&note.body)?;
        }
        Ok(())
    }

    pub(crate) fn shift(&mut self, edit: crate::grid::GridEdit) -> Result<()> {
        fn translate<T>(
            map: &mut BTreeMap<CellAddr, T>,
            edit: crate::grid::GridEdit,
        ) -> Result<()> {
            for (addr, value) in std::mem::take(map) {
                let next =
                    crate::recalc::transform_addr_for_grid_edit(addr, edit).ok_or_else(|| {
                        Error::Conflict(format!("grid edit would discard annotation at {addr}"))
                    })?;
                map.insert(next, value);
            }
            Ok(())
        }
        // Grid edits operate on a staged workbook, so an error rolls back both maps.
        translate(&mut self.threads, edit)?;
        translate(&mut self.notes, edit)
    }
}

impl Sheet {
    /// The enclosing sheet and map key are the full anchor, even on empty cells.
    pub fn threaded_comments(&self) -> &BTreeMap<CellAddr, ThreadedComment> {
        &self.annotations.threads
    }

    pub fn legacy_notes(&self) -> &BTreeMap<CellAddr, LegacyNote> {
        &self.annotations.notes
    }
}

impl Workbook {
    fn edit_annotations(
        &mut self,
        sheet: usize,
        edit: impl FnOnce(&mut Annotations),
    ) -> Result<()> {
        let sheet = self
            .sheets
            .get_mut(sheet)
            .ok_or_else(|| Error::Invalid("annotation worksheet does not exist".into()))?;
        let mut staged = sheet.annotations.clone();
        edit(&mut staged);
        staged.validate()?;
        sheet.annotations = staged;
        Ok(())
    }

    /// Replace the complete thread at this anchor, or explicitly remove it with None.
    pub fn set_threaded_comment(
        &mut self,
        sheet: usize,
        at: CellAddr,
        thread: Option<ThreadedComment>,
    ) -> Result<()> {
        self.edit_annotations(sheet, |data| {
            if let Some(thread) = thread {
                data.threads.insert(at, thread);
            } else {
                data.threads.remove(&at);
            }
        })
    }

    /// Replace or explicitly remove only the legacy note at this anchor.
    pub fn set_legacy_note(
        &mut self,
        sheet: usize,
        at: CellAddr,
        note: Option<LegacyNote>,
    ) -> Result<()> {
        self.edit_annotations(sheet, |data| {
            if let Some(note) = note {
                data.notes.insert(at, note);
            } else {
                data.notes.remove(&at);
            }
        })
    }
}
