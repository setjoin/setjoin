//! Notes Stage B (#1109–#1111). In-memory checks after Notes admission.
//! Load live access and snapshots independently of client input. Recheck at
//! publication and keep durable drafts until the reducer confirms the outcome.
#![forbid(unsafe_code)]

use crate::canonical::{NotesError, FILES_MAX};
use crate::canvas::Rect;
use crate::conflict_merge_plan::PageFields;
use crate::hierarchy_cycle_guard::Id;
use crate::note_canvas_layout::{
    validate_layout, CanvasObject, LayoutError, PrintItem, PrintoutFile,
};
use crate::note_offline_merge::{PageDraft, PageHead, ReconnectAccess, Session, MAX_PENDING};
use crate::note_share_copy::{self, Access, CopyPlan, CopyRequest, Provenance, StickyNote, Target};
use crate::print_layout_plan::{PageSetup, PlanError};
use crate::recovery::{PageId, PageKey};
use crate::shared_copy_acl_guard::SharedCopy;
use sha2::{Digest as _, Sha256};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

pub type PageDigest = [u8; 32];

/// Hash exact saved bytes, including category boundaries. Call only after
/// validation. A change in serialization conservatively requires review.
fn digest(fields: PageFields<'_>) -> PageDigest {
    let mut hash = Sha256::new();
    hash.update(b"notes:page:v1");
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    field(fields.title.as_bytes());
    field(fields.content_json);
    field(fields.color.unwrap_or_default().as_bytes());
    for category in fields.categories {
        field(category.as_bytes());
    }
    hash.finalize().into()
}

// E05

/// Source-side IDs only. Mail references never qualify for redistribution.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Resource {
    Attachment(Id),
    HiddenReference(Id),
}

/// Trusted, current redistribution decisions for this exact source and
/// destination audience. Resolve each ID against the source before granting.
pub struct TransferGrants<'a> {
    pub source: Provenance,
    pub source_digest: PageDigest,
    pub target: SharedCopy,
    pub allowed: &'a [Resource],
}

/// Only `copy().page()` is shareable. Keep the digest, provenance and
/// transfer instructions private to the writer.
#[must_use]
pub struct Publication {
    copy: CopyPlan,
    source_digest: PageDigest,
    transfers: BTreeSet<Resource>,
}

impl Publication {
    pub fn copy(&self) -> &CopyPlan {
        &self.copy
    }

    pub fn source_digest(&self) -> PageDigest {
        self.source_digest
    }

    pub fn transfers(&self) -> &BTreeSet<Resource> {
        &self.transfers
    }
}

/// Resolve a missing or revoked space to None even if a cached grant exists.
/// The selected resources are an explicit opt-in, independent of page rights.
pub fn authorize_copy(
    access: &Access,
    note: &StickyNote<'_>,
    live_target: Option<&Target>,
    request: &CopyRequest,
    selected: &[Resource],
    grants: Option<&TransferGrants<'_>>,
) -> Result<Publication, NotesError> {
    let target = live_target.ok_or(NotesError::NotFound)?;
    let copy = note_share_copy::plan_note_share_copy(access, note, target, request)?;
    let source_digest = digest(PageFields {
        title: note.title,
        content_json: note.content_json,
        categories: &copy.page().tags,
        color: None,
    });
    let mut transfers = BTreeSet::new();
    if !selected.is_empty() {
        let grants = grants.ok_or(NotesError::NotFound)?;
        if &grants.source != copy.provenance()
            || grants.source_digest != source_digest
            || grants.target != copy.page().target
            || selected.len() > FILES_MAX
            || grants.allowed.len() > FILES_MAX
        {
            return Err(NotesError::NotFound);
        }
        for &item in selected {
            let (Resource::Attachment(id) | Resource::HiddenReference(id)) = item;
            if id == [0; 16] || !grants.allowed.contains(&item) || !transfers.insert(item) {
                return Err(NotesError::NotFound);
            }
        }
    }
    Ok(Publication {
        copy,
        source_digest,
        transfers,
    })
}

// E06

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub revision: i64,
    pub digest: PageDigest,
}

impl Version {
    /// Capture the base before going offline, using the same encoding on reconnect.
    pub fn capture(head: &PageHead) -> Result<Self, NotesError> {
        if head.revision <= 0 {
            return Err(NotesError::RevisionConflict);
        }
        let fields = PageFields {
            title: &head.fields.title,
            content_json: &head.fields.content_json,
            categories: &head.fields.categories,
            color: head.fields.color.as_deref(),
        };
        fields.decode()?;
        Ok(Self {
            revision: head.revision,
            digest: digest(fields),
        })
    }
}

#[derive(Clone, Copy)]
pub enum Disposition<'a> {
    /// The complete merge explicitly accepted by the editor.
    Merge(PageFields<'a>),
    KeepBoth,
    Discard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    FastForward(Version),
    Merged(Version),
    KeptBoth,
    Discarded,
}

#[must_use]
pub enum Outcome<'a> {
    Conflict {
        current: Version,
        local: &'a PageDraft,
    },
    Saved {
        receipt: Receipt,
        previous: PageDraft,
    },
    /// Create one sibling in the same scope, keyed by the operation ID.
    KeepBoth {
        local: PageDraft,
    },
    Discarded,
    Replay(Receipt),
}

enum State {
    Pending {
        current: Version,
        local: PageDraft,
    },
    Done {
        reviewed: Option<Version>,
        receipt: Receipt,
    },
}

struct Record {
    base: Version,
    local_digest: PageDigest,
    state: State,
}

/// One bounded in-memory ledger per verified session and page. Both pending
/// drafts and completed keys occupy slots. Never evict either to make room.
pub struct RecoveryLedger {
    session: Session,
    page: PageKey,
    records: BTreeMap<Id, Record>,
}

fn draft(fields: PageFields<'_>) -> Result<PageDraft, NotesError> {
    PageDraft::from_fields(fields).map_err(|_| NotesError::InvalidDocument)
}

fn save(
    head: &mut PageHead,
    fields: PageDraft,
    digest: PageDigest,
) -> Result<(Version, PageDraft), NotesError> {
    let revision = head
        .revision
        .checked_add(1)
        .ok_or(NotesError::RevisionConflict)?;
    head.revision = revision;
    let previous = std::mem::replace(&mut head.fields, fields);
    Ok((Version { revision, digest }, previous))
}

impl RecoveryLedger {
    pub fn new(access: &ReconnectAccess) -> Result<Self, NotesError> {
        let session = access.session;
        let page = access.page;
        let valid_page = match page.page {
            PageId::PrivateOriginal(id) => id != [0; 16] && page.owner == session.user_id,
            PageId::SharedCopy(id) => id != [0; 16],
        };
        if !access.can_edit
            || session.tenant_id <= 0
            || session.user_id <= 0
            || session.epoch == 0
            || page.owner <= 0
            || page.section == [0; 16]
            || !valid_page
        {
            return Err(NotesError::NotFound);
        }
        Ok(Self {
            session,
            page,
            records: BTreeMap::new(),
        })
    }

    fn authorize(&self, access: &ReconnectAccess, head: &PageHead) -> Result<(), NotesError> {
        if !access.can_edit
            || access.session != self.session
            || access.page != self.page
            || head.scope.tenant_id != self.session.tenant_id
            || head.scope.key != self.page
        {
            return Err(NotesError::NotFound);
        }
        Ok(())
    }

    /// Repeating a pending operation refreshes the head for review. Once a
    /// conflict is observed it cannot silently become a fast-forward on retry.
    pub fn reconnect(
        &mut self,
        access: &ReconnectAccess,
        head: &mut PageHead,
        operation: Id,
        base: Version,
        fields: PageFields<'_>,
    ) -> Result<Outcome<'_>, NotesError> {
        self.authorize(access, head)?;
        if operation == [0; 16] || base.revision <= 0 {
            return Err(NotesError::InvalidRequest);
        }
        fields.decode()?;
        let local_digest = digest(fields);
        let full = self.records.len() >= MAX_PENDING;
        let current = Version::capture(head)?;
        let record = match self.records.entry(operation) {
            Entry::Occupied(entry) => {
                let record = entry.into_mut();
                if record.base != base || record.local_digest != local_digest {
                    return Err(NotesError::IdempotencyConflict);
                }
                record
            }
            Entry::Vacant(entry) => {
                if full {
                    return Err(NotesError::DocumentTooLarge);
                }
                if current.revision < base.revision {
                    return Err(NotesError::RevisionConflict);
                }
                let local = draft(fields)?;
                if current == base {
                    let (version, previous) = save(head, local, local_digest)?;
                    let receipt = Receipt::FastForward(version);
                    entry.insert(Record {
                        base,
                        local_digest,
                        state: State::Done {
                            reviewed: None,
                            receipt,
                        },
                    });
                    return Ok(Outcome::Saved { receipt, previous });
                }
                entry.insert(Record {
                    base,
                    local_digest,
                    state: State::Pending { current, local },
                })
            }
        };
        match &mut record.state {
            State::Done { receipt, .. } => Ok(Outcome::Replay(*receipt)),
            State::Pending {
                current: prior,
                local,
            } => {
                if current.revision < prior.revision {
                    return Err(NotesError::RevisionConflict);
                }
                *prior = current;
                Ok(Outcome::Conflict { current, local })
            }
        }
    }

    /// A resolution is conditional on the exact head reviewed by the editor.
    /// Replay compares the entire decision before checking a possibly newer head.
    pub fn resolve(
        &mut self,
        access: &ReconnectAccess,
        head: &mut PageHead,
        operation: Id,
        reviewed: Version,
        choice: Disposition<'_>,
    ) -> Result<Outcome<'_>, NotesError> {
        self.authorize(access, head)?;
        let record = self
            .records
            .get_mut(&operation)
            .ok_or(NotesError::NotFound)?;
        match &record.state {
            State::Done {
                reviewed: prior,
                receipt,
            } => {
                let same = match (choice, *receipt) {
                    (Disposition::Merge(fields), Receipt::Merged(version)) => {
                        fields.decode()?;
                        digest(fields) == version.digest
                    }
                    (Disposition::KeepBoth, Receipt::KeptBoth)
                    | (Disposition::Discard, Receipt::Discarded) => true,
                    _ => false,
                };
                return if *prior == Some(reviewed) && same {
                    Ok(Outcome::Replay(*receipt))
                } else {
                    Err(NotesError::IdempotencyConflict)
                };
            }
            State::Pending { current, .. } => {
                if reviewed != *current || reviewed != Version::capture(head)? {
                    return Err(NotesError::PreconditionFailed);
                }
            }
        }

        let done = |receipt| State::Done {
            reviewed: Some(reviewed),
            receipt,
        };
        match choice {
            Disposition::Merge(fields) => {
                fields.decode()?;
                let (version, previous) = save(head, draft(fields)?, digest(fields))?;
                let receipt = Receipt::Merged(version);
                record.state = done(receipt);
                Ok(Outcome::Saved { receipt, previous })
            }
            Disposition::KeepBoth => {
                match std::mem::replace(&mut record.state, done(Receipt::KeptBoth)) {
                    State::Pending { local, .. } => Ok(Outcome::KeepBoth { local }),
                    State::Done { receipt, .. } => Ok(Outcome::Replay(receipt)),
                }
            }
            Disposition::Discard => {
                record.state = done(Receipt::Discarded);
                Ok(Outcome::Discarded)
            }
        }
    }
}

// E07

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundsError {
    Canvas(LayoutError),
    Print(PlanError),
}

/// Validate a complete authorized layout and its print settings together.
/// As in the print planner, one canvas unit is one point. Bound the vertical
/// page count independently of the number of embedded printout pages.
pub fn validate_print_layout(
    canvas: Rect<f64>,
    objects: &[CanvasObject<'_>],
    files: &[PrintoutFile<'_>],
    setup: PageSetup,
) -> Result<Vec<PrintItem>, BoundsError> {
    let body = setup.printable().map_err(BoundsError::Print)?;
    let order = validate_layout(canvas, objects, files).map_err(BoundsError::Canvas)?;
    if canvas.y.max(0.0) + canvas.height > body.height * crate::note_canvas_layout::MAX_PAGES as f64
    {
        return Err(BoundsError::Print(PlanError::PageLimit));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conflict_merge_plan::PageScope;
    use crate::note_canvas_layout::{
        Cell, Content, MAX_CANVAS_SIDE, MAX_COLUMNS, MAX_OBJECTS, MAX_PAGES,
    };
    use crate::print_layout_plan::Margins;

    const ACCESS: ReconnectAccess = ReconnectAccess {
        session: Session {
            tenant_id: 1,
            user_id: 2,
            epoch: 3,
        },
        page: PageKey {
            owner: 2,
            section: [4; 16],
            page: PageId::PrivateOriginal([5; 16]),
        },
        can_edit: true,
    };
    const OP: Id = [6; 16];
    const LOCAL: PageFields<'static> = PageFields {
        title: "Local",
        content_json: br#"{"type":"doc","content":[]}"#,
        categories: &[],
        color: Some("green"),
    };
    const MERGED: PageFields<'static> = PageFields {
        title: "Reviewed",
        ..LOCAL
    };

    fn fixture() -> Result<(RecoveryLedger, PageHead, Version), NotesError> {
        let head = PageHead {
            scope: PageScope {
                tenant_id: ACCESS.session.tenant_id,
                key: ACCESS.page,
            },
            revision: 7,
            fields: draft(PageFields {
                title: "Remote",
                ..LOCAL
            })?,
        };
        let base = Version::capture(&head)?;
        Ok((RecoveryLedger::new(&ACCESS)?, head, base))
    }

    #[test]
    fn fast_forward_is_single_use_and_replay_requires_access() -> Result<(), NotesError> {
        let (mut ledger, mut head, base) = fixture()?;
        let result = ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL)?;
        let saved = Version::capture(&head)?;
        assert_eq!(saved.revision, 8);
        assert_eq!(head.fields.title, LOCAL.title);
        assert!(
            matches!(result, Outcome::Saved { receipt: Receipt::FastForward(v), previous }
            if v == saved && previous.title == "Remote")
        );
        assert!(
            matches!(ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL)?,
            Outcome::Replay(Receipt::FastForward(v)) if v == saved)
        );
        let denied = ReconnectAccess {
            can_edit: false,
            ..ACCESS
        };
        assert_eq!(
            ledger.reconnect(&denied, &mut head, OP, base, LOCAL).err(),
            Some(NotesError::NotFound)
        );
        assert_eq!(
            ledger.reconnect(&ACCESS, &mut head, OP, base, MERGED).err(),
            Some(NotesError::IdempotencyConflict)
        );
        assert_eq!(Version::capture(&head)?, saved);
        Ok(())
    }

    #[test]
    fn either_mismatch_preserves_both_versions_until_explicit_keep_both() -> Result<(), NotesError>
    {
        for digest_only in [false, true] {
            let (mut ledger, mut head, base) = fixture()?;
            if digest_only {
                head.fields.color = None;
            } else {
                head.revision += 1;
            }
            let reviewed = Version::capture(&head)?;
            for _ in 0..2 {
                let result = ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL)?;
                assert!(matches!(result, Outcome::Conflict {current, local}
                    if current == reviewed && local == &draft(LOCAL)?));
                assert_eq!(Version::capture(&head)?, reviewed);
            }
            assert!(
                matches!(ledger.resolve(&ACCESS, &mut head, OP, reviewed, Disposition::KeepBoth)?,
                Outcome::KeepBoth { local } if local == draft(LOCAL)?)
            );
            assert!(matches!(
                ledger.resolve(&ACCESS, &mut head, OP, reviewed, Disposition::KeepBoth)?,
                Outcome::Replay(Receipt::KeptBoth)
            ));
            assert_eq!(Version::capture(&head)?, reviewed);
        }
        Ok(())
    }

    #[test]
    fn stale_review_and_failed_merge_do_not_consume_the_draft() -> Result<(), NotesError> {
        let (mut ledger, mut head, base) = fixture()?;
        head.revision += 1;
        let reviewed = Version::capture(&head)?;
        assert!(matches!(
            ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL)?,
            Outcome::Conflict { .. }
        ));
        head.fields.title = "Changed again".into();
        let latest = Version::capture(&head)?;
        for stale in [reviewed, latest] {
            assert_eq!(
                ledger
                    .resolve(&ACCESS, &mut head, OP, stale, Disposition::Merge(MERGED))
                    .err(),
                Some(NotesError::PreconditionFailed)
            );
        }
        assert!(
            matches!(ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL)?,
            Outcome::Conflict { current, .. } if current == latest)
        );
        let invalid = PageFields {
            content_json: b"{}",
            ..MERGED
        };
        assert_eq!(
            ledger
                .resolve(&ACCESS, &mut head, OP, latest, Disposition::Merge(invalid))
                .err(),
            Some(NotesError::InvalidDocument)
        );
        assert_eq!(Version::capture(&head)?, latest);
        let merge = Disposition::Merge(MERGED);
        let result = ledger.resolve(&ACCESS, &mut head, OP, latest, merge)?;
        let saved = Version::capture(&head)?;
        assert_eq!(saved.revision, 9);
        assert_eq!(head.fields.title, MERGED.title);
        assert!(
            matches!(result, Outcome::Saved { receipt: Receipt::Merged(v), previous }
            if v == saved && previous.title == "Changed again")
        );
        assert!(
            matches!(ledger.resolve(&ACCESS, &mut head, OP, latest, merge)?,
            Outcome::Replay(Receipt::Merged(v)) if v == saved)
        );
        for changed in [Disposition::Merge(LOCAL), Disposition::Discard] {
            assert_eq!(
                ledger
                    .resolve(&ACCESS, &mut head, OP, latest, changed)
                    .err(),
                Some(NotesError::IdempotencyConflict)
            );
        }
        assert_eq!(Version::capture(&head)?, saved);
        Ok(())
    }

    #[test]
    fn discard_requires_live_session_and_only_drops_local_draft() -> Result<(), NotesError> {
        let (mut ledger, mut head, base) = fixture()?;
        head.revision += 1;
        let current = Version::capture(&head)?;
        assert!(matches!(
            ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL)?,
            Outcome::Conflict { .. }
        ));
        let mut stale = ACCESS;
        stale.session.epoch += 1;
        assert_eq!(
            ledger
                .resolve(&stale, &mut head, OP, current, Disposition::Discard)
                .err(),
            Some(NotesError::NotFound)
        );
        assert!(matches!(
            ledger.resolve(&ACCESS, &mut head, OP, current, Disposition::Discard)?,
            Outcome::Discarded
        ));
        assert!(matches!(
            ledger.resolve(&ACCESS, &mut head, OP, current, Disposition::Discard)?,
            Outcome::Replay(Receipt::Discarded)
        ));
        assert_eq!(Version::capture(&head)?, current);
        Ok(())
    }

    #[test]
    fn rollback_and_revision_overflow_leave_head_and_key_untouched() -> Result<(), NotesError> {
        let (mut ledger, mut head, base) = fixture()?;
        head.revision -= 1;
        assert_eq!(
            ledger.reconnect(&ACCESS, &mut head, OP, base, LOCAL).err(),
            Some(NotesError::RevisionConflict)
        );
        head.revision = i64::MAX;
        let max = Version::capture(&head)?;
        assert_eq!(
            ledger.reconnect(&ACCESS, &mut head, OP, max, LOCAL).err(),
            Some(NotesError::RevisionConflict)
        );
        assert_eq!(Version::capture(&head)?, max);
        assert!(ledger.records.is_empty());
        Ok(())
    }

    const CANVAS: Rect<f64> = Rect {
        x: 0.0,
        y: 0.0,
        width: 100.0,
        height: 100.0,
    };
    const SETUP: PageSetup = PageSetup {
        width: 120.0,
        height: 120.0,
        margins: Margins {
            top: 10.0,
            bottom: 10.0,
            left: 10.0,
            right: 10.0,
        },
    };
    const NODE: CanvasObject<'static> = CanvasObject {
        id: 1,
        bounds: CANVAS,
        z_order: 0,
        content: Content::Text,
    };

    #[test]
    fn canvas_rejects_excess_nodes_and_invalid_rectangles() {
        for bounds in [
            Rect {
                x: MAX_CANVAS_SIDE,
                ..CANVAS
            },
            Rect {
                y: -MAX_CANVAS_SIDE - 1.0,
                ..CANVAS
            },
            Rect {
                width: -1.0,
                ..CANVAS
            },
            Rect {
                height: 0.0,
                ..CANVAS
            },
            Rect {
                x: f64::NAN,
                ..CANVAS
            },
            Rect {
                height: f64::INFINITY,
                ..CANVAS
            },
        ] {
            let invalid = Err(BoundsError::Canvas(LayoutError::InvalidBounds));
            assert_eq!(validate_print_layout(bounds, &[], &[], SETUP), invalid);
            let node = CanvasObject { bounds, ..NODE };
            assert_eq!(validate_print_layout(CANVAS, &[node], &[], SETUP), invalid);
        }
        let nodes = vec![NODE; MAX_OBJECTS + 1];
        assert_eq!(
            validate_print_layout(CANVAS, &nodes, &[], SETUP),
            Err(BoundsError::Canvas(LayoutError::ObjectLimit))
        );
    }

    #[test]
    fn validates_the_entire_table_before_returning_print_order() {
        let row = [Cell {
            row_span: 1,
            column_span: 1,
        }];
        let rows = [&row[..]];
        let check = |columns| {
            let table = CanvasObject {
                content: Content::Table {
                    columns,
                    rows: &rows,
                },
                ..NODE
            };
            validate_print_layout(CANVAS, &[table], &[], SETUP)
        };
        assert_eq!(
            check(1),
            Ok(vec![PrintItem {
                object_id: 1,
                page_number: None
            }])
        );
        assert_eq!(check(2), Err(BoundsError::Canvas(LayoutError::InvalidGrid)));
        assert_eq!(
            check(MAX_COLUMNS + 1),
            Err(BoundsError::Canvas(LayoutError::TableLimit))
        );
    }

    #[test]
    fn margins_must_leave_a_bounded_printable_area() {
        for left in [0.0, -1.0, 110.0, f64::NAN, f64::INFINITY] {
            let mut setup = SETUP;
            setup.margins.left = left;
            assert_eq!(
                validate_print_layout(CANVAS, &[], &[], setup),
                Err(BoundsError::Print(PlanError::InvalidMargins))
            );
        }
        let one_point = PageSetup {
            height: 21.0,
            ..SETUP
        };
        let mut canvas = Rect {
            height: MAX_PAGES as f64,
            ..CANVAS
        };
        assert!(validate_print_layout(canvas, &[NODE], &[], one_point).is_ok());
        canvas.y = 1.0;
        assert_eq!(
            validate_print_layout(canvas, &[], &[], one_point),
            Err(BoundsError::Print(PlanError::PageLimit))
        );
    }
}
