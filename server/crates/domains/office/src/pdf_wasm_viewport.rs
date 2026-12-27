//! PdfSet Phase B (#1521). Typed, in-memory qualification only. The host owns
//! the isolated worker, its deadline, and a fresh channel per document version.
#![forbid(unsafe_code)]

use crate::office_a11y_keymap::{Binding, FocusScope};
use crate::pdf_sidecar::PdfAuditResponse;
use setjoin_contracts::ids::Digest;
use setjoin_mime::pdf::PdfAdmissionOutcome;

mod dependencies;
pub use dependencies::{validate_dependencies, ApprovedBuild, DependencyError};
pub mod parity;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ViewportFlag {
    #[default]
    PhaseASidecar,
    WasmQualification,
}

/// Trusted P01 and Drive facts for the lifetime of this worker channel.
/// Drop the channel on version, grant or policy changes.
pub struct Document<'a> {
    pub admission: &'a PdfAdmissionOutcome,
    pub page_count: u32,
    pub signed: bool,
    pub delete_protected: bool,
    pub legal_hold: bool,
    pub worm: bool,
}

/// Only supply this after a successful server audit of the proposed copy.
/// Missing, failed and inconclusive audits are None.
pub struct CopyAudit {
    pub copy_sha256: Digest,
    pub true_burn: bool,
    pub audit: PdfAuditResponse,
    pub recoverable_text_count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Disabled,
    Rejected,
    ReadOnly,
    SignedBytes,
    ProtectedVersion,
    ServerOnly,
    NetworkEgress,
    AuditRequired,
    InvalidPage,
    InvalidScale,
    InvalidGeometry,
    InvalidMirror,
    InvalidBudget,
    SequenceExhausted,
    Stale,
    NotReady,
    Worker(WorkerFailure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerFailure {
    Cancelled,
    Timeout,
    OutOfMemory,
    MalformedDocument,
    Trap,
    InvalidTile,
}

/// Linear memory in 64 KiB WASM pages. The host sets the hard maximum
/// before instantiation and terminates the worker at the deadline.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub memory_pages: u32,
    pub timeout_ms: u32,
}

pub const MAX_MEMORY_PAGES: u32 = 4096;
pub const MAX_TIMEOUT_MS: u32 = 5000;

/// Independent host observations, never fields in a worker success message.
#[derive(Clone, Copy, Debug)]
pub struct Usage {
    pub peak_pages: u32,
    pub elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tile {
    pub width: u32,
    pub height: u32,
    /// SHA-256 of canonical row-major RGBA8 pixels.
    pub sha256: Digest,
}

impl Tile {
    fn pixels(self) -> Option<u32> {
        if !(1..=4096).contains(&self.width) || !(1..=4096).contains(&self.height) {
            return None;
        }
        self.width.checked_mul(self.height)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Render {
    pub page: u32,
    pub zoom: f64,
    pub dpi: f64,
}

/// Page-local points in the displayed orientation, before zoom or DPI scaling.
#[derive(Clone, Copy, Debug)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct Rect {
    pub start: Point,
    pub end: Point,
}

impl Point {
    fn inside(self, extent: Point) -> bool {
        (0.0..=extent.x).contains(&self.x) && (0.0..=extent.y).contains(&self.y)
    }
}

impl Rect {
    fn inside(self, extent: Point) -> bool {
        self.start.inside(extent)
            && self.end.inside(extent)
            && self.start.x < self.end.x
            && self.start.y < self.end.y
    }
}

/// Closed vocabulary. The adapter must reject unknown fields and variants.
/// No client-supplied authority, network request or audit result is accepted.
#[derive(Clone, Copy, Debug)]
pub enum Message<'a> {
    SelectionHitTest(Point),
    AnnotationOverlay(Rect),
    ImeCaret(Rect),
    AccessibilityMirror { focus: Rect, binding: Binding<'a> },
    SaveRedactedCopy { copy_sha256: Digest },
    NetworkEgress,
    OverrideAdmission,
    ReplaceOriginal,
    DeleteVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sequence(pub u32);

struct Frame {
    extent: Point,
    ready: bool,
}

pub struct Viewport<'a> {
    document: Document<'a>,
    budget: Budget,
    sequence: Sequence,
    frame: Option<Frame>,
}

impl<'a> Viewport<'a> {
    pub fn open(
        flag: ViewportFlag,
        _build: ApprovedBuild,
        document: Document<'a>,
        budget: Budget,
    ) -> Result<Self, Error> {
        if flag != ViewportFlag::WasmQualification {
            return Err(Error::Disabled);
        }
        if matches!(document.admission, PdfAdmissionOutcome::Rejected(_)) {
            return Err(Error::Rejected);
        }
        if document.page_count == 0 {
            return Err(Error::InvalidPage);
        }
        if !(1..=MAX_MEMORY_PAGES).contains(&budget.memory_pages)
            || !(1..=MAX_TIMEOUT_MS).contains(&budget.timeout_ms)
        {
            return Err(Error::InvalidBudget);
        }
        Ok(Self {
            document,
            budget,
            sequence: Sequence(0),
            frame: None,
        })
    }

    /// Supply the trusted page extent for this request. Every accepted page,
    /// zoom or DPI change supersedes the previous token, even on the same page.
    pub fn begin(&mut self, render: Render, extent: Point) -> Result<Sequence, Error> {
        if !(1..=self.document.page_count).contains(&render.page) {
            return Err(Error::InvalidPage);
        }
        if !(0.1..=8.0).contains(&render.zoom) || !(36.0..=600.0).contains(&render.dpi) {
            return Err(Error::InvalidScale);
        }
        if !(1.0..=14400.0).contains(&extent.x) || !(1.0..=14400.0).contains(&extent.y) {
            return Err(Error::InvalidGeometry);
        }
        self.frame = None;
        self.sequence = Sequence(
            self.sequence
                .0
                .checked_add(1)
                .ok_or(Error::SequenceExhausted)?,
        );
        self.frame = Some(Frame {
            extent,
            ready: false,
        });
        Ok(self.sequence)
    }

    fn current(&self, token: Sequence) -> Result<&Frame, Error> {
        if token != self.sequence {
            return Err(Error::Stale);
        }
        self.frame.as_ref().ok_or(Error::Stale)
    }

    pub fn cancel(&mut self, token: Sequence) -> Result<(), Error> {
        self.current(token)?;
        self.frame = None;
        Ok(())
    }

    /// Settle exactly once. Consume the pending frame before checking any
    /// outcome so a late success cannot revive a timeout, failure or trap.
    pub fn finish(
        &mut self,
        token: Sequence,
        usage: Usage,
        result: Result<Tile, WorkerFailure>,
    ) -> Result<Tile, Error> {
        if self.current(token)?.ready {
            return Err(Error::Stale);
        }
        let mut frame = self.frame.take().ok_or(Error::Stale)?;
        if usage.elapsed_ms >= u64::from(self.budget.timeout_ms) {
            return Err(Error::Worker(WorkerFailure::Timeout));
        }
        if usage.peak_pages > self.budget.memory_pages {
            return Err(Error::Worker(WorkerFailure::OutOfMemory));
        }
        let tile = result.map_err(Error::Worker)?;
        let capacity = u64::from(usage.peak_pages).checked_mul(65536);
        let bytes = tile.pixels().and_then(|n| u64::from(n).checked_mul(4));
        if !matches!((bytes, capacity), (Some(size), Some(limit)) if size <= limit) {
            return Err(Error::Worker(WorkerFailure::InvalidTile));
        }
        frame.ready = true;
        self.frame = Some(frame);
        Ok(tile)
    }

    fn editable(&self) -> Result<(), Error> {
        if self.document.signed {
            return Err(Error::SignedBytes);
        }
        match self.document.admission {
            PdfAdmissionOutcome::SafeEditable => Ok(()),
            PdfAdmissionOutcome::ReadOnly(_) => Err(Error::ReadOnly),
            PdfAdmissionOutcome::Rejected(_) => Err(Error::Rejected),
        }
    }

    /// Validate an interaction against the displayed tile. Success conveys
    /// no write permission. The server independently checks the exact copy.
    pub fn validate(
        &self,
        token: Sequence,
        message: Message<'_>,
        server_audit: Option<&CopyAudit>,
    ) -> Result<(), Error> {
        let frame = self.current(token)?;
        if !frame.ready {
            return Err(Error::NotReady);
        }
        let extent = frame.extent;
        let inside = match message {
            Message::NetworkEgress => return Err(Error::NetworkEgress),
            Message::OverrideAdmission => return Err(Error::ServerOnly),
            Message::DeleteVersion | Message::ReplaceOriginal => {
                let doc = &self.document;
                if doc.delete_protected || doc.legal_hold || doc.worm {
                    return Err(Error::ProtectedVersion);
                }
                self.editable()?;
                return Err(Error::ServerOnly);
            }
            Message::SelectionHitTest(point) => point.inside(extent),
            Message::AnnotationOverlay(rect) | Message::ImeCaret(rect) => {
                self.editable()?;
                rect.inside(extent)
            }
            Message::AccessibilityMirror { focus, binding } => {
                if binding.scope != FocusScope::Editor || binding.validate().is_err() {
                    return Err(Error::InvalidMirror);
                }
                focus.inside(extent)
            }
            Message::SaveRedactedCopy { copy_sha256 } => {
                self.editable()?;
                let evidence = server_audit.ok_or(Error::AuditRequired)?;
                if !evidence.true_burn
                    || evidence.copy_sha256 != copy_sha256
                    || evidence.audit.faux_redaction_count != 0
                    || evidence.recoverable_text_count != 0
                {
                    return Err(Error::AuditRequired);
                }
                return Ok(());
            }
        };
        inside.then_some(()).ok_or(Error::InvalidGeometry)
    }
}

#[cfg(test)]
mod tests;
