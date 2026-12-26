//! Controlled snapshot refresh. Plans are immutable after parsing. Only the
//! caller supplies access policy, in-memory data and UTC timestamps.
//! See the crate DOX for the closed, tab-separated plan language.

mod cache;
mod plan;
mod transform;

use std::collections::{BTreeMap, BTreeSet};

use crate::CellAddr;

pub const MAX_SOURCES: usize = 8;
pub const MAX_STEPS: usize = 32;
pub const MAX_COLUMNS: usize = 64;
pub const MAX_ROWS: usize = 10_000;
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_STRING: usize = 4096;
pub const MAX_PLAN: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Privacy {
    Public,
    Organizational,
    Private,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceKind {
    Csv,
    OData,
    Web,
}

/// Exact approval key. The owner is an opaque label, never a secret.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub kind: SourceKind,
    pub endpoint: String,
    pub credential_owner: String,
    pub privacy: Privacy,
}

/// Supplied independently of the plan and never serialized with results.
#[derive(Debug, Default)]
pub struct Policy {
    pub approved: BTreeSet<Source>,
    pub allow_cross_boundary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    Text,
    Integer,
    Logical,
    Date,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub kind: Type,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Text(String),
    Integer(i64),
    Logical(bool),
    /// Gregorian YYYY-MM-DD.
    Date(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Equal,
    Less,
    Greater,
}

/// Column indices refer to the schema immediately before this step.
/// The original named expressions are available through Query::definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Select(Vec<usize>),
    Rename {
        column: usize,
        name: String,
    },
    Filter {
        column: usize,
        op: Comparison,
        value: Value,
    },
    Sort {
        column: usize,
        descending: bool,
    },
    Cast {
        column: usize,
        kind: Type,
    },
    Limit(usize),
}

/// A delta retains exactly the indicated prefix of the base revision.
/// The supplied rows replace the entire suffix, including deletions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delta {
    pub base: u64,
    pub keep: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub revision: u64,
    pub delta: Option<Delta>,
    pub table: Table,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    Offline,
    Revoked,
}

/// Trusted in-memory snapshot store. Check credentials on every lookup.
/// With no base revision, supply a full snapshot. With a base, a full
/// replacement is also valid. No live or file-backed connectors.
pub trait SnapshotProvider {
    fn snapshot(&self, source: &Source, base: Option<u64>) -> Result<&Snapshot, Unavailable>;
}

/// One full snapshot or delta per approved source. Missing entries are offline.
#[derive(Default)]
pub struct MemoryStore(pub BTreeMap<Source, Result<Snapshot, Unavailable>>);

impl SnapshotProvider for MemoryStore {
    fn snapshot(&self, source: &Source, _base: Option<u64>) -> Result<&Snapshot, Unavailable> {
        self.0
            .get(source)
            .ok_or(Unavailable::Offline)?
            .as_ref()
            .map_err(|error| *error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Full,
    Incremental,
}

/// Refusals happen before any provider call and leave all state untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Limit,
    InvalidPlan,
    UnsupportedExpression { line: usize },
    InvalidEndpoint,
    UnapprovedSource { index: usize },
    PrivacyBoundary,
    InvalidCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Offline,
    Revoked,
    SchemaDrift,
    InvalidDelta,
    Conversion,
    Limit,
    TargetOverflow,
}

impl Failure {
    pub fn recovery(self) -> &'static str {
        match self {
            Self::Offline => "Reconnect the snapshot store and retry.",
            Self::Revoked => "Ask the credential owner to restore access.",
            Self::SchemaDrift => "Review the source column names, order and types.",
            Self::InvalidDelta => "Request a full snapshot.",
            Self::Conversion => "Check input values against the requested cast.",
            Self::Limit => "Reduce the snapshot size or field lengths.",
            Self::TargetOverflow => "Expand the destination or limit the result rows.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stale {
    pub reason: Failure,
    pub attempted_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshError {
    Refused(Refusal),
    Stale(Stale),
}

#[derive(Debug)]
pub struct Preview<'a> {
    pub sources: &'a [Source],
    pub steps: &'a [Step],
    pub input: &'a [Column],
    pub output: &'a [Column],
    pub sheet: &'a str,
    pub start: CellAddr,
    pub end: CellAddr,
    /// Before filtering, capped by FirstN. Excludes the header.
    pub estimated_rows: usize,
    /// Includes the header row.
    pub estimated_cells: usize,
    pub may_overflow: bool,
    pub previous_rows: usize,
    pub last_refresh: Option<u64>,
    /// Reopened display data has not been confirmed by a provider.
    pub reopened: bool,
    pub stale: Option<Stale>,
    pub privacy_warning: bool,
    pub approval: Result<(), Refusal>,
}

/// Each query owns one destination, one shared source schema, and its
/// last complete result. No worksheet cells are read or written.
#[derive(Debug)]
pub struct Query {
    definition: String,
    sources: Vec<Source>,
    input: Vec<Column>,
    output: Vec<Column>,
    steps: Vec<Step>,
    sheet: String,
    start: CellAddr,
    end: CellAddr,
    estimated_rows: usize,
    bases: Vec<Snapshot>,
    result: Option<(u64, Table)>,
    stale: Option<Stale>,
}

impl Query {
    pub fn definition(&self) -> &str {
        &self.definition
    }

    pub fn preview(&self, policy: &Policy) -> Preview<'_> {
        let privacy_warning = self.sources.len() > 1
            && self.sources.iter().any(|s| {
                matches!(s.privacy, Privacy::Private | Privacy::None)
                    || s.privacy != self.sources[0].privacy
            });
        let approval = if let Some(index) = self
            .sources
            .iter()
            .position(|s| !policy.approved.contains(s))
        {
            Err(Refusal::UnapprovedSource { index })
        } else if privacy_warning && !policy.allow_cross_boundary {
            Err(Refusal::PrivacyBoundary)
        } else {
            Ok(())
        };
        Preview {
            sources: &self.sources,
            steps: &self.steps,
            input: &self.input,
            output: &self.output,
            sheet: &self.sheet,
            start: self.start,
            end: self.end,
            estimated_rows: self.estimated_rows,
            estimated_cells: (self.estimated_rows + 1) * self.output.len(),
            may_overflow: self.estimated_rows > (self.end.row() - self.start.row()) as usize,
            previous_rows: self.result.as_ref().map_or(0, |(_, t)| t.rows.len()),
            last_refresh: self.result.as_ref().map(|(at, _)| *at),
            reopened: self.result.is_some() && self.bases.is_empty(),
            stale: self.stale,
            privacy_warning,
            approval,
        }
    }

    /// Last successful output, including when stale. Never a refresh input.
    pub fn cached(&self) -> Option<&Table> {
        self.result.as_ref().map(|(_, t)| t)
    }

    /// Timestamps are caller-supplied Unix seconds. Only an entirely valid
    /// refresh replaces both the displayed table and the incremental bases.
    pub fn refresh(
        &mut self,
        policy: &Policy,
        provider: &dyn SnapshotProvider,
        mode: Mode,
        at: u64,
    ) -> Result<(), RefreshError> {
        self.preview(policy)
            .approval
            .map_err(RefreshError::Refused)?;
        match self.stage(provider, mode) {
            Ok((bases, table)) => {
                self.bases = bases;
                self.result = Some((at, table));
                self.stale = None;
                Ok(())
            }
            Err(reason) => {
                let stale = Stale {
                    reason,
                    attempted_at: at,
                };
                self.stale = Some(stale);
                Err(RefreshError::Stale(stale))
            }
        }
    }
}
