//! Synchronous MS-OXCTABL operations on one flat, immutable mailbox snapshot.
//! The host resolves the logon and table handle, authorizes the whole schema
//! (including sort and restriction keys), and supplies fresh authentication on
//! each call. Drop the view on Release, disconnect, revocation or snapshot change.
//! Framing, flag decoding and the mapping of wire bookmarks to tokens stay with
//! the host. No table operation takes ownership from a client-supplied field.
#![forbid(unsafe_code)]

use crate::mapi_rop::MAX_BUFFER_SIZE;
use crate::mapi_rop_codec::{
    PropertyTag, PropertyValue, MAX_STRING_BYTES, PTYP_BINARY, PTYP_BOOLEAN, PTYP_INTEGER32,
    PTYP_INTEGER64, PTYP_STRING, PTYP_TIME,
};
use crate::mapi_session_engine::SessionScope;
use std::cmp::Ordering;
use std::sync::Arc;

pub const MAX_COLUMNS: usize = 64;
pub const MAX_ROWS: usize = 4096;
pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SORT_KEYS: usize = 6;
pub const MAX_RESTRICTION_DEPTH: usize = 12;
pub const MAX_RESTRICTION_NODES: usize = 64;
pub const MAX_RESTRICTION_BYTES: usize = 8192;
pub const MAX_BOOKMARKS: usize = 64;
pub const MAX_PAGE_ROWS: u16 = 256;
/// Reserve RopSize, at least one handle, response header, Origin and RowCount.
pub const MAX_ROW_DATA_BYTES: usize = MAX_BUFFER_SIZE - (2 + 4 + 6 + 1 + 2);
/// A binary cell must fit a single-column row with flag and 16-bit length.
pub const MAX_BINARY_BYTES: usize = MAX_ROW_DATA_BYTES - 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    WrongSession,
    WrongOwner,
    LimitExceeded,
    InvalidColumn,
    InvalidRow,
    InvalidRestriction,
    ColumnsNotSet,
    InvalidBookmark,
    BufferTooSmall,
}

/// Store metadata and cells in schema order. Use Unavailable for a missing cell.
pub struct Row<'a> {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub values: &'a [PropertyValue<'a>],
}

#[derive(Clone, Copy)]
pub struct SortKey {
    pub tag: PropertyTag,
    pub descending: bool,
}

#[derive(Clone, Copy)]
pub enum Relation {
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Equal,
    NotEqual,
}

/// Borrowed so even a rejected, excessively deep tree needs no recursive drop.
/// Content matches are case-sensitive literals. No patterns or locale folding.
pub enum Restriction<'a> {
    And(&'a [Self]),
    Or(&'a [Self]),
    Not(&'a Self),
    Exists(PropertyTag),
    Compare(PropertyTag, Relation, &'a PropertyValue<'a>),
    Contains(PropertyTag, &'a str),
    Prefix(PropertyTag, &'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Origin {
    Beginning = 0,
    Current = 1,
    End = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeekResult {
    pub rows_sought: i32,
    pub has_sought_less: bool,
}

/// Opaque identity, valid only while registered with the issuing view.
/// Retaining a stale token keeps its allocation distinct from every new one.
#[derive(Clone)]
pub struct Bookmark(Arc<()>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Forward,
    Backward,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PropertyRow<'a> {
    pub flagged: bool,
    pub values: Vec<PropertyValue<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page<'a> {
    pub origin: Origin,
    pub rows: Vec<PropertyRow<'a>>,
    pub row_data_bytes: usize,
}

fn charge(remaining: &mut usize, bytes: usize) -> Result<(), Error> {
    *remaining = remaining.checked_sub(bytes).ok_or(Error::LimitExceeded)?;
    Ok(())
}

fn string_bytes(text: &str) -> Result<usize, Error> {
    // Reject oversized UTF-8 before scanning. One UTF-16 unit uses at most
    // three UTF-8 bytes, and the codec counts bytes before the terminator.
    if text.len() > MAX_STRING_BYTES / 2 * 3 {
        return Err(Error::LimitExceeded);
    }
    if text.contains('\0') {
        return Err(Error::InvalidRow);
    }
    text.encode_utf16()
        .count()
        .checked_mul(2)
        .filter(|&size| size <= MAX_STRING_BYTES)
        .and_then(|size| size.checked_add(2))
        .ok_or(Error::LimitExceeded)
}

/// Size without the optional flag byte, in the mapi_rop_codec property profile.
fn value_bytes(ty: u16, value: &PropertyValue<'_>) -> Result<usize, Error> {
    use PropertyValue as V;
    match (ty, value) {
        (_, V::Unavailable) => Ok(0),
        (_, V::Error(_)) | (PTYP_INTEGER32, V::PtypInteger32(_)) => Ok(4),
        (PTYP_BOOLEAN, V::PtypBoolean(_)) => Ok(1),
        (PTYP_INTEGER64, V::PtypInteger64(_)) | (PTYP_TIME, V::PtypTime(_)) => Ok(8),
        (PTYP_STRING, V::PtypString(s)) => string_bytes(s),
        (PTYP_BINARY, V::PtypBinary(b)) if b.len() > MAX_BINARY_BYTES => Err(Error::LimitExceeded),
        (PTYP_BINARY, V::PtypBinary(b)) => b.len().checked_add(2).ok_or(Error::LimitExceeded),
        _ => Err(Error::InvalidRow),
    }
}

fn present(value: &PropertyValue<'_>) -> bool {
    !matches!(value, PropertyValue::Unavailable | PropertyValue::Error(_))
}

/// Schema validation guarantees matching types. Missing values form one
/// group after present values in ascending order. Text uses ordinal order.
fn compare(left: &PropertyValue<'_>, right: &PropertyValue<'_>) -> Ordering {
    use PropertyValue::*;
    match (left, right) {
        (PtypInteger32(a), PtypInteger32(b)) => a.cmp(b),
        (PtypInteger64(a), PtypInteger64(b)) => a.cmp(b),
        (PtypBoolean(a), PtypBoolean(b)) => a.cmp(b),
        (PtypTime(a), PtypTime(b)) => a.cmp(b),
        (PtypString(a), PtypString(b)) => a.cmp(b),
        (PtypBinary(a), PtypBinary(b)) => a.cmp(b),
        _ => present(right).cmp(&present(left)),
    }
}

impl Relation {
    fn accepts(self, order: Ordering) -> bool {
        match self {
            Self::Less => order.is_lt(),
            Self::LessOrEqual => !order.is_gt(),
            Self::Greater => order.is_gt(),
            Self::GreaterOrEqual => !order.is_lt(),
            Self::Equal => order.is_eq(),
            Self::NotEqual => !order.is_eq(),
        }
    }
}

fn column(schema: &[PropertyTag], tag: PropertyTag) -> Result<usize, Error> {
    schema
        .iter()
        .position(|t| *t == tag)
        .ok_or(Error::InvalidColumn)
}

// Evaluate each leaf once over the snapshot. A mask per active level bounds
// scratch space by depth * row count. Even an empty table validates all arms.
struct Filter<'a> {
    schema: &'a [PropertyTag],
    rows: &'a [Row<'a>],
    nodes_left: usize,
    bytes_left: usize,
}

impl Filter<'_> {
    fn literal_error(error: Error) -> Error {
        match error {
            Error::InvalidRow => Error::InvalidRestriction,
            other => other,
        }
    }

    fn evaluate(&mut self, node: &Restriction<'_>, depth_left: usize) -> Result<Vec<bool>, Error> {
        use Restriction::*;
        let depth = depth_left.checked_sub(1).ok_or(Error::LimitExceeded)?;
        charge(&mut self.nodes_left, 1)?;
        // Conservative allowance for opcode, tags, relation and size fields.
        charge(&mut self.bytes_left, 16)?;
        match node {
            And(children) | Or(children) => {
                if children.is_empty() {
                    return Err(Error::InvalidRestriction);
                }
                if children.len() > self.nodes_left {
                    return Err(Error::LimitExceeded);
                }
                let all = matches!(node, And(_));
                let mut mask = vec![all; self.rows.len()];
                for child in *children {
                    for (bit, value) in mask.iter_mut().zip(self.evaluate(child, depth)?) {
                        *bit = if all { *bit && value } else { *bit || value };
                    }
                }
                Ok(mask)
            }
            Not(child) => {
                let mut mask = self.evaluate(child, depth)?;
                for bit in &mut mask {
                    *bit = !*bit;
                }
                Ok(mask)
            }
            Exists(tag) => self.test(*tag, present),
            Compare(tag, relation, literal) => {
                if !present(literal) {
                    return Err(Error::InvalidRestriction);
                }
                let bytes = value_bytes(tag.property_type, literal).map_err(Self::literal_error)?;
                charge(&mut self.bytes_left, bytes)?;
                self.test(*tag, |cell| {
                    present(cell) && relation.accepts(compare(cell, literal))
                })
            }
            Contains(tag, text) | Prefix(tag, text) => {
                if tag.property_type != PTYP_STRING || text.is_empty() {
                    return Err(Error::InvalidRestriction);
                }
                charge(
                    &mut self.bytes_left,
                    string_bytes(text).map_err(Self::literal_error)?,
                )?;
                self.test(*tag, |cell| match cell {
                    PropertyValue::PtypString(s) if matches!(node, Prefix(..)) => {
                        s.starts_with(*text)
                    }
                    PropertyValue::PtypString(s) => s.contains(*text),
                    _ => false,
                })
            }
        }
    }

    fn test(
        &self,
        tag: PropertyTag,
        predicate: impl Fn(&PropertyValue<'_>) -> bool,
    ) -> Result<Vec<bool>, Error> {
        let index = column(self.schema, tag)?;
        self.rows
            .iter()
            .map(|row| {
                let value = row.values.get(index).ok_or(Error::InvalidRow)?;
                Ok(predicate(value))
            })
            .collect()
    }
}

pub struct TableView<'a> {
    owner: SessionScope<'a>,
    schema: &'a [PropertyTag],
    rows: &'a [Row<'a>],
    // Keep original positions to break ties independently of previous sorts.
    visible: Vec<(usize, &'a Row<'a>)>,
    columns: Vec<usize>,
    sort: Vec<(usize, bool)>,
    cursor: usize,
    bookmarks: Vec<(Bookmark, usize)>,
}

impl<'a> TableView<'a> {
    pub fn new(
        owner: SessionScope<'a>,
        schema: &'a [PropertyTag],
        rows: &'a [Row<'a>],
    ) -> Result<Self, Error> {
        if rows.len() > MAX_ROWS || schema.len() > MAX_COLUMNS {
            return Err(Error::LimitExceeded);
        }
        if schema.is_empty() {
            return Err(Error::InvalidColumn);
        }
        for (i, tag) in schema.iter().enumerate() {
            if matches!(tag.property_id, 0 | 0xffff)
                || !matches!(
                    tag.property_type,
                    PTYP_INTEGER32
                        | PTYP_INTEGER64
                        | PTYP_BOOLEAN
                        | PTYP_TIME
                        | PTYP_STRING
                        | PTYP_BINARY
                )
                || schema
                    .iter()
                    .take(i)
                    .any(|t| t.property_id == tag.property_id)
            {
                return Err(Error::InvalidColumn);
            }
        }
        let mut remaining = MAX_SNAPSHOT_BYTES;
        for row in rows {
            if row.tenant_id != owner.directory().tenant_id()
                || row.mailbox_id != owner.mailbox().mailbox_id
            {
                return Err(Error::WrongOwner);
            }
            if row.values.len() != schema.len() {
                return Err(Error::InvalidRow);
            }
            charge(&mut remaining, 1)?;
            for (tag, value) in schema.iter().zip(row.values) {
                charge(&mut remaining, 1)?;
                charge(&mut remaining, value_bytes(tag.property_type, value)?)?;
            }
        }
        Ok(Self {
            owner,
            schema,
            rows,
            visible: rows.iter().enumerate().collect(),
            columns: Vec::new(),
            sort: Vec::new(),
            cursor: 0,
            bookmarks: Vec::new(),
        })
    }

    fn authorize(&self, current: SessionScope<'_>) -> Result<(), Error> {
        if current != self.owner {
            return Err(Error::WrongSession);
        }
        Ok(())
    }

    /// Cursor is a gap in 0..=visible row count, immediately before the next
    /// forward row. Projection changes preserve this gap and all bookmarks.
    pub fn position(&self, current: SessionScope<'_>) -> Result<(usize, usize), Error> {
        self.authorize(current)?;
        Ok((self.cursor, self.visible.len()))
    }

    pub fn set_columns(
        &mut self,
        current: SessionScope<'_>,
        tags: &[PropertyTag],
    ) -> Result<(), Error> {
        self.authorize(current)?;
        if tags.is_empty() {
            return Err(Error::InvalidColumn);
        }
        if tags.len() > MAX_COLUMNS {
            return Err(Error::LimitExceeded);
        }
        let mut columns = Vec::with_capacity(tags.len());
        for &tag in tags {
            let index = column(self.schema, tag)?;
            if columns.contains(&index) {
                return Err(Error::InvalidColumn);
            }
            columns.push(index);
        }
        self.columns = columns;
        Ok(())
    }

    /// Replace the sort while retaining the restriction. Empty keys restore
    /// snapshot order. A successful rebuild always starts a new bookmark lifetime.
    pub fn sort_table(&mut self, current: SessionScope<'_>, keys: &[SortKey]) -> Result<(), Error> {
        self.authorize(current)?;
        if keys.len() > MAX_SORT_KEYS {
            return Err(Error::LimitExceeded);
        }
        let mut sort = Vec::with_capacity(keys.len());
        for key in keys {
            let index = column(self.schema, key.tag)?;
            if sort.iter().any(|&(i, _)| i == index) {
                return Err(Error::InvalidColumn);
            }
            sort.push((index, key.descending));
        }
        self.sort = sort;
        self.reorder();
        Ok(())
    }

    /// Replace the restriction, or clear it with None. Materialize from the
    /// complete snapshot so a wider filter can restore previously hidden rows.
    pub fn restrict(
        &mut self,
        current: SessionScope<'_>,
        restriction: Option<&Restriction<'_>>,
    ) -> Result<(), Error> {
        self.authorize(current)?;
        self.visible = if let Some(node) = restriction {
            let mask = Filter {
                schema: self.schema,
                rows: self.rows,
                nodes_left: MAX_RESTRICTION_NODES,
                bytes_left: MAX_RESTRICTION_BYTES,
            }
            .evaluate(node, MAX_RESTRICTION_DEPTH)?;
            self.rows
                .iter()
                .enumerate()
                .zip(mask)
                .filter_map(|(row, include)| include.then_some(row))
                .collect()
        } else {
            self.rows.iter().enumerate().collect()
        };
        self.reorder();
        Ok(())
    }

    fn reorder(&mut self) {
        self.visible.sort_unstable_by(|(i, a), (j, b)| {
            for &(key, descending) in &self.sort {
                // Both rows have the full validated schema.
                if let (Some(x), Some(y)) = (a.values.get(key), b.values.get(key)) {
                    let order = compare(x, y);
                    if !order.is_eq() {
                        return if descending { order.reverse() } else { order };
                    }
                }
            }
            i.cmp(j)
        });
        self.cursor = 0;
        self.bookmarks.clear();
    }

    pub fn create_bookmark(&mut self, current: SessionScope<'_>) -> Result<Bookmark, Error> {
        self.authorize(current)?;
        if self.bookmarks.len() >= MAX_BOOKMARKS {
            return Err(Error::LimitExceeded);
        }
        let token = Bookmark(Arc::new(()));
        self.bookmarks.push((token.clone(), self.cursor));
        Ok(token)
    }

    pub fn free_bookmark(
        &mut self,
        current: SessionScope<'_>,
        bookmark: &Bookmark,
    ) -> Result<(), Error> {
        self.authorize(current)?;
        let before = self.bookmarks.len();
        self.bookmarks
            .retain(|(b, _)| !Arc::ptr_eq(&b.0, &bookmark.0));
        if self.bookmarks.len() == before {
            return Err(Error::InvalidBookmark);
        }
        Ok(())
    }

    pub fn seek_row_bookmark(
        &mut self,
        current: SessionScope<'_>,
        bookmark: &Bookmark,
        offset: i32,
    ) -> Result<SeekResult, Error> {
        self.authorize(current)?;
        let &(_, start) = self
            .bookmarks
            .iter()
            .find(|(b, _)| Arc::ptr_eq(&b.0, &bookmark.0))
            .ok_or(Error::InvalidBookmark)?;
        self.seek(start, offset)
    }

    pub fn seek_row(
        &mut self,
        current: SessionScope<'_>,
        origin: Origin,
        offset: i32,
    ) -> Result<SeekResult, Error> {
        self.authorize(current)?;
        let start = match origin {
            Origin::Beginning => 0,
            Origin::Current => self.cursor,
            Origin::End => self.visible.len(),
        };
        self.seek(start, offset)
    }

    fn seek(&mut self, start: usize, offset: i32) -> Result<SeekResult, Error> {
        let start = i64::try_from(start).map_err(|_| Error::LimitExceeded)?;
        let end = i64::try_from(self.visible.len()).map_err(|_| Error::LimitExceeded)?;
        let target = start
            .checked_add(i64::from(offset))
            .ok_or(Error::LimitExceeded)?
            .clamp(0, end);
        let rows_sought = target
            .checked_sub(start)
            .and_then(|n| i32::try_from(n).ok())
            .ok_or(Error::LimitExceeded)?;
        self.cursor = usize::try_from(target).map_err(|_| Error::LimitExceeded)?;
        Ok(SeekResult {
            rows_sought,
            has_sought_less: rows_sought != offset,
        })
    }

    /// Supply space remaining for RowData after reserving all other fields.
    /// Only whole rows count. Origin describes the end of the read even for
    /// NoAdvance. A short page due to space can have Origin::Current.
    pub fn query_rows(
        &mut self,
        current: SessionScope<'_>,
        direction: Direction,
        count: u16,
        no_advance: bool,
        row_budget: usize,
    ) -> Result<Page<'a>, Error> {
        self.authorize(current)?;
        if self.columns.is_empty() {
            return Err(Error::ColumnsNotSet);
        }
        if count > MAX_PAGE_ROWS || row_budget > MAX_ROW_DATA_BYTES {
            return Err(Error::LimitExceeded);
        }
        let mut cursor = self.cursor;
        let mut rows = Vec::new();
        let mut row_data_bytes = 0usize;
        for _ in 0..count {
            let index = match direction {
                Direction::Forward => cursor,
                Direction::Backward => {
                    let Some(previous) = cursor.checked_sub(1) else {
                        break;
                    };
                    previous
                }
            };
            let Some(&(_, row)) = self.visible.get(index) else {
                break;
            };
            let (flagged, size) = self.projected_size(row)?;
            let total = row_data_bytes
                .checked_add(size)
                .ok_or(Error::LimitExceeded)?;
            if total > row_budget {
                if rows.is_empty() {
                    return Err(Error::BufferTooSmall);
                }
                break;
            }
            let values = self
                .columns
                .iter()
                .map(|&i| row.values.get(i).cloned().ok_or(Error::InvalidRow))
                .collect::<Result<_, _>>()?;
            rows.push(PropertyRow { flagged, values });
            row_data_bytes = total;
            cursor = match direction {
                Direction::Forward => cursor.checked_add(1).ok_or(Error::LimitExceeded)?,
                Direction::Backward => index,
            };
        }
        // An empty table touches both boundaries. Report the one read toward.
        let origin =
            if cursor == 0 && (direction == Direction::Backward || !self.visible.is_empty()) {
                Origin::Beginning
            } else if cursor == self.visible.len() {
                Origin::End
            } else {
                Origin::Current
            };
        if !no_advance {
            self.cursor = cursor;
        }
        Ok(Page {
            origin,
            rows,
            row_data_bytes,
        })
    }

    fn projected_size(&self, row: &Row<'_>) -> Result<(bool, usize), Error> {
        let mut flagged = false;
        let mut bytes = 1usize; // PropertyRow flag
        for &index in &self.columns {
            let tag = self.schema.get(index).ok_or(Error::InvalidColumn)?;
            let value = row.values.get(index).ok_or(Error::InvalidRow)?;
            flagged |= !present(value);
            bytes = bytes
                .checked_add(value_bytes(tag.property_type, value)?)
                .ok_or(Error::LimitExceeded)?;
        }
        if flagged {
            bytes = bytes
                .checked_add(self.columns.len())
                .ok_or(Error::LimitExceeded)?;
        }
        Ok((flagged, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapi_notification::Session;
    use crate::mapi_nspi::SessionContext;
    use crate::mapi_rop_codec::{encode_responses, Request, Response};
    use Direction::{Backward, Forward};
    use PropertyValue::{
        PtypBinary, PtypBoolean, PtypInteger32 as Number, PtypInteger64, PtypString as Text,
        PtypTime, Unavailable,
    };
    use Restriction::*;

    const ID: PropertyTag = PropertyTag {
        property_type: PTYP_INTEGER32,
        property_id: 0x3000,
    };
    const FOLDER: PropertyTag = PropertyTag {
        property_type: PTYP_INTEGER64,
        property_id: 0x6748,
    };
    const SUBJECT: PropertyTag = PropertyTag {
        property_type: PTYP_STRING,
        property_id: 0x0037,
    };
    const BINARY: PropertyTag = PropertyTag {
        property_type: PTYP_BINARY,
        property_id: 0x0fff,
    };
    const ASC: SortKey = SortKey {
        tag: ID,
        descending: false,
    };

    fn scope(tenant: i64, mailbox: i64, session: u64) -> SessionScope<'static> {
        SessionScope::new(
            SessionContext::new(tenant, "Sales", [1; 16]).unwrap(),
            Session {
                mailbox_id: mailbox,
                session_id: session,
            },
            "/o=Example/cn=A",
            [2; 16],
        )
        .unwrap()
    }

    fn owner() -> SessionScope<'static> {
        scope(1, 2, 3)
    }

    fn row<'a>(values: &'a [PropertyValue<'a>]) -> Row<'a> {
        Row {
            tenant_id: 1,
            mailbox_id: 2,
            values,
        }
    }

    fn read_ids(view: &mut TableView<'_>, direction: Direction, count: u16) -> Vec<i32> {
        view.query_rows(owner(), direction, count, false, MAX_ROW_DATA_BYTES)
            .unwrap()
            .rows
            .into_iter()
            .map(|r| match r.values.as_slice() {
                [Number(id)] => *id,
                _ => panic!("expected a single ID"),
            })
            .collect()
    }

    #[test]
    fn snapshot_checks_every_row_and_bounds_before_use() {
        let s = owner();
        let good = [Number(1)];
        for (tenant_id, mailbox_id) in [(9, 2), (1, 9)] {
            let rows = [
                row(&good),
                Row {
                    tenant_id,
                    mailbox_id,
                    values: &good,
                },
            ];
            assert!(matches!(
                TableView::new(s, &[ID], &rows),
                Err(Error::WrongOwner)
            ));
        }
        assert!(matches!(
            TableView::new(s, &[ID, ID], &[]),
            Err(Error::InvalidColumn)
        ));
        assert!(matches!(
            TableView::new(s, &[ID, SUBJECT], &[row(&good)]),
            Err(Error::InvalidRow)
        ));
        assert!(matches!(
            TableView::new(s, &[SUBJECT], &[row(&good)]),
            Err(Error::InvalidRow)
        ));
        for value in ["x\0z".to_owned(), "x".repeat(MAX_STRING_BYTES / 2 + 1)] {
            assert!(TableView::new(s, &[SUBJECT], &[row(&[Text(value)])]).is_err());
        }
        let many: Vec<_> = (0..=MAX_ROWS).map(|_| row(&good)).collect();
        assert!(matches!(
            TableView::new(s, &[ID], &many),
            Err(Error::LimitExceeded)
        ));
        let blob = [PtypBinary(&[1; 1024])];
        let huge: Vec<_> = (0..MAX_ROWS).map(|_| row(&blob)).collect();
        assert!(matches!(
            TableView::new(s, &[BINARY], &huge),
            Err(Error::LimitExceeded)
        ));
    }

    #[test]
    fn binary_limit_includes_row_flag_and_length() {
        let s = owner();
        let data = vec![0; MAX_BINARY_BYTES + 1];
        let oversize = [PtypBinary(&data)];
        assert!(matches!(
            TableView::new(s, &[BINARY], &[row(&oversize)]),
            Err(Error::LimitExceeded)
        ));
        let exact = [PtypBinary(&data[..MAX_BINARY_BYTES])];
        let rows = [row(&exact)];
        let mut view = TableView::new(s, &[BINARY], &rows).unwrap();
        view.set_columns(s, &[BINARY]).unwrap();
        assert_eq!(
            view.query_rows(s, Forward, 1, false, MAX_ROW_DATA_BYTES - 1),
            Err(Error::BufferTooSmall)
        );
        let page = view
            .query_rows(s, Forward, 1, false, MAX_ROW_DATA_BYTES)
            .unwrap();
        assert_eq!(page.row_data_bytes, MAX_ROW_DATA_BYTES);
        assert_eq!(page.rows[0].values, exact);
    }

    #[test]
    fn fresh_scope_required_for_every_operation() {
        let s = owner();
        let cells = [Number(1)];
        let rows = [row(&cells)];
        let mut view = TableView::new(s, &[ID], &rows).unwrap();
        view.set_columns(s, &[ID]).unwrap();
        let token = view.create_bookmark(s).unwrap();
        for foreign in [scope(9, 2, 3), scope(1, 9, 3), scope(1, 2, 9)] {
            let denied = Error::WrongSession;
            assert_eq!(view.position(foreign), Err(denied));
            assert_eq!(view.set_columns(foreign, &[]), Err(denied));
            assert_eq!(view.sort_table(foreign, &[ASC]), Err(denied));
            assert_eq!(view.restrict(foreign, None), Err(denied));
            assert_eq!(view.query_rows(foreign, Forward, 1, false, 10), Err(denied));
            assert_eq!(view.seek_row(foreign, Origin::End, 0), Err(denied));
            assert_eq!(view.create_bookmark(foreign).err(), Some(denied));
            assert_eq!(view.seek_row_bookmark(foreign, &token, 0), Err(denied));
            assert_eq!(view.free_bookmark(foreign, &token), Err(denied));
        }
        assert_eq!(view.position(s), Ok((0, 1)));
        view.free_bookmark(s, &token).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 1), [1]);
    }

    #[test]
    fn projection_wire_size_and_flags_match_codec() {
        let s = owner();
        let time = PropertyTag {
            property_type: PTYP_TIME,
            property_id: 0x3007,
        };
        let flag = PropertyTag {
            property_type: PTYP_BOOLEAN,
            property_id: 0x0e1b,
        };
        let schema = [ID, SUBJECT, BINARY, time, flag, FOLDER];
        let cells = [
            Number(-3),
            Text("文🌱".into()),
            PtypBinary(&[1, 2]),
            PtypTime(7),
            PtypBoolean(true),
            PtypInteger64(i64::MIN),
        ];
        let missing = [
            Number(9),
            Unavailable,
            PropertyValue::Error(7),
            PtypTime(8),
            PtypBoolean(false),
            PtypInteger64(i64::MAX),
        ];
        let rows = [row(&cells), row(&missing)];
        let mut view = TableView::new(s, &schema, &rows).unwrap();
        assert_eq!(
            view.query_rows(s, Forward, 1, false, 10),
            Err(Error::ColumnsNotSet)
        );
        let projection = [SUBJECT, FOLDER, ID, time, flag, BINARY];
        view.set_columns(s, &projection).unwrap();
        for (expected, flagged) in [(&cells, false), (&missing, true)] {
            let page = view
                .query_rows(s, Forward, 1, false, MAX_ROW_DATA_BYTES)
                .unwrap();
            let projected = &page.rows[0];
            assert_eq!(projected.flagged, flagged);
            assert_eq!(
                projected.values,
                [
                    expected[1].clone(),
                    expected[5].clone(),
                    expected[0].clone(),
                    expected[3].clone(),
                    expected[4].clone(),
                    expected[2].clone()
                ]
            );
            let bytes = encode_responses(
                &[Request::GetPropertiesSpecific {
                    logon_id: 1,
                    input_handle_index: 0,
                    property_size_limit: 0,
                    want_unicode: true,
                    property_tags: projection.to_vec(),
                }],
                &[Response::GetPropertiesSpecific {
                    flagged,
                    values: projected.values.clone(),
                }],
            )
            .unwrap();
            assert_eq!(page.row_data_bytes, bytes.len() - 6);
        }
    }

    #[test]
    fn integer64_pages_charge_only_complete_rows() {
        let s = owner();
        let cells = [
            [PtypInteger64(i64::MIN)],
            [Unavailable],
            [PropertyValue::Error(7)],
        ];
        let rows = cells.each_ref().map(|v| row(v));
        let mut view = TableView::new(s, &[FOLDER], &rows).unwrap();
        view.set_columns(s, &[FOLDER]).unwrap();
        for (index, (size, flagged)) in [(9, false), (2, true), (6, true)].into_iter().enumerate() {
            for budget in 0..size {
                assert_eq!(
                    view.query_rows(s, Forward, 3, false, budget),
                    Err(Error::BufferTooSmall)
                );
            }
            let peek = view.query_rows(s, Forward, 3, true, size).unwrap();
            assert_eq!(view.position(s), Ok((index, 3)));
            assert_eq!(peek.row_data_bytes, size);
            assert_eq!(peek.rows.len(), 1);
            assert_eq!(peek.rows[0].flagged, flagged);
            assert_eq!(peek.rows[0].values, cells[index]);
            assert_eq!(view.query_rows(s, Forward, 3, false, size).unwrap(), peek);
            assert_eq!(view.position(s), Ok((index + 1, 3)));
        }
    }

    #[test]
    fn integer64_sort_and_restrictions_use_signed_order() {
        let s = owner();
        let cells = [
            [Number(1), PtypInteger64(i64::MAX)],
            [Number(2), Unavailable],
            [Number(3), PtypInteger64(0)],
            [Number(4), PtypInteger64(i64::MIN)],
            [Number(5), PropertyValue::Error(7)],
            [Number(6), PtypInteger64(-1)],
        ];
        let rows = cells.each_ref().map(|v| row(v));
        let mut view = TableView::new(s, &[ID, FOLDER], &rows).unwrap();
        view.set_columns(s, &[ID]).unwrap();
        let key = SortKey {
            tag: FOLDER,
            descending: false,
        };
        view.sort_table(s, &[key]).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 6), [4, 6, 3, 1, 2, 5]);
        view.restrict(s, Some(&Exists(FOLDER))).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 6), [4, 6, 3, 1]);
        view.sort_table(
            s,
            &[SortKey {
                descending: true,
                ..key
            }],
        )
        .unwrap();
        assert_eq!(read_ids(&mut view, Forward, 6), [1, 3, 6, 4]);
        view.restrict(s, Some(&Compare(FOLDER, Relation::Less, &PtypInteger64(0))))
            .unwrap();
        assert_eq!(read_ids(&mut view, Forward, 6), [6, 4]);
    }

    #[test]
    fn integer64_rejects_unknown_columns_and_mismatched_cells_and_literals() {
        let s = owner();
        let mut view = TableView::new(s, &[FOLDER], &[]).unwrap();
        let absent = PropertyTag {
            property_id: 0x674a,
            ..FOLDER
        };
        assert_eq!(view.set_columns(s, &[absent]), Err(Error::InvalidColumn));
        assert_eq!(
            view.restrict(s, Some(&Exists(absent))),
            Err(Error::InvalidColumn)
        );
        for (ty, value) in [(PTYP_TIME, PtypTime(0)), (PTYP_INTEGER32, Number(0))] {
            let other = PropertyTag {
                property_type: ty,
                ..FOLDER
            };
            assert!(matches!(
                TableView::new(s, &[other], &[row(&[PtypInteger64(0)])]),
                Err(Error::InvalidRow)
            ));
            assert_eq!(view.set_columns(s, &[other]), Err(Error::InvalidColumn));
            assert_eq!(
                view.restrict(s, Some(&Compare(FOLDER, Relation::Equal, &value))),
                Err(Error::InvalidRestriction)
            );
            assert!(matches!(
                TableView::new(s, &[FOLDER], &[row(&[value])]),
                Err(Error::InvalidRow)
            ));
        }
        let unknown = PropertyTag {
            property_type: 0x1014,
            ..FOLDER
        };
        assert!(matches!(
            TableView::new(s, &[unknown], &[]),
            Err(Error::InvalidColumn)
        ));
    }

    #[test]
    fn paging_limits_never_skip_a_row_or_move_on_failure() {
        let s = owner();
        let cells = [[Number(1)], [Number(2)], [Number(3)]];
        let rows = cells.each_ref().map(|v| row(v));
        let mut view = TableView::new(s, &[ID], &rows).unwrap();
        view.set_columns(s, &[ID]).unwrap();
        assert_eq!(
            view.query_rows(s, Forward, 1, false, 4),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            view.query_rows(s, Forward, u16::MAX, false, 10),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            view.query_rows(s, Forward, 1, false, usize::MAX),
            Err(Error::LimitExceeded)
        );
        assert!(read_ids(&mut view, Forward, 0).is_empty());
        let peek = view
            .query_rows(s, Forward, MAX_PAGE_ROWS, true, 14)
            .unwrap();
        assert_eq!(peek.origin, Origin::Current);
        assert_eq!(peek.rows.len(), 2);
        assert_eq!(peek.row_data_bytes, 10);
        assert_eq!(view.position(s), Ok((0, 3)));
        assert_eq!(view.query_rows(s, Forward, 3, false, 10).unwrap(), peek);
        assert_eq!(read_ids(&mut view, Forward, 2), [3]);
        let end = view.query_rows(s, Forward, 1, false, 0).unwrap();
        assert_eq!(end.origin, Origin::End);
        assert!(end.rows.is_empty());
        assert_eq!(read_ids(&mut view, Backward, 2), [3, 2]);
        assert_eq!(read_ids(&mut view, Backward, MAX_PAGE_ROWS), [1]);
        assert!(read_ids(&mut view, Backward, 1).is_empty());
        assert_eq!(view.position(s), Ok((0, 3)));
    }

    #[test]
    fn seek_clamps_signed_extremes_from_each_gap() {
        let s = owner();
        let cells = [Number(1)];
        for len in [0, 1, MAX_ROWS] {
            let rows: Vec<_> = (0..len).map(|_| row(&cells)).collect();
            let mut view = TableView::new(s, &[ID], &rows).unwrap();
            view.set_columns(s, &[ID]).unwrap();
            for origin in [Origin::Beginning, Origin::Current, Origin::End] {
                for offset in [i32::MIN, -1, 0, 1, i32::MAX] {
                    view.seek_row(s, Origin::Beginning, 1).unwrap();
                    let start = match origin {
                        Origin::Beginning => 0,
                        Origin::Current => len.min(1),
                        Origin::End => len,
                    };
                    let target = start.saturating_add_signed(offset as isize).min(len);
                    let moved = target as i32 - start as i32;
                    assert_eq!(
                        view.seek_row(s, origin, offset),
                        Ok(SeekResult {
                            rows_sought: moved,
                            has_sought_less: moved != offset,
                        })
                    );
                    assert_eq!(view.position(s), Ok((target, len)));
                }
            }
            if len == 0 {
                for (direction, origin) in [(Forward, Origin::End), (Backward, Origin::Beginning)] {
                    assert_eq!(
                        view.query_rows(s, direction, 1, false, 0).unwrap().origin,
                        origin
                    );
                }
            }
        }
    }

    #[test]
    fn sort_and_restrict_compose_and_restore_snapshot_order() {
        let s = owner();
        let cells = [
            [Number(3), Text("a.*".into())],
            [Number(2), Text("aZZ".into())],
            [Number(1), Text("a.*".into())],
            [Number(4), Unavailable],
        ];
        let rows = cells.each_ref().map(|v| row(v));
        let mut view = TableView::new(s, &[ID, SUBJECT], &rows).unwrap();
        view.set_columns(s, &[ID]).unwrap();
        let subject = SortKey {
            tag: SUBJECT,
            descending: false,
        };
        view.sort_table(s, &[subject, ASC]).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [1, 3, 2, 4]);
        view.sort_table(s, &[subject]).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [3, 1, 2, 4]);
        view.restrict(
            s,
            Some(&And(&[
                Or(&[Contains(SUBJECT, ".*"), Not(&Exists(SUBJECT))]),
                Compare(ID, Relation::Greater, &Number(1)),
            ])),
        )
        .unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [3, 4]);
        view.sort_table(
            s,
            &[SortKey {
                descending: true,
                ..ASC
            }],
        )
        .unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [4, 3]);
        view.restrict(s, Some(&Prefix(SUBJECT, "a"))).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [3, 2, 1]);
        view.restrict(s, None).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [4, 3, 2, 1]);
        view.sort_table(s, &[]).unwrap();
        assert_eq!(read_ids(&mut view, Forward, 4), [3, 2, 1, 4]);
    }

    #[test]
    fn invalid_changes_are_atomic_and_bookmarks_are_view_local() {
        let s = owner();
        let cells = [[Number(2)], [Number(1)]];
        let rows = cells.each_ref().map(|v| row(v));
        let mut view = TableView::new(s, &[ID], &rows).unwrap();
        let mut other = TableView::new(s, &[ID], &rows).unwrap();
        view.seek_row(s, Origin::Beginning, 1).unwrap();
        let mark = view.create_bookmark(s).unwrap();
        let stale = Err(Error::InvalidBookmark);
        other.create_bookmark(s).unwrap();
        assert_eq!(other.seek_row_bookmark(s, &mark, 0), stale);
        view.set_columns(s, &[ID]).unwrap();
        assert_eq!(
            view.set_columns(s, &[ID; MAX_COLUMNS + 1]),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            view.sort_table(s, &[ASC; MAX_SORT_KEYS + 1]),
            Err(Error::LimitExceeded)
        );
        for bad in [&[][..], &[ID, ID], &[SUBJECT]] {
            assert_eq!(view.set_columns(s, bad), Err(Error::InvalidColumn));
        }
        assert_eq!(view.sort_table(s, &[ASC, ASC]), Err(Error::InvalidColumn));
        assert_eq!(
            view.restrict(s, Some(&Or(&[Exists(ID), Exists(SUBJECT)]))),
            Err(Error::InvalidColumn)
        );
        assert_eq!(view.position(s), Ok((1, 2)));
        assert_eq!(read_ids(&mut view, Forward, 1), [1]);
        view.seek_row_bookmark(s, &mark, -1).unwrap();
        assert_eq!(view.position(s), Ok((0, 2)));
        view.sort_table(s, &[ASC]).unwrap();
        let next = view.create_bookmark(s).unwrap();
        assert_eq!(view.seek_row_bookmark(s, &mark, 0), stale);
        view.restrict(s, Some(&Exists(ID))).unwrap();
        assert_eq!(view.seek_row_bookmark(s, &next, 0), stale);
        let first = view.create_bookmark(s).unwrap();
        for _ in 1..MAX_BOOKMARKS {
            view.create_bookmark(s).unwrap();
        }
        assert_eq!(view.create_bookmark(s).err(), Some(Error::LimitExceeded));
        view.free_bookmark(s, &first).unwrap();
        view.create_bookmark(s).unwrap();
        assert_eq!(view.seek_row_bookmark(s, &first, 0), stale);
        assert_eq!(view.free_bookmark(s, &first), Err(Error::InvalidBookmark));
    }

    #[test]
    fn oversized_literals_preserve_the_codec_limit_error() {
        let s = owner();
        let mut view = TableView::new(s, &[SUBJECT, BINARY], &[]).unwrap();
        let text = "a".repeat(MAX_STRING_BYTES / 2 + 1);
        let binary = vec![0; MAX_BINARY_BYTES + 1];
        for restriction in [
            Contains(SUBJECT, &text),
            Prefix(SUBJECT, &text),
            Compare(SUBJECT, Relation::Equal, &Text(text.clone())),
            Compare(BINARY, Relation::Equal, &PtypBinary(&binary)),
        ] {
            assert_eq!(
                view.restrict(s, Some(&restriction)),
                Err(Error::LimitExceeded)
            );
        }
    }

    #[test]
    fn restriction_limits_apply_even_to_empty_snapshots() {
        let s = owner();
        let mut view = TableView::new(s, &[ID, SUBJECT], &[]).unwrap();
        // A single-child tree can exceed the depth cap well before the node cap.
        fn nested(view: &mut TableView<'_>, child: &Restriction<'_>, depth: usize) {
            if depth == MAX_RESTRICTION_DEPTH {
                view.restrict(owner(), Some(child)).unwrap();
                assert_eq!(
                    view.restrict(owner(), Some(&Not(child))),
                    Err(Error::LimitExceeded)
                );
            } else {
                nested(view, &Not(child), depth + 1);
            }
        }
        nested(&mut view, &Exists(ID), 1);
        let children: Vec<_> = (0..MAX_RESTRICTION_NODES).map(|_| Exists(ID)).collect();
        view.restrict(s, Some(&And(&children[1..]))).unwrap();
        assert_eq!(
            view.restrict(s, Some(&And(&children))),
            Err(Error::LimitExceeded)
        );
        let large = "a".repeat(MAX_STRING_BYTES / 2);
        assert_eq!(
            view.restrict(
                s,
                Some(&Or(&[Contains(SUBJECT, &large), Prefix(SUBJECT, &large)]))
            ),
            Err(Error::LimitExceeded)
        );
        for invalid in [
            Or(&[]),
            Contains(ID, "abc"),
            Prefix(SUBJECT, "a\0"),
            Compare(ID, Relation::Equal, &Unavailable),
            Compare(SUBJECT, Relation::Equal, &Number(4)),
        ] {
            assert_eq!(
                view.restrict(s, Some(&invalid)),
                Err(Error::InvalidRestriction)
            );
        }
    }
}
