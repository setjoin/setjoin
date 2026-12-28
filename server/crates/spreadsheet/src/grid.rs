//! Row/column grid edits and the reference translation they imply.
//!
//! A grid edit shifts cells, row attributes, merged ranges, column
//! definitions, formula references and sheet-qualified defined names together.
//! The pure coordinate arithmetic lives here; formula tokenization lives in
//! [`crate::formula`] and the workbook mutation in [`crate::model`].
//!
//! References to deleted cells become the `#REF!` error literal, matching
//! Excel's formula rewrite. Ranges fully inside the deleted band become
//! `#REF!`; ranges that overlap it shrink and ranges that contain the inserted
//! band grow. Insertions that would move an address past the worksheet grid
//! are edit conflicts, not truncations.

use roxmltree::Node;

use crate::address::CellAddr;
use crate::error::{with_context, Error, Result};
use crate::formula::translate_formula_references;
use crate::model::MAX_FORMULA_CHARS;
use crate::xml::{escape_attr, escape_text, parse_xml, MAIN_NS};

/// A structural edit to one worksheet's grid. `at` is the 1-based first row or
/// column; `count` is the number of rows or columns inserted/deleted there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridEdit {
    InsertRows { at: u32, count: u32 },
    DeleteRows { at: u32, count: u32 },
    InsertColumns { at: u32, count: u32 },
    DeleteColumns { at: u32, count: u32 },
}

impl GridEdit {
    pub(crate) fn at(self) -> u32 {
        match self {
            Self::InsertRows { at, .. }
            | Self::DeleteRows { at, .. }
            | Self::InsertColumns { at, .. }
            | Self::DeleteColumns { at, .. } => at,
        }
    }

    pub(crate) fn count(self) -> u32 {
        match self {
            Self::InsertRows { count, .. }
            | Self::DeleteRows { count, .. }
            | Self::InsertColumns { count, .. }
            | Self::DeleteColumns { count, .. } => count,
        }
    }

    pub(crate) fn is_rows(self) -> bool {
        matches!(self, Self::InsertRows { .. } | Self::DeleteRows { .. })
    }

    /// Inclusive last row/column of the edited band.
    pub(crate) fn end(self) -> u32 {
        self.at() + self.count() - 1
    }

    /// Resolve the edit against the grid boundary for its axis.
    pub(crate) fn limit(self) -> u32 {
        if self.is_rows() {
            CellAddr::MAX_ROW
        } else {
            CellAddr::MAX_COLUMN
        }
    }

    pub(crate) fn axis_name(self) -> &'static str {
        if self.is_rows() {
            "row"
        } else {
            "column"
        }
    }

    /// Validate the numeric arguments of the edit before touching any model.
    pub(crate) fn validate(self) -> Result<()> {
        let axis = self.axis_name();
        let limit = self.limit();
        if self.at() == 0 {
            return Err(Error::Conflict(format!(
                "{axis} edits need a 1-based position, got 0"
            )));
        }
        if self.count() == 0 {
            return Err(Error::Conflict(format!(
                "{axis} edit count must be at least 1"
            )));
        }
        if self.at() > limit {
            return Err(Error::Conflict(format!(
                "{axis} position {} is outside 1..={limit}",
                self.at()
            )));
        }
        self.at()
            .checked_add(self.count() - 1)
            .filter(|end| *end <= limit)
            .ok_or_else(|| {
                Error::Conflict(format!(
                    "editing {} {axis}s at {} would pass the worksheet grid limit {limit}",
                    self.count(),
                    self.at()
                ))
            })?;
        Ok(())
    }
}

/// Result of rewriting one preserved XML fragment. `Unchanged` lets the caller
/// keep the original bytes verbatim.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FragmentRewrite {
    Unchanged,
    Removed,
    Replaced(String),
}

/// Shift one coordinate for an insertion; a target at or below the insertion
/// point moves with its row/column.
pub(crate) fn shift_point_for_insert(
    value: u32,
    at: u32,
    count: u32,
    limit: u32,
    axis: &str,
) -> Result<u32> {
    if value < at {
        return Ok(value);
    }
    value
        .checked_add(count)
        .filter(|shifted| *shifted <= limit)
        .ok_or_else(|| {
            Error::Conflict(format!(
                "inserting {count} {axis} at {at} would move a reference outside the worksheet grid"
            ))
        })
}

/// Shift one endpoint of a range for an insertion: a range starting at or
/// below the insertion point moves, while an insertion strictly inside the
/// range extends its end.
pub(crate) fn shift_range_for_insert(
    start: u32,
    end: u32,
    at: u32,
    count: u32,
    limit: u32,
    axis: &str,
) -> Result<(u32, u32)> {
    if at <= start {
        let new_start = start
            .checked_add(count)
            .filter(|value| *value <= limit)
            .ok_or_else(|| {
                Error::Conflict(format!(
                    "inserting {count} {axis} at {at} would move a range outside the worksheet grid"
                ))
            })?;
        let new_end = end
            .checked_add(count)
            .filter(|value| *value <= limit)
            .ok_or_else(|| {
                Error::Conflict(format!(
                    "inserting {count} {axis} at {at} would move a range outside the worksheet grid"
                ))
            })?;
        Ok((new_start, new_end))
    } else if at <= end {
        let new_end = end
            .checked_add(count)
            .filter(|value| *value <= limit)
            .ok_or_else(|| {
                Error::Conflict(format!(
                    "inserting {count} {axis} at {at} would extend a range past the worksheet grid"
                ))
            })?;
        Ok((start, new_end))
    } else {
        Ok((start, end))
    }
}

/// Shift a coordinate for a deletion. `None` means the cell was deleted and
/// the reference must become `#REF!`.
pub(crate) fn shift_point_for_delete(value: u32, at: u32, count: u32) -> Option<u32> {
    let deleted_end = at + count - 1;
    if value < at {
        Some(value)
    } else if value <= deleted_end {
        None
    } else {
        Some(value - count)
    }
}

/// Shift a range for a deletion. `None` means the whole range was deleted and
/// the expression must become `#REF!`; otherwise the surviving part is
/// returned, shrinking when the deletion overlaps one or both ends.
pub(crate) fn shift_range_for_delete(
    start: u32,
    end: u32,
    at: u32,
    count: u32,
) -> Option<(u32, u32)> {
    let deleted_end = at.checked_add(count)?.checked_sub(1)?;
    if start > end {
        return None;
    }
    if end < at {
        Some((start, end))
    } else if start > deleted_end {
        Some((start.checked_sub(count)?, end.checked_sub(count)?))
    } else if start >= at && end <= deleted_end {
        None
    } else if start < at && end <= deleted_end {
        Some((start, at.checked_sub(1)?))
    } else if start >= at && end > deleted_end {
        Some((at, end.checked_sub(count)?))
    } else {
        Some((start, end.checked_sub(count)?))
    }
}

const FRAGMENT_CLOSE: &str = "</setjoin-root>";
const FRAGMENT_OPEN_START: &str = "<setjoin-root xmlns=\"";
const FRAGMENT_OPEN_END: &str = "\">";

fn wrap_fragment(raw: &str) -> String {
    let mut wrapped = String::with_capacity(
        FRAGMENT_OPEN_START.len()
            + MAIN_NS.len()
            + FRAGMENT_OPEN_END.len()
            + raw.len()
            + FRAGMENT_CLOSE.len(),
    );
    wrapped.push_str(FRAGMENT_OPEN_START);
    wrapped.push_str(MAIN_NS);
    wrapped.push_str(FRAGMENT_OPEN_END);
    wrapped.push_str(raw);
    wrapped.push_str(FRAGMENT_CLOSE);
    wrapped
}

fn fragment_prefix_len() -> usize {
    FRAGMENT_OPEN_START.len() + MAIN_NS.len() + FRAGMENT_OPEN_END.len()
}

fn single_fragment_child<'a, 'input>(
    document: &'a roxmltree::Document<'input>,
    expected: &str,
    context: &str,
) -> Result<Node<'a, 'input>> {
    let root = document.root_element();
    let mut children = root.children().filter(Node::is_element);
    let Some(child) = children.next() else {
        return Err(Error::Invalid(format!(
            "{context}: preserved fragment has no <{expected}> element"
        )));
    };
    if children.next().is_some() {
        return Err(Error::Unsupported(format!(
            "{context}: preserved fragment has more than one root element"
        )));
    }
    if child.tag_name().name() != expected {
        return Err(Error::Unsupported(format!(
            "{context}: expected <{expected}>, found <{}>",
            child.tag_name().name()
        )));
    }
    Ok(child)
}

/// True when an element carries only text/whitespace/comments/PIs (no nested
/// elements), i.e. rebuilding it from its text is lossless for this profile.
fn element_has_only_text(node: Node<'_, '_>) -> bool {
    !node.children().any(|child| child.is_element())
}

/// Rewrite the workbook-scoped `<definedNames>` fragment for a grid edit.
///
/// Only explicitly sheet-qualified references are translated. A defined name
/// with any unqualified cell or range reference is sheet-relative in Excel, so
/// this slice refuses the grid edit (`Unsupported`) rather than guessing which
/// sheet it means. Constants, string literals and names that do not reference
/// cells are left untouched.
pub(crate) fn rewrite_defined_names(
    raw: &str,
    sheet_names: &[String],
    edited_sheet: &str,
    edit: GridEdit,
) -> Result<FragmentRewrite> {
    let wrapped = wrap_fragment(raw);
    let document =
        parse_xml(&wrapped, "xl/workbook.xml definedNames fragment").map_err(|error| {
            with_context(
                error,
                "workbook defined names cannot be parsed for row/column rewriting",
            )
        })?;
    let names = single_fragment_child(&document, "definedNames", "defined names")?;
    let prefix_len = fragment_prefix_len();
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    for entry in names.children().filter(Node::is_element) {
        if entry.tag_name().name() != "definedName" {
            return Err(Error::Unsupported(format!(
                "definedNames child <{}> is outside the supported profile for row/column edits",
                entry.tag_name().name()
            )));
        }
        let name = entry.attribute("name").unwrap_or("<unnamed>").to_owned();
        let scope_sheet: Option<&str> = match entry.attribute("localSheetId") {
            Some(raw_id) => {
                let id = raw_id.trim().parse::<usize>().map_err(|_| {
                    Error::Invalid(format!(
                        "defined name {name:?} has invalid localSheetId {raw_id:?}"
                    ))
                })?;
                let target = sheet_names.get(id).ok_or_else(|| {
                    Error::Invalid(format!(
                        "defined name {name:?} localSheetId {id} is out of range"
                    ))
                })?;
                Some(target.as_str())
            }
            None => None,
        };
        if !element_has_only_text(entry) {
            return Err(Error::Unsupported(format!(
                "defined name {name:?} contains nested elements; row/column edits are refused"
            )));
        }
        let text_nodes: Vec<Node<'_, '_>> =
            entry.children().filter(|child| child.is_text()).collect();
        match text_nodes.as_slice() {
            [] => {}
            [node] => {
                let text = node.text().unwrap_or_default();
                let (translated, changed) =
                    translate_formula_references(text, scope_sheet, edited_sheet, edit)
                        .map_err(|error| with_context(error, &format!("defined name {name:?}")))?;
                if translated.chars().count() > MAX_FORMULA_CHARS {
                    return Err(Error::Conflict(format!(
                        "defined name {name:?}: translated formula exceeds \
                         {MAX_FORMULA_CHARS} characters"
                    )));
                }
                if changed > 0 {
                    let range = node.range();
                    let start = range.start.checked_sub(prefix_len);
                    let end = range.end.checked_sub(prefix_len);
                    match (start, end) {
                        (Some(start), Some(end)) if end <= raw.len() && start <= end => {
                            replacements.push((start, end, escape_text(&translated)));
                        }
                        _ => {
                            return Err(Error::Invalid(format!(
                                "defined name {name:?}: text range is outside the preserved fragment"
                            )));
                        }
                    }
                }
            }
            _ => {
                return Err(Error::Unsupported(format!(
                    "defined name {name:?} has text split by comments/PIs; row/column edits are refused"
                )));
            }
        }
    }
    if replacements.is_empty() {
        return Ok(FragmentRewrite::Unchanged);
    }
    let mut output = raw.to_owned();
    for (start, end, replacement) in replacements.into_iter().rev() {
        output.replace_range(start..end, &replacement);
    }
    Ok(FragmentRewrite::Replaced(output))
}

/// A merge fragment can depend on namespace declarations found only on the
/// worksheet. Charge those inputs each time a placement check reparses it.
pub(crate) fn merge_input_bytes(raw: &str, root_attrs: &[(String, String)]) -> usize {
    root_attrs
        .iter()
        .filter(|(name, _)| name.starts_with("xmlns:"))
        .fold(raw.len(), |bytes, (name, uri)| {
            bytes
                .saturating_add(name.len())
                .saturating_add(uri.len())
                .saturating_add(4)
        })
}

/// Recreate the original namespace context without modifying the raw XML
/// retained for unchanged saves. Local declarations still shadow the root.
pub(crate) fn with_merge_fragment<T>(
    raw: &str,
    root_attrs: &[(String, String)],
    read: impl FnOnce(Node<'_, '_>) -> Result<T>,
) -> Result<T> {
    let mut wrapped = format!(r#"<setjoin-root xmlns="{MAIN_NS}""#);
    for (name, uri) in root_attrs {
        if name.starts_with("xmlns:") {
            wrapped.push(' ');
            wrapped.push_str(name);
            wrapped.push_str("=\"");
            wrapped.push_str(&escape_attr(uri));
            wrapped.push('"');
        }
    }
    wrapped.push('>');
    wrapped.push_str(raw);
    wrapped.push_str(FRAGMENT_CLOSE);
    let document = parse_xml(&wrapped, "worksheet mergeCells fragment")?;
    let container = single_fragment_child(&document, "mergeCells", "merged cells")?;
    if container.tag_name().namespace() != Some(MAIN_NS) {
        return Err(Error::Unsupported(
            "unsupported mergeCells namespace".into(),
        ));
    }
    read(container)
}

/// The reader, grid editor and spill checks must interpret the same rectangle.
pub(crate) fn merge_cell_range<'a>(
    entry: Node<'a, '_>,
    context: &str,
) -> Result<(&'a str, CellAddr, CellAddr)> {
    if !entry.has_tag_name((MAIN_NS, "mergeCell")) {
        return Err(Error::Unsupported(format!(
            "{context}: mergeCells child <{}> is not supported",
            entry.tag_name().name()
        )));
    }
    let reference = entry
        .attribute("ref")
        .ok_or_else(|| Error::Invalid(format!("{context}: mergeCell without ref")))?;
    let Some((start, end)) = reference.split_once(':') else {
        return Err(Error::Invalid(format!(
            "{context}: mergeCell ref {reference:?} is not a range"
        )));
    };
    let invalid = |_| Error::Invalid(format!("{context}: invalid mergeCell ref {reference:?}"));
    let start = CellAddr::from_a1(start).map_err(invalid)?;
    let end = CellAddr::from_a1(end).map_err(invalid)?;
    if start.row() > end.row() || start.column() > end.column() {
        return Err(Error::Invalid(format!(
            "{context}: mergeCell ref {reference:?} is reversed"
        )));
    }
    Ok((reference, start, end))
}

/// Rewrite a `<mergeCells>` fragment for a grid edit.
///
/// Merged ranges follow the same range rules as formulas (insertion inside
/// grows them, deletion shrinks or removes them). A merge that collapses to a
/// single cell is dropped because a one-cell merge has no effect.
pub(crate) fn rewrite_merge_cells(
    raw: &str,
    root_attrs: &[(String, String)],
    edit: GridEdit,
) -> Result<FragmentRewrite> {
    with_merge_fragment(raw, root_attrs, |container| {
        translate_merges(container, edit)
    })
}

fn translate_merges(container: Node<'_, '_>, edit: GridEdit) -> Result<FragmentRewrite> {
    for attribute in container.attributes() {
        if attribute.namespace().is_some() || attribute.name() != "count" {
            return Err(Error::Unsupported(format!(
                "mergeCells attribute {:?} is outside the supported profile for row/column edits",
                attribute.name()
            )));
        }
    }
    let mut translated: Vec<String> = Vec::new();
    let mut changed = false;
    for entry in container.children().filter(Node::is_element) {
        let (reference, start, end) = merge_cell_range(entry, "merged cells")?;
        if !element_has_only_text(entry) {
            return Err(Error::Unsupported(
                "a mergeCell contains nested elements; row/column edits are refused".to_owned(),
            ));
        }
        for attribute in entry.attributes() {
            if attribute.namespace().is_some() || attribute.name() != "ref" {
                return Err(Error::Unsupported(format!(
                    "mergeCell attribute {:?} is outside the supported profile for row/column edits",
                    attribute.name()
                )));
            }
        }
        let mut start_row = start.row();
        let mut end_row = end.row();
        let mut start_column = start.column();
        let mut end_column = end.column();
        match edit {
            GridEdit::InsertRows { at, count } => {
                let (new_start, new_end) = shift_range_for_insert(
                    start_row,
                    end_row,
                    at,
                    count,
                    CellAddr::MAX_ROW,
                    "rows",
                )
                .map_err(|error| with_context(error, &format!("mergeCell {reference:?}")))?;
                start_row = new_start;
                end_row = new_end;
            }
            GridEdit::DeleteRows { at, count } => {
                match shift_range_for_delete(start_row, end_row, at, count) {
                    Some((new_start, new_end)) => {
                        start_row = new_start;
                        end_row = new_end;
                    }
                    None => {
                        changed = true;
                        continue;
                    }
                }
            }
            GridEdit::InsertColumns { at, count } => {
                let (new_start, new_end) = shift_range_for_insert(
                    start_column,
                    end_column,
                    at,
                    count,
                    CellAddr::MAX_COLUMN,
                    "columns",
                )
                .map_err(|error| with_context(error, &format!("mergeCell {reference:?}")))?;
                start_column = new_start;
                end_column = new_end;
            }
            GridEdit::DeleteColumns { at, count } => {
                match shift_range_for_delete(start_column, end_column, at, count) {
                    Some((new_start, new_end)) => {
                        start_column = new_start;
                        end_column = new_end;
                    }
                    None => {
                        changed = true;
                        continue;
                    }
                }
            }
        }
        if start_row == end_row && start_column == end_column {
            changed = true;
            continue;
        }
        let new_start = CellAddr::new(start_row, start_column).map_err(|error| {
            with_context(error, &format!("mergeCell {reference:?} after the edit"))
        })?;
        let new_end = CellAddr::new(end_row, end_column).map_err(|error| {
            with_context(error, &format!("mergeCell {reference:?} after the edit"))
        })?;
        let rewritten = format!("{}:{}", new_start.to_a1(), new_end.to_a1());
        if rewritten != reference {
            changed = true;
        }
        translated.push(rewritten);
    }
    if !changed {
        return Ok(FragmentRewrite::Unchanged);
    }
    if translated.is_empty() {
        return Ok(FragmentRewrite::Removed);
    }
    let mut output = format!("<mergeCells count=\"{}\">", translated.len());
    for reference in translated {
        output.push_str("<mergeCell ref=\"");
        output.push_str(&escape_attr(&reference));
        output.push_str("\"/>");
    }
    output.push_str("</mergeCells>");
    Ok(FragmentRewrite::Replaced(output))
}

/// Rewrite a `<cols>` fragment for a column insertion/deletion.
///
/// Column intervals follow the same rules as ranges: inserting inside a width
/// group extends it, deleting inside it removes the deleted columns (splitting
/// the group when they were in the middle), and deleting every column of a
/// group removes that definition. Column attributes (width, style, hidden,
/// bestFit, customWidth, ...) stay in their original order; only `min`/`max`
/// change. Row edits never call this function and keep `<cols>` verbatim.
pub(crate) fn rewrite_cols(raw: &str, edit: GridEdit) -> Result<FragmentRewrite> {
    if !matches!(
        edit,
        GridEdit::InsertColumns { .. } | GridEdit::DeleteColumns { .. }
    ) {
        return Ok(FragmentRewrite::Unchanged);
    }
    let wrapped = wrap_fragment(raw);
    let document = parse_xml(&wrapped, "worksheet cols fragment").map_err(|error| {
        with_context(error, "column definitions cannot be parsed for rewriting")
    })?;
    let container = single_fragment_child(&document, "cols", "column definitions")?;
    let mut container_attrs: Vec<(String, String)> = Vec::new();
    for attribute in container.attributes() {
        if attribute.namespace().is_some() {
            return Err(Error::Unsupported(
                "namespaced <cols> attributes are outside the supported profile for column edits"
                    .to_owned(),
            ));
        }
        container_attrs.push((attribute.name().to_owned(), attribute.value().to_owned()));
    }
    struct ColDef {
        attrs: Vec<(String, String)>,
        min: u32,
        max: u32,
    }
    let mut definitions: Vec<ColDef> = Vec::new();
    for entry in container.children().filter(Node::is_element) {
        if entry.tag_name().name() != "col" {
            return Err(Error::Unsupported(format!(
                "cols child <{}> is outside the supported profile for column edits",
                entry.tag_name().name()
            )));
        }
        if !element_has_only_text(entry) {
            return Err(Error::Unsupported(
                "a <col> definition contains nested elements; column edits are refused".to_owned(),
            ));
        }
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut min: Option<u32> = None;
        let mut max: Option<u32> = None;
        for attribute in entry.attributes() {
            if attribute.namespace().is_some() {
                return Err(Error::Unsupported(
                    "namespaced <col> attributes are outside the supported profile for column edits"
                        .to_owned(),
                ));
            }
            let name = attribute.name();
            if name == "min" || name == "max" {
                let value = attribute.value().trim().parse::<u32>().map_err(|_| {
                    Error::Unsupported(format!(
                        "column definition has an invalid {name}={:?}; column edits are refused",
                        attribute.value()
                    ))
                })?;
                if name == "min" {
                    min = Some(value);
                } else {
                    max = Some(value);
                }
            }
            attrs.push((name.to_owned(), attribute.value().to_owned()));
        }
        let (Some(min), Some(max)) = (min, max) else {
            return Err(Error::Unsupported(
                "column definition without both min and max; column edits are refused".to_owned(),
            ));
        };
        if min == 0 || max == 0 || max > CellAddr::MAX_COLUMN || min > max {
            return Err(Error::Unsupported(format!(
                "column definition range {min}..={max} is not translatable; column edits are refused"
            )));
        }
        definitions.push(ColDef { attrs, min, max });
    }
    let mut translated: Vec<ColDef> = Vec::new();
    let mut changed = false;
    match edit {
        GridEdit::InsertColumns { at, count } => {
            for definition in definitions {
                let (new_min, new_max) = shift_range_for_insert(
                    definition.min,
                    definition.max,
                    at,
                    count,
                    CellAddr::MAX_COLUMN,
                    "columns",
                )?;
                if new_min != definition.min || new_max != definition.max {
                    changed = true;
                }
                translated.push(ColDef {
                    attrs: definition.attrs,
                    min: new_min,
                    max: new_max,
                });
            }
        }
        GridEdit::DeleteColumns { at, count } => {
            let deleted_end = edit.end();
            for definition in definitions {
                if definition.max < at {
                    translated.push(definition);
                } else if definition.min > deleted_end {
                    let new_min = definition.min - count;
                    let new_max = definition.max - count;
                    changed = true;
                    translated.push(ColDef {
                        attrs: definition.attrs,
                        min: new_min,
                        max: new_max,
                    });
                } else if definition.min >= at && definition.max <= deleted_end {
                    changed = true;
                } else if definition.min < at && definition.max <= deleted_end {
                    changed = true;
                    translated.push(ColDef {
                        attrs: definition.attrs,
                        min: definition.min,
                        max: at - 1,
                    });
                } else if definition.min >= at && definition.max > deleted_end {
                    changed = true;
                    translated.push(ColDef {
                        attrs: definition.attrs,
                        min: at,
                        max: definition.max - count,
                    });
                } else {
                    // The deleted band sits strictly inside this column group:
                    // split it into the surviving left and right parts.
                    changed = true;
                    let right_attrs = definition.attrs.clone();
                    translated.push(ColDef {
                        attrs: definition.attrs,
                        min: definition.min,
                        max: at - 1,
                    });
                    translated.push(ColDef {
                        attrs: right_attrs,
                        min: at,
                        max: definition.max - count,
                    });
                }
            }
        }
        _ => return Ok(FragmentRewrite::Unchanged),
    }
    if !changed {
        return Ok(FragmentRewrite::Unchanged);
    }
    if translated.is_empty() {
        return Ok(FragmentRewrite::Removed);
    }
    let mut output = String::from("<cols");
    for (name, value) in &container_attrs {
        output.push(' ');
        output.push_str(name);
        output.push_str("=\"");
        output.push_str(&escape_attr(value));
        output.push('"');
    }
    output.push('>');
    for definition in &translated {
        output.push_str("<col");
        for (name, value) in &definition.attrs {
            output.push(' ');
            output.push_str(name);
            output.push_str("=\"");
            if name == "min" {
                output.push_str(&definition.min.to_string());
            } else if name == "max" {
                output.push_str(&definition.max.to_string());
            } else {
                output.push_str(&escape_attr(value));
            }
            output.push('"');
        }
        output.push_str("/>");
    }
    output.push_str("</cols>");
    Ok(FragmentRewrite::Replaced(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_edit_validation_rejects_zero_negative_and_overflowing_bands() {
        for edit in [
            GridEdit::InsertRows { at: 0, count: 1 },
            GridEdit::DeleteRows { at: 1, count: 0 },
            GridEdit::InsertColumns { at: 0, count: 1 },
            GridEdit::DeleteColumns { at: 1, count: 0 },
            GridEdit::InsertRows {
                at: 1_048_576,
                count: 2,
            },
            GridEdit::DeleteColumns {
                at: 16_384,
                count: 2,
            },
            GridEdit::InsertRows {
                at: 1_048_577,
                count: 1,
            },
        ] {
            assert!(edit.validate().is_err(), "{edit:?} must be rejected");
        }
        for edit in [
            GridEdit::InsertRows { at: 1, count: 1 },
            GridEdit::DeleteRows {
                at: 1_048_576,
                count: 1,
            },
            GridEdit::InsertColumns {
                at: 16_384,
                count: 1,
            },
            GridEdit::DeleteColumns { at: 1, count: 1 },
        ] {
            assert!(edit.validate().is_ok(), "{edit:?} must be accepted");
        }
    }

    #[test]
    fn insert_and_delete_range_rules_cover_boundaries() {
        assert_eq!(shift_range_for_insert(2, 5, 3, 2, 100, "rows"), Ok((2, 7)));
        assert_eq!(shift_range_for_insert(3, 5, 3, 2, 100, "rows"), Ok((5, 7)));
        assert_eq!(shift_range_for_insert(1, 2, 3, 2, 100, "rows"), Ok((1, 2)));
        assert!(shift_range_for_insert(1_048_575, 1_048_576, 1, 1, 1_048_576, "rows").is_err());

        assert_eq!(shift_range_for_delete(2, 5, 3, 2), Some((2, 3)));
        assert_eq!(shift_range_for_delete(3, 4, 3, 2), None);
        assert_eq!(shift_range_for_delete(1, 2, 3, 2), Some((1, 2)));
        assert_eq!(shift_range_for_delete(5, 6, 3, 2), Some((3, 4)));
        assert_eq!(shift_range_for_delete(2, 4, 3, 2), Some((2, 2)));
        assert_eq!(shift_range_for_delete(3, 5, 3, 2), Some((3, 3)));
        assert_eq!(shift_range_for_delete(2, 6, 3, 2), Some((2, 4)));
        assert_eq!(shift_point_for_delete(2, 3, 2), Some(2));
        assert_eq!(shift_point_for_delete(3, 3, 2), None);
        assert_eq!(shift_point_for_delete(5, 3, 2), Some(3));
    }

    #[test]
    fn defined_names_rewrite_only_qualified_references_and_keep_xml_escaping() {
        let raw = "<definedNames><definedName name=\"Total\">'Data &amp; Set'!$B$2:$B$5</definedName><definedName name=\"Answer\">42</definedName><definedName name=\"Label\">\"Grid!A1\"</definedName></definedNames>";
        let edit = GridEdit::InsertRows { at: 3, count: 2 };
        let rewritten = rewrite_defined_names(raw, &[], "Data & Set", edit).expect("rewrite names");
        let FragmentRewrite::Replaced(text) = rewritten else {
            panic!("expected replacement");
        };
        assert!(
            text.contains("<definedName name=\"Total\">'Data &amp; Set'!$B$2:$B$7</definedName>")
        );
        assert!(text.contains("<definedName name=\"Answer\">42</definedName>"));
        assert!(text.contains("<definedName name=\"Label\">\"Grid!A1\"</definedName>"));

        let edit = GridEdit::DeleteColumns { at: 2, count: 1 };
        let rewritten = rewrite_defined_names(raw, &[], "Data & Set", edit).expect("rewrite names");
        let FragmentRewrite::Replaced(text) = rewritten else {
            panic!("expected replacement");
        };
        assert!(text.contains("<definedName name=\"Total\">#REF!</definedName>"));

        // No reference change leaves the raw fragment byte-identical.
        let unchanged = rewrite_defined_names(raw, &[], "Other", edit).expect("no change");
        assert_eq!(unchanged, FragmentRewrite::Unchanged);
        // Sheet-relative names and unparseable fragments refuse the edit.
        assert!(rewrite_defined_names(
            "<definedNames><definedName name=\"Rel\">A1</definedName></definedNames>",
            &[],
            "Grid",
            edit
        )
        .is_err());
        assert!(rewrite_defined_names("<definedNames><broken>", &[], "Grid", edit).is_err());
    }

    #[test]
    fn merge_cells_rewrite_shrinks_drops_and_normalises_count() {
        let raw = "<mergeCells count=\"3\"><mergeCell ref=\"F2:G2\"/><mergeCell ref=\"B10:C11\"/><mergeCell ref=\"B12:C12\"/></mergeCells>";
        assert_eq!(
            rewrite_merge_cells(raw, &[], GridEdit::InsertColumns { at: 9, count: 1 })
                .expect("insert"),
            FragmentRewrite::Unchanged
        );
        let FragmentRewrite::Replaced(text) =
            rewrite_merge_cells(raw, &[], GridEdit::DeleteColumns { at: 3, count: 1 })
                .expect("delete")
        else {
            panic!("expected replacement");
        };
        assert_eq!(
            text,
            "<mergeCells count=\"2\"><mergeCell ref=\"E2:F2\"/><mergeCell ref=\"B10:B11\"/></mergeCells>"
        );
        let FragmentRewrite::Replaced(text) =
            rewrite_merge_cells(raw, &[], GridEdit::DeleteRows { at: 10, count: 2 })
                .expect("delete rows")
        else {
            panic!("expected replacement");
        };
        assert_eq!(
            text,
            "<mergeCells count=\"2\"><mergeCell ref=\"F2:G2\"/><mergeCell ref=\"B10:C10\"/></mergeCells>"
        );

        // Absorbing every merge removes the fragment.
        let single = "<mergeCells count=\"1\"><mergeCell ref=\"A2:B2\"/></mergeCells>";
        assert_eq!(
            rewrite_merge_cells(single, &[], GridEdit::DeleteRows { at: 2, count: 1 })
                .expect("delete"),
            FragmentRewrite::Removed
        );
        assert!(rewrite_merge_cells(
            "<mergeCells count=\"1\"><mergeCell ref=\"A2:B2\" extra=\"1\"/></mergeCells>",
            &[],
            GridEdit::InsertRows { at: 1, count: 1 }
        )
        .is_err());
    }

    #[test]
    fn reversed_merge_cells_are_rejected_without_underflow() {
        let reversed = "<mergeCells count=\"1\"><mergeCell ref=\"F1:B5\"/></mergeCells>";
        let error = rewrite_merge_cells(reversed, &[], GridEdit::DeleteColumns { at: 2, count: 4 })
            .expect_err("reversed mergeCell must be rejected");
        assert!(error.is_invalid(), "expected Invalid, got {error:?}");
        assert_eq!(shift_range_for_delete(6, 2, 2, 4), None);
    }

    #[test]
    fn cols_rewrite_extends_splits_and_drops_column_groups() {
        let raw = "<cols><col min=\"2\" max=\"4\" width=\"12\" customWidth=\"1\"/><col min=\"6\" max=\"6\" width=\"20\" customWidth=\"1\"/></cols>";
        let FragmentRewrite::Replaced(text) =
            rewrite_cols(raw, GridEdit::InsertColumns { at: 3, count: 1 }).expect("insert")
        else {
            panic!("expected replacement");
        };
        assert_eq!(
            text,
            "<cols><col min=\"2\" max=\"5\" width=\"12\" customWidth=\"1\"/><col min=\"7\" max=\"7\" width=\"20\" customWidth=\"1\"/></cols>"
        );
        let FragmentRewrite::Replaced(text) =
            rewrite_cols(raw, GridEdit::DeleteColumns { at: 3, count: 1 }).expect("delete")
        else {
            panic!("expected replacement");
        };
        assert_eq!(
            text,
            "<cols><col min=\"2\" max=\"2\" width=\"12\" customWidth=\"1\"/><col min=\"3\" max=\"3\" width=\"12\" customWidth=\"1\"/><col min=\"5\" max=\"5\" width=\"20\" customWidth=\"1\"/></cols>"
        );
        assert_eq!(
            rewrite_cols(raw, GridEdit::InsertRows { at: 1, count: 1 }).expect("row edit"),
            FragmentRewrite::Unchanged
        );
        assert_eq!(
            rewrite_cols(raw, GridEdit::InsertColumns { at: 9, count: 1 }).expect("no overlap"),
            FragmentRewrite::Unchanged
        );
        let FragmentRewrite::Removed =
            rewrite_cols(raw, GridEdit::DeleteColumns { at: 2, count: 5 }).expect("delete all")
        else {
            panic!("expected all definitions removed");
        };
        assert!(rewrite_cols(
            "<cols><col width=\"12\"/></cols>",
            GridEdit::InsertColumns { at: 1, count: 1 }
        )
        .is_err());
        assert!(rewrite_cols(
            "<cols><col min=\"1\" max=\"2\" xmlns:x=\"urn:x\" x:y=\"1\"/></cols>",
            GridEdit::InsertColumns { at: 1, count: 1 }
        )
        .is_err());
    }
}
