//! In-memory workbook model, sheet operations and the no-clobber save API.
//!
//! Mutations go through `Workbook`; `Sheet` and `Cell` expose read-only views
//! plus public data fields on `Cell` so callers can inspect formulas and
//! cached values without a separate query layer.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::address::CellAddr;
use crate::conditional_format::{self, ConditionalFormatRule, EffectiveFormat};
use crate::date::ExcelDate;
use crate::error::{with_context, Error, Result};
use crate::format::{is_date_format_code, CellFormat};
use crate::formula::{
    normalize_formula, rewrite_sheet_references, scan_sheet_references, sheet_names_equal,
    shift_formula_references, translate_formula_references,
};
use crate::grid::{self, FragmentRewrite, GridEdit};
use crate::limits::Limits;
use crate::names::{self, DefinedName, ScopedDefinedName};
use crate::recalc::{
    self, remap_dirty_sheet_indices_for_move, remove_dirty_sheet_index, shift_dirty_sheet_indices,
    transform_dirty_for_grid_edit, CalcState, RecalcMode, RecalcReport,
};
use crate::spill::{SpillDiagnostic, SpillRange};
use crate::styles::StyleTable;
use crate::table::{self, TableColumn, TableDef, TotalsRowFunction};
use crate::undo::{UndoHistory, WorkbookSnapshot};
use crate::validation::{self, DataValidationRule, ValidationResult};
use crate::value::{is_xml_safe_text, CellValue};
use crate::xml::{strip_attr_in_elements, MAIN_NS, OFFICE_REL_NS};

/// Excel's maximum formula text length.
pub(crate) const MAX_FORMULA_CHARS: usize = 8_192;
/// Maximum sheet-name length.
const MAX_SHEET_NAME_CHARS: usize = 31;
/// Default date number format used when a date is stored without a date format.
pub const DEFAULT_DATE_FORMAT: &str = "yyyy-mm-dd";

/// One cell entry. A cell with a formula keeps `value == Empty`; its last
/// cached formula result (if any) is in `cached`. A value loaded from XLSX
/// `<v>` is only a file cache: formula evaluation ignores it, and
/// `Workbook::recalculate` / `Workbook::recalculate_incremental` overwrite it
/// with the engine's real result.
#[derive(Clone, Debug, PartialEq)]
pub struct Cell {
    /// Literal value, or `Empty` when `formula` is set.
    pub value: CellValue,
    /// Formula text without the leading `=`, or `None` for a literal cell.
    pub formula: Option<String>,
    /// Display cache. Check `Workbook::is_stale` before relying on this value.
    pub cached: Option<CellValue>,
    /// Index into the workbook style table.
    pub style: Option<u32>,
}

impl Cell {
    /// True when the cell carries a formula.
    pub fn is_formula(&self) -> bool {
        self.formula.is_some()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub hidden: bool,
    /// Raw `<row ...>` start tag with `r` and the derived `spans` hint removed.
    /// Preserving the tag text keeps row attributes and namespace prefixes
    /// verbatim without needing to re-resolve them.
    pub open: String,
    pub cells: BTreeMap<u32, Cell>,
}

impl Default for Row {
    fn default() -> Self {
        Self {
            open: "<row>".to_owned(),
            hidden: false,
            cells: BTreeMap::new(),
        }
    }
}

/// Raw worksheet layout elements preserved around regenerated `sheetData`.
#[derive(Clone, Debug, Default)]
pub(crate) struct SheetLayout {
    /// Worksheet root attributes, including namespace declarations.
    pub root_attrs: Vec<(String, String)>,
    /// Prefix bindings inherited by raw row tags from the sheetData container.
    pub sheet_data_namespaces: Vec<(String, String)>,
    /// Elements emitted before `<dimension>`/`<sheetData>`, in schema order.
    pub before_data: Vec<(String, String)>,
    /// Elements emitted after `<sheetData>`, in schema order.
    pub after_data: Vec<(String, String)>,
}

/// One worksheet.
#[derive(Clone, Debug)]
pub struct Sheet {
    pub(crate) annotations: crate::collab::Annotations,
    pub(crate) name: String,
    pub(crate) sheet_id: u32,
    pub(crate) rel_id: String,
    pub(crate) part: String,
    pub(crate) rows: BTreeMap<u32, Row>,
    pub(crate) layout: SheetLayout,
}

impl Sheet {
    /// Worksheet display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Stable workbook sheet id (`sheetId` attribute), unchanged by move.
    pub fn sheet_id(&self) -> u32 {
        self.sheet_id
    }

    /// Read one cell, including explicit empty cells with formatting.
    pub fn cell(&self, addr: CellAddr) -> Option<&Cell> {
        self.rows
            .get(&addr.row())
            .and_then(|row| row.cells.get(&addr.column()))
    }

    /// Iterate explicit cells in row-major order.
    pub fn cells(&self) -> impl Iterator<Item = (CellAddr, &Cell)> + '_ {
        self.rows.iter().flat_map(|(row, data)| {
            data.cells.iter().filter_map(move |(column, cell)| {
                CellAddr::new(*row, *column)
                    .ok()
                    .map(|address| (address, cell))
            })
        })
    }

    /// Number of explicit cell entries (blank cells with formatting included).
    pub fn cell_count(&self) -> usize {
        self.rows.values().map(|row| row.cells.len()).sum()
    }

    /// Inclusive first and last explicitly stored cell, if any.
    pub fn used_range(&self) -> Option<(CellAddr, CellAddr)> {
        let mut min_row = u32::MAX;
        let mut max_row = 0u32;
        let mut min_column = u32::MAX;
        let mut max_column = 0u32;
        for (row, data) in &self.rows {
            for column in data.cells.keys() {
                min_row = min_row.min(*row);
                max_row = max_row.max(*row);
                min_column = min_column.min(*column);
                max_column = max_column.max(*column);
            }
        }
        if max_row == 0 {
            return None;
        }
        let first = CellAddr::new(min_row, min_column).ok()?;
        let last = CellAddr::new(max_row, max_column).ok()?;
        Some((first, last))
    }
}

/// Metadata preserved from `xl/workbook.xml` that is not sheet data.
#[derive(Clone, Debug, Default)]
pub(crate) struct WorkbookMeta {
    /// Root attributes, including namespace declarations.
    pub root_attrs: Vec<(String, String)>,
    /// Raw `<fileVersion .../>` element.
    pub file_version: Option<String>,
    pub date_1904: bool,
    pub pivots: Vec<crate::pivot::PivotTable>,
    pub charts: Vec<crate::charts::Chart>,
    pub chart_version: u64,
    /// Raw `<workbookPr .../>` element.
    pub workbook_pr: Option<String>,
    /// Raw empty `<workbookProtection/>` element (non-empty protection refused).
    pub workbook_protection: Option<String>,
    /// Attributes of the single supported `<workbookView>` element. `None`
    /// means the source had no `<bookViews>`.
    pub book_view_attrs: Option<Vec<(String, String)>>,
    /// Raw `<definedNames>...</definedNames>` element, unchanged.
    pub defined_names: Option<String>,
    /// Attributes of `<calcPr>`; `None` means absent.
    pub calc_pr: Option<Vec<(String, String)>>,
}

/// An opaque preserved part (theme or document property).
#[derive(Clone, Debug)]
pub(crate) struct ExtraPart {
    pub name: String,
    pub data: Vec<u8>,
}

/// A multi-sheet XLSX workbook within the C01 narrow slice.
#[derive(Clone, Debug)]
pub struct Workbook {
    pub(crate) sheets: Vec<Sheet>,
    pub(crate) active: usize,
    pub(crate) meta: WorkbookMeta,
    pub(crate) styles: StyleTable,
    pub(crate) extras: Vec<ExtraPart>,
    pub(crate) style_rel_id: Option<String>,
    pub(crate) shared_rel_id: Option<String>,
    /// (relationship id, zip part path) for preserved theme parts.
    pub(crate) theme_rels: Vec<(String, String)>,
    /// `docProps/app.xml` carries sheet titles that structural edits would make stale.
    pub(crate) sheet_indexed_metadata: bool,
    /// Drop every formula cache on save because literal values or formulas changed.
    pub(crate) drop_caches_on_save: bool,
    /// Ask the consuming spreadsheet application to recalculate on open.
    pub(crate) full_calc_on_load: bool,
    /// Dependency-driven calculation state and pending dirty seeds.
    pub(crate) calc: CalcState,
    /// Structured Excel tables (`xl/tables/tableN.xml`).
    pub(crate) tables: Vec<TableDef>,
    /// Data validation rules indexed by worksheet index.
    pub(crate) data_validations: Vec<Vec<DataValidationRule>>,
    /// Conditional formatting rules indexed by worksheet index.
    pub(crate) conditional_formats: Vec<Vec<ConditionalFormatRule>>,
    /// Bounded atomic Undo/Redo history (excluded from snapshots).
    pub(crate) undo: UndoHistory,
}

impl Default for Workbook {
    fn default() -> Self {
        Self::new()
    }
}

impl Workbook {
    /// Clone workbook state without copying undo/redo history snapshots.
    pub(crate) fn clone_without_undo(&self) -> Self {
        let mut copy = Workbook::blank();
        WorkbookSnapshot::capture(self).restore(&mut copy);
        copy
    }

    /// Create a workbook with one empty sheet named `Sheet1`.
    pub fn new() -> Self {
        Self::from_one_sheet("Sheet1").unwrap_or_else(|_| Self::blank())
    }

    fn blank() -> Self {
        Self {
            sheets: Vec::new(),
            active: 0,
            meta: WorkbookMeta {
                root_attrs: vec![
                    ("xmlns".to_owned(), MAIN_NS.to_owned()),
                    ("xmlns:r".to_owned(), OFFICE_REL_NS.to_owned()),
                ],
                ..WorkbookMeta::default()
            },
            styles: StyleTable::fresh(),
            extras: Vec::new(),
            style_rel_id: None,
            shared_rel_id: None,
            theme_rels: Vec::new(),
            sheet_indexed_metadata: false,
            drop_caches_on_save: true,
            full_calc_on_load: true,
            calc: CalcState::default(),
            tables: Vec::new(),
            data_validations: Vec::new(),
            conditional_formats: Vec::new(),
            undo: UndoHistory::default(),
        }
    }

    fn from_one_sheet(name: &str) -> Result<Self> {
        validate_sheet_name(name)?;
        let mut workbook = Self::blank();
        workbook.sheets.push(Sheet {
            annotations: Default::default(),
            name: name.to_owned(),
            sheet_id: 1,
            rel_id: "rId1".to_owned(),
            part: "xl/worksheets/sheet1.xml".to_owned(),
            rows: BTreeMap::new(),
            layout: SheetLayout {
                root_attrs: vec![("xmlns".to_owned(), MAIN_NS.to_owned())],
                ..SheetLayout::default()
            },
        });
        workbook.data_validations.push(Vec::new());
        workbook.conditional_formats.push(Vec::new());
        Ok(workbook)
    }

    /// Create a fresh workbook whose first sheet has the given name.
    pub fn with_sheet_name(name: &str) -> Result<Self> {
        Self::from_one_sheet(name)
    }

    /// Parse a workbook from XLSX bytes with the default [`Limits`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_limits(bytes, &Limits::default())
    }

    /// Parse a workbook from XLSX bytes with explicit bounds.
    pub fn from_bytes_with_limits(bytes: &[u8], limits: &Limits) -> Result<Self> {
        crate::xlsx::read_workbook(bytes, limits)
    }

    /// Read and parse an XLSX file with default bounds. The file is never modified.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_limits(path, &Limits::default())
    }

    /// Read and parse an XLSX file with explicit bounds.
    pub fn open_with_limits(path: impl AsRef<Path>, limits: &Limits) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let length = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
        if length > limits.max_package_bytes {
            return Err(Error::LimitExceeded(format!(
                "package is {length} bytes; limit is {}",
                limits.max_package_bytes
            )));
        }
        // The file can grow after the metadata check. Keep one extra byte so
        // the package size check rejects overflow instead of parsing a prefix.
        let mut bytes = Vec::new();
        file.take((limits.max_package_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        Self::from_bytes_with_limits(&bytes, limits)
    }

    /// Serialize the workbook to XLSX bytes. Validates the supported profile
    /// and never writes through the filesystem.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        crate::xlsx::write_workbook(self)
    }

    /// Write the workbook to a path that must not already exist.
    ///
    /// The original input is never overwritten: this method refuses an
    /// existing destination, validates/builds the entire package before
    /// touching the filesystem, writes a same-directory temp file, and
    /// publishes it without clobbering. On failure the temp file is removed.
    pub fn save_new(&self, path: impl AsRef<Path>) -> Result<()> {
        let destination = path.as_ref();
        let bytes = self.to_bytes()?;
        let conflict = || {
            Error::Conflict(format!(
                "destination already exists and is never overwritten: {}",
                destination.display()
            ))
        };
        match std::fs::symlink_metadata(destination) {
            Ok(_) => return Err(conflict()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Error::Io(error)),
        }
        let file_name = destination
            .file_name()
            .ok_or_else(|| Error::Conflict("destination path has no file name".to_owned()))?;
        let parent = match destination.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if !parent.is_dir() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("destination directory does not exist: {}", parent.display()),
            )));
        }

        let mut temp_path: Option<PathBuf> = None;
        let mut file: Option<std::fs::File> = None;
        for attempt in 0..64u32 {
            let candidate = parent.join(format!(
                ".{}.{}.{}.tmp",
                file_name.to_string_lossy(),
                std::process::id(),
                attempt
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(handle) => {
                    temp_path = Some(candidate);
                    file = Some(handle);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
        let (temp_path, mut handle) = match (temp_path, file) {
            (Some(path), Some(handle)) => (path, handle),
            _ => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "could not allocate a temporary output file name",
                )));
            }
        };
        let write_result = handle.write_all(&bytes).and_then(|_| handle.sync_all());
        drop(handle);
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(Error::Io(error));
        }

        // A rename could replace a destination created after the initial check.
        let published = std::fs::hard_link(&temp_path, destination);
        let _ = std::fs::remove_file(&temp_path);
        published.map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists
                || std::fs::symlink_metadata(destination).is_ok()
            {
                conflict()
            } else {
                Error::Io(error)
            }
        })
    }

    /// All worksheets in workbook order.
    pub fn sheets(&self) -> &[Sheet] {
        &self.sheets
    }

    /// Number of worksheets.
    pub fn sheet_count(&self) -> usize {
        self.sheets.len()
    }

    /// Worksheet at a zero-based index.
    pub fn sheet(&self, index: usize) -> Option<&Sheet> {
        self.sheets.get(index)
    }

    /// Zero-based index of the sheet with this name (case-insensitive).
    pub fn sheet_index(&self, name: &str) -> Option<usize> {
        self.sheets
            .iter()
            .position(|sheet| sheet_names_equal(&sheet.name, name))
    }

    /// Worksheet with this name (case-insensitive).
    pub fn sheet_by_name(&self, name: &str) -> Option<&Sheet> {
        self.sheet_index(name)
            .and_then(|index| self.sheets.get(index))
    }

    /// Zero-based index of the active worksheet.
    pub fn active_sheet_index(&self) -> usize {
        self.active
    }

    /// The active worksheet.
    pub fn active_sheet(&self) -> Option<&Sheet> {
        self.sheets.get(self.active)
    }

    /// Change the active worksheet. Does not invalidate formula caches.
    ///
    /// When the active sheet changes, per-sheet `tabSelected` markers are
    /// removed so they cannot keep the previously active tab selected next to
    /// the new `activeTab`; spreadsheet applications select the sheet named by
    /// `activeTab`.
    pub fn set_active_sheet(&mut self, index: usize) -> Result<()> {
        if index >= self.sheets.len() {
            return Err(Error::Conflict(format!(
                "sheet index {index} is outside 0..{}",
                self.sheets.len()
            )));
        }
        if self.active != index {
            for sheet in &mut self.sheets {
                for (name, xml) in &mut sheet.layout.before_data {
                    if name == "sheetViews" {
                        *xml = strip_attr_in_elements(xml, "sheetView", "tabSelected");
                    }
                }
            }
            self.active = index;
        }
        Ok(())
    }

    fn ensure_sheet_index(&self, index: usize) -> Result<()> {
        if index >= self.sheets.len() {
            return Err(Error::Conflict(format!(
                "sheet index {index} is outside 0..{}",
                self.sheets.len()
            )));
        }
        Ok(())
    }

    fn structure_edits_blocked(&self) -> Result<()> {
        if self.sheet_indexed_metadata {
            return Err(Error::Unsupported(
                "docProps/app.xml contains sheet-indexed metadata (TitlesOfParts/HeadingPairs); \
                 inserting, copying or moving worksheets would leave it stale"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    fn allocate_sheet_identity(&self) -> Result<(u32, String, String)> {
        let max_sheet_id = self
            .sheets
            .iter()
            .map(|sheet| sheet.sheet_id)
            .max()
            .unwrap_or(0);
        let sheet_id = max_sheet_id
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("sheetId space exhausted".to_owned()))?;
        let max_part = self
            .sheets
            .iter()
            .filter_map(|sheet| {
                sheet
                    .part
                    .strip_prefix("xl/worksheets/sheet")
                    .and_then(|rest| rest.strip_suffix(".xml"))
                    .and_then(|number| number.parse::<u32>().ok())
            })
            .max()
            .unwrap_or(0);
        let next_part = max_part
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("worksheet part name space exhausted".to_owned()))?;
        let part = format!("xl/worksheets/sheet{next_part}.xml");
        let mut used: Vec<&str> = Vec::new();
        for sheet in &self.sheets {
            used.push(sheet.rel_id.as_str());
        }
        if let Some(id) = &self.style_rel_id {
            used.push(id.as_str());
        }
        if let Some(id) = &self.shared_rel_id {
            used.push(id.as_str());
        }
        for (id, _) in &self.theme_rels {
            used.push(id.as_str());
        }
        let mut counter = 1u32;
        loop {
            let candidate = format!("rId{counter}");
            if !used.contains(&candidate.as_str()) {
                return Ok((sheet_id, part, candidate));
            }
            counter = counter
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("relationship id space exhausted".to_owned()))?;
        }
    }

    fn ensure_name_available(&self, name: &str) -> Result<()> {
        validate_sheet_name(name)?;
        if self
            .sheets
            .iter()
            .any(|sheet| sheet_names_equal(&sheet.name, name))
        {
            return Err(Error::Conflict(format!(
                "worksheet name {name:?} already exists (names are case-insensitive)"
            )));
        }
        Ok(())
    }

    /// Insert a new empty worksheet at `index` (`0..=sheet_count`).
    ///
    /// Existing sheet names, sheet ids and formulas are unchanged; the active
    /// worksheet follows the same sheet object when it shifts. Inserting at
    /// the active index places the new sheet before it.
    pub fn insert_sheet(&mut self, index: usize, name: &str) -> Result<usize> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.insert_sheet(index, name));
        }
        self.structure_edits_blocked()?;
        if index > self.sheets.len() {
            return Err(Error::Conflict(format!(
                "insert index {index} is outside 0..={}",
                self.sheets.len()
            )));
        }
        self.ensure_name_available(name)?;
        let (sheet_id, part, rel_id) = self.allocate_sheet_identity()?;
        let sheet = Sheet {
            annotations: Default::default(),
            name: name.to_owned(),
            sheet_id,
            rel_id,
            part,
            rows: BTreeMap::new(),
            layout: SheetLayout {
                root_attrs: vec![("xmlns".to_owned(), MAIN_NS.to_owned())],
                ..SheetLayout::default()
            },
        };
        self.sheets.insert(index, sheet);
        self.invalidate_pivots();
        self.ensure_sheet_rule_vecs();
        self.data_validations.insert(index, Vec::new());
        self.conditional_formats.insert(index, Vec::new());
        table::shift_table_sheet_indices(&mut self.tables, index);
        self.meta.defined_names =
            names::shift_defined_name_scopes(self.meta.defined_names.as_deref(), index)?;
        shift_dirty_sheet_indices(&mut self.calc, index);
        if index <= self.active {
            self.active += 1;
        }
        Ok(index)
    }

    /// Append a new empty worksheet at the end.
    pub fn add_sheet(&mut self, name: &str) -> Result<usize> {
        let index = self.sheets.len();
        self.insert_sheet(index, name)
    }

    fn auto_copy_name(&self, source_name: &str) -> Result<String> {
        for number in 2u32..=1_000_000 {
            let suffix = format!(" ({number})");
            let available = MAX_SHEET_NAME_CHARS.saturating_sub(suffix.chars().count());
            let mut base: String = source_name.chars().take(available).collect();
            while base.ends_with('\'') || base.ends_with(' ') {
                base.pop();
            }
            if base.trim().is_empty() {
                base = "Sheet".to_owned();
            }
            let candidate = format!("{base}{suffix}");
            if !self
                .sheets
                .iter()
                .any(|sheet| sheet_names_equal(&sheet.name, &candidate))
            {
                return Ok(candidate);
            }
        }
        Err(Error::Conflict(
            "could not allocate a unique copy name".to_owned(),
        ))
    }

    /// Prepare all table identities before rewriting references between tables.
    fn copied_tables(
        &self,
        source: usize,
        names: &[names::DefinedNameEntry],
    ) -> Result<(Vec<TableDef>, BTreeMap<String, String>)> {
        let originals = self.tables.iter().filter(|t| t.sheet_index == source);
        let count = originals.clone().count();
        if count == 0 {
            return Ok((Vec::new(), BTreeMap::new()));
        }
        if self.tables.len() + count > table::MAX_TABLES {
            return Err(Error::LimitExceeded(
                "too many tables after sheet copy".into(),
            ));
        }
        let mut used_names: BTreeSet<_> = names.iter().map(|n| n.name.to_lowercase()).collect();
        let mut used_ids = BTreeSet::new();
        let mut used_parts = BTreeSet::new();
        for table in &self.tables {
            used_names.insert(table.name.to_lowercase());
            used_names.insert(table.display_name.to_lowercase());
            used_ids.insert(table.id);
            used_parts.insert(table.part.as_str());
        }
        let mut copies = Vec::with_capacity(count);
        let mut renames = BTreeMap::new();
        let mut next_part = 1;
        for original in originals {
            let mut copy = original.clone();
            copy.sheet_index = source + 1;
            copy.id = table::allocate_next_u32_id(&used_ids, "table")?;
            used_ids.insert(copy.id);
            // Relationship IDs are scoped to the sheet, but parts are workbook-wide.
            copy.part = loop {
                let part = format!("xl/tables/table{next_part}.xml");
                next_part += 1;
                if !used_parts.contains(part.as_str()) {
                    break part;
                }
            };
            for number in 2.. {
                let suffix = format!("_{number}");
                let base: String = original.name.chars().take(255 - suffix.len()).collect();
                let candidate = format!("{base}{suffix}");
                if used_names.insert(candidate.to_lowercase()) {
                    copy.name = candidate;
                    break;
                }
            }
            copy.display_name.clone_from(&copy.name);
            renames.insert(original.name.to_lowercase(), copy.name.clone());
            copies.push(copy);
        }
        table::validate_tables(&copies, self.sheets.len() + 1)?;
        Ok((copies, renames))
    }

    /// Copy worksheet `source`, inserting the copy immediately after it.
    /// Tables get unique names and copied structured references follow them.
    ///
    /// `new_name` defaults to the Excel-style `"{name} (2)"`, incrementing as
    /// needed. The copy keeps styles, row attributes and preserved layout.
    /// Formula semantics:
    ///
    /// - unqualified references stay unqualified (they point at the copy);
    /// - explicit qualifiers to `source` are rewritten to the copy's name;
    /// - qualifiers to every other sheet are unchanged;
    /// - workbook-scoped defined names are not duplicated and keep pointing at
    ///   the original sheet;
    /// - a rewritten formula loses its cached result and the package asks for
    ///   recalculation on open.
    ///
    /// The source worksheet and every other sheet keep their formulas.
    pub fn copy_sheet(&mut self, source: usize, new_name: Option<&str>) -> Result<usize> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.copy_sheet(source, new_name));
        }
        self.structure_edits_blocked()?;
        self.ensure_sheet_index(source)?;
        let source_name = match self.sheets.get(source) {
            Some(sheet) => sheet.name.clone(),
            None => {
                return Err(Error::Conflict(format!(
                    "sheet index {source} does not exist"
                )));
            }
        };
        let name = match new_name {
            Some(name) => {
                self.ensure_name_available(name)?;
                name.to_owned()
            }
            None => self.auto_copy_name(&source_name)?,
        };
        let (sheet_id, part, rel_id) = self.allocate_sheet_identity()?;
        let mut copy = match self.sheets.get(source) {
            Some(sheet) => sheet.clone(),
            None => {
                return Err(Error::Conflict(format!(
                    "sheet index {source} does not exist"
                )));
            }
        };
        copy.name = name.clone();
        copy.sheet_id = sheet_id;
        copy.part = part;
        copy.rel_id = rel_id;
        for (fragment_name, xml) in &mut copy.layout.before_data {
            if fragment_name == "sheetViews" {
                *xml = strip_attr_in_elements(xml, "sheetView", "tabSelected");
            }
        }
        let insert_at = source + 1;
        let shifted_names =
            names::shift_defined_name_scopes(self.meta.defined_names.as_deref(), insert_at)?;
        let mut name_entries = names::parse_defined_names(shifted_names.as_deref())?;
        let (mut tables, renames) = self.copied_tables(source, &name_entries)?;
        let rewrite = |formula: &mut String| -> Result<bool> {
            let (mut text, _) = rewrite_sheet_references(formula, &source_name, &name)?;
            if !renames.is_empty() && text.contains('[') {
                text = rewrite_table_references(&text, &renames)?;
            }
            if text.chars().count() > MAX_FORMULA_CHARS {
                return Err(Error::Conflict(format!(
                    "copied formula exceeds {MAX_FORMULA_CHARS} characters"
                )));
            }
            if text == *formula {
                return Ok(false);
            }
            *formula = text;
            Ok(true)
        };
        for column in tables.iter_mut().flat_map(|t| &mut t.columns) {
            for formula in [
                &mut column.calculated_column_formula,
                &mut column.totals_row_formula,
            ]
            .into_iter()
            .flatten()
            {
                rewrite(formula)?;
            }
        }
        let mut rewritten_any = false;
        let mut copied_formula_cells: Vec<CellAddr> = Vec::new();
        for (row_index, row) in copy.rows.iter_mut() {
            for (column, cell) in row.cells.iter_mut() {
                let Some(formula) = &mut cell.formula else {
                    continue;
                };
                let address = CellAddr::new(*row_index, *column)?;
                copied_formula_cells.push(address);
                if rewrite(formula).map_err(|error| {
                    with_context(error, &format!("sheet {source_name:?} cell {address}"))
                })? {
                    cell.cached = None;
                    rewritten_any = true;
                }
            }
        }
        let mut cloned_cf = self
            .conditional_formats
            .get(source)
            .cloned()
            .unwrap_or_default();
        for rule in &mut cloned_cf {
            match &mut rule.kind {
                conditional_format::CfRuleKind::Expression { formula } => {
                    rewrite(formula)?;
                }
                conditional_format::CfRuleKind::CellIs { formulas, .. } => {
                    for formula in formulas {
                        rewrite(formula)?;
                    }
                }
                conditional_format::CfRuleKind::ContainsText { .. }
                | conditional_format::CfRuleKind::NotContainsText { .. }
                | conditional_format::CfRuleKind::BeginsWith { .. }
                | conditional_format::CfRuleKind::EndsWith { .. } => {}
            }
        }
        let mut cloned_dv = self.data_validations(source).to_vec();
        for rule in &mut cloned_dv {
            for formula in [&mut rule.formula1, &mut rule.formula2]
                .into_iter()
                .flatten()
            {
                if !validation::is_inline_list_literal(formula) {
                    rewrite(formula)?;
                }
            }
        }
        let source_locals: Vec<names::DefinedNameEntry> = name_entries
            .iter()
            .filter(|entry| entry.local_sheet_id == Some(source))
            .cloned()
            .collect();
        for mut local in source_locals {
            rewrite(&mut local.formula)?;
            local.local_sheet_id = Some(insert_at);
            local.attrs.retain(|(k, _)| k != "localSheetId");
            local
                .attrs
                .push(("localSheetId".to_owned(), insert_at.to_string()));
            name_entries.push(local);
        }
        self.sheets.insert(insert_at, copy);
        self.invalidate_pivots();
        self.ensure_sheet_rule_vecs();
        self.data_validations.insert(insert_at, cloned_dv);
        self.conditional_formats.insert(insert_at, cloned_cf);
        table::shift_table_sheet_indices(&mut self.tables, insert_at);
        for table in tables {
            self.calc.mark_table(&table.name);
            self.tables.push(table);
        }
        self.meta.defined_names = names::serialize_defined_names(&name_entries);
        shift_dirty_sheet_indices(&mut self.calc, insert_at);
        let source_array_anchors: Vec<(CellAddr, Option<CellAddr>)> = self
            .calc
            .array_anchors
            .range(
                (source, CellAddr::new(1, 1)?)
                    ..=(
                        source,
                        CellAddr::new(CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)?,
                    ),
            )
            .map(|((_, addr), end)| (*addr, *end))
            .collect();
        for (addr, end) in source_array_anchors {
            self.calc.array_anchors.insert((insert_at, addr), end);
        }
        for address in copied_formula_cells {
            self.calc.mark_cell(insert_at, address);
        }
        if insert_at <= self.active {
            self.active += 1;
        }
        if rewritten_any || !renames.is_empty() {
            self.full_calc_on_load = true;
        }
        Ok(insert_at)
    }

    /// Move worksheet `from` so that it ends up at index `to`.
    ///
    /// Sheet names, ids, relationships and formulas are untouched; only order
    /// changes. The active worksheet follows the same sheet object.
    pub fn move_sheet(&mut self, from: usize, to: usize) -> Result<usize> {
        self.structure_edits_blocked()?;
        self.ensure_sheet_index(from)?;
        self.ensure_sheet_index(to)?;
        if from == to {
            return Ok(to);
        }
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.move_sheet(from, to));
        }
        let sheet = self.sheets.remove(from);
        self.sheets.insert(to, sheet);
        self.invalidate_pivots();
        self.ensure_sheet_rule_vecs();
        let dv = self.data_validations.remove(from);
        self.data_validations.insert(to, dv);
        let cf = self.conditional_formats.remove(from);
        self.conditional_formats.insert(to, cf);
        table::remap_table_sheet_indices_for_move(&mut self.tables, from, to);
        self.meta.defined_names = names::remap_defined_name_scopes_for_move(
            self.meta.defined_names.as_deref(),
            from,
            to,
        )?;
        remap_dirty_sheet_indices_for_move(&mut self.calc, from, to);
        let active = self.active;
        self.active = if active == from {
            to
        } else if from < active && active <= to {
            active - 1
        } else if to <= active && active < from {
            active + 1
        } else {
            active
        };
        Ok(to)
    }

    /// Delete worksheet `index`, updating `localSheetId` defined-name scopes,
    /// removing tables/rules owned by the deleted sheet, and keeping at least
    /// one worksheet in the workbook.
    pub fn delete_sheet(&mut self, index: usize) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.delete_sheet(index));
        }
        self.structure_edits_blocked()?;
        self.ensure_sheet_index(index)?;
        if self.sheets.len() <= 1 {
            return Err(Error::Conflict(
                "cannot delete the last worksheet in a workbook".to_owned(),
            ));
        }
        let deleted_name = self.sheets[index].name.clone();
        // Fail closed before deleting if any remaining worksheet formula or
        // remaining defined name still references the deleted sheet, keeping
        // `to_bytes()` guaranteed valid after `delete_sheet()`.
        for (sheet_idx, sheet) in self.sheets.iter().enumerate() {
            if sheet_idx == index {
                continue;
            }
            for (addr, cell) in sheet.cells() {
                if let Some(formula) = &cell.formula {
                    if let Ok(refs) = scan_sheet_references(formula) {
                        if refs
                            .iter()
                            .any(|r| sheet_names_equal(&r.sheet, &deleted_name))
                        {
                            return Err(Error::Conflict(format!(
                                "cannot delete worksheet {deleted_name:?}: referenced by sheet {:?} cell {addr}",
                                sheet.name
                            )));
                        }
                    }
                }
            }
        }
        for table in self
            .tables
            .iter()
            .filter(|table| table.sheet_index != index)
        {
            for formula in table.formulas() {
                if scan_sheet_references(formula)?
                    .iter()
                    .any(|r| sheet_names_equal(&r.sheet, &deleted_name))
                {
                    return Err(Error::Conflict(format!(
                        "cannot delete worksheet {deleted_name:?}: referenced by table {:?}",
                        table.name
                    )));
                }
            }
        }
        let (updated_names, removed_names) =
            names::remove_defined_name_scope(self.meta.defined_names.as_deref(), index)?;
        for entry in names::parse_defined_names(updated_names.as_deref())? {
            if let Ok(refs) = scan_sheet_references(&entry.formula) {
                if refs
                    .iter()
                    .any(|r| sheet_names_equal(&r.sheet, &deleted_name))
                {
                    return Err(Error::Conflict(format!(
                        "cannot delete worksheet {deleted_name:?}: referenced by defined name {:?}",
                        entry.name
                    )));
                }
            }
        }
        // Refuse deletion if any remaining sheet's DV or CF rule formula references it.
        for (sheet_idx, sheet) in self.sheets.iter().enumerate() {
            if sheet_idx == index {
                continue;
            }
            if let Some(rules) = self.data_validations.get(sheet_idx) {
                for rule in rules {
                    for formula in [&rule.formula1, &rule.formula2].into_iter().flatten() {
                        if !validation::is_inline_list_literal(formula) {
                            let body = formula.trim().trim_start_matches('=');
                            if let Ok(refs) = scan_sheet_references(body) {
                                if refs
                                    .iter()
                                    .any(|r| sheet_names_equal(&r.sheet, &deleted_name))
                                {
                                    return Err(Error::Conflict(format!(
                                        "cannot delete worksheet {deleted_name:?}: referenced by data validation on sheet {:?}",
                                        sheet.name
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(rules) = self.conditional_formats.get(sheet_idx) {
                for rule in rules {
                    let formulas: Vec<&str> = match &rule.kind {
                        conditional_format::CfRuleKind::Expression { formula } => {
                            vec![formula.as_str()]
                        }
                        conditional_format::CfRuleKind::CellIs { formulas, .. } => {
                            formulas.iter().map(String::as_str).collect()
                        }
                        conditional_format::CfRuleKind::ContainsText { .. }
                        | conditional_format::CfRuleKind::NotContainsText { .. }
                        | conditional_format::CfRuleKind::BeginsWith { .. }
                        | conditional_format::CfRuleKind::EndsWith { .. } => Vec::new(),
                    };
                    for formula in formulas {
                        let body = formula.trim().trim_start_matches('=');
                        if let Ok(refs) = scan_sheet_references(body) {
                            if refs
                                .iter()
                                .any(|r| sheet_names_equal(&r.sheet, &deleted_name))
                            {
                                return Err(Error::Conflict(format!(
                                    "cannot delete worksheet {deleted_name:?}: referenced by conditional format on sheet {:?}",
                                    sheet.name
                                )));
                            }
                        }
                    }
                }
            }
        }
        self.delete_sheet_charts(&deleted_name)?;
        self.meta
            .pivots
            .retain(|p| !sheet_names_equal(&p.definition().sheet, &deleted_name));
        self.sheets.remove(index);
        self.ensure_sheet_rule_vecs_len(self.sheets.len() + 1);
        self.data_validations.remove(index);
        self.conditional_formats.remove(index);
        let removed_tables = table::remove_tables_for_sheet(&mut self.tables, index);
        for table_name in removed_tables {
            self.calc.mark_table(&table_name);
        }
        for name in removed_names {
            self.calc.mark_name(&name);
        }
        self.meta.defined_names = updated_names;
        remove_dirty_sheet_index(&mut self.calc, index);
        if self.active >= self.sheets.len() {
            self.active = self.sheets.len() - 1;
        } else if index < self.active {
            self.active -= 1;
        }
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(())
    }

    fn ensure_sheet_rule_vecs(&mut self) {
        let target = self.sheets.len().saturating_sub(1);
        while self.data_validations.len() < target {
            self.data_validations.push(Vec::new());
        }
        while self.conditional_formats.len() < target {
            self.conditional_formats.push(Vec::new());
        }
    }

    fn ensure_sheet_rule_vecs_len(&mut self, len: usize) {
        while self.data_validations.len() < len {
            self.data_validations.push(Vec::new());
        }
        while self.conditional_formats.len() < len {
            self.conditional_formats.push(Vec::new());
        }
    }

    /// Insert `count` rows before 1-based row `before_row` of `sheet_index`.
    /// New table body rows inherit calculated columns from the translated
    /// first-data-row templates. Existing overrides move with their rows.
    ///
    /// Cells and row attributes at or below `before_row` move down; existing
    /// rows keep their attributes. Every formula in the workbook is translated
    /// for the edit:
    ///
    /// - references to cells at or below the insertion point move down by
    ///   `count`, including `$`-anchored references (anchors keep their `$`);
    /// - a range containing the insertion point grows by `count`; a range
    ///   starting at or below it moves as a whole;
    /// - references qualified with another worksheet name, unqualified
    ///   references on other sheets, string literals, error literals and
    ///   function/defined names keep their bytes;
    /// - whole-row ranges follow the same range rules; whole-column ranges are
    ///   unchanged by a row edit;
    /// - merged ranges follow the same range rules; sheet-qualified defined
    ///   names are translated, while defined names with sheet-relative
    ///   (unqualified) references refuse the edit with `Error::Unsupported`.
    ///
    /// The edit requests `fullCalcOnLoad`. Batch saves omit old caches.
    /// Manual mode keeps display caches and automatic modes recalculate. The edit is atomic: on any error
    /// (bad arguments, grid overflow, unsupported reference shapes) the model
    /// is unchanged and the caller must keep the original file.
    pub fn insert_rows(&mut self, sheet_index: usize, before_row: u32, count: u32) -> Result<()> {
        self.apply_grid_edit(
            sheet_index,
            GridEdit::InsertRows {
                at: before_row,
                count,
            },
        )
    }

    /// Delete `count` rows starting at 1-based row `first_row` of
    /// `sheet_index`.
    ///
    /// Cells in the deleted rows (including their formulas) are removed and
    /// rows below move up. Reference translation follows the same rules as
    /// [`Workbook::insert_rows`], except that a reference to a deleted cell and
    /// a range wholly inside the deleted band become `#REF!` (the whole
    /// qualified token is replaced); an overlapping range shrinks to its
    /// surviving cells. Merged ranges shrink or are dropped, and a merge that
    /// collapses to one cell is removed. Defined names and caches follow the
    /// same rules as row insertion. The edit is atomic and `fullCalcOnLoad` is
    /// requested.
    pub fn delete_rows(&mut self, sheet_index: usize, first_row: u32, count: u32) -> Result<()> {
        self.apply_grid_edit(
            sheet_index,
            GridEdit::DeleteRows {
                at: first_row,
                count,
            },
        )
    }

    /// Insert `count` empty columns before 1-based column `before_column` of
    /// `sheet_index`.
    ///
    /// Cells and row attributes move right; `<cols>` definitions translate
    /// like ranges (a width/style group containing the insertion grows); merged
    /// ranges and formula references follow the same rules as
    /// [`Workbook::insert_rows`], with whole-column ranges affected and
    /// whole-row ranges unchanged. Dates and styles move with their cells and
    /// keep their number formats. The edit is atomic, caches are dropped on
    /// save and `fullCalcOnLoad` is requested.
    pub fn insert_columns(
        &mut self,
        sheet_index: usize,
        before_column: u32,
        count: u32,
    ) -> Result<()> {
        self.apply_grid_edit(
            sheet_index,
            GridEdit::InsertColumns {
                at: before_column,
                count,
            },
        )
    }

    /// Delete `count` columns starting at 1-based column `first_column` of
    /// `sheet_index`.
    ///
    /// Cells and formulas in the deleted columns are removed and cells to the
    /// right move left; `<cols>` groups shrink, split or disappear, and merged
    /// ranges shrink or disappear as for [`Workbook::delete_rows`]. Formula
    /// references follow the same `#REF!`/shrink rules as row deletion; whole-
    /// row ranges are unchanged. The edit is atomic, caches are dropped on save
    /// and `fullCalcOnLoad` is requested.
    pub fn delete_columns(
        &mut self,
        sheet_index: usize,
        first_column: u32,
        count: u32,
    ) -> Result<()> {
        self.apply_grid_edit(
            sheet_index,
            GridEdit::DeleteColumns {
                at: first_column,
                count,
            },
        )
    }

    fn apply_grid_edit(&mut self, sheet_index: usize, edit: GridEdit) -> Result<()> {
        self.ensure_sheet_index(sheet_index)?;
        edit.validate()?;
        // Work on a clone (without duplicating undo history) so any refusal
        // leaves the model and undo stacks untouched.
        let mut candidate = self.clone_without_undo();
        candidate.apply_grid_edit_inner(sheet_index, edit, None)?;
        candidate.after_edit()?;
        let saved_undo = std::mem::take(&mut self.undo);
        *self = candidate;
        self.undo = saved_undo;
        Ok(())
    }

    fn apply_grid_edit_inner(
        &mut self,
        sheet_index: usize,
        edit: GridEdit,
        append_target: Option<u32>,
    ) -> Result<()> {
        let edited_name = match self.sheets.get(sheet_index) {
            Some(sheet) => sheet.name.clone(),
            None => {
                return Err(Error::Conflict(format!(
                    "sheet index {sheet_index} does not exist"
                )));
            }
        };
        let sheet_names: Vec<String> = self.sheets.iter().map(|sheet| sheet.name.clone()).collect();
        let names_before = names::parse_defined_names(self.meta.defined_names.as_deref())?;
        self.shift_pivots(sheet_index, edit)?;
        self.shift_charts(&edited_name, edit)?;
        self.sheets[sheet_index].annotations.shift(edit)?;
        transform_dirty_for_grid_edit(&mut self.calc, sheet_index, edit);

        // Move rows and cells first, so formula text can be translated at the
        // cells' new addresses. Grid overflow is a conflict, never truncation.
        match edit {
            GridEdit::InsertRows { at, count } => {
                let sheet = &mut self.sheets[sheet_index];
                if let Some((&max_row, _)) = sheet.rows.iter().next_back() {
                    if max_row >= at {
                        max_row
                            .checked_add(count)
                            .filter(|end| *end <= CellAddr::MAX_ROW)
                            .ok_or_else(|| {
                                Error::Conflict(format!(
                                    "inserting {count} rows at {at} would move existing row \
                                     {max_row} outside the worksheet grid"
                                ))
                            })?;
                    }
                }
                let old_rows = std::mem::take(&mut sheet.rows);
                let mut rows = BTreeMap::new();
                for (row_index, row) in old_rows {
                    let new_index = if row_index >= at {
                        row_index + count
                    } else {
                        row_index
                    };
                    rows.insert(new_index, row);
                }
                sheet.rows = rows;
            }
            GridEdit::DeleteRows { at, count } => {
                let deleted_end = edit.end();
                let sheet = &mut self.sheets[sheet_index];
                let old_rows = std::mem::take(&mut sheet.rows);
                let mut rows = BTreeMap::new();
                for (row_index, row) in old_rows {
                    if row_index < at {
                        rows.insert(row_index, row);
                    } else if row_index > deleted_end {
                        rows.insert(row_index - count, row);
                    }
                }
                sheet.rows = rows;
            }
            GridEdit::InsertColumns { at, count } => {
                let sheet = &mut self.sheets[sheet_index];
                for row in sheet.rows.values_mut() {
                    let old_cells = std::mem::take(&mut row.cells);
                    let mut cells = BTreeMap::new();
                    for (column, cell) in old_cells {
                        let new_column = if column >= at {
                            column
                                .checked_add(count)
                                .filter(|column| *column <= CellAddr::MAX_COLUMN)
                                .ok_or_else(|| {
                                    Error::Conflict(format!(
                                        "inserting {count} columns at {at} would move existing \
                                     column {column} outside the worksheet grid"
                                    ))
                                })?
                        } else {
                            column
                        };
                        cells.insert(new_column, cell);
                    }
                    row.cells = cells;
                }
            }
            GridEdit::DeleteColumns { at, count } => {
                let deleted_end = edit.end();
                let sheet = &mut self.sheets[sheet_index];
                for row in sheet.rows.values_mut() {
                    let old_cells = std::mem::take(&mut row.cells);
                    let mut cells = BTreeMap::new();
                    for (column, cell) in old_cells {
                        if column < at {
                            cells.insert(column, cell);
                        } else if column > deleted_end {
                            cells.insert(column - count, cell);
                        }
                    }
                    row.cells = cells;
                }
                // A row that only existed because of deleted cells and carried
                // no attributes is dropped, matching `clear_cell` semantics.
                sheet
                    .rows
                    .retain(|_, row| !row.cells.is_empty() || !row_has_no_attributes(&row.open));
            }
        }

        // Translate formulas in every sheet. Unqualified references resolve to
        // their own sheet; explicit qualifiers resolve by name.
        let mut dirty_formula_cells: Vec<(usize, CellAddr)> = Vec::new();
        for (index, sheet) in self.sheets.iter_mut().enumerate() {
            let formula_sheet = sheet_names[index].as_str();
            for (row_index, row) in sheet.rows.iter_mut() {
                for (column, cell) in row.cells.iter_mut() {
                    let Some(formula) = cell.formula.clone() else {
                        continue;
                    };
                    let address = CellAddr::new(*row_index, *column)?;
                    let location = format!("sheet {formula_sheet:?} cell {address}");
                    let (translated, changed) = translate_formula_references(
                        &formula,
                        Some(formula_sheet),
                        &edited_name,
                        edit,
                    )
                    .map_err(|error| with_context(error, &location))?;
                    if translated.chars().count() > MAX_FORMULA_CHARS {
                        return Err(Error::Conflict(format!(
                            "{location}: translated formula exceeds {MAX_FORMULA_CHARS} characters"
                        )));
                    }
                    if changed > 0 || translated != formula {
                        cell.formula = Some(translated);
                        if self.calc.mode != Some(crate::CalcMode::Manual) {
                            cell.cached = None;
                        }
                        dirty_formula_cells.push((index, address));
                    }
                }
            }
        }
        for (sheet_index, address) in dirty_formula_cells {
            self.calc.mark_cell(sheet_index, address);
        }

        // Merge ranges and column groups follow the same range arithmetic.
        {
            let sheet = &mut self.sheets[sheet_index];
            if let Some(position) = sheet
                .layout
                .after_data
                .iter()
                .position(|(name, _)| name == "mergeCells")
            {
                let raw = sheet.layout.after_data[position].1.clone();
                let rewritten = grid::rewrite_merge_cells(&raw, &sheet.layout.root_attrs, edit)
                    .map_err(|error| {
                        with_context(error, &format!("sheet {edited_name:?} merged cells"))
                    })?;
                match rewritten {
                    FragmentRewrite::Unchanged => {}
                    FragmentRewrite::Removed => {
                        sheet.layout.after_data.remove(position);
                    }
                    FragmentRewrite::Replaced(text) => {
                        sheet.layout.after_data[position].1 = text;
                    }
                }
            }
            if !edit.is_rows() {
                if let Some(position) = sheet
                    .layout
                    .before_data
                    .iter()
                    .position(|(name, _)| name == "cols")
                {
                    let raw = sheet.layout.before_data[position].1.clone();
                    let rewritten = grid::rewrite_cols(&raw, edit).map_err(|error| {
                        with_context(error, &format!("sheet {edited_name:?} column definitions"))
                    })?;
                    match rewritten {
                        FragmentRewrite::Unchanged => {}
                        FragmentRewrite::Removed => {
                            sheet.layout.before_data.remove(position);
                        }
                        FragmentRewrite::Replaced(text) => {
                            sheet.layout.before_data[position].1 = text;
                        }
                    }
                }
            }
        }

        // Structured tables, data validations and conditional formatting rules
        // track the edited grid bounds atomically alongside cells and merges.
        let expansion_bands: Vec<(u32, u32, u32, u32)> = match edit {
            GridEdit::InsertRows { at, count } => self
                .tables
                .iter()
                .filter(|t| t.sheet_index == sheet_index)
                .filter_map(|t| {
                    let expand_end = if t.totals_row_count > 0 {
                        t.end.row()
                    } else {
                        t.end.row().saturating_add(1)
                    };
                    let data_end = t.data_end_row()?;
                    if at > t.start.row() && at <= expand_end && at == data_end.saturating_add(1) {
                        Some((data_end, t.start.column(), t.end.column(), count))
                    } else {
                        None
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        // A deleted first data row must be copied to the first surviving
        // original row before structural translation can turn refs into #REF!.
        if let GridEdit::DeleteRows { at, .. } = edit {
            for table in &mut self.tables {
                let first = table.start.row() + table.header_row_count;
                if table.sheet_index == sheet_index
                    && (at..=edit.end()).contains(&first)
                    && (at > table.start.row() || edit.end() < table.end.row())
                {
                    let offset = i64::from(edit.end() + 1 - first);
                    for column in &mut table.columns {
                        if let Some(text) = &mut column.calculated_column_formula {
                            *text = shift_formula_references(text, offset, 0)?;
                        }
                    }
                }
            }
        }
        let dirty_tables = table::apply_grid_edit_to_tables(&mut self.tables, sheet_index, edit)?;
        for table_name in dirty_tables {
            self.calc.mark_table(&table_name);
        }
        for table in &mut self.tables {
            let formula_sheet = &sheet_names[table.sheet_index];
            translate_table_formulas(table, formula_sheet, &edited_name, edit)?;
        }
        if let GridEdit::InsertRows { at, .. } = edit {
            self.fill_inserted_table_rows(sheet_index, at, edit.end(), append_target)?;
        }
        // Translate DV/CF rules across all sheets: only the edited sheet updates
        // `sqref` (and expands matching table data bands), while every sheet
        // translates rule formulas referencing the edited sheet.
        for (idx, rules) in self.data_validations.iter_mut().enumerate() {
            let formula_sheet = sheet_names[idx].as_str();
            let is_edited = idx == sheet_index;
            validation::apply_grid_edit_to_validations(
                rules,
                formula_sheet,
                &edited_name,
                is_edited,
                edit,
            )?;
            if is_edited {
                for &(old_data_end, col_start, col_end, count) in &expansion_bands {
                    expand_sqref_for_table_row(
                        rules.iter_mut().map(|r| &mut r.sqref),
                        old_data_end,
                        col_start,
                        col_end,
                        count,
                    );
                }
            }
        }
        for (idx, rules) in self.conditional_formats.iter_mut().enumerate() {
            let formula_sheet = sheet_names[idx].as_str();
            let is_edited = idx == sheet_index;
            if is_edited {
                for rule in rules.iter_mut() {
                    // Visual predicates are regenerated from the new anchor.
                    if rule.visual_type().is_some() {
                        continue;
                    }
                    let formulas = match &mut rule.kind {
                        conditional_format::CfRuleKind::Expression { formula } => {
                            std::slice::from_mut(formula)
                        }
                        conditional_format::CfRuleKind::CellIs { formulas, .. } => {
                            formulas.as_mut_slice()
                        }
                        _ => continue,
                    };
                    validation::rebase_rule_for_deletion(&rule.sqref, edit, formulas)?;
                }
            }
            conditional_format::apply_grid_edit_to_cf(
                rules,
                formula_sheet,
                &edited_name,
                is_edited,
                edit,
            )?;
            if is_edited {
                for &(old_data_end, col_start, col_end, count) in &expansion_bands {
                    expand_sqref_for_table_row(
                        rules.iter_mut().map(|r| &mut r.sqref),
                        old_data_end,
                        col_start,
                        col_end,
                        count,
                    );
                }
            }
        }

        // Workbook- and worksheet-scoped defined names keep their order and
        // attributes; only references and string spans are rewritten.
        if let Some(raw) = self.meta.defined_names.clone() {
            let rewritten = grid::rewrite_defined_names(&raw, &sheet_names, &edited_name, edit)
                .map_err(|error| with_context(error, "workbook defined names"))?;
            match rewritten {
                FragmentRewrite::Unchanged => {}
                FragmentRewrite::Removed => {
                    self.meta.defined_names = None;
                }
                FragmentRewrite::Replaced(text) => {
                    self.meta.defined_names = Some(text);
                }
            }
        }
        let names_after = names::parse_defined_names(self.meta.defined_names.as_deref())?;
        let before_map: BTreeMap<(Option<usize>, String), String> = names_before
            .into_iter()
            .map(|entry| {
                (
                    (entry.local_sheet_id, entry.name.to_lowercase()),
                    entry.formula,
                )
            })
            .collect();
        let after_map: BTreeMap<(Option<usize>, String), String> = names_after
            .into_iter()
            .map(|entry| {
                (
                    (entry.local_sheet_id, entry.name.to_lowercase()),
                    entry.formula,
                )
            })
            .collect();
        for (key, formula) in &before_map {
            if after_map.get(key) != Some(formula) {
                self.calc.mark_name(&key.1);
            }
        }
        for key in after_map.keys() {
            if !before_map.contains_key(key) {
                self.calc.mark_name(&key.1);
            }
        }
        let affected = recalc::grid_edit_affected_seeds(self, sheet_index, edit)?;
        for (sheet_index, address) in affected.cells {
            self.calc.mark_cell(sheet_index, address);
        }
        for name in affected.names {
            self.calc.mark_name(&name);
        }

        // Any structural edit can invalidate caches; the consuming application
        // must recalculate on open.
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(())
    }

    /// Use the post-edit bounds and templates, before building the dependency
    /// graph. An append stages its target separately with the caller's values.
    fn fill_inserted_table_rows(
        &mut self,
        sheet_index: usize,
        at: u32,
        end: u32,
        append_target: Option<u32>,
    ) -> Result<()> {
        const ROW_XML_BYTES: usize = r#"<row r=""></row>"#.len();
        const CELL_XML_BYTES: usize = r#"<c r=""><f></f></c>"#.len();
        let limits = Limits::default();
        let too_large =
            || Error::LimitExceeded("inserted calculated columns exceed worksheet limits".into());
        let rows = (end - at + 1) as usize;
        let mut row_bytes = ROW_XML_BYTES + 1;
        let mut columns = Vec::new();
        for table in &self.tables {
            if table.sheet_index != sheet_index || Some(table.id) == append_target {
                continue;
            }
            let (Some(first), Some(last)) = (table.data_start_row(), table.data_end_row()) else {
                continue;
            };
            // A table moves as a unit or absorbs the entire inserted band.
            if at < first || end > last {
                continue;
            }
            for (offset, column) in table.columns.iter().enumerate() {
                if let Some(formula) = &column.calculated_column_formula {
                    // Count the template and minimal XML framing across all
                    // side-by-side tables before allocating any new rows.
                    row_bytes = row_bytes.saturating_add(CELL_XML_BYTES + 2 + formula.len());
                    if rows.saturating_mul(row_bytes) > limits.max_part_bytes {
                        return Err(too_large());
                    }
                    let col = table.worksheet_column(offset).ok_or_else(|| {
                        Error::Invalid("table column outside table range".to_owned())
                    })?;
                    columns.push((first, col, formula.clone()));
                }
            }
        }
        if columns.is_empty() {
            return Ok(());
        }

        let cells = self
            .sheets
            .iter()
            .fold(rows.saturating_mul(columns.len()), |n, sheet| {
                n.saturating_add(sheet.cell_count())
            });
        if cells > limits.max_cells {
            return Err(too_large());
        }
        // Relative addresses can grow and XML escapes can expand the text.
        let mut remaining = limits.max_part_bytes;
        for row in at..=end {
            remaining = remaining
                .checked_sub(ROW_XML_BYTES + row.to_string().len())
                .ok_or_else(too_large)?;
            for (first, col, formula) in &columns {
                let addr = CellAddr::new(row, *col)?;
                let shifted = shift_formula_references(formula, i64::from(row - *first), 0)?;
                if shifted.chars().count() > MAX_FORMULA_CHARS {
                    return Err(Error::Conflict(format!(
                        "cell {addr}: calculated formula exceeds {MAX_FORMULA_CHARS} characters"
                    )));
                }
                let bytes =
                    CELL_XML_BYTES + addr.to_a1().len() + crate::xml::escape_text(&shifted).len();
                remaining = remaining.checked_sub(bytes).ok_or_else(too_large)?;
                self.stage_formula(sheet_index, addr, &shifted)?;
            }
        }
        Ok(())
    }

    /// Read one cell entry.
    pub fn cell(&self, sheet_index: usize, addr: CellAddr) -> Option<&Cell> {
        self.sheets.get(sheet_index)?.cell(addr)
    }

    fn current_style(&self, sheet_index: usize, addr: CellAddr) -> Result<Option<u32>> {
        let sheet = self
            .sheets
            .get(sheet_index)
            .ok_or_else(|| Error::Conflict(format!("sheet index {sheet_index} does not exist")))?;
        Ok(sheet.cell(addr).and_then(|cell| cell.style))
    }

    /// Set a literal cell value, clearing any formula.
    ///
    /// The cell keeps its style unless the value type conflicts with the
    /// number format: a date written into a non-date cell receives the default
    /// ISO date format (derived from the current style so fonts/fills/borders
    /// stay), and a number written into a date-formatted cell gets General.
    /// The invariant is that the value type read after reopening equals the
    /// value type written here.
    pub fn set_cell_value(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        value: CellValue,
    ) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.stage_cell_value(sheet_index, addr, value));
        }
        self.stage_cell_value(sheet_index, addr, value)
    }

    /// Apply a validated edit without triggering an intermediate automatic calculation.
    /// What-if trials calculate the complete set of inputs under one shared budget.
    pub(crate) fn stage_cell_value(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        value: CellValue,
    ) -> Result<()> {
        value.validate()?;
        let value = match value {
            CellValue::Date(date) => CellValue::Date(date.in_system(self.date1904())),
            other => other,
        };
        self.ensure_sheet_index(sheet_index)?;
        let current = self.cell(sheet_index, addr).cloned();
        let current_style = current.as_ref().and_then(|cell| cell.style);
        let is_date_style = self.styles.is_date_style(current_style);
        let new_style = match &value {
            CellValue::Date(_) if !is_date_style => Some(
                self.styles
                    .derive_number_format(current_style, DEFAULT_DATE_FORMAT)?,
            ),
            CellValue::Number(_) if is_date_style => {
                Some(self.styles.derive_number_format(current_style, "General")?)
            }
            _ => current_style,
        };
        let sheet = self
            .sheets
            .get_mut(sheet_index)
            .ok_or_else(|| Error::Conflict(format!("sheet index {sheet_index} does not exist")))?;
        let row = sheet.rows.entry(addr.row()).or_default();
        let cell = row.cells.entry(addr.column()).or_insert_with(|| Cell {
            value: CellValue::Empty,
            formula: None,
            cached: None,
            style: None,
        });
        cell.value = value;
        cell.formula = None;
        cell.cached = None;
        cell.style = new_style;
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        self.calc.array_anchors.remove(&(sheet_index, addr));
        self.calc.mark_cell(sheet_index, addr);
        Ok(())
    }

    /// Replace a cell with a plain (non-shared, non-array) formula.
    ///
    /// `formula` may include a leading `=`; the normalized text is stored
    /// without it. 3D and external references, malformed string literals and
    /// references to missing sheets are rejected. Manual edits retain the old
    /// display value.
    pub fn set_formula(&mut self, sheet_index: usize, addr: CellAddr, formula: &str) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.stage_formula(sheet_index, addr, formula));
        }
        self.stage_formula(sheet_index, addr, formula)
    }

    fn stage_formula(&mut self, sheet_index: usize, addr: CellAddr, formula: &str) -> Result<()> {
        self.ensure_sheet_index(sheet_index)?;
        let normalized = normalize_formula(formula);
        self.validate_formula(normalized)?;
        let manual = self.calc.mode == Some(crate::CalcMode::Manual);
        let existing_style = self.current_style(sheet_index, addr)?;
        let sheet = self
            .sheets
            .get_mut(sheet_index)
            .ok_or_else(|| Error::Conflict(format!("sheet index {sheet_index} does not exist")))?;
        let row = sheet.rows.entry(addr.row()).or_default();
        let cell = row.cells.entry(addr.column()).or_insert_with(|| Cell {
            value: CellValue::Empty,
            formula: None,
            cached: None,
            style: None,
        });
        if !manual {
            cell.cached = None;
        } else if cell.formula.is_none() {
            cell.cached = match &cell.value {
                // A spill follower can have a display without a stored literal.
                CellValue::Empty => self
                    .calc
                    .spill
                    .ghost_values
                    .get(&(sheet_index, addr))
                    .filter(|value| !value.is_empty())
                    .cloned(),
                CellValue::Date(date) => Some(CellValue::Number(date.serial())),
                value => Some(value.clone()),
            };
        }
        cell.value = CellValue::Empty;
        cell.formula = Some(normalized.to_owned());
        cell.style = existing_style;
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        self.calc.array_anchors.remove(&(sheet_index, addr));
        self.calc.mark_cell(sheet_index, addr);
        Ok(())
    }

    /// Replace a cell with a dynamic array formula (written as `t="array"` in
    /// OOXML). Semantics are identical to [`Workbook::set_formula`], plus
    /// explicit array-formula metadata is preserved across XLSX round-trips.
    pub fn set_array_formula(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        formula: &str,
    ) -> Result<()> {
        self.set_formula(sheet_index, addr, formula)?;
        self.calc.array_anchors.insert((sheet_index, addr), None);
        Ok(())
    }

    pub(crate) fn validate_formula(&self, formula: &str) -> Result<()> {
        if formula.is_empty() {
            return Err(Error::Invalid("formula must not be empty".to_owned()));
        }
        if formula.chars().count() > MAX_FORMULA_CHARS {
            return Err(Error::Unsupported(format!(
                "formula exceeds {MAX_FORMULA_CHARS} characters"
            )));
        }
        if !is_xml_safe_text(formula) {
            return Err(Error::Unsupported(
                "formula contains a character XML 1.0 cannot represent".to_owned(),
            ));
        }
        for reference in scan_sheet_references(formula)? {
            if self.sheet_index(&reference.sheet).is_none() {
                return Err(Error::Unsupported(format!(
                    "formula references unknown worksheet {:?}",
                    reference.sheet
                )));
            }
        }
        Ok(())
    }

    /// Remove a cell entry entirely. A row left without cells or attributes is
    /// removed too.
    pub fn clear_cell(&mut self, sheet_index: usize, addr: CellAddr) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.clear_cell(sheet_index, addr));
        }
        self.ensure_sheet_index(sheet_index)?;
        let sheet = self
            .sheets
            .get_mut(sheet_index)
            .ok_or_else(|| Error::Conflict(format!("sheet index {sheet_index} does not exist")))?;
        let Some(row) = sheet.rows.get_mut(&addr.row()) else {
            return Ok(());
        };
        let removed = row.cells.remove(&addr.column()).is_some();
        if row.cells.is_empty() && row_has_no_attributes(&row.open) {
            sheet.rows.remove(&addr.row());
        }
        if removed {
            self.invalidate_pivots();
            self.drop_caches_on_save = true;
            self.full_calc_on_load = true;
            self.calc.array_anchors.remove(&(sheet_index, addr));
            self.calc.mark_cell(sheet_index, addr);
        }
        Ok(())
    }

    fn apply_style(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        style: u32,
        date_format: bool,
    ) -> Result<()> {
        let existing = self.cell(sheet_index, addr).cloned();
        let mut cell = existing.unwrap_or(Cell {
            value: CellValue::Empty,
            formula: None,
            cached: None,
            style: None,
        });
        cell.value = match (cell.value, date_format) {
            (CellValue::Number(number), true) => CellValue::Date(ExcelDate::from_workbook_serial(
                number,
                self.meta.date_1904,
            )?),
            (CellValue::Date(date), false) => CellValue::Number(date.serial()),
            (other, _) => other,
        };
        cell.style = Some(style);
        let sheet = self
            .sheets
            .get_mut(sheet_index)
            .ok_or_else(|| Error::Conflict(format!("sheet index {sheet_index} does not exist")))?;
        let row = sheet.rows.entry(addr.row()).or_default();
        row.cells.insert(addr.column(), cell);
        self.calc.mark_cell(sheet_index, addr);
        self.calc.format_changed = true;
        self.invalidate_pivots();
        Ok(())
    }

    /// Apply a full supported format to a cell. Formatting an absent cell
    /// creates an explicit empty cell with that style. A literal number/date
    /// is reclassified so its value type agrees with the new number format.
    pub fn set_cell_format(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        format: &CellFormat,
    ) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.set_cell_format(sheet_index, addr, format));
        }
        self.ensure_sheet_index(sheet_index)?;
        let date_format = is_date_format_code(&format.number_format);
        let style = self.styles.register_format(format)?;
        self.apply_style(sheet_index, addr, style, date_format)
    }

    /// Change only the number format of a cell, cloning its existing `xf` so
    /// font, fill, border and alignment stay intact.
    pub fn set_number_format(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        code: &str,
    ) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.set_number_format(sheet_index, addr, code));
        }
        self.ensure_sheet_index(sheet_index)?;
        if code.is_empty() {
            return Err(Error::Invalid(
                "number format code must not be empty".to_owned(),
            ));
        }
        if !is_xml_safe_text(code) {
            return Err(Error::Unsupported(
                "number format code contains a character XML 1.0 cannot represent".to_owned(),
            ));
        }
        let base = self.current_style(sheet_index, addr)?;
        let style = self.styles.derive_number_format(base, code)?;
        self.apply_style(sheet_index, addr, style, is_date_format_code(code))
    }

    /// Resolved view of the cell's supported format attributes.
    pub fn cell_format(&self, sheet_index: usize, addr: CellAddr) -> Option<CellFormat> {
        let cell = self.sheets.get(sheet_index)?.cell(addr)?;
        self.styles.format(cell.style.unwrap_or(0))
    }

    /// Evaluate one cell without trusting a cached `<v>` value.
    ///
    /// Literal cells return their stored value. Formula cells (and live
    /// spilled ghost cells) are evaluated by a full recalculation of a clone,
    /// so a deliberately stale XLSX cache is never returned as a computed
    /// result.
    pub fn evaluate_cell(&self, sheet_index: usize, addr: CellAddr) -> Result<CellValue> {
        self.evaluate_cell_with_language_stub(sheet_index, addr, BTreeMap::new())
    }

    /// Evaluate with caller-approved, exact in-memory language responses.
    /// Missing responses are blocked. No provider runs and neither the
    /// responses nor calculated caches are installed on this workbook.
    pub fn evaluate_cell_with_language_stub(
        &self,
        sheet_index: usize,
        addr: CellAddr,
        responses: BTreeMap<crate::LanguageRequest, String>,
    ) -> Result<CellValue> {
        self.ensure_sheet_index(sheet_index)?;
        let clean = responses.is_empty() && self.calc.is_clean();
        if let Some(cell) = self.cell(sheet_index, addr) {
            if cell.formula.is_none() {
                if !cell.value.is_empty() {
                    return Ok(cell.value.clone());
                }
                if clean {
                    if let Some(ghost) = self.calc.spill.ghost_values.get(&(sheet_index, addr)) {
                        return Ok(ghost.clone());
                    }
                    return Ok(CellValue::Empty);
                }
            }
        } else if clean {
            if let Some(ghost) = self.calc.spill.ghost_values.get(&(sheet_index, addr)) {
                return Ok(ghost.clone());
            }
            return Ok(CellValue::Empty);
        }
        let has_formulas = self
            .sheets
            .iter()
            .any(|sheet| sheet.cells().any(|(_, c)| c.formula.is_some()));
        if !has_formulas {
            return Ok(CellValue::Empty);
        }
        let mut clone = self.clone_without_undo();
        clone.calc.language_stub = responses;
        recalc::recalculate(&mut clone, RecalcMode::Full)?;
        if let Some(ghost) = clone.calc.spill.ghost_values.get(&(sheet_index, addr)) {
            return Ok(ghost.clone());
        }
        Ok(clone
            .cell(sheet_index, addr)
            .and_then(|cell| {
                if cell.formula.is_some() {
                    cell.cached.clone()
                } else {
                    Some(cell.value.clone())
                }
            })
            .unwrap_or(CellValue::Empty))
    }

    /// Live spill range anchored at `addr`, if `addr` is currently spilling
    /// across multiple cells.
    pub fn spill_range(&self, sheet_index: usize, anchor: CellAddr) -> Option<&SpillRange> {
        self.calc.spill.ranges.get(&(sheet_index, anchor))
    }

    /// All live multi-cell spill ranges on `sheet_index`, ordered by anchor.
    pub fn spill_ranges(&self, sheet_index: usize) -> Vec<&SpillRange> {
        self.calc
            .spill
            .ranges
            .iter()
            .filter_map(|((sheet, _), range)| (*sheet == sheet_index).then_some(range))
            .collect()
    }

    /// If `addr` is a spilled ghost cell owned by a live dynamic array anchor,
    /// return that anchor address. Returns `None` for anchors and ordinary cells.
    pub fn spill_anchor_of(&self, sheet_index: usize, addr: CellAddr) -> Option<CellAddr> {
        self.calc
            .spill
            .ghost_to_anchor
            .get(&(sheet_index, addr))
            .copied()
    }

    /// True when `addr` is currently occupied by a spilled ghost cell.
    pub fn is_spilled_cell(&self, sheet_index: usize, addr: CellAddr) -> bool {
        self.spill_anchor_of(sheet_index, addr).is_some()
    }

    /// Obstruction diagnostic for a spill anchor currently evaluating to `#SPILL!`.
    pub fn spill_diagnostic(
        &self,
        sheet_index: usize,
        anchor: CellAddr,
    ) -> Option<&SpillDiagnostic> {
        self.calc.spill.blocked.get(&(sheet_index, anchor))
    }

    /// Live computed value for a spilled ghost cell (`None` for non-ghost cells).
    pub fn spilled_value(&self, sheet_index: usize, addr: CellAddr) -> Option<&CellValue> {
        self.calc.spill.ghost_values.get(&(sheet_index, addr))
    }

    /// Display value, possibly stale. Check [`Workbook::is_stale`] or
    /// [`Workbook::dirty_cells`] before use. Returns the last cache for
    /// formula anchors, non-empty literal value for authored cells, live ghost
    /// value for spilled cells, or the explicit blank value.
    pub fn effective_value(&self, sheet_index: usize, addr: CellAddr) -> Option<&CellValue> {
        if let Some(cell) = self.cell(sheet_index, addr) {
            if cell.formula.is_some() {
                return cell.cached.as_ref();
            }
            if !cell.value.is_empty() {
                return Some(&cell.value);
            }
        }
        if let Some(ghost) = self.calc.spill.ghost_values.get(&(sheet_index, addr)) {
            return Some(ghost);
        }
        self.cell(sheet_index, addr).map(|cell| &cell.value)
    }

    /// True when `addr` is marked as an explicit dynamic array (`t="array"`)
    /// formula cell.
    pub fn is_array_formula(&self, sheet_index: usize, addr: CellAddr) -> bool {
        self.calc.array_anchors.contains_key(&(sheet_index, addr))
    }

    /// Restart the random stream for subsequent recalculations. The seed
    /// advances on successful volatile runs and is never written to XLSX.
    /// By default each run uses fresh runtime randomness.
    pub fn set_random_seed(&mut self, seed: u64) {
        self.calc.random_seed = Some(seed);
    }

    /// Explicitly recalculate every formula cell in the workbook.
    ///
    /// The dependency graph is rebuilt from current parsed ASTs and any
    /// defined names. Every formula cell is re-evaluated (ignoring file
    /// caches). With iteration disabled, cycle members and their dependents
    /// deterministically become
    /// the native Excel error `#VALUE!` while being listed in
    /// `RecalcReport::cycle_cells`, and the recomputed results replace
    /// `Cell.cached`. The next save writes these values with computed caches
    /// retained; the non-native `#CYCLE!` literal is never produced or saved.
    pub fn recalculate(&mut self) -> Result<RecalcReport> {
        self.recalculate_charts(RecalcMode::Full, None)
    }

    /// Recalculate volatile formulas, edited formulas and their dependents.
    ///
    /// A workbook that has not been calculated yet (for example one opened
    /// from XLSX) falls back to a full calculation, ensuring stale `<v>`
    /// caches can never satisfy a formula result. Dirty seeds are propagated
    /// through single-cell references, ranges, defined names, cross-sheet
    /// references and transitive formula dependencies before topological
    /// evaluation.
    pub fn recalculate_incremental(&mut self) -> Result<RecalcReport> {
        self.recalculate_charts(RecalcMode::Incremental, None)
    }

    /// Internal setter used by data-validation custom formula probing.
    pub(crate) fn set_cell_value_unchecked(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        value: CellValue,
    ) -> Result<()> {
        self.set_cell_value(sheet_index, addr, value)
    }

    /// Workbook-scoped defined names in authored order.
    pub fn defined_names(&self) -> Result<Vec<DefinedName>> {
        Ok(
            names::parse_defined_names(self.meta.defined_names.as_deref())?
                .into_iter()
                .filter(|entry| entry.local_sheet_id.is_none())
                .map(DefinedName::from)
                .collect(),
        )
    }

    /// All workbook-scoped and worksheet-scoped defined names in authored order.
    pub fn all_defined_names(&self) -> Result<Vec<ScopedDefinedName>> {
        Ok(
            names::parse_defined_names(self.meta.defined_names.as_deref())?
                .into_iter()
                .map(ScopedDefinedName::from)
                .collect(),
        )
    }

    /// Worksheet-scoped defined names owned by `sheet_index`.
    pub fn sheet_defined_names(&self, sheet_index: usize) -> Result<Vec<ScopedDefinedName>> {
        self.ensure_sheet_index(sheet_index)?;
        Ok(
            names::parse_defined_names(self.meta.defined_names.as_deref())?
                .into_iter()
                .filter(|entry| entry.local_sheet_id == Some(sheet_index))
                .map(ScopedDefinedName::from)
                .collect(),
        )
    }

    /// Formula text for a workbook-scoped defined name (case-insensitive).
    pub fn defined_name(&self, name: &str) -> Result<Option<String>> {
        self.defined_name_in_scope(name, None)
    }

    /// Formula text for a defined name in one exact scope (`None` = workbook scope).
    pub fn defined_name_in_scope(
        &self,
        name: &str,
        local_sheet_id: Option<usize>,
    ) -> Result<Option<String>> {
        if let Some(sheet_index) = local_sheet_id {
            self.ensure_sheet_index(sheet_index)?;
        }
        let folded = name.to_lowercase();
        Ok(
            names::parse_defined_names(self.meta.defined_names.as_deref())?
                .into_iter()
                .find(|entry| {
                    entry.local_sheet_id == local_sheet_id && entry.name.to_lowercase() == folded
                })
                .map(|entry| entry.formula),
        )
    }

    /// Resolve a defined name using Excel scope precedence: caller worksheet's
    /// local scope first, falling back to workbook scope.
    pub fn resolve_defined_name(
        &self,
        name: &str,
        caller_sheet_index: usize,
    ) -> Result<Option<ScopedDefinedName>> {
        self.ensure_sheet_index(caller_sheet_index)?;
        let folded = name.to_lowercase();
        let entries = names::parse_defined_names(self.meta.defined_names.as_deref())?;
        if let Some(local) = entries.iter().find(|entry| {
            entry.local_sheet_id == Some(caller_sheet_index) && entry.name.to_lowercase() == folded
        }) {
            return Ok(Some(ScopedDefinedName::from(local.clone())));
        }
        Ok(entries
            .into_iter()
            .find(|entry| entry.local_sheet_id.is_none() && entry.name.to_lowercase() == folded)
            .map(ScopedDefinedName::from))
    }

    /// Add or replace a workbook-scoped defined name.
    pub fn set_defined_name(&mut self, name: &str, formula: &str) -> Result<()> {
        self.set_scoped_defined_name(name, formula, None)
    }

    /// Add or replace a workbook-scoped (`None`) or worksheet-scoped
    /// (`Some(sheet_index)`) defined name without colliding across scopes.
    pub fn set_scoped_defined_name(
        &mut self,
        name: &str,
        formula: &str,
        local_sheet_id: Option<usize>,
    ) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| {
                book.set_scoped_defined_name(name, formula, local_sheet_id)
            });
        }
        if let Some(sheet_index) = local_sheet_id {
            self.ensure_sheet_index(sheet_index)?;
        }
        // The workbook model also stores legacy R bindings and Excel's built-in names.
        if !name.eq_ignore_ascii_case("R") && !is_builtin_defined_name(name) {
            crate::named_range_guard::validate_name(name)?;
        }
        let sheet_names: Vec<String> = self.sheets.iter().map(|sheet| sheet.name.clone()).collect();
        let normalized = names::validate_defined_name_formula(formula, &sheet_names)?;
        let mut entries = names::parse_defined_names(self.meta.defined_names.as_deref())?;
        let folded = name.to_lowercase();
        let canonical = if let Some(entry) = entries.iter_mut().find(|entry| {
            entry.local_sheet_id == local_sheet_id && entry.name.to_lowercase() == folded
        }) {
            entry.formula = normalized;
            entry.name.clone()
        } else {
            let mut attrs = vec![("name".to_owned(), name.to_owned())];
            if let Some(scope) = local_sheet_id {
                attrs.push(("localSheetId".to_owned(), scope.to_string()));
            }
            entries.push(names::DefinedNameEntry {
                name: name.to_owned(),
                formula: normalized,
                local_sheet_id,
                attrs,
            });
            name.to_owned()
        };
        self.meta.defined_names = names::serialize_defined_names(&entries);
        self.calc.mark_name(&canonical);
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(())
    }

    /// Remove a workbook-scoped defined name (case-insensitive).
    pub fn remove_defined_name(&mut self, name: &str) -> Result<bool> {
        self.remove_scoped_defined_name(name, None)
    }

    /// Remove a defined name from one exact scope (`None` = workbook scope).
    pub fn remove_scoped_defined_name(
        &mut self,
        name: &str,
        local_sheet_id: Option<usize>,
    ) -> Result<bool> {
        if self.calculates_on_edit() {
            return self
                .automatic_edit(|book| book.remove_scoped_defined_name(name, local_sheet_id));
        }
        if let Some(sheet_index) = local_sheet_id {
            self.ensure_sheet_index(sheet_index)?;
        }
        let mut entries = names::parse_defined_names(self.meta.defined_names.as_deref())?;
        let folded = name.to_lowercase();
        let Some(position) = entries.iter().position(|entry| {
            entry.local_sheet_id == local_sheet_id && entry.name.to_lowercase() == folded
        }) else {
            return Ok(false);
        };
        let removed = entries.remove(position);
        self.meta.defined_names = names::serialize_defined_names(&entries);
        self.calc.mark_name(&removed.name);
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(true)
    }

    // ── Structured Tables (C05, #1077) ──────────────────────────────────

    /// All structured tables defined in the workbook.
    pub fn tables(&self) -> &[TableDef] {
        &self.tables
    }

    /// Look up a structured table by name (case-insensitive).
    pub fn table_by_name(&self, name: &str) -> Option<&TableDef> {
        self.tables
            .iter()
            .find(|table| sheet_names_equal(&table.name, name))
    }

    /// Create a structured table on `sheet_index` spanning `start..=end`.
    /// Column names default from header row cells when `header_row_count == 1`,
    /// or `Column1`, `Column2`, ... when absent.
    #[allow(clippy::too_many_arguments)]
    pub fn add_table(
        &mut self,
        sheet_index: usize,
        name: &str,
        start: CellAddr,
        end: CellAddr,
        header_row_count: u32,
        totals_row_count: u32,
        auto_filter: bool,
    ) -> Result<u32> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| {
                book.add_table(
                    sheet_index,
                    name,
                    start,
                    end,
                    header_row_count,
                    totals_row_count,
                    auto_filter,
                )
            });
        }
        self.ensure_sheet_index(sheet_index)?;
        if start.row() > end.row() || start.column() > end.column() {
            return Err(Error::Invalid(
                "table range must not be reversed".to_owned(),
            ));
        }
        let width = (end.column() - start.column() + 1) as usize;
        let mut columns = Vec::with_capacity(width);
        let mut used_names = std::collections::BTreeSet::new();
        for offset in 0..width {
            let col_num = start.column() + offset as u32;
            let raw_name = if header_row_count > 0 {
                self.cell(sheet_index, CellAddr::new(start.row(), col_num)?)
                    .and_then(|cell| match &cell.value {
                        CellValue::Text(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                        _ => None,
                    })
                    .unwrap_or_else(|| format!("Column{}", offset + 1))
            } else {
                format!("Column{}", offset + 1)
            };
            let mut col_name = raw_name.clone();
            let mut suffix = 2u32;
            while !used_names.insert(col_name.to_lowercase()) {
                col_name = format!("{raw_name}{suffix}");
                suffix += 1;
            }
            columns.push(TableColumn::new((offset + 1) as u32, col_name));
        }
        let used_ids: std::collections::BTreeSet<u32> = self.tables.iter().map(|t| t.id).collect();
        let id = table::allocate_next_u32_id(&used_ids, "table")?;
        let mut next_part = 1u32;
        let used_parts: std::collections::BTreeSet<&str> =
            self.tables.iter().map(|t| t.part.as_str()).collect();
        let part = loop {
            let candidate = format!("xl/tables/table{next_part}.xml");
            if !used_parts.contains(candidate.as_str()) {
                break candidate;
            }
            next_part += 1;
        };
        let used_rids: std::collections::BTreeSet<&str> = self
            .tables
            .iter()
            .filter(|t| t.sheet_index == sheet_index)
            .map(|t| t.rel_id.as_str())
            .collect();
        let mut rid_counter = 1u32;
        let rel_id = loop {
            let candidate = format!("rId{rid_counter}");
            if !used_rids.contains(candidate.as_str()) {
                break candidate;
            }
            rid_counter += 1;
        };
        let auto_filter_ref = if auto_filter {
            let af_end_row = end.row().saturating_sub(totals_row_count).max(start.row());
            Some((start, CellAddr::new(af_end_row, end.column())?))
        } else {
            None
        };
        let table = TableDef {
            id,
            name: name.to_owned(),
            display_name: name.to_owned(),
            sheet_index,
            start,
            end,
            header_row_count,
            totals_row_count,
            auto_filter_ref,
            auto_filter_inner_xml: None,
            table_style_info_xml: None,
            root_namespaces: Vec::new(),
            columns,
            part,
            rel_id,
        };
        let mut candidate_tables = self.tables.clone();
        candidate_tables.push(table);
        table::validate_tables(&candidate_tables, self.sheets.len())?;
        self.tables = candidate_tables;
        self.calc.mark_table(name);
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(id)
    }

    /// Remove a structured table definition (cells stay intact).
    pub fn remove_table(&mut self, name: &str) -> bool {
        let Some(pos) = self
            .tables
            .iter()
            .position(|table| sheet_names_equal(&table.name, name))
        else {
            return false;
        };
        if self.calculates_on_edit() {
            return self
                .automatic_edit(|book| Ok(book.remove_table(name)))
                .unwrap_or(false);
        }
        self.tables.remove(pos);
        // The rebuilt graph loses implicit table edges for [@Column] and filtered SUBTOTALs.
        self.calc.dirty_all = true;
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        true
    }

    /// Configure a totals-row summary function on one column of a table and
    /// write its structured formula into the totals row (when present).
    /// Disabling the function clears its generated subtotal and keeps the style.
    pub fn set_table_totals_function(
        &mut self,
        table_name: &str,
        column_name: &str,
        function: TotalsRowFunction,
    ) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| {
                book.set_table_totals_function(table_name, column_name, function)
            });
        }
        let Some(pos) = self
            .tables
            .iter()
            .position(|table| sheet_names_equal(&table.name, table_name))
        else {
            return Err(Error::Conflict(format!("table {table_name:?} not found")));
        };
        let table = &self.tables[pos];
        let Some(col_offset) = table.column_index(column_name) else {
            return Err(Error::Conflict(format!(
                "column {column_name:?} not found in table {:?}",
                table.name
            )));
        };
        let column = &table.columns[col_offset];
        let formula = function.structured_formula(&table.name, &column.name);
        if let Some(row) = table.totals_row() {
            let col = table
                .worksheet_column(col_offset)
                .ok_or_else(|| Error::Invalid("table column outside table range".to_owned()))?;
            let addr = CellAddr::new(row, col)?;
            let sheet_index = table.sheet_index;
            if let Some(text) = &formula {
                self.set_formula(sheet_index, addr, text)?;
            } else if function == TotalsRowFunction::None {
                // Only remove the generated subtotal. The user may have replaced
                // it with a label or a different formula since it was installed.
                let generated = column
                    .totals_row_function
                    .structured_formula(&table.name, &column.name);
                let current = self
                    .cell(sheet_index, addr)
                    .and_then(|c| c.formula.as_ref());
                if generated.is_some() && current == generated.as_ref() {
                    self.set_cell_value(sheet_index, addr, CellValue::Empty)?;
                }
            }
        } else if let Some(text) = &formula {
            self.validate_formula(text)?;
        }
        let table = &mut self.tables[pos];
        table.columns[col_offset].totals_row_function = function;
        table.columns[col_offset].totals_row_formula = formula;
        self.calc.mark_table(&table.name);
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(())
    }

    /// Set a first-data-row template and fill the entire column body atomically.
    pub fn set_table_calculated_column_formula(
        &mut self,
        table_name: &str,
        column_name: &str,
        formula: &str,
    ) -> Result<()> {
        let normalized = normalize_formula(formula);
        self.validate_formula(normalized)?;
        let Some(pos) = self
            .tables
            .iter()
            .position(|table| sheet_names_equal(&table.name, table_name))
        else {
            return Err(Error::Conflict(format!("table {table_name:?} not found")));
        };
        let table = &self.tables[pos];
        let Some(col_offset) = table.column_index(column_name) else {
            return Err(Error::Conflict(format!(
                "column {column_name:?} not found in table {:?}",
                table.name
            )));
        };
        let column = table
            .worksheet_column(col_offset)
            .ok_or_else(|| Error::Invalid("table column outside table range".to_owned()))?;
        // A sparse table can span the grid. Bound expansion before materializing cells.
        let limits = Limits::default();
        let rows = table.data_row_count() as usize;
        if rows > limits.max_cells || rows.saturating_mul(normalized.len()) > limits.max_part_bytes
        {
            return Err(Error::LimitExceeded(
                "calculated column exceeds worksheet limits".into(),
            ));
        }
        let mut candidate = self.clone_without_undo();
        candidate.tables[pos].columns[col_offset].calculated_column_formula =
            Some(normalized.to_owned());
        if let (Some(first), Some(last)) = (table.data_start_row(), table.data_end_row()) {
            for row in first..=last {
                let shifted = shift_formula_references(normalized, i64::from(row - first), 0)?;
                candidate.stage_formula(
                    table.sheet_index,
                    CellAddr::new(row, column)?,
                    &shifted,
                )?;
            }
        }
        candidate.calc.mark_table(&table.name);
        candidate.invalidate_pivots();
        candidate.after_edit()?;
        candidate.undo = std::mem::take(&mut self.undo);
        *self = candidate;
        Ok(())
    }

    /// Append a new data row to a structured table, expanding its range,
    /// auto-filter range and shifting any totals row down atomically. Returns
    /// the 1-based row number of the newly appended row.
    ///
    /// Surplus values or a `Stop` validation failure return `Error::Conflict`
    /// and leave the workbook unchanged.
    pub fn append_table_row(&mut self, table_name: &str, values: &[CellValue]) -> Result<u32> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.append_table_row(table_name, values));
        }
        let snapshot = WorkbookSnapshot::capture(self);
        let result = self.append_table_row_inner(table_name, values);
        if result.is_err() {
            snapshot.restore(self);
        }
        result
    }

    fn append_table_row_inner(&mut self, table_name: &str, values: &[CellValue]) -> Result<u32> {
        let Some(pos) = self
            .tables
            .iter()
            .position(|table| sheet_names_equal(&table.name, table_name))
        else {
            return Err(Error::Conflict(format!("table {table_name:?} not found")));
        };
        let sheet_index = self.tables[pos].sheet_index;
        let has_totals = self.tables[pos].totals_row_count > 0;
        let start_col = self.tables[pos].start.column();
        let col_count = self.tables[pos].columns.len();
        if values.len() > col_count {
            return Err(Error::Conflict(format!(
                "table {table_name:?} has {col_count} columns, got {} values",
                values.len()
            )));
        }
        let new_row = if has_totals {
            let totals_row = self.tables[pos].end.row();
            // The append snapshot already covers the grid edit. Leave this
            // table's new cells for the single validation pass below, so an
            // explicit value can override even an unfillable template.
            let edit = GridEdit::InsertRows {
                at: totals_row,
                count: 1,
            };
            edit.validate()?;
            self.apply_grid_edit_inner(sheet_index, edit, Some(self.tables[pos].id))?;
            totals_row
        } else {
            let next_row = self.tables[pos]
                .end
                .row()
                .checked_add(1)
                .filter(|r| *r <= CellAddr::MAX_ROW)
                .ok_or_else(|| {
                    Error::Conflict("expanding table exceeds worksheet row limit".to_owned())
                })?;
            let old_data_end = self.tables[pos].end.row();
            let col_start = self.tables[pos].start.column();
            let col_end = self.tables[pos].end.column();
            // Refuse to absorb/overwrite already-occupied cells beneath a
            // table without a totals row (protects standalone summary formulas
            // from turning into accidental self-references).
            for col in col_start..=col_end {
                let target = CellAddr::new(next_row, col)?;
                if let Some(existing) = self.cell(sheet_index, target) {
                    if existing.formula.is_some() || !existing.value.is_empty() {
                        return Err(Error::Conflict(format!(
                            "cannot expand table {table_name:?} into occupied cell {target}"
                        )));
                    }
                }
            }
            let new_end = CellAddr::new(next_row, col_end)?;
            let mut candidate = self.tables.clone();
            candidate[pos].end = new_end;
            if let Some((af_s, af_e)) = candidate[pos].auto_filter_ref {
                candidate[pos].auto_filter_ref =
                    Some((af_s, CellAddr::new(next_row, af_e.column())?));
            }
            table::validate_tables(&candidate, self.sheets.len())?;
            self.tables = candidate;
            if let Some(rules) = self.data_validations.get_mut(sheet_index) {
                expand_sqref_for_table_row(
                    rules.iter_mut().map(|r| &mut r.sqref),
                    old_data_end,
                    col_start,
                    col_end,
                    1,
                );
            }
            if let Some(rules) = self.conditional_formats.get_mut(sheet_index) {
                expand_sqref_for_table_row(
                    rules.iter_mut().map(|r| &mut r.sqref),
                    old_data_end,
                    col_start,
                    col_end,
                    1,
                );
            }
            self.calc.mark_table(table_name);
            next_row
        };
        // Re-locate table after possible insert_rows.
        let table = self
            .table_by_name(table_name)
            .ok_or_else(|| Error::Conflict("table missing after expansion".to_owned()))?;
        let first = table
            .data_start_row()
            .filter(|&first| first <= new_row)
            .ok_or_else(|| Error::Conflict("expanded table has no data rows".to_owned()))?;
        // Stage the entire new row (values + calculated column formulas) on a
        // probe clone BEFORE validating any column so cross-column
        // `CustomFormula` rules (e.g. col A referencing new col B) observe the
        // complete candidate row atomically.
        let mut staged = self.clone_without_undo();
        let mut candidate_values: Vec<CellValue> = Vec::with_capacity(col_count);
        for (offset, column) in table.columns.iter().enumerate() {
            let addr = CellAddr::new(new_row, start_col + offset as u32)?;
            if let Some(value) = values.get(offset) {
                if !value.is_empty() {
                    staged.set_cell_value(sheet_index, addr, value.clone())?;
                    candidate_values.push(value.clone());
                    continue;
                }
            }
            if let Some(formula) = &column.calculated_column_formula {
                let shifted = shift_formula_references(formula, i64::from(new_row - first), 0)?;
                staged.set_formula(sheet_index, addr, &shifted)?;
            }
            candidate_values.push(CellValue::Empty);
        }
        for (offset, candidate_value) in candidate_values.iter().enumerate() {
            let addr = CellAddr::new(new_row, start_col + offset as u32)?;
            if candidate_value.is_empty()
                && table.columns[offset].calculated_column_formula.is_some()
            {
                continue;
            }
            let check = staged.validate_cell_input(sheet_index, addr, candidate_value)?;
            if let ValidationResult::Rejected(diag) = check {
                return Err(Error::Conflict(format!(
                    "table {table_name:?} row {new_row} cell {addr}: {}",
                    diag.message
                )));
            }
        }
        // Validation passed for the complete row — commit staged values/formulas.
        let saved_undo = std::mem::take(&mut self.undo);
        *self = staged;
        self.undo = saved_undo;
        self.invalidate_pivots();
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        Ok(new_row)
    }

    // ── Data Validation (C05, #1077) ────────────────────────────────────

    /// Add a validated data-validation rule to `sheet_index`.
    pub fn add_data_validation(
        &mut self,
        sheet_index: usize,
        rule: DataValidationRule,
    ) -> Result<()> {
        self.ensure_sheet_index(sheet_index)?;
        rule.validate()?;
        self.ensure_sheet_rule_vecs_len(self.sheets.len());
        let list = &mut self.data_validations[sheet_index];
        if list.len() >= validation::MAX_VALIDATIONS_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "sheet {sheet_index} exceeds {} data validation rules",
                validation::MAX_VALIDATIONS_PER_SHEET
            )));
        }
        let total_sqref: usize = list.iter().map(|r| r.sqref.len()).sum();
        if total_sqref.saturating_add(rule.sqref.len()) > validation::MAX_SQREF_RANGES_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "sheet {sheet_index} exceeds {} total data validation sqref ranges",
                validation::MAX_SQREF_RANGES_PER_SHEET
            )));
        }
        list.push(rule);
        Ok(())
    }

    /// Data validation rules configured on `sheet_index`.
    pub fn data_validations(&self, sheet_index: usize) -> &[DataValidationRule] {
        self.data_validations
            .get(sheet_index)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Remove all data validation rules from `sheet_index`.
    pub fn clear_data_validations(&mut self, sheet_index: usize) -> Result<()> {
        self.ensure_sheet_index(sheet_index)?;
        self.ensure_sheet_rule_vecs_len(self.sheets.len());
        self.data_validations[sheet_index].clear();
        Ok(())
    }

    /// Validate a candidate cell value against matching rules without mutating state.
    pub fn validate_cell_input(
        &self,
        sheet_index: usize,
        addr: CellAddr,
        value: &CellValue,
    ) -> Result<ValidationResult> {
        self.ensure_sheet_index(sheet_index)?;
        value.validate()?;
        validation::validate_cell_input(self, sheet_index, addr, value)
    }

    /// Write a cell value only if permitted by data validation rules.
    /// `Stop` rejects the write without mutating the cell; `Warning` and
    /// `Information` write the value and return the visible diagnostic.
    pub fn set_cell_value_validated(
        &mut self,
        sheet_index: usize,
        addr: CellAddr,
        value: CellValue,
    ) -> Result<ValidationResult> {
        let outcome = self.validate_cell_input(sheet_index, addr, &value)?;
        if outcome.is_allowed() {
            self.set_cell_value(sheet_index, addr, value)?;
        }
        Ok(outcome)
    }

    // ── Conditional Formatting (C05, #1077) ─────────────────────────────

    /// Add a conditional formatting rule to `sheet_index`.
    pub fn add_conditional_format(
        &mut self,
        sheet_index: usize,
        mut rule: ConditionalFormatRule,
    ) -> Result<u32> {
        self.ensure_sheet_index(sheet_index)?;
        rule.validate()?;
        self.ensure_sheet_rule_vecs_len(self.sheets.len());
        let list = &mut self.conditional_formats[sheet_index];
        if list.len() >= conditional_format::MAX_CF_RULES_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "sheet {sheet_index} exceeds {} conditional formatting rules",
                conditional_format::MAX_CF_RULES_PER_SHEET
            )));
        }
        let total_sqref: usize = list.iter().map(|r| r.sqref.len()).sum();
        if total_sqref.saturating_add(rule.sqref.len()) > validation::MAX_SQREF_RANGES_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "sheet {sheet_index} exceeds {} total conditional formatting sqref ranges",
                validation::MAX_SQREF_RANGES_PER_SHEET
            )));
        }
        let next_id = list.iter().map(|r| r.id).max().unwrap_or(0) + 1;
        rule.id = next_id;
        list.push(rule);
        Ok(next_id)
    }

    /// Conditional formatting rules configured on `sheet_index`.
    pub fn conditional_formats(&self, sheet_index: usize) -> &[ConditionalFormatRule] {
        self.conditional_formats
            .get(sheet_index)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Remove all conditional formatting rules from `sheet_index`.
    pub fn clear_conditional_formats(&mut self, sheet_index: usize) -> Result<()> {
        self.ensure_sheet_index(sheet_index)?;
        self.ensure_sheet_rule_vecs_len(self.sheets.len());
        self.conditional_formats[sheet_index].clear();
        Ok(())
    }

    /// Resolve effective conditional formatting for `(sheet_index, addr)` in
    /// ascending `(priority, id)` order, respecting `stop_if_true`.
    pub fn evaluate_conditional_formatting(
        &self,
        sheet_index: usize,
        addr: CellAddr,
    ) -> Result<EffectiveFormat> {
        self.ensure_sheet_index(sheet_index)?;
        conditional_format::evaluate_conditional_formatting(self, sheet_index, addr)
    }

    // ── Atomic Undo/Redo (C05, #1077) ───────────────────────────────────

    /// Capture an explicit labeled undo checkpoint of the entire workbook state
    /// (cells, styles, tables, rules, scoped names, calculation state).
    pub fn save_undo_point(&mut self, label: &str) {
        let snapshot = WorkbookSnapshot::capture(self);
        self.undo.push_checkpoint(label.to_owned(), snapshot);
    }

    /// Execute a multi-step mutation atomically with undo/redo tracking.
    /// On `Ok`, any inner checkpoints created inside `operation` are collapsed
    /// so a single `undo()` reverts the entire outer transaction atomically.
    /// On `Err`, both workbook state and undo history are restored.
    pub fn with_undo_transaction<T>(
        &mut self,
        label: &str,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let snapshot = WorkbookSnapshot::capture(self);
        let saved_undo = self.undo.clone();
        match operation(self) {
            Ok(value) => {
                self.undo = saved_undo;
                self.undo.push_checkpoint(label.to_owned(), snapshot);
                Ok(value)
            }
            Err(error) => {
                snapshot.restore(self);
                self.undo = saved_undo;
                Err(error)
            }
        }
    }

    /// Atomically revert to the most recent undo checkpoint. Returns its label.
    pub fn undo(&mut self) -> Option<String> {
        let current = WorkbookSnapshot::capture(self);
        let (label, target) = self.undo.undo(current)?;
        target.restore(self);
        Some(label)
    }

    /// Atomically reapply the most recently undone checkpoint. Returns its label.
    pub fn redo(&mut self) -> Option<String> {
        let current = WorkbookSnapshot::capture(self);
        let (label, target) = self.undo.redo(current)?;
        target.restore(self);
        Some(label)
    }

    /// True when at least one undo checkpoint is available.
    pub fn can_undo(&self) -> bool {
        self.undo.can_undo()
    }

    /// True when at least one redo checkpoint is available.
    pub fn can_redo(&self) -> bool {
        self.undo.can_redo()
    }

    /// Number of stored undo checkpoints.
    pub fn undo_depth(&self) -> usize {
        self.undo.undo_depth()
    }

    /// Number of stored redo checkpoints.
    pub fn redo_depth(&self) -> usize {
        self.undo.redo_depth()
    }

    /// Discard all undo and redo checkpoints.
    pub fn clear_undo_history(&mut self) {
        self.undo.clear();
    }

    /// Copy a rectangular cell range to another location, shifting relative
    /// formula references by the destination offset.
    ///
    /// `source_first..=source_last` must be a valid non-reversed range and the
    /// destination must fit inside the worksheet grid. Absolute `$` anchors are
    /// preserved, out-of-bounds shifted references become `#REF!`, and copied
    /// formula cells lose their cached results. Only explicit source and
    /// destination cells are visited, so a large empty range never allocates a
    /// dense rectangle. Validation is replaced inside the destination, even
    /// when the source has none. Any error leaves the workbook unchanged.
    pub fn copy_cells(
        &mut self,
        source_sheet: usize,
        source_first: CellAddr,
        source_last: CellAddr,
        dest_sheet: usize,
        dest_first: CellAddr,
    ) -> Result<()> {
        self.ensure_sheet_index(source_sheet)?;
        self.ensure_sheet_index(dest_sheet)?;
        if source_first.row() > source_last.row() || source_first.column() > source_last.column() {
            return Err(Error::Conflict(
                "copy source range must not be reversed".to_owned(),
            ));
        }
        let row_count = source_last.row() - source_first.row() + 1;
        let column_count = source_last.column() - source_first.column() + 1;
        dest_first
            .row()
            .checked_add(row_count - 1)
            .filter(|row| *row <= CellAddr::MAX_ROW)
            .ok_or_else(|| {
                Error::Conflict(
                    "copy destination would extend past the worksheet row limit".to_owned(),
                )
            })?;
        dest_first
            .column()
            .checked_add(column_count - 1)
            .filter(|column| *column <= CellAddr::MAX_COLUMN)
            .ok_or_else(|| {
                Error::Conflict(
                    "copy destination would extend past the worksheet column limit".to_owned(),
                )
            })?;
        let row_offset = i64::from(dest_first.row()) - i64::from(source_first.row());
        let column_offset = i64::from(dest_first.column()) - i64::from(source_first.column());
        let dest_last_row = dest_first.row() + row_count - 1;
        let dest_last_column = dest_first.column() + column_count - 1;
        // Snapshot only explicit source cells inside the rectangle. A large
        // empty copy range therefore costs O(existing cells), never a dense
        // `rows * columns` allocation.
        let mut source_cells: Vec<(u32, u32, Cell)> = Vec::new();
        {
            let sheet = self.sheets.get(source_sheet).ok_or_else(|| {
                Error::Conflict(format!("sheet index {source_sheet} does not exist"))
            })?;
            for (&row_index, row) in sheet.rows.range(source_first.row()..=source_last.row()) {
                for (&column, cell) in row
                    .cells
                    .range(source_first.column()..=source_last.column())
                {
                    source_cells.push((
                        row_index - source_first.row(),
                        column - source_first.column(),
                        cell.clone(),
                    ));
                }
            }
        }
        let mut candidate = self.clone_without_undo();
        let mut dirty: Vec<CellAddr> = Vec::new();
        // Clear destination cells whose corresponding source cell is blank,
        // walking only rows/cells that actually exist in the destination.
        {
            let sheet = candidate.sheets.get_mut(dest_sheet).ok_or_else(|| {
                Error::Conflict(format!("sheet index {dest_sheet} does not exist"))
            })?;
            let mut rows_to_remove = Vec::new();
            for (&row_index, row) in sheet.rows.range_mut(dest_first.row()..=dest_last_row) {
                let mut to_clear = Vec::new();
                for &column in row
                    .cells
                    .range(dest_first.column()..=dest_last_column)
                    .map(|(column, _)| column)
                {
                    let rel_row = row_index - dest_first.row();
                    let rel_column = column - dest_first.column();
                    let present = source_cells
                        .binary_search_by_key(&(rel_row, rel_column), |(row, column, _)| {
                            (*row, *column)
                        })
                        .is_ok();
                    if !present {
                        to_clear.push(column);
                    }
                }
                for column in to_clear {
                    if row.cells.remove(&column).is_some() {
                        let cleared = CellAddr::new(row_index, column)?;
                        candidate.calc.array_anchors.remove(&(dest_sheet, cleared));
                        dirty.push(cleared);
                    }
                }
                if row.cells.is_empty() && row_has_no_attributes(&row.open) {
                    rows_to_remove.push(row_index);
                }
            }
            for row_index in rows_to_remove {
                sheet.rows.remove(&row_index);
            }
        }
        for (rel_row, rel_column, mut cell) in source_cells {
            let source_address = CellAddr::new(
                source_first.row() + rel_row,
                source_first.column() + rel_column,
            )?;
            let dest_address =
                CellAddr::new(dest_first.row() + rel_row, dest_first.column() + rel_column)?;
            let source_is_array = self
                .calc
                .array_anchors
                .contains_key(&(source_sheet, source_address));
            if let Some(formula) = &cell.formula {
                let shifted = shift_formula_references(formula, row_offset, column_offset)?;
                if shifted.chars().count() > MAX_FORMULA_CHARS {
                    return Err(Error::Conflict(format!(
                        "copied formula at {dest_address} exceeds \
                         {MAX_FORMULA_CHARS} characters"
                    )));
                }
                cell.formula = Some(shifted);
                cell.cached = None;
                if source_is_array {
                    candidate
                        .calc
                        .array_anchors
                        .insert((dest_sheet, dest_address), None);
                } else {
                    candidate
                        .calc
                        .array_anchors
                        .remove(&(dest_sheet, dest_address));
                }
            } else {
                candidate
                    .calc
                    .array_anchors
                    .remove(&(dest_sheet, dest_address));
            }
            let sheet = candidate.sheets.get_mut(dest_sheet).ok_or_else(|| {
                Error::Conflict(format!("sheet index {dest_sheet} does not exist"))
            })?;
            let row = sheet.rows.entry(dest_address.row()).or_default();
            row.cells.insert(dest_address.column(), cell);
            dirty.push(dest_address);
        }
        for address in dirty {
            candidate.calc.mark_cell(dest_sheet, address);
        }
        // Full-cell paste replaces validation, including where the source has none.
        // Read the original rules from self even when the rectangles overlap.
        candidate.ensure_sheet_rule_vecs_len(candidate.sheets.len());
        let dest_last = CellAddr::new(dest_last_row, dest_last_column)?;
        for rule in std::mem::take(&mut candidate.data_validations[dest_sheet]) {
            let remaining = subtract_sqref(&rule.sqref, dest_first, dest_last)?;
            if !remaining.is_empty() {
                candidate.add_data_validation(dest_sheet, reanchor_validation(rule, remaining)?)?;
            }
        }
        for rule in self.data_validations(source_sheet) {
            let clipped = clip_and_shift_sqref(
                &rule.sqref,
                source_first,
                source_last,
                row_offset,
                column_offset,
            )?;
            if !clipped.is_empty() {
                candidate
                    .add_data_validation(dest_sheet, reanchor_validation(rule.clone(), clipped)?)?;
            }
        }
        let src_cfs: Vec<ConditionalFormatRule> = self
            .conditional_formats
            .get(source_sheet)
            .cloned()
            .unwrap_or_default();
        for rule in src_cfs {
            let clipped = clip_and_shift_sqref(
                &rule.sqref,
                source_first,
                source_last,
                row_offset,
                column_offset,
            )?;
            if clipped.is_empty() {
                continue;
            }
            let (d_row, d_col) = match (rule.sqref.first(), clipped.first()) {
                (Some((src_anchor, _)), Some((dst_anchor, _))) => (
                    i64::from(dst_anchor.row()) - i64::from(src_anchor.row()),
                    i64::from(dst_anchor.column()) - i64::from(src_anchor.column()),
                ),
                _ => (row_offset, column_offset),
            };
            let mut copied = rule;
            copied.sqref = clipped;
            match &mut copied.kind {
                conditional_format::CfRuleKind::Expression { formula } => {
                    *formula = shift_copied_rule_formula(formula, d_row, d_col, false)?;
                }
                conditional_format::CfRuleKind::CellIs { formulas, .. } => {
                    for formula in formulas.iter_mut() {
                        *formula = shift_copied_rule_formula(formula, d_row, d_col, false)?;
                    }
                }
                conditional_format::CfRuleKind::ContainsText { .. }
                | conditional_format::CfRuleKind::NotContainsText { .. }
                | conditional_format::CfRuleKind::BeginsWith { .. }
                | conditional_format::CfRuleKind::EndsWith { .. } => {}
            }
            copied.validate()?;
            let list = &mut candidate.conditional_formats[dest_sheet];
            if list.len() >= conditional_format::MAX_CF_RULES_PER_SHEET {
                return Err(Error::LimitExceeded(format!(
                    "sheet {dest_sheet} exceeds {} conditional formatting rules",
                    conditional_format::MAX_CF_RULES_PER_SHEET
                )));
            }
            let total_sqref: usize = list.iter().map(|r| r.sqref.len()).sum();
            if total_sqref.saturating_add(copied.sqref.len())
                > validation::MAX_SQREF_RANGES_PER_SHEET
            {
                return Err(Error::LimitExceeded(format!(
                    "sheet {dest_sheet} exceeds {} total conditional formatting sqref ranges",
                    validation::MAX_SQREF_RANGES_PER_SHEET
                )));
            }
            let next_id = list
                .iter()
                .map(|r| r.id)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| {
                    Error::Conflict("conditional format rule id space exhausted".to_owned())
                })?;
            copied.id = next_id;
            list.push(copied);
        }
        candidate.invalidate_pivots();
        candidate.drop_caches_on_save = true;
        candidate.full_calc_on_load = true;
        candidate.after_edit()?;
        let saved_undo = std::mem::take(&mut self.undo);
        *self = candidate;
        self.undo = saved_undo;
        Ok(())
    }

    /// Formula cache and calculation hints as they would be written now.
    pub(crate) fn write_hints(&self) -> (bool, bool) {
        // An imported workbook can be edited and saved before its first
        // graph build. Manual mode retains stale display values for these readers.
        if !self.drop_caches_on_save && (self.calc.sheet_layout_changed || self.calc.format_changed)
        {
            let affected = |formula: &str| {
                let upper = formula.to_ascii_uppercase();
                (self.calc.format_changed && upper.contains("CELL("))
                    || (self.calc.sheet_layout_changed
                        && ["SHEET(", "SHEETS(", "INFO(", "INDIRECT("]
                            .iter()
                            .any(|name| upper.contains(name)))
            };
            if self
                .sheets
                .iter()
                .flat_map(Sheet::cells)
                .any(|(_, cell)| cell.formula.as_deref().is_some_and(affected))
                || self
                    .all_defined_names()
                    .map_or(true, |names| names.iter().any(|n| affected(&n.formula)))
            {
                return (self.calc.mode != Some(crate::CalcMode::Manual), true);
            }
        }
        (
            self.drop_caches_on_save && self.calc.mode != Some(crate::CalcMode::Manual),
            self.full_calc_on_load,
        )
    }
}

/// Translate surviving templates in the owning sheet's context, even when
/// the grid edit only affects a qualified reference to a different sheet.
fn translate_table_formulas(
    table: &mut TableDef,
    formula_sheet: &str,
    edited_sheet: &str,
    edit: GridEdit,
) -> Result<()> {
    // Inserting immediately after a header moves the old first formula down
    // but leaves the template anchored at the top of the expanded body.
    let reanchor = match edit {
        GridEdit::InsertRows { at, count }
            if formula_sheet == edited_sheet
                && table.header_row_count > 0
                && table.data_start_row() == Some(at) =>
        {
            -i64::from(count)
        }
        _ => 0,
    };
    for column in &mut table.columns {
        for (template, offset) in [
            (&mut column.calculated_column_formula, reanchor),
            (&mut column.totals_row_formula, 0),
        ] {
            let Some(text) = template else { continue };
            let (mut translated, _) =
                translate_formula_references(text, Some(formula_sheet), edited_sheet, edit)?;
            if offset != 0 {
                translated = shift_formula_references(&translated, offset, 0)?;
            }
            if translated.chars().count() > MAX_FORMULA_CHARS {
                return Err(Error::Conflict(format!(
                    "table {:?}: translated formula exceeds {MAX_FORMULA_CHARS} characters",
                    table.name
                )));
            }
            *text = translated;
        }
    }
    Ok(())
}

/// Rename only table identifiers immediately before a structured selector.
/// Consume complete selectors so escaped brackets and column names stay intact.
fn rewrite_table_references(text: &str, renames: &BTreeMap<String, String>) -> Result<String> {
    use crate::formula::{
        identifier_run_end, is_unquoted_sheet_char, parse_quoted_qualifier, skip_double_quoted,
    };

    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    let mut pos = 0;
    while let Some(ch) = text[pos..].chars().next() {
        match ch {
            '"' => pos = skip_double_quoted(text, pos)?,
            '\'' => pos = parse_quoted_qualifier(text, pos)?.1,
            '[' => pos = table::parse_unqualified_structured_ref_at(text, pos)?.1,
            _ if is_unquoted_sheet_char(ch) => {
                let end = identifier_run_end(text, pos);
                if text[end..].starts_with('[') {
                    let name = &text[pos..end];
                    if let Some(replacement) = renames.get(&name.to_lowercase()) {
                        out.push_str(&text[start..pos]);
                        out.push_str(replacement);
                        start = end;
                    }
                    pos = table::parse_qualified_structured_ref(text, name, end)?.1;
                } else {
                    pos = end;
                }
            }
            _ => pos += ch.len_utf8(),
        }
    }
    out.push_str(&text[start..]);
    Ok(out)
}

/// Keep the strips above and below each intersection and the two sides
/// alongside it. No cell enumeration, even for whole-sheet validation.
fn subtract_sqref(
    sqref: &[(CellAddr, CellAddr)],
    first: CellAddr,
    last: CellAddr,
) -> Result<Vec<(CellAddr, CellAddr)>> {
    let mut remaining = Vec::new();
    for &(start, end) in sqref {
        let top = start.row().max(first.row());
        let bottom = end.row().min(last.row());
        let left = start.column().max(first.column());
        let right = end.column().min(last.column());
        if top > bottom || left > right {
            remaining.push((start, end));
            continue;
        }
        if start.row() < top {
            remaining.push((start, CellAddr::new(top - 1, end.column())?));
        }
        if start.column() < left {
            remaining.push((
                CellAddr::new(top, start.column())?,
                CellAddr::new(bottom, left - 1)?,
            ));
        }
        if end.column() > right {
            remaining.push((
                CellAddr::new(top, right + 1)?,
                CellAddr::new(bottom, end.column())?,
            ));
        }
        if end.row() > bottom {
            remaining.push((CellAddr::new(bottom + 1, start.column())?, end));
        }
    }
    Ok(remaining)
}

/// Relative bounds are based on the first range, even for multi-range rules.
fn reanchor_validation(
    mut rule: DataValidationRule,
    ranges: Vec<(CellAddr, CellAddr)>,
) -> Result<DataValidationRule> {
    if let (Some(&(old, _)), Some(&(new, _))) = (rule.sqref.first(), ranges.first()) {
        if old != new {
            let rows = i64::from(new.row()) - i64::from(old.row());
            let cols = i64::from(new.column()) - i64::from(old.column());
            for formula in [&mut rule.formula1, &mut rule.formula2]
                .into_iter()
                .flatten()
            {
                *formula = shift_copied_rule_formula(formula, rows, cols, true)?;
            }
        }
    }
    rule.sqref = ranges;
    Ok(rule)
}

/// Clip `sqref` rectangles to `source_first..=source_last` and translate them
/// by `(row_offset, column_offset)`.
fn clip_and_shift_sqref(
    sqref: &[(CellAddr, CellAddr)],
    source_first: CellAddr,
    source_last: CellAddr,
    row_offset: i64,
    column_offset: i64,
) -> Result<Vec<(CellAddr, CellAddr)>> {
    let mut clipped = Vec::new();
    for &(start, end) in sqref {
        let ov_r0 = start.row().max(source_first.row());
        let ov_r1 = end.row().min(source_last.row());
        let ov_c0 = start.column().max(source_first.column());
        let ov_c1 = end.column().min(source_last.column());
        if ov_r0 <= ov_r1 && ov_c0 <= ov_c1 {
            let dst_r0 = (i64::from(ov_r0) + row_offset) as u32;
            let dst_r1 = (i64::from(ov_r1) + row_offset) as u32;
            let dst_c0 = (i64::from(ov_c0) + column_offset) as u32;
            let dst_c1 = (i64::from(ov_c1) + column_offset) as u32;
            clipped.push((
                CellAddr::new(dst_r0, dst_c0)?,
                CellAddr::new(dst_r1, dst_c1)?,
            ));
        }
    }
    Ok(clipped)
}

/// Shift formula references inside a copied DV or CF rule, skipping inline DV
/// list literals and preserving a leading `=`.
fn shift_copied_rule_formula(
    formula: &str,
    row_offset: i64,
    column_offset: i64,
    is_validation: bool,
) -> Result<String> {
    if is_validation && validation::is_inline_list_literal(formula) {
        return Ok(formula.to_owned());
    }
    let has_leading_eq = formula.trim_start().starts_with('=');
    let body = formula.trim().trim_start_matches('=');
    let shifted = match shift_formula_references(body, row_offset, column_offset) {
        Ok(s) => s,
        // A validation bound must never be carried to a different anchor unchanged
        // when its relative references could not be translated.
        Err(error) if is_validation => return Err(error),
        Err(_) => return Ok(formula.to_owned()),
    };
    let out = if has_leading_eq {
        format!("={shifted}")
    } else {
        shifted
    };
    if out.chars().count() > MAX_FORMULA_CHARS {
        return Err(Error::Conflict(format!(
            "copied rule formula exceeds {MAX_FORMULA_CHARS} characters"
        )));
    }
    Ok(out)
}

/// Extend rule `sqref` rectangles whose bottom edge sits at a table's old
/// data end row when new rows are appended directly beneath the data region.
fn expand_sqref_for_table_row<'a>(
    sqrefs: impl Iterator<Item = &'a mut Vec<(CellAddr, CellAddr)>>,
    old_data_end: u32,
    col_start: u32,
    col_end: u32,
    count: u32,
) {
    for sqref in sqrefs {
        for (start, end) in sqref.iter_mut() {
            if end.row() == old_data_end && start.column() >= col_start && end.column() <= col_end {
                if let Ok(new_end) = CellAddr::new(
                    end.row().saturating_add(count).min(CellAddr::MAX_ROW),
                    end.column(),
                ) {
                    *end = new_end;
                }
            }
        }
    }
}

/// True for a preserved `<row>` start tag without any attributes, i.e. an
/// empty `<row>` or `<row/>` created only as a container for cells.
fn row_has_no_attributes(open: &str) -> bool {
    let Some(inner) = open.strip_prefix("<row") else {
        return false;
    };
    let inner = inner.trim_end_matches('>').trim_end_matches('/');
    inner.trim().is_empty()
}

/// SpreadsheetML built-ins (§18.2.5). Other names under _xlnm. stay reserved.
fn is_builtin_defined_name(name: &str) -> bool {
    [
        "_xlnm.Consolidate_Area",
        "_xlnm.Auto_Open",
        "_xlnm.Auto_Close",
        "_xlnm.Extract",
        "_xlnm.Database",
        "_xlnm.Criteria",
        "_xlnm.Print_Area",
        "_xlnm.Print_Titles",
        "_xlnm.Recorder",
        "_xlnm.Data_Form",
        "_xlnm.Auto_Activate",
        "_xlnm.Auto_Deactivate",
        "_xlnm.Sheet_Title",
        "_xlnm._FilterDatabase",
    ]
    .iter()
    .any(|builtin| name.eq_ignore_ascii_case(builtin))
}

/// Validate a user-supplied worksheet name against Excel's rules.
pub fn validate_sheet_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Invalid(
            "worksheet name must not be empty".to_owned(),
        ));
    }
    if name.chars().count() > MAX_SHEET_NAME_CHARS {
        return Err(Error::Invalid(format!(
            "worksheet name {name:?} exceeds {MAX_SHEET_NAME_CHARS} characters"
        )));
    }
    if name.trim().is_empty() {
        return Err(Error::Invalid(
            "worksheet name must not be only whitespace".to_owned(),
        ));
    }
    if name.starts_with('\'') || name.ends_with('\'') {
        return Err(Error::Invalid(format!(
            "worksheet name {name:?} must not start or end with an apostrophe"
        )));
    }
    for character in name.chars() {
        if matches!(character, ':' | '\\' | '/' | '?' | '*' | '[' | ']') || character.is_control() {
            return Err(Error::Invalid(format!(
                "worksheet name {name:?} contains a character Excel forbids"
            )));
        }
    }
    if !is_xml_safe_text(name) {
        return Err(Error::Invalid(format!(
            "worksheet name {name:?} contains an XML-unsafe character"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(a1: &str) -> CellAddr {
        CellAddr::from_a1(a1).unwrap_or_else(|error| panic!("bad test address: {error}"))
    }

    #[test]
    fn calculated_column_fills_body_and_shifts_appends_from_first_row() -> Result<()> {
        let mut book = Workbook::new();
        book.set_cell_value(0, addr("A1"), CellValue::Text("Qty".into()))?;
        book.set_cell_value(0, addr("C1"), CellValue::Text("Amount".into()))?;
        for row in 2..=4 {
            book.set_cell_value(0, CellAddr::new(row, 1)?, CellValue::Number(row.into()))?;
        }
        book.add_table(0, "Sales", addr("A1"), addr("C5"), 1, 1, true)?;
        book.set_table_totals_function("Sales", "Amount", TotalsRowFunction::Sum)?;
        book.set_table_calculated_column_formula("Sales", "Amount", "=[@Qty]*10")?;
        for row in 2..=4 {
            assert_eq!(
                book.evaluate_cell(0, CellAddr::new(row, 3)?)?,
                CellValue::Number(f64::from(row) * 10.0)
            );
        }
        assert_eq!(book.evaluate_cell(0, addr("C5"))?, CellValue::Number(90.0));
        book.set_table_calculated_column_formula("Sales", "Amount", "=A2*B2+$A2+B$2+$A$2")?;
        assert_eq!(book.append_table_row("Sales", &[])?, 5);
        for (at, expected) in [
            ("C4", "A4*B4+$A4+B$2+$A$2"),
            ("C5", "A5*B5+$A5+B$2+$A$2"),
            ("C6", "SUBTOTAL(109,Sales[Amount])"),
        ] {
            assert_eq!(
                book.cell(0, addr(at)).and_then(|c| c.formula.as_deref()),
                Some(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn delete_sheet_checks_table_templates_even_when_cells_are_overridden() -> Result<()> {
        let mut book = Workbook::new();
        let rates = book.add_sheet("Rates")?;
        let fees = book.add_sheet("Fees")?;
        book.add_table(0, "Sales", addr("A1"), addr("B3"), 1, 1, true)?;
        book.set_table_calculated_column_formula("Sales", "Column2", "Rates!$A$1")?;
        book.set_cell_value(0, addr("B2"), CellValue::Number(7.0))?;
        let column = &mut book.tables[0].columns[1];
        column.totals_row_function = TotalsRowFunction::Custom;
        column.totals_row_formula = Some("Fees!$A$1".into());

        let before = book.to_bytes()?;
        for index in [rates, fees] {
            assert!(matches!(book.delete_sheet(index), Err(Error::Conflict(_))));
            assert_eq!(book.to_bytes()?, before);
        }
        assert_eq!(book.append_table_row("Sales", &[])?, 3);
        assert_eq!(
            book.cell(0, addr("B3")).and_then(|c| c.formula.as_deref()),
            Some("Rates!$A$1")
        );
        book.delete_sheet(0)?;
        Ok(())
    }

    #[test]
    fn grid_edits_translate_table_templates_before_append() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Rates")?;
        book.add_table(0, "Sales", addr("A1"), addr("C4"), 1, 1, true)?;
        book.set_table_calculated_column_formula("Sales", "Column3", "A2*B2+Rates!$A$1")?;
        let total = "SUM(A2:A3)+Rates!$A$1";
        book.set_formula(0, addr("C4"), total)?;
        let column = &mut book.tables[0].columns[2];
        column.totals_row_function = TotalsRowFunction::Custom;
        column.totals_row_formula = Some(total.into());

        book.insert_rows(0, 1, 1)?;
        book.insert_columns(1, 1, 1)?;
        let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
        let column = &book.tables()[0].columns[2];
        assert_eq!(
            column.calculated_column_formula.as_deref(),
            Some("A3*B3+Rates!$B$1")
        );
        assert_eq!(
            column.totals_row_formula.as_deref(),
            Some("SUM(A3:A4)+Rates!$B$1")
        );
        assert_eq!(book.append_table_row("Sales", &[])?, 5);
        for (cell, expected) in [("C3", "A3*B3+Rates!$B$1"), ("C5", "A5*B5+Rates!$B$1")] {
            assert_eq!(
                book.cell(0, addr(cell)).and_then(|c| c.formula.as_deref()),
                Some(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn calculated_template_stays_at_the_first_data_row_when_the_body_changes() -> Result<()> {
        let mut book = Workbook::new();
        book.add_table(0, "Sales", addr("A1"), addr("B4"), 1, 0, false)?;
        book.set_table_calculated_column_formula("Sales", "Column2", "$A2+A$1")?;
        book.insert_rows(0, 2, 1)?;
        assert_eq!(
            book.tables()[0].columns[1]
                .calculated_column_formula
                .as_deref(),
            Some("$A2+A$1")
        );
        book.delete_rows(0, 2, 2)?;
        assert_eq!(book.append_table_row("Sales", &[])?, 4);
        assert_eq!(
            book.cell(0, addr("B4")).and_then(|c| c.formula.as_deref()),
            Some("$A4+A$1")
        );
        Ok(())
    }

    #[test]
    fn grid_edit_rolls_back_when_an_unfilled_template_grows_too_long() -> Result<()> {
        let mut book = Workbook::new();
        book.add_table(0, "Lines", addr("B8"), addr("B8"), 1, 0, false)?;
        let formula = format!("A9+\"{}\"", "x".repeat(MAX_FORMULA_CHARS - 5));
        book.set_table_calculated_column_formula("Lines", "Column1", &formula)?;
        let before = book.tables()[0].clone();
        assert!(matches!(book.insert_rows(0, 1, 1), Err(Error::Conflict(_))));
        assert_eq!(book.tables()[0], before);
        Ok(())
    }

    #[test]
    fn totals_formula_without_a_totals_row_is_validated_before_mutation() -> Result<()> {
        let mut book = Workbook::new();
        let header = "Q".repeat(MAX_FORMULA_CHARS);
        book.set_cell_value(0, addr("A1"), CellValue::Text(header.clone()))?;
        book.add_table(0, "Lines", addr("A1"), addr("A2"), 1, 0, false)?;
        let before = book.to_bytes()?;
        assert!(matches!(
            book.set_table_totals_function("Lines", &header, TotalsRowFunction::Sum),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(book.to_bytes()?, before);
        Workbook::from_bytes(&before)?;
        Ok(())
    }

    #[test]
    fn inserted_formulas_and_totals_fail_atomically_in_every_mode() -> Result<()> {
        for mode in [
            None,
            Some(crate::CalcMode::Manual),
            Some(crate::CalcMode::Automatic),
            Some(crate::CalcMode::AutomaticExceptTables),
        ] {
            let mut book = Workbook::new();
            let header = "Q".repeat(MAX_FORMULA_CHARS);
            book.set_cell_value(0, addr("A8"), CellValue::Text(header.clone()))?;
            book.add_table(0, "Lines", addr("A8"), addr("B9"), 1, 1, true)?;
            book.set_table_totals_function("Lines", &header, TotalsRowFunction::Custom)?;
            book.set_formula(0, addr("A9"), "D9+1")?;
            book.set_number_format(0, addr("A9"), "0.00")?;
            let formula = format!("A9&\"{}\"", "x".repeat(MAX_FORMULA_CHARS - 5));
            book.set_table_calculated_column_formula("Lines", "Column2", &formula)?;
            book.recalculate()?;
            if let Some(mode) = mode {
                book.set_calc_mode(mode)?;
            }
            book.set_cell_value(0, addr("D9"), CellValue::Number(7.0))?;
            book.save_undo_point("before failed edits");
            let before = book.to_bytes()?;
            let tables = book.tables().to_vec();
            let report = book.last_recalc_report().cloned();
            let pending = book.dirty_cells()?;
            let total = book.cell(0, addr("A9")).cloned();
            for _ in 0..2 {
                // The generated SUBTOTAL exceeds the formula limit.
                assert!(matches!(
                    book.set_table_totals_function("Lines", &header, TotalsRowFunction::Sum),
                    Err(Error::Unsupported(_))
                ));
                assert_eq!(book.tables(), tables);
                assert_eq!(book.cell(0, addr("A9")), total.as_ref());
                // B9 fits exactly. Copying the template to B10 adds a digit.
                assert!(matches!(book.insert_rows(0, 9, 2), Err(Error::Conflict(_))));
                assert_eq!(book.tables(), tables);
                assert_eq!(book.cell(0, addr("A9")), total.as_ref());
                assert!(book.cell(0, addr("B9")).is_none());
                assert!(book.cell(0, addr("B10")).is_none());
                assert_eq!(book.to_bytes()?, before);
                assert_eq!(book.dirty_cells()?, pending);
                assert_eq!(book.last_recalc_report(), report.as_ref());
                assert_eq!(book.undo_depth(), 1);
            }
            book.insert_rows(0, 9, 1)?;
            assert_eq!(
                book.cell(0, addr("B9")).and_then(|c| c.formula.as_ref()),
                Some(&formula)
            );
            assert_eq!(book.tables()[0].totals_row(), Some(10));
            assert_eq!(book.undo().as_deref(), Some("before failed edits"));
            assert_eq!(book.to_bytes()?, before);
        }
        Ok(())
    }

    #[test]
    fn append_skips_overridden_templates_but_fills_other_expanding_tables() -> Result<()> {
        let mut book = Workbook::new();
        book.add_table(0, "Lines", addr("A8"), addr("B10"), 1, 1, true)?;
        let formula = format!("A9&\"{}\"", "x".repeat(MAX_FORMULA_CHARS - 5));
        book.set_table_calculated_column_formula("Lines", "Column2", &formula)?;
        book.add_table(0, "Other", addr("D8"), addr("E9"), 1, 0, false)?;
        book.set_table_calculated_column_formula("Other", "Column2", "D9*2")?;
        let before = book.to_bytes()?;
        assert!(matches!(
            book.append_table_row("Lines", &[]),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(book.to_bytes()?, before);
        assert_eq!(
            book.append_table_row("Lines", &[CellValue::Empty, CellValue::Number(8.0)])?,
            10
        );
        assert_eq!(
            book.cell(0, addr("B10")).map(|c| &c.value),
            Some(&CellValue::Number(8.0))
        );
        assert_eq!(
            book.cell(0, addr("E10")).and_then(|c| c.formula.as_deref()),
            Some("D10*2")
        );
        assert_eq!(book.tables()[0].totals_row(), Some(11));
        Ok(())
    }

    #[test]
    fn sparse_insert_preflights_the_combined_calculated_columns() -> Result<()> {
        let limits = Limits::default();
        for (text, rows) in [
            ("1".to_owned(), limits.max_cells / 2 + 1),
            (
                format!("\"{}\"", "x".repeat(4094)),
                limits.max_part_bytes / 8192 + 1,
            ),
        ] {
            let mut book = Workbook::new();
            for (name, col) in [("LeftItems", "A1"), ("RightItems", "C1")] {
                book.add_table(0, name, addr(col), addr(col), 1, 0, false)?;
                book.set_table_calculated_column_formula(name, "Column1", &text)?;
            }
            let before = book.to_bytes()?;
            assert!(matches!(
                book.insert_rows(0, 2, rows as u32),
                Err(Error::LimitExceeded(_))
            ));
            assert_eq!(book.to_bytes()?, before);
            assert_eq!(book.sheets()[0].cell_count(), 0);
            book.insert_rows(0, 2, 1)?;
            assert_eq!(book.sheets()[0].cell_count(), 2);
        }
        Ok(())
    }

    #[test]
    fn oversized_append_leaves_table_and_sheet_unchanged() -> Result<()> {
        for totals in [0, 1] {
            let mut book = Workbook::new();
            book.add_table(0, "Sales", addr("A1"), addr("B3"), 1, totals, true)?;
            book.set_cell_value(0, addr("D3"), CellValue::Number(7.0))?;
            let before = book.tables()[0].clone();
            let values = vec![CellValue::Number(2.0); 3];
            assert!(matches!(
                book.append_table_row("Sales", &values),
                Err(Error::Conflict(_))
            ));
            assert_eq!(book.tables()[0], before);
            assert_eq!(book.evaluate_cell(0, addr("D3"))?, CellValue::Number(7.0));
            assert!(book.cell(0, addr("A3")).is_none());
            assert!(book.cell(0, addr("A4")).is_none());
        }
        Ok(())
    }

    #[test]
    fn disabling_totals_clears_only_the_generated_formula_and_keeps_style() -> Result<()> {
        let mut book = Workbook::new();
        book.add_table(0, "Sales", addr("A1"), addr("B3"), 1, 1, false)?;
        book.set_number_format(0, addr("B3"), "0.00")?;
        let style = book.cell_format(0, addr("B3"));
        for name in ["Column1", "Column2"] {
            book.set_table_totals_function("Sales", name, TotalsRowFunction::Sum)?;
        }
        let label = CellValue::Text("Total".into());
        book.set_cell_value(0, addr("A3"), label.clone())?;
        book.recalculate()?;
        for name in ["Column1", "Column2"] {
            book.set_table_totals_function("Sales", name, TotalsRowFunction::None)?;
        }
        let book = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(book.evaluate_cell(0, addr("A3"))?, label);
        assert_eq!(book.cell_format(0, addr("B3")), style);
        let cell = book.cell(0, addr("B3")).expect("styled blank");
        assert!(cell.formula.is_none() && cell.cached.is_none() && cell.value.is_empty());
        let column = &book.tables()[0].columns[1];
        assert_eq!(column.totals_row_function, TotalsRowFunction::None);
        assert!(column.totals_row_formula.is_none());
        Ok(())
    }

    #[test]
    fn calculated_column_rolls_back_if_a_later_formula_grows_too_long() -> Result<()> {
        let mut book = Workbook::new();
        book.add_table(0, "Lines", addr("B8"), addr("B10"), 1, 0, false)?;
        book.set_cell_value(0, addr("B9"), CellValue::Number(7.0))?;
        let formula = format!("A9+\"{}\"", "x".repeat(MAX_FORMULA_CHARS - 5));
        assert!(book
            .set_table_calculated_column_formula("Lines", "Column1", &formula)
            .is_err());
        assert_eq!(book.evaluate_cell(0, addr("B9"))?, CellValue::Number(7.0));
        assert!(book.tables()[0].columns[0]
            .calculated_column_formula
            .is_none());
        Ok(())
    }

    #[test]
    fn copied_tables_own_their_formulas_and_references_after_reopen() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Orders")?;
        book.add_sheet("Other")?;
        book.set_cell_value(0, addr("A1"), CellValue::Text("Qty".into()))?;
        book.set_cell_value(0, addr("A2"), CellValue::Number(2.0))?;
        book.add_table(0, "Sales", addr("A1"), addr("B3"), 1, 1, true)?;
        book.add_table(1, "Sales_2", addr("A1"), addr("A2"), 1, 0, false)?;
        book.set_table_calculated_column_formula("Sales", "Column2", "Sales[@Qty]*10")?;
        book.set_table_totals_function("Sales", "Column2", TotalsRowFunction::Sum)?;
        book.set_formula(0, addr("D1"), "SUM(sALES[[#Data],[Qty]])")?;
        book.set_formula(0, addr("D2"), r#""Sales[Qty]""#)?;
        book.set_scoped_defined_name("LocalQty", "Sales[Qty]", Some(0))?;
        book.set_defined_name("GlobalQty", "Sales[Qty]")?;
        let copy = book.copy_sheet(0, Some("Backup"))?;
        book.set_cell_value(copy, addr("A2"), CellValue::Number(7.0))?;
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        let sales = reopened.table_by_name("Sales").expect("original");
        let backup = reopened.table_by_name("Sales_3").expect("copy");
        assert_ne!(sales.id, backup.id);
        assert_ne!(sales.part, backup.part);
        assert_eq!(backup.sheet_index, copy);
        assert_eq!(
            reopened
                .table_by_name("Sales_2")
                .expect("other")
                .sheet_index,
            2
        );
        assert_eq!(
            backup.columns[1].calculated_column_formula.as_deref(),
            Some("Sales_3[@Qty]*10")
        );
        assert_eq!(
            backup.columns[1].totals_row_formula.as_deref(),
            Some("SUBTOTAL(109,Sales_3[Column2])")
        );
        assert_eq!(
            reopened
                .defined_name_in_scope("LocalQty", Some(copy))?
                .as_deref(),
            Some("Sales_3[Qty]")
        );
        assert_eq!(
            reopened.defined_name("GlobalQty")?.as_deref(),
            Some("Sales[Qty]")
        );
        assert_eq!(
            reopened.evaluate_cell(0, addr("D1"))?,
            CellValue::Number(2.0)
        );
        assert_eq!(
            reopened.evaluate_cell(copy, addr("D1"))?,
            CellValue::Number(7.0)
        );
        assert_eq!(
            reopened.evaluate_cell(copy, addr("D2"))?,
            CellValue::Text("Sales[Qty]".into())
        );
        assert_eq!(
            reopened.evaluate_cell(copy, addr("B3"))?,
            CellValue::Number(70.0)
        );
        Ok(())
    }

    fn whole_rule(first: &str, last: &str, low: &str, high: &str) -> DataValidationRule {
        DataValidationRule {
            sqref: vec![(addr(first), addr(last))],
            kind: validation::ValidationType::Whole,
            operator: validation::ValidationOperator::Between,
            error_style: validation::ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some(low.into()),
            formula2: Some(high.into()),
            error_title: None,
            error_message: None,
            show_error_message: true,
        }
    }

    #[test]
    fn deleting_first_rule_row_preserves_relative_predicates() -> Result<()> {
        use crate::conditional_format::{CfRuleKind, CfStyle};

        let mut book = Workbook::new();
        book.set_cell_value(0, addr("A3"), CellValue::Number(1.0))?;
        book.set_cell_value(0, addr("A4"), CellValue::Number(-1.0))?;
        let mut rule = whole_rule("B2", "B4", "=A2>0", "0");
        rule.kind = validation::ValidationType::CustomFormula;
        rule.formula2 = None;
        book.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                rule.sqref.clone(),
                1,
                false,
                CfRuleKind::Expression {
                    formula: "=A2>0".into(),
                },
                CfStyle::default(),
            ),
        )?;
        book.add_data_validation(0, rule)?;
        book.delete_rows(0, 2, 1)?;

        let bounds = vec![(addr("B2"), addr("B3"))];
        assert_eq!(book.data_validations(0)[0].sqref, bounds);
        assert_eq!(book.conditional_formats(0)[0].sqref, bounds);
        assert_eq!(
            book.data_validations(0)[0].formula1.as_deref(),
            Some("=A2>0")
        );
        for (target, accepted) in [("B2", true), ("B3", false)] {
            let result = book.validate_cell_input(0, addr(target), &CellValue::Number(1.0))?;
            assert_eq!(result.is_allowed(), accepted);
            let format = book.evaluate_conditional_formatting(0, addr(target))?;
            assert_eq!(!format.matched_rules.is_empty(), accepted);
        }
        Ok(())
    }

    #[test]
    fn deleting_first_range_rebases_both_bounds_at_next_original_target() -> Result<()> {
        use crate::conditional_format::{CfOperator, CfRuleKind, CfStyle};

        let mut book = Workbook::new();
        let mut rule = whole_rule("B2", "B2", "=C2+$A2", "C$1");
        rule.sqref.push((addr("D4"), addr("E5")));
        book.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                rule.sqref.clone(),
                1,
                false,
                CfRuleKind::CellIs {
                    operator: CfOperator::Between,
                    formulas: vec!["=C2+$A2".into(), "C$1".into()],
                },
                CfStyle::default(),
            ),
        )?;
        book.add_data_validation(0, rule)?;
        book.delete_columns(0, 2, 1)?;
        let rule = &book.data_validations(0)[0];
        assert_eq!(rule.sqref, vec![(addr("C4"), addr("D5"))]);
        assert_eq!(rule.formula1.as_deref(), Some("=D4+$A4"));
        assert_eq!(rule.formula2.as_deref(), Some("D$1"));
        assert_eq!(
            book.conditional_formats(0)[0].kind,
            CfRuleKind::CellIs {
                operator: CfOperator::Between,
                formulas: vec!["=D4+$A4".into(), "D$1".into()],
            }
        );
        Ok(())
    }

    #[test]
    fn failed_rule_rebase_rolls_back_the_grid_edit() -> Result<()> {
        let mut book = Workbook::new();
        let rule = whole_rule("B2", "B4", "A2", "SUM(C2:D2#)");
        book.add_data_validation(0, rule.clone())?;
        book.set_cell_value(0, addr("A2"), CellValue::Number(5.0))?;
        assert!(matches!(
            book.delete_rows(0, 2, 1),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(book.data_validations(0), &[rule]);
        assert_eq!(book.evaluate_cell(0, addr("A2"))?, CellValue::Number(5.0));
        Ok(())
    }

    #[test]
    fn full_paste_replaces_validation_and_keeps_surrounding_cells() -> Result<()> {
        let mut book = Workbook::new();
        book.add_data_validation(0, whole_rule("A1", "A1", "1", "5"))?;
        book.add_data_validation(0, whole_rule("B1", "D3", "10", "20"))?;
        book.copy_cells(0, addr("A1"), addr("A1"), 0, addr("B1"))?;
        let three = CellValue::Number(3.0);
        assert_eq!(
            book.validate_cell_input(0, addr("B1"), &three)?,
            ValidationResult::Valid
        );
        assert!(matches!(
            book.validate_cell_input(0, addr("B1"), &CellValue::Number(12.0))?,
            ValidationResult::Rejected(_)
        ));
        book.copy_cells(0, addr("F1"), addr("F1"), 0, addr("C2"))?;
        assert_eq!(
            book.validate_cell_input(0, addr("C2"), &three)?,
            ValidationResult::Valid
        );
        for cell in ["C1", "B2", "D2", "C3"] {
            assert!(matches!(
                book.validate_cell_input(0, addr(cell), &three)?,
                ValidationResult::Rejected(_)
            ));
        }
        Ok(())
    }

    #[test]
    fn overlapping_paste_reanchors_both_validation_bounds() -> Result<()> {
        let mut book = Workbook::new();
        book.add_data_validation(0, whole_rule("B2", "B4", "=C2", "=$D2"))?;
        book.copy_cells(0, addr("B3"), addr("B4"), 0, addr("B1"))?;
        assert_eq!(
            book.data_validations(0),
            &[
                whole_rule("B3", "B4", "=C3", "=$D3"),
                whole_rule("B1", "B2", "=C1", "=$D1"),
            ]
        );
        Ok(())
    }

    #[test]
    fn validation_fragment_limit_rejects_paste_atomically() -> Result<()> {
        let mut book = Workbook::new();
        let mut rule = whole_rule("A1", "A3", "1", "5");
        let width = validation::MAX_SQREF_RANGES_PER_RULE as u32;
        for column in 2..=width {
            rule.sqref
                .push((CellAddr::new(1, column)?, CellAddr::new(3, column)?));
        }
        book.add_data_validation(0, rule.clone())?;
        book.set_cell_value(0, addr("A2"), CellValue::Number(3.0))?;
        assert!(matches!(
            book.copy_cells(0, addr("A4"), CellAddr::new(4, width)?, 0, addr("A2")),
            Err(Error::LimitExceeded(_))
        ));
        assert_eq!(book.data_validations(0), &[rule]);
        assert_eq!(book.evaluate_cell(0, addr("A2"))?, CellValue::Number(3.0));
        Ok(())
    }

    #[test]
    fn standalone_r_remains_a_workbook_defined_name() -> Result<()> {
        let mut book = Workbook::new();
        book.set_defined_name("R", "=SUM(A1:B2)")?;
        assert_eq!(book.defined_name("r")?.as_deref(), Some("SUM(A1:B2)"));
        Ok(())
    }

    #[test]
    fn builtin_print_names_round_trip_in_sheet_scope() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        let print_names = [
            ("_xlnm.Print_Area", "Data!$A$1:$B$2"),
            ("_xlnm.Print_Titles", "Data!$1:$1"),
        ];
        for (name, formula) in print_names {
            book.set_scoped_defined_name(name, formula, Some(0))?;
        }
        assert!(matches!(
            book.set_scoped_defined_name("_XLNM.Print_Area", "Missing!A1", Some(0)),
            Err(Error::Unsupported(_))
        ));
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        for (name, formula) in print_names {
            assert_eq!(reopened.defined_name(name)?, None);
            assert_eq!(
                reopened.defined_name_in_scope(name, Some(0))?.as_deref(),
                Some(formula)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_and_reserved_names_are_rejected_in_both_scopes() -> Result<()> {
        let mut book = Workbook::new();
        for name in [
            "c",
            "R1",
            "C1",
            "RC",
            "R1C1",
            "R2C3",
            "r1C1",
            "R2c",
            "rc3",
            "bad name",
            "_xlnm.",
            "_xlnm.Print_Area.extra",
            "_xlfn.Sum",
        ] {
            assert!(book.set_defined_name(name, "1").is_err(), "{name}");
            assert!(
                book.set_scoped_defined_name(name, "1", Some(0)).is_err(),
                "{name}"
            );
        }
        assert!(book.all_defined_names()?.is_empty());
        book.set_defined_name("RC_Total", "1")?;
        Ok(())
    }

    #[test]
    fn active_sheet_follows_its_object_across_insert_copy_and_move() {
        let Ok(mut workbook) = Workbook::with_sheet_name("A") else {
            panic!("test workbook must be created");
        };
        for name in ["B", "C"] {
            assert!(workbook.add_sheet(name).is_ok());
        }
        assert!(workbook.set_active_sheet(1).is_ok());
        assert_eq!(workbook.active_sheet().map(Sheet::name), Some("B"));
        // Insert before active: B shifts right.
        assert!(workbook.insert_sheet(0, "Intro").is_ok());
        assert_eq!(workbook.active_sheet().map(Sheet::name), Some("B"));
        // Copy A after A: B shifts right.
        assert!(workbook.copy_sheet(1, None).is_ok());
        assert_eq!(workbook.active_sheet().map(Sheet::name), Some("B"));
        // Move active sheet to the end.
        let names: Vec<String> = workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name().to_owned())
            .collect();
        let active = workbook.active_sheet_index();
        assert_eq!(names.get(active).map(String::as_str), Some("B"));
        let last = workbook.sheet_count() - 1;
        assert!(workbook.move_sheet(active, last).is_ok());
        assert_eq!(workbook.active_sheet_index(), last);
        assert_eq!(workbook.active_sheet().map(Sheet::name), Some("B"));
        // Move an earlier sheet past active: active follows its object leftwards.
        assert!(workbook.move_sheet(0, last).is_ok());
        assert_eq!(workbook.active_sheet().map(Sheet::name), Some("B"));
    }

    #[test]
    fn date_and_number_value_types_reconcile_with_formats() {
        let Ok(mut workbook) = Workbook::with_sheet_name("Data") else {
            panic!("test workbook must be created");
        };
        let cell = addr("A1");
        assert!(workbook
            .set_cell_value(
                0,
                cell,
                CellValue::Date(
                    ExcelDate::from_ymd(2026, 12, 23).unwrap_or_else(|_| panic!("date"))
                )
            )
            .is_ok());
        assert!(workbook
            .cell_format(0, cell)
            .is_some_and(|format| format.number_format == DEFAULT_DATE_FORMAT));
        // Changing to a plain number clears only the incompatible date format.
        assert!(workbook
            .set_cell_value(0, cell, CellValue::Number(12.5))
            .is_ok());
        assert_eq!(
            workbook.cell(0, cell).map(|c| c.value.clone()),
            Some(CellValue::Number(12.5))
        );
        assert!(workbook
            .cell_format(0, cell)
            .is_some_and(|format| format.number_format == "General"));
        // Formatting an empty cell creates an explicit empty styled cell.
        let empty = addr("B2");
        let format = CellFormat::general()
            .with_bold()
            .with_number_format("0.00%");
        assert!(workbook.set_cell_format(0, empty, &format).is_ok());
        assert_eq!(
            workbook.cell(0, empty).map(|c| c.value.clone()),
            Some(CellValue::Empty)
        );
        assert!(workbook
            .cell_format(0, empty)
            .is_some_and(|resolved| resolved.bold && resolved.number_format == "0.00%"));
    }

    #[test]
    fn evaluate_cell_returns_empty_and_literal_without_formula() {
        let mut workbook = Workbook::with_sheet_name("Data").expect("workbook");
        assert_eq!(
            workbook.evaluate_cell(0, addr("A1")).expect("empty"),
            CellValue::Empty
        );
        workbook
            .set_cell_value(0, addr("B2"), CellValue::Number(42.5))
            .expect("number");
        assert_eq!(
            workbook.evaluate_cell(0, addr("B2")).expect("literal"),
            CellValue::Number(42.5)
        );
    }

    #[test]
    fn copy_sheet_rewrites_formulas_and_copy_range_clears_and_validates_limits() {
        let mut workbook = Workbook::with_sheet_name("Src").expect("workbook");
        workbook
            .set_cell_value(0, addr("A1"), CellValue::Number(10.0))
            .expect("A1");
        workbook
            .set_formula(0, addr("B1"), "=Src!A1+1")
            .expect("B1 formula");
        let copy_idx = workbook.copy_sheet(0, Some("Dst")).expect("copy_sheet");
        assert_eq!(
            workbook
                .cell(copy_idx, addr("B1"))
                .and_then(|c| c.formula.as_deref()),
            Some("'Dst'!A1+1")
        );

        // Copy range clearing destination cells and removing empty destination row.
        workbook
            .set_cell_value(0, addr("D5"), CellValue::Number(99.0))
            .expect("D5");
        workbook
            .copy_cells(0, addr("C1"), addr("C1"), 0, addr("D5"))
            .expect("clear dest via empty source");
        assert!(workbook.cell(0, addr("D5")).is_none());

        // Destination extending past MAX_COLUMN fails with Conflict.
        let overflow = workbook.copy_cells(0, addr("A1"), addr("B1"), 0, addr("XFD1"));
        assert!(matches!(overflow, Err(Error::Conflict(_))), "{overflow:?}");

        // Shifted formula growing beyond MAX_FORMULA_CHARS fails with Conflict.
        let fit_terms = MAX_FORMULA_CHARS / 3;
        let long_formula = std::iter::repeat_n("A1", fit_terms)
            .collect::<Vec<_>>()
            .join("+");
        assert!(long_formula.len() <= MAX_FORMULA_CHARS);
        let mut wb2 = Workbook::with_sheet_name("Limit").expect("wb2");
        wb2.set_formula(0, addr("A1"), &format!("={long_formula}"))
            .expect("set max-length formula");
        let err = wb2.copy_cells(0, addr("A1"), addr("A1"), 0, addr("B10"));
        assert!(matches!(err, Err(Error::Conflict(_))), "{err:?}");
    }
}
