//! Atomic bounded Undo/Redo snapshot history for [`Workbook`] (C05, #1077).
//!
//! Snapshots capture the complete workbook state (sheets, cells, styles,
//! tables, data validations, conditional formatting rules, scoped defined
//! names, and calculation state) excluding the undo/redo stacks themselves so
//! history never nests exponentially and every undo/redo swap is atomic.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::conditional_format::ConditionalFormatRule;
use crate::model::{ExtraPart, Sheet, Workbook, WorkbookMeta};
use crate::recalc::CalcState;
use crate::styles::StyleTable;
use crate::table::TableDef;
use crate::validation::DataValidationRule;

/// Maximum undo snapshots retained per workbook.
pub(crate) const MAX_UNDO_DEPTH: usize = 64;

/// Complete authoritative workbook state captured in one undo/redo frame.
#[derive(Clone, Debug)]
pub(crate) struct WorkbookSnapshot {
    pub(crate) sheets: Vec<Sheet>,
    pub(crate) active: usize,
    pub(crate) meta: WorkbookMeta,
    pub(crate) styles: StyleTable,
    pub(crate) extras: Vec<ExtraPart>,
    pub(crate) style_rel_id: Option<String>,
    pub(crate) shared_rel_id: Option<String>,
    pub(crate) theme_rels: Vec<(String, String)>,
    pub(crate) sheet_indexed_metadata: bool,
    pub(crate) drop_caches_on_save: bool,
    pub(crate) full_calc_on_load: bool,
    pub(crate) calc: CalcState,
    pub(crate) tables: Vec<TableDef>,
    pub(crate) data_validations: Vec<Vec<DataValidationRule>>,
    pub(crate) conditional_formats: Vec<Vec<ConditionalFormatRule>>,
}

impl WorkbookSnapshot {
    /// Capture the current workbook state (excluding undo/redo stacks).
    pub(crate) fn capture(workbook: &Workbook) -> Self {
        Self {
            sheets: workbook.sheets.clone(),
            active: workbook.active,
            meta: workbook.meta.clone(),
            styles: workbook.styles.clone(),
            extras: workbook.extras.clone(),
            style_rel_id: workbook.style_rel_id.clone(),
            shared_rel_id: workbook.shared_rel_id.clone(),
            theme_rels: workbook.theme_rels.clone(),
            sheet_indexed_metadata: workbook.sheet_indexed_metadata,
            drop_caches_on_save: workbook.drop_caches_on_save,
            full_calc_on_load: workbook.full_calc_on_load,
            calc: workbook.calc.clone(),
            tables: workbook.tables.clone(),
            data_validations: workbook.data_validations.clone(),
            conditional_formats: workbook.conditional_formats.clone(),
        }
    }

    /// Atomically install this snapshot into `workbook`, leaving its undo/redo
    /// stacks untouched.
    pub(crate) fn restore(self, workbook: &mut Workbook) {
        workbook.sheets = self.sheets;
        workbook.active = self.active;
        workbook.meta = self.meta;
        workbook.styles = self.styles;
        workbook.extras = self.extras;
        workbook.style_rel_id = self.style_rel_id;
        workbook.shared_rel_id = self.shared_rel_id;
        workbook.theme_rels = self.theme_rels;
        workbook.sheet_indexed_metadata = self.sheet_indexed_metadata;
        workbook.drop_caches_on_save = self.drop_caches_on_save;
        workbook.full_calc_on_load = self.full_calc_on_load;
        workbook.calc = self.calc;
        workbook.tables = self.tables;
        workbook.data_validations = self.data_validations;
        workbook.conditional_formats = self.conditional_formats;
    }
}

/// One labeled undo/redo entry.
#[derive(Clone, Debug)]
struct UndoEntry {
    label: String,
    snapshot: Arc<WorkbookSnapshot>,
}

/// Bounded undo/redo stack stored on [`Workbook`].
#[derive(Clone, Debug, Default)]
pub(crate) struct UndoHistory {
    undo_stack: VecDeque<UndoEntry>,
    redo_stack: Vec<UndoEntry>,
}

impl UndoHistory {
    pub(crate) fn push_checkpoint(&mut self, label: String, snapshot: WorkbookSnapshot) {
        if self.undo_stack.len() >= MAX_UNDO_DEPTH {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(UndoEntry {
            label,
            snapshot: Arc::new(snapshot),
        });
        self.redo_stack.clear();
    }

    pub(crate) fn undo(&mut self, current: WorkbookSnapshot) -> Option<(String, WorkbookSnapshot)> {
        let entry = self.undo_stack.pop_back()?;
        let label = entry.label.clone();
        self.redo_stack.push(UndoEntry {
            label: entry.label,
            snapshot: Arc::new(current),
        });
        Some((label, Arc::unwrap_or_clone(entry.snapshot)))
    }

    pub(crate) fn redo(&mut self, current: WorkbookSnapshot) -> Option<(String, WorkbookSnapshot)> {
        let entry = self.redo_stack.pop()?;
        let label = entry.label.clone();
        if self.undo_stack.len() >= MAX_UNDO_DEPTH {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(UndoEntry {
            label: entry.label,
            snapshot: Arc::new(current),
        });
        Some((label, Arc::unwrap_or_clone(entry.snapshot)))
    }

    pub(crate) fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub(crate) fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub(crate) fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    pub(crate) fn redo_depth(&self) -> usize {
        self.redo_stack.len()
    }

    pub(crate) fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}
