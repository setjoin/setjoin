//! Preflight an explicit, single-sheet PDF layout before allocating page grids.
//! Bind the sheet index to the caller's selection. Use [parse_print_area] for
//! raw input before reversed corners or sheet qualifiers can be discarded.
//! [export_checked_pdf] runs admission and export on the same borrowed inputs.
//!
//! Counts include hidden positions and empty cells. Fit-to-pages can shrink
//! further, so these are upper bounds. Cell text and PDF bytes have separate
//! costs outside this layout budget.

#![forbid(unsafe_code)]

use crate::formula::parse_cell_ref_at;
use crate::print_pdf::{
    export_workbook_pdf, whole_page_slots, CellRange, Orientation, PageNumbering, PdfExport,
    PrintPdfError as Error, PrintSettings, Scaling,
};
use crate::{validate_sheet_name, CellAddr, Workbook};

/// Excel's manual break ceiling per direction, applied before filtering.
pub const MAX_BREAKS_PER_AXIS: usize = 1_026;
/// Local rendering limits, inclusive, even for very small cell sizes.
pub const MAX_REPEAT_ROWS: u32 = 256;
pub const MAX_REPEAT_COLUMNS: u32 = 64;
const MAX_TEMPLATE_BYTES: usize = 1_024;
const MIN_SCALE: f64 = 0.001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrintBudget {
    pub pages_down: usize,
    pub pages_across: usize,
    pub pages: usize,
    /// Grid positions across all pages, including intersections of titles.
    pub printed_cells: usize,
}

/// A single local A1 cell or ordered rectangle with optional absolute anchors.
/// The worksheet is selected separately. Reject unions, 3D and external refs.
pub fn parse_print_area(text: &str) -> Result<CellRange, Error> {
    fn corner(text: &str) -> Result<CellAddr, Error> {
        let token = parse_cell_ref_at(text, 0)
            .filter(|token| token.end == text.len())
            .ok_or_else(|| Error::Invalid("expected local A1 address".into()))?;
        Ok(CellAddr::new(token.row, token.column)?)
    }

    // Two $XFD$1048576 endpoints and a colon. Never trim untrusted text.
    if text.len() > 25 || !text.is_ascii() {
        return Err(Error::Invalid("invalid print area".into()));
    }
    let Some((first, last)) = text.split_once(':') else {
        let cell = corner(text)?;
        return Ok(CellRange::new(cell, cell));
    };
    let start = corner(first)?;
    let end = corner(last)?;
    if start.row() > end.row() || start.column() > end.column() {
        return Err(Error::Invalid("reversed print area".into()));
    }
    Ok(CellRange::new(start, end))
}

fn check_text(text: &str, max_bytes: usize) -> Result<(), Error> {
    if text.len() > max_bytes {
        return Err(Error::LimitExceeded("print layout text".into()));
    }
    if text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{206f}'
            )
    }) {
        return Err(Error::Invalid("unsafe print layout text".into()));
    }
    Ok(())
}

fn check_sheet(name: &str) -> Result<(), Error> {
    check_text(name, 31 * 4)?;
    if name.contains('!') || validate_sheet_name(name).is_err() {
        return Err(Error::Invalid("expected local worksheet name".into()));
    }
    Ok(())
}

fn check_templates(settings: &PrintSettings, sheet: &str) -> Result<(), Error> {
    for text in [&settings.header_template, &settings.footer_template]
        .into_iter()
        .flatten()
    {
        check_text(text, MAX_TEMPLATE_BYTES)?;
        // Page numbers have at most five digits. Only {sheet} can grow.
        let extra = sheet.len().saturating_sub("{sheet}".len());
        let expanded = text
            .matches("{sheet}")
            .count()
            .checked_mul(extra)
            .and_then(|n| n.checked_add(text.len()));
        if expanded.is_none_or(|n| n > MAX_TEMPLATE_BYTES) {
            return Err(Error::LimitExceeded("expanded header or footer".into()));
        }
    }
    if let Some(source) = &settings.source_binding {
        check_text(&source.sha256, 256)?;
        if source.sha256.trim().is_empty() {
            return Err(Error::Invalid("missing print source identity".into()));
        }
        for value in [&source.label, &source.revision].into_iter().flatten() {
            check_text(value, 256)?;
        }
    }
    Ok(())
}

fn overflow() -> Error {
    Error::LimitExceeded("print layout expansion".into())
}

struct Axis<'a> {
    first: u32,
    last: u32,
    repeat: Option<(u32, u32)>,
    breaks: &'a [u32],
    extent: f64,
    item_size: f64,
}

impl Axis<'_> {
    /// Body positions strictly before a boundary, excluding the intersection
    /// with the title band. Titles can also lie entirely outside the area.
    fn body_before(&self, boundary: u32) -> Result<u32, Error> {
        let mut count = boundary.checked_sub(self.first).ok_or_else(overflow)?;
        if let Some((first, last)) = self.repeat {
            let start = first.max(self.first);
            let end = boundary.min(last.checked_add(1).ok_or_else(overflow)?);
            count = count
                .checked_sub(end.saturating_sub(start))
                .ok_or_else(overflow)?;
        }
        Ok(count)
    }

    fn capacity(&self, repeated: u32, body: u32, scale: f64) -> Option<u32> {
        let size = self.item_size * scale;
        if !size.is_normal() || size <= 0.0 || self.extent <= 0.0 {
            return None;
        }
        let slots = whole_page_slots(self.extent, size);
        let capacity = slots.checked_sub(repeated as usize)?;
        if body > 0 && capacity == 0 {
            return None;
        }
        Some(capacity.clamp(1, body.max(1) as usize) as u32)
    }

    fn pages(&self, body: u32, capacity: u32) -> Result<u32, Error> {
        let mut pages = 0u32;
        let mut previous = 0u32;
        for &at in self.breaks {
            if !(self.first..=self.last).contains(&at)
                || self.repeat.is_some_and(|(lo, hi)| (lo..=hi).contains(&at))
            {
                return Err(Error::Invalid("break outside print body".into()));
            }
            let offset = self.body_before(at)?;
            if offset <= previous {
                return Err(Error::Invalid(
                    "breaks must split ordered body items".into(),
                ));
            }
            let length = offset.checked_sub(previous).ok_or_else(overflow)?;
            pages = pages
                .checked_add(length.div_ceil(capacity))
                .ok_or_else(overflow)?;
            previous = offset;
        }
        let tail = body.checked_sub(previous).ok_or_else(overflow)?;
        Ok(pages
            .checked_add(tail.div_ceil(capacity))
            .ok_or_else(overflow)?
            .max(1))
    }

    fn budget(
        &self,
        grid_max: u32,
        repeat_max: u32,
        scale: f64,
        fit: Option<u32>,
    ) -> Result<(usize, usize), Error> {
        let repeated = match self.repeat {
            None => 0,
            Some((first, last)) if first > 0 && first <= last && last <= grid_max => last
                .checked_sub(first)
                .and_then(|n| n.checked_add(1))
                .ok_or_else(overflow)?,
            Some(_) => return Err(Error::Invalid("invalid print title span".into())),
        };
        if repeated > repeat_max {
            return Err(Error::LimitExceeded("print title span".into()));
        }
        let end = self.last.checked_add(1).ok_or_else(overflow)?;
        let body = self.body_before(end)?;
        let capacity = |scale| {
            self.capacity(repeated, body, scale)
                .ok_or_else(|| Error::Layout("invalid or unprintable dimensions".into()))
        };
        let pages = if let Some(target) = fit {
            // Fit must be possible at minimum scale and can never enlarge
            // beyond 100%. A loose target need not consume the whole budget.
            if self.pages(body, capacity(MIN_SCALE)?)? > target {
                return Err(Error::Layout("unattainable fit-to-pages target".into()));
            }
            match self.capacity(repeated, body, 1.0) {
                Some(n) => target.min(self.pages(body, n)?),
                None => target.min(body.max(1)),
            }
        } else {
            self.pages(body, capacity(scale)?)?
        };
        let rendered = pages
            .checked_mul(repeated)
            .and_then(|n| n.checked_add(body))
            .ok_or_else(overflow)?;
        Ok((
            usize::try_from(pages).map_err(|_| overflow())?,
            usize::try_from(rendered).map_err(|_| overflow())?,
        ))
    }
}

/// Check an explicit print area on the selected worksheet. The active sheet
/// is allowed only if it matches the selection. Limits may tighten the PDF
/// defaults. Breaks are strictly increasing, before noninitial body items.
/// Work is linear in the break counts, with no per-cell or per-page buffers.
pub fn admit_print_area(
    workbook: &Workbook,
    sheet: usize,
    settings: &PrintSettings,
) -> Result<PrintBudget, Error> {
    let hard = PrintSettings::default();
    if !(1..=hard.max_pages).contains(&settings.max_pages)
        || !(1..=hard.max_printed_cells).contains(&settings.max_printed_cells)
    {
        return Err(Error::Invalid("invalid print budget".into()));
    }
    let selected = workbook
        .sheet(sheet)
        .ok_or_else(|| Error::Invalid("unknown print sheet".into()))?;
    check_sheet(selected.name())?;
    let resolved = match &settings.sheet_name {
        Some(name) => {
            check_sheet(name)?;
            workbook.sheet_index(name)
        }
        None => Some(workbook.active_sheet_index()),
    };
    if resolved != Some(sheet) {
        return Err(Error::Invalid("print sheet mismatch".into()));
    }
    let area = settings
        .area
        .ok_or_else(|| Error::Invalid("missing print area".into()))?;
    if settings.row_breaks.len() > MAX_BREAKS_PER_AXIS
        || settings.column_breaks.len() > MAX_BREAKS_PER_AXIS
    {
        return Err(Error::LimitExceeded("manual page breaks".into()));
    }
    check_templates(settings, selected.name())?;

    let m = settings.margins;
    if [m.left, m.right, m.top, m.bottom, m.header, m.footer]
        .iter()
        .any(|v| !v.is_finite() || *v < 0.0)
        || m.header > m.top
        || m.footer > m.bottom
        || (m.header == 0.0
            && (settings.header_template.is_some()
                || settings.page_numbering == PageNumbering::Header))
        || (m.footer == 0.0
            && (settings.footer_template.is_some()
                || settings.page_numbering == PageNumbering::Footer))
    {
        return Err(Error::Layout("invalid page margins".into()));
    }
    let (scale, wide, tall) = match settings.scaling {
        Scaling::Percent(p) if (0.1..=1_000.0).contains(&p) => (p / 100.0, None, None),
        Scaling::FitToPages { wide, tall } if wide.is_some() || tall.is_some() => (1.0, wide, tall),
        _ => return Err(Error::Layout("invalid print scale".into())),
    };
    if !settings.font_size.is_normal()
        || settings.font_size <= 0.0
        || !(settings.font_size * scale).is_normal()
    {
        return Err(Error::Layout("invalid print font size".into()));
    }
    let (w, h) = settings.paper.dimensions();
    let (width, height) = match settings.orientation {
        Orientation::Portrait => (w, h),
        Orientation::Landscape => (h, w),
    };
    let rows = Axis {
        first: area.start().row(),
        last: area.end().row(),
        repeat: settings.repeat_rows,
        breaks: &settings.row_breaks,
        extent: height - m.top - m.bottom,
        item_size: settings.row_height,
    };
    let columns = Axis {
        first: area.start().column(),
        last: area.end().column(),
        repeat: settings.repeat_columns,
        breaks: &settings.column_breaks,
        extent: width - m.left - m.right,
        item_size: settings.column_width,
    };
    let (pages_down, rendered_rows) =
        rows.budget(CellAddr::MAX_ROW, MAX_REPEAT_ROWS, scale, tall)?;
    let (pages_across, rendered_columns) =
        columns.budget(CellAddr::MAX_COLUMN, MAX_REPEAT_COLUMNS, scale, wide)?;
    let pages = pages_down.checked_mul(pages_across).ok_or_else(overflow)?;
    if pages > settings.max_pages {
        return Err(Error::LimitExceeded("expanded page count".into()));
    }
    let printed_cells = rendered_rows
        .checked_mul(rendered_columns)
        .ok_or_else(overflow)?;
    if printed_cells > settings.max_printed_cells {
        return Err(Error::LimitExceeded("expanded print cells".into()));
    }
    Ok(PrintBudget {
        pages_down,
        pages_across,
        pages,
        printed_cells,
    })
}

/// Admit before entering the PDF renderer, which retains its exact layout checks.
pub fn export_checked_pdf(
    workbook: &Workbook,
    sheet: usize,
    settings: &PrintSettings,
) -> Result<PdfExport, Error> {
    admit_print_area(workbook, sheet, settings)?;
    export_workbook_pdf(workbook, settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::print_pdf::{Margins, PaperSize, SourceBinding};
    use crate::CellValue;

    fn layout(area: &str) -> Result<PrintSettings, Error> {
        // Letter minus the default margins fits four rows and four columns.
        Ok(PrintSettings {
            area: Some(parse_print_area(area)?),
            paper: PaperSize::Letter,
            column_width: 135.0,
            row_height: 180.0,
            ..Default::default()
        })
    }

    #[test]
    fn local_a1_bounds_are_checked_before_normalization() -> Result<(), Error> {
        let last = parse_print_area("$XFD$1048576")?;
        assert_eq!(last.start(), CellAddr::new(1_048_576, 16_384)?);
        assert_eq!(last.end(), last.start());
        assert_eq!(parse_print_area("$A$1:$XFD$1048576")?.end(), last.end());
        for bad in [
            "",
            "A0",
            "A1048577",
            "XFE1",
            "1",
            "A",
            "B1:A2",
            "A2:B1",
            "A1:",
            "A1:B2:C3",
            "A1,B1",
            "A1\n",
            "\u{202e}A1",
            "A1\u{2028}",
            "A1\u{2029}",
            "Sheet1!A1",
            "A1:Other!B2",
            "'[Book]Sheet'!A1",
            "S1:S2!B2",
        ] {
            assert!(parse_print_area(bad).is_err(), "{bad:?}");
        }
        let book = Workbook::new();
        assert_eq!(
            admit_print_area(&book, 0, &layout("XFD1048576")?)?.printed_cells,
            1
        );
        assert!(matches!(
            admit_print_area(&book, 0, &layout("A1:XFD1048576")?),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn scope_and_policy_apply_even_to_one_cell() -> Result<(), Error> {
        let mut book = Workbook::new();
        let other = book.add_sheet("Other")?;
        let mut settings = layout("A1")?;
        assert!(admit_print_area(&book, usize::MAX, &settings).is_err());
        assert!(admit_print_area(&book, other, &settings).is_err());
        for name in [
            "Other",
            "[Book]Sheet1",
            "Sheet1!A1",
            "Sheet1:Other",
            "Sheet1\u{061c}",
        ] {
            settings.sheet_name = Some(name.into());
            assert!(admit_print_area(&book, 0, &settings).is_err());
        }
        settings.sheet_name = Some("sHeEt1".into());
        admit_print_area(&book, 0, &settings)?;
        for invalid in [0, usize::MAX] {
            assert!(admit_print_area(
                &book,
                0,
                &PrintSettings {
                    max_pages: invalid,
                    ..settings.clone()
                }
            )
            .is_err());
            assert!(admit_print_area(
                &book,
                0,
                &PrintSettings {
                    max_printed_cells: invalid,
                    ..settings.clone()
                }
            )
            .is_err());
        }
        settings.area = None;
        assert!(export_checked_pdf(&book, 0, &settings).is_err());
        Ok(())
    }

    #[test]
    fn manual_segments_round_up_separately_and_titles_repeat_on_every_page() -> Result<(), Error> {
        let mut book = Workbook::new();
        book.set_cell_value(0, CellAddr::new(1, 1)?, CellValue::Number(1.0))?;
        let mut settings = PrintSettings {
            repeat_rows: Some((1, 1)),
            repeat_columns: Some((1, 1)),
            row_breaks: vec![4],
            column_breaks: vec![4],
            max_pages: 12,
            max_printed_cells: 117,
            ..layout("A1:G10")?
        };
        // Row segments 2+7 and column segments 2+4 at body capacity 3.
        let budget = admit_print_area(&book, 0, &settings)?;
        assert_eq!(
            budget,
            PrintBudget {
                pages_down: 4,
                pages_across: 3,
                pages: 12,
                printed_cells: 117,
            }
        );
        let pdf = export_checked_pdf(&book, 0, &settings)?;
        assert_eq!(pdf.page_count(), budget.pages);
        assert_eq!(pdf.diagnostics.printed_cells, 12);
        settings.max_pages = 11;
        assert!(matches!(
            admit_print_area(&book, 0, &settings),
            Err(Error::LimitExceeded(_))
        ));
        settings.max_pages = 12;
        settings.max_printed_cells = 116;
        assert!(matches!(
            admit_print_area(&book, 0, &settings),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn titles_outside_partial_and_all_repeated_are_charged_once_per_page() -> Result<(), Error> {
        let book = Workbook::new();
        let mut settings = PrintSettings {
            repeat_rows: Some((1, 2)),
            repeat_columns: Some((2, 3)),
            ..layout("C3:E6")?
        };
        // Rows 3..6 plus two titles twice. Columns D:E plus two titles once.
        assert_eq!(admit_print_area(&book, 0, &settings)?.printed_cells, 32);
        settings.area = Some(parse_print_area("B1:C2")?);
        let budget = admit_print_area(&book, 0, &settings)?;
        assert_eq!((budget.pages, budget.printed_cells), (1, 4));
        settings.repeat_rows = Some((1, 5));
        assert!(admit_print_area(&book, 0, &settings).is_err());
        Ok(())
    }

    #[test]
    fn invalid_or_oversized_titles_and_breaks_fail_closed() -> Result<(), Error> {
        let book = Workbook::new();
        let mut settings = layout("B2:G9")?;
        for span in [(0, 1), (5, 4), (1, 257), (1_048_576, 1_048_577)] {
            settings.repeat_rows = Some(span);
            assert!(admit_print_area(&book, 0, &settings).is_err());
        }
        settings.repeat_rows = Some((2, 3));
        for span in [(0, 1), (3, 2), (1, 65), (16_384, 16_385)] {
            settings.repeat_columns = Some(span);
            assert!(admit_print_area(&book, 0, &settings).is_err());
        }
        settings.repeat_columns = Some((2, 3));
        for breaks in [
            vec![0],
            vec![1],
            vec![3],
            vec![4],
            vec![6, 6],
            vec![6, 5],
            vec![10],
        ] {
            settings.row_breaks = breaks.clone();
            assert!(admit_print_area(&book, 0, &settings).is_err());
            settings.row_breaks.clear();
            settings.column_breaks = breaks;
            assert!(admit_print_area(&book, 0, &settings).is_err());
            settings.column_breaks.clear();
        }
        settings.row_breaks = vec![5; MAX_BREAKS_PER_AXIS + 1];
        assert!(matches!(
            admit_print_area(&book, 0, &settings),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn break_ceiling_is_inclusive_before_expansion() -> Result<(), Error> {
        let book = Workbook::new();
        let mut settings = PrintSettings {
            row_breaks: (2..=1027).collect(),
            ..layout("A1:A1028")?
        };
        assert_eq!(admit_print_area(&book, 0, &settings)?.pages, 1027);
        settings.row_breaks.push(1028);
        assert!(matches!(
            admit_print_area(&book, 0, &settings),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn exact_percent_fit_counts_each_title_row_once_per_page() -> Result<(), Error> {
        let mut book = Workbook::new();
        for (row, text) in [(1, "Header"), (50, "Last"), (51, "Next"), (97, "End")] {
            book.set_cell_value(0, CellAddr::new(row, 1)?, CellValue::Text(text.into()))?;
        }
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        // Letter has 720 pt available. At 80%, 50 rows of 18 pt fit exactly,
        // leaving 47 body rows per page after the three repeated titles.
        let mut settings = PrintSettings {
            row_height: 18.0,
            repeat_rows: Some((1, 3)),
            scaling: Scaling::Percent(80.0),
            max_pages: 2,
            max_printed_cells: 100,
            ..layout("A1:A97")?
        };
        let budget = admit_print_area(&reopened, 0, &settings)?;
        assert_eq!((budget.pages_down, budget.printed_cells), (2, 100));
        let pdf = export_checked_pdf(&reopened, 0, &settings)?;
        assert_eq!(pdf.page_count(), 2);
        assert_eq!(pdf.diagnostics.printed_cells, 5);
        assert!(pdf.diagnostics.overflows.is_empty());
        let document = String::from_utf8_lossy(&pdf.bytes);
        let (first, second) = document.split_once("(Page 1 of 2)").expect("first footer");
        assert!(first.contains("(Header)") && first.contains("(Last)"));
        assert!(second.contains("(Header)"));
        assert!(second.contains("(Next)") && second.contains("(End)"));

        settings.row_height = 18.001;
        assert!(matches!(
            admit_print_area(&reopened, 0, &settings),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn exact_fit_at_minimum_scale_keeps_the_last_body_item() -> Result<(), Error> {
        // A Letter page has 540 x 720 pt available. At minimum scale,
        // 7,500 columns of 72 pt or 3,600 rows of 200 pt fit exactly.
        for (rows, columns) in [(1, 7_500), (3_600, 1)] {
            let mut book = Workbook::new();
            let first = CellAddr::new(1, 1)?;
            let last = CellAddr::new(rows, columns)?;
            book.set_cell_value(0, first, CellValue::Text("Title".into()))?;
            book.set_cell_value(0, last, CellValue::Text("Tail".into()))?;
            let settings = PrintSettings {
                area: Some(CellRange::new(first, last)),
                paper: PaperSize::Letter,
                row_height: 200.0,
                repeat_rows: Some((1, 1)),
                repeat_columns: Some((1, 1)),
                scaling: Scaling::fit_to_pages(1, 1),
                max_pages: 1,
                show_grid_lines: false,
                ..Default::default()
            };
            let pdf = export_checked_pdf(&book, 0, &settings)?;
            assert_eq!(pdf.page_count(), 1);
            assert!((pdf.diagnostics.effective_scale - 0.001).abs() < 1e-12);
            assert!(pdf.diagnostics.overflows.is_empty());
            let document = String::from_utf8_lossy(&pdf.bytes);
            assert!(document.contains("(Title)") && document.contains("(Tail)"));

            let larger = PrintSettings {
                row_height: 200.001,
                column_width: 72.001,
                ..settings
            };
            assert!(matches!(
                export_workbook_pdf(&book, &larger),
                Err(Error::Layout(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn exact_fit_with_a4_landscape_margins_keeps_the_last_row() -> Result<(), Error> {
        let mut book = Workbook::new();
        book.set_cell_value(0, CellAddr::new(1, 1)?, CellValue::Text("Title".into()))?;
        book.set_cell_value(0, CellAddr::new(3_360, 1)?, CellValue::Text("Tail".into()))?;
        // 595.28 - 2 * 264.04 = 67.2 pt. At 0.1% the title and 3,359
        // body rows occupy exactly 3,360 * 0.02 pt.
        let mut settings = PrintSettings {
            area: Some(parse_print_area("A1:A3360")?),
            paper: PaperSize::A4,
            orientation: Orientation::Landscape,
            margins: Margins {
                top: 264.04,
                bottom: 264.04,
                ..Default::default()
            },
            repeat_rows: Some((1, 1)),
            scaling: Scaling::fit_to_height(1),
            max_pages: 1,
            show_grid_lines: false,
            ..Default::default()
        };
        let budget = admit_print_area(&book, 0, &settings)?;
        assert_eq!((budget.pages, budget.printed_cells), (1, 3_360));
        let pdf = export_checked_pdf(&book, 0, &settings)?;
        assert_eq!(pdf.page_count(), 1);
        assert_eq!(pdf.diagnostics.printed_cells, 2);
        assert!(pdf.diagnostics.overflows.is_empty());
        let document = String::from_utf8_lossy(&pdf.bytes);
        assert!(document.contains("(Title)") && document.contains("(Tail)"));

        let extra_row = PrintSettings {
            area: Some(parse_print_area("A1:A3361")?),
            ..settings.clone()
        };
        settings.margins.bottom += 1e-6;
        for oversized in [extra_row, settings] {
            assert!(matches!(
                admit_print_area(&book, 0, &oversized),
                Err(Error::Layout(_))
            ));
            assert!(matches!(
                export_workbook_pdf(&book, &oversized),
                Err(Error::Layout(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn loose_fit_targets_do_not_expand_small_areas() -> Result<(), Error> {
        let book = Workbook::new();
        let settings = PrintSettings {
            scaling: Scaling::fit_to_pages(100, 100),
            max_pages: 1,
            ..layout("A1:D4")?
        };
        assert_eq!(admit_print_area(&book, 0, &settings)?.pages, 1);
        Ok(())
    }

    #[test]
    fn text_limits_apply_to_both_templates_and_binding() -> Result<(), Error> {
        let book = Workbook::with_sheet_name("Long worksheet")?;
        let mut settings = layout("A1")?;
        for text in [
            "\0",
            "\r",
            "\u{85}",
            "\u{200f}",
            "\u{2028}",
            "\u{2029}",
            "\u{202e}",
            "\u{2067}",
            &"x".repeat(1025),
            &"{sheet}".repeat(100),
        ] {
            settings.header_template = Some(text.into());
            assert!(admit_print_area(&book, 0, &settings).is_err());
            settings.header_template = None;
            settings.footer_template = Some(text.into());
            assert!(admit_print_area(&book, 0, &settings).is_err());
            settings.footer_template = None;
        }
        settings.source_binding = Some(SourceBinding {
            label: None,
            revision: Some("rev\u{2069}".into()),
            sha256: "token".into(),
        });
        assert!(admit_print_area(&book, 0, &settings).is_err());
        Ok(())
    }

    #[test]
    fn fit_targets_cannot_hide_manual_splits_or_invalid_dimensions() -> Result<(), Error> {
        let book = Workbook::new();
        let mut settings = PrintSettings {
            scaling: Scaling::fit_to_pages(1, 2),
            row_breaks: vec![6],
            ..layout("A1:J10")?
        };
        let budget = admit_print_area(&book, 0, &settings)?;
        assert_eq!(budget.pages, 2);
        assert_eq!(export_checked_pdf(&book, 0, &settings)?.page_count(), 2);
        settings.scaling = Scaling::fit_to_height(1);
        assert!(admit_print_area(&book, 0, &settings).is_err());
        settings.scaling = Scaling::Percent(100.0);
        for size in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            settings.row_height = size;
            assert!(admit_print_area(&book, 0, &settings).is_err());
        }
        Ok(())
    }
}
