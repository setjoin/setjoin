//! Read-only static auditing of A1 dependencies. Build a [DependencyGraph]
//! from a workbook snapshot, then request its [DependencyGraph::evaluation_order]
//! or trace either direction, even if the workbook contains a cycle.
//!
//! The graph includes referenced blanks and literals. It sees every branch,
//! including unexecuted ones. [FormulaInfo::unresolved] flags formulas whose
//! targets cannot all be inferred from explicit references. No values, names,
//! dynamic targets or cached results are evaluated.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::eval::{parse_with_bindings, Expr, RefShape, MAX_FORMULA_DEPTH};
use crate::formula::{
    normalize_formula, parse_cell_ref_at, parse_qualifier_after_colon, sheet_names_equal,
};
use crate::model::MAX_FORMULA_CHARS;
use crate::{validate_sheet_name, CellAddr, CellLocation, Workbook};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    InvalidReference,
    InvalidFormula(String),
    CellLimitExceeded,
    DepthLimitExceeded,
    WorkLimitExceeded,
    /// A closed path following precedents, with the first cell repeated last.
    CircularReference(Vec<CellLocation>),
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidReference => f.write_str("invalid cell or range reference"),
            Self::InvalidFormula(reason) => write!(f, "invalid formula: {reason}"),
            Self::CellLimitExceeded => f.write_str("formula audit cell limit exceeded"),
            Self::DepthLimitExceeded => f.write_str("formula audit depth limit exceeded"),
            Self::WorkLimitExceeded => f.write_str("formula audit work limit exceeded"),
            Self::CircularReference(path) => {
                f.write_str("circular reference")?;
                for cell in path {
                    write!(f, " -> [{}]!{}", cell.sheet_index, cell.address)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for AuditError {}

/// An A1 endpoint. Anchors affect copying, never graph identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellRef {
    pub sheet: Option<String>,
    pub address: CellAddr,
    pub absolute_column: bool,
    pub absolute_row: bool,
}

fn endpoint(text: &str) -> Result<(CellRef, &str), AuditError> {
    let (sheet, pos) =
        parse_qualifier_after_colon(text, 0).map_err(|_| AuditError::InvalidReference)?;
    if let Some(name) = &sheet {
        validate_sheet_name(name).map_err(|_| AuditError::InvalidReference)?;
    }
    let token = parse_cell_ref_at(text, pos).ok_or(AuditError::InvalidReference)?;
    let cell = CellRef {
        sheet,
        address: CellAddr::new(token.row, token.column)
            .map_err(|_| AuditError::InvalidReference)?,
        absolute_column: token.abs_column,
        absolute_row: token.abs_row,
    };
    Ok((
        cell,
        text.get(token.end..).ok_or(AuditError::InvalidReference)?,
    ))
}

/// Parse one complete, optionally sheet-qualified A1 reference.
pub fn parse_cell_ref(text: &str) -> Result<CellRef, AuditError> {
    let (cell, rest) = endpoint(text.trim())?;
    if rest.is_empty() {
        Ok(cell)
    } else {
        Err(AuditError::InvalidReference)
    }
}

/// Parse a rectangle in authored order, inheriting the first sheet at the
/// second endpoint. A single cell is a one-cell rectangle.
pub fn parse_range(text: &str) -> Result<(CellRef, CellRef), AuditError> {
    let (start, rest) = endpoint(text.trim())?;
    if rest.is_empty() {
        return Ok((start.clone(), start));
    }
    let mut end = parse_cell_ref(
        rest.trim_start()
            .strip_prefix(':')
            .ok_or(AuditError::InvalidReference)?,
    )?;
    match (&start.sheet, &end.sheet) {
        (_, None) => end.sheet.clone_from(&start.sheet),
        (Some(a), Some(b)) if sheet_names_equal(a, b) => {}
        _ => return Err(AuditError::InvalidReference),
    }
    Ok((start, end))
}

const VOLATILE: [&str; 9] = [
    "NOW",
    "TODAY",
    "RAND",
    "RANDBETWEEN",
    "RANDARRAY",
    "OFFSET",
    "INDIRECT",
    "INFO",
    "CELL",
];

/// Classify a function identifier, including the optional OOXML prefix.
pub fn volatile_function(name: &str) -> Option<&'static str> {
    let bare = match name.split_once('.') {
        Some((prefix, name)) if prefix.eq_ignore_ascii_case("_xlfn") => name,
        _ => name,
    };
    VOLATILE
        .into_iter()
        .find(|candidate| candidate.eq_ignore_ascii_case(bare))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormulaInfo {
    /// Distinct canonical names of volatile calls made directly by this formula.
    pub volatile_functions: BTreeSet<&'static str>,
    /// Names (including named calls), structured references, spill extents,
    /// broken references and computed addresses may hide dependencies.
    pub unresolved: bool,
}

impl FormulaInfo {
    fn call(&mut self, name: &str) {
        if let Some(function) = volatile_function(name) {
            self.volatile_functions.insert(function);
            self.unresolved |= matches!(function, "OFFSET" | "INDIRECT");
        }
    }
}

/// Inspect a formula with or without its leading equals sign.
pub fn classify_formula(text: &str) -> Result<FormulaInfo, AuditError> {
    inspect(text, |_, _| Ok(()))
}

fn inspect(
    text: &str,
    mut reference: impl FnMut(Option<&str>, RefShape) -> Result<(), AuditError>,
) -> Result<FormulaInfo, AuditError> {
    if normalize_formula(text).chars().count() > MAX_FORMULA_CHARS {
        return Err(AuditError::WorkLimitExceeded);
    }
    // Binding would fold INDIRECT("A1") into a reference and hide the call.
    let root = parse_with_bindings(text, false).map_err(AuditError::InvalidFormula)?;
    let mut info = FormulaInfo::default();
    let mut stack = vec![&root];
    while let Some(expr) = stack.pop() {
        match expr {
            Expr::Reference(r) => reference(r.sheet.as_deref(), r.shape)?,
            Expr::SpillRef { sheet, row, column } => {
                info.unresolved = true;
                reference(
                    sheet.as_deref(),
                    RefShape::Cells {
                        start_row: *row,
                        end_row: *row,
                        start_column: *column,
                        end_column: *column,
                    },
                )?;
            }
            Expr::Call { name, args } => {
                // A workbook-defined LAMBDA can hide references and volatile calls.
                info.unresolved |= !crate::eval::is_builtin(&name.to_ascii_uppercase());
                info.call(name);
                stack.extend(args);
            }
            Expr::Invoke { callee, args } => {
                // Whitespace before '(' parses as application of a name.
                if let Expr::Name(name) = callee.as_ref() {
                    info.unresolved = true;
                    info.call(name);
                } else {
                    stack.push(callee);
                }
                stack.extend(args);
            }
            Expr::Array { values, .. } => stack.extend(values),
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                stack.push(operand);
            }
            Expr::Binary { left, right, .. } => {
                stack.push(right);
                stack.push(left);
            }
            Expr::Name(_) | Expr::StructuredRef(_) => info.unresolved = true,
            Expr::Error(error) => info.unresolved |= error.eq_ignore_ascii_case("#REF!"),
            Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Missing => {}
        }
    }
    Ok(info)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLimits {
    /// Distinct formula cells and referenced cells combined.
    pub max_cells: usize,
    /// Maximum dependency edges in an evaluation path or trace distance.
    pub max_depth: usize,
}

impl Default for AuditLimits {
    fn default() -> Self {
        Self {
            max_cells: 100_000,
            max_depth: MAX_FORMULA_DEPTH,
        }
    }
}

// Independent of the distinct cell cap: dense graphs and repeated overlapping
// ranges can otherwise require quadratic space or work.
const MAX_REFERENCE_VISITS: u64 = 1_000_000;
const MAX_FORMULA_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Default)]
struct Node {
    formula: Option<FormulaInfo>,
    precedents: BTreeSet<CellLocation>,
    dependents: BTreeSet<CellLocation>,
}

/// Immutable after construction. Rebuild after editing or reordering sheets.
#[derive(Debug)]
pub struct DependencyGraph {
    nodes: BTreeMap<CellLocation, Node>,
    limits: AuditLimits,
}

impl DependencyGraph {
    /// Build both edge directions atomically. Cycles remain available for tracing.
    /// The work budget allows 16 MiB of formula text and one million reference
    /// visits across all formulas, including repeated and overlapping ranges.
    pub fn build(workbook: &Workbook, limits: AuditLimits) -> Result<Self, AuditError> {
        let mut graph = Self {
            nodes: BTreeMap::new(),
            limits,
        };
        let mut visits = MAX_REFERENCE_VISITS;
        let mut bytes = MAX_FORMULA_BYTES;
        let sheets: BTreeMap<_, _> = workbook
            .sheets()
            .iter()
            .enumerate()
            .map(|(index, sheet)| (sheet.name().to_lowercase(), index))
            .collect();
        for (sheet_index, sheet) in workbook.sheets().iter().enumerate() {
            for (address, cell) in sheet.cells() {
                let Some(text) = cell.formula.as_deref() else {
                    continue;
                };
                let source = CellLocation {
                    sheet_index,
                    address,
                };
                graph.ensure_node(source)?;
                bytes = bytes
                    .checked_sub(text.len())
                    .ok_or(AuditError::WorkLimitExceeded)?;
                let info = inspect(text, |name, shape| {
                    let target = match name {
                        Some(name) => sheets
                            .get(&name.to_lowercase())
                            .copied()
                            .ok_or(AuditError::InvalidReference)?,
                        None => sheet_index,
                    };
                    graph.add_range(source, target, shape, &mut visits)
                })
                .map_err(|err| match err {
                    AuditError::InvalidFormula(reason) => {
                        AuditError::InvalidFormula(format!("{}!{address}: {reason}", sheet.name()))
                    }
                    other => other,
                })?;
                graph.ensure_node(source)?.formula = Some(info);
            }
        }
        Ok(graph)
    }

    fn ensure_node(&mut self, cell: CellLocation) -> Result<&mut Node, AuditError> {
        if self.nodes.len() >= self.limits.max_cells && !self.nodes.contains_key(&cell) {
            return Err(AuditError::CellLimitExceeded);
        }
        Ok(self.nodes.entry(cell).or_default())
    }

    fn add_range(
        &mut self,
        source: CellLocation,
        sheet_index: usize,
        shape: RefShape,
        visits: &mut u64,
    ) -> Result<(), AuditError> {
        let (r1, r2, c1, c2) = match shape {
            RefShape::Cells {
                start_row,
                end_row,
                start_column,
                end_column,
            } => (start_row, end_row, start_column, end_column),
            RefShape::WholeRows { start, end } => (start, end, 1, CellAddr::MAX_COLUMN),
            RefShape::WholeColumns { start, end } => (1, CellAddr::MAX_ROW, start, end),
        };
        // Widen before multiplication: the full Excel grid exceeds u32.
        let area = (u64::from(r1.abs_diff(r2)) + 1) * (u64::from(c1.abs_diff(c2)) + 1);
        if area > self.limits.max_cells as u64 {
            return Err(AuditError::CellLimitExceeded);
        }
        *visits = visits
            .checked_sub(area)
            .ok_or(AuditError::WorkLimitExceeded)?;
        for row in r1.min(r2)..=r1.max(r2) {
            for column in c1.min(c2)..=c1.max(c2) {
                let address =
                    CellAddr::new(row, column).map_err(|_| AuditError::InvalidReference)?;
                let target = CellLocation {
                    sheet_index,
                    address,
                };
                if self.ensure_node(target)?.dependents.insert(source) {
                    self.ensure_node(source)?.precedents.insert(target);
                }
            }
        }
        Ok(())
    }

    /// Direct volatility and unresolved targets, or None for a non-formula.
    pub fn formula_info(&self, cell: CellLocation) -> Option<&FormulaInfo> {
        self.nodes.get(&cell)?.formula.as_ref()
    }

    /// Direct inputs, ordered by sheet, row and column.
    pub fn precedents(&self, cell: CellLocation) -> impl Iterator<Item = CellLocation> + '_ {
        self.nodes
            .get(&cell)
            .into_iter()
            .flat_map(|node| node.precedents.iter().copied())
    }

    /// Direct consumers, ordered by sheet, row and column.
    pub fn dependents(&self, cell: CellLocation) -> impl Iterator<Item = CellLocation> + '_ {
        self.nodes
            .get(&cell)
            .into_iter()
            .flat_map(|node| node.dependents.iter().copied())
    }

    /// All reachable inputs in breadth-first order, excluding the starting cell.
    pub fn trace_precedents(&self, cell: CellLocation) -> Result<Vec<CellLocation>, AuditError> {
        self.trace(cell, |node| &node.precedents)
    }

    /// All reachable consumers in breadth-first order, excluding the starting cell.
    pub fn trace_dependents(&self, cell: CellLocation) -> Result<Vec<CellLocation>, AuditError> {
        self.trace(cell, |node| &node.dependents)
    }

    fn trace(
        &self,
        start: CellLocation,
        neighbors: fn(&Node) -> &BTreeSet<CellLocation>,
    ) -> Result<Vec<CellLocation>, AuditError> {
        let mut seen = BTreeSet::from([start]);
        let mut queue = VecDeque::from([(start, 0usize)]);
        let mut result = Vec::new();
        while let Some((cell, depth)) = queue.pop_front() {
            let Some(node) = self.nodes.get(&cell) else {
                continue;
            };
            for &next in neighbors(node) {
                if seen.insert(next) {
                    if depth >= self.limits.max_depth {
                        return Err(AuditError::DepthLimitExceeded);
                    }
                    result.push(next);
                    queue.push_back((next, depth + 1));
                }
            }
        }
        Ok(result)
    }

    /// Topological order of formula cells, breaking ties by sheet, row and column.
    /// Literal inputs are already available. Depth counts edges including literals.
    pub fn evaluation_order(&self) -> Result<Vec<CellLocation>, AuditError> {
        let mut pending = BTreeMap::new();
        let mut ready = BTreeSet::new();
        for (&cell, node) in &self.nodes {
            if node.formula.is_none() {
                continue;
            }
            let count = node
                .precedents
                .iter()
                .filter(|&&p| self.formula_info(p).is_some())
                .count();
            let depth = usize::from(count < node.precedents.len());
            pending.insert(cell, (count, depth));
            if count == 0 {
                ready.insert(cell);
            }
        }
        let mut order = Vec::with_capacity(pending.len());
        while let Some(cell) = ready.pop_first() {
            let Some((_, depth)) = pending.remove(&cell) else {
                continue;
            };
            if depth > self.limits.max_depth {
                return Err(AuditError::DepthLimitExceeded);
            }
            order.push(cell);
            for next in self.dependents(cell) {
                if let Some((count, longest)) = pending.get_mut(&next) {
                    *longest = (*longest).max(depth + 1);
                    *count = count.checked_sub(1).ok_or(AuditError::InvalidReference)?;
                    if *count == 0 {
                        ready.insert(next);
                    }
                }
            }
        }
        // Kahn's remainder can include downstream consumers. Following one
        // pending input per step isolates an actual cycle without recursion.
        if let Some(&first) = pending.keys().next() {
            let mut path = Vec::new();
            let mut positions = BTreeMap::new();
            let mut cell = first;
            loop {
                if let Some(index) = positions.insert(cell, path.len()) {
                    path.push(cell);
                    let cycle = path.into_iter().skip(index).collect();
                    return Err(AuditError::CircularReference(cycle));
                }
                path.push(cell);
                cell = self
                    .precedents(cell)
                    .find(|p| pending.contains_key(p))
                    .ok_or(AuditError::InvalidReference)?;
            }
        }
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(sheet_index: usize, address: &str) -> CellLocation {
        CellLocation {
            sheet_index,
            address: CellAddr::from_a1(address).unwrap(),
        }
    }

    fn book(formulas: &[(&str, &str)]) -> Workbook {
        let mut workbook = Workbook::new();
        for &(addr, formula) in formulas {
            workbook
                .set_formula(0, at(0, addr).address, formula)
                .unwrap();
        }
        workbook
    }

    #[test]
    fn endpoints_keep_anchors_and_inherit_escaped_qualifiers() {
        let (a, b) = parse_range("'O''Brien Q1'!$xfd1048576 : a$1").unwrap();
        assert_eq!(a.sheet.as_deref(), Some("O'Brien Q1"));
        assert_eq!(a.sheet, b.sheet);
        assert_eq!(a.address, at(0, "XFD1048576").address);
        assert!(a.absolute_column && !a.absolute_row);
        assert_eq!(b.address, at(0, "A1").address);
        assert!(b.absolute_row && !b.absolute_column);
        assert!(parse_range("Costs!A1:costs!$B$2").is_ok());
        let single = parse_cell_ref("B2").unwrap();
        assert_eq!(parse_range("B2"), Ok((single.clone(), single)));
    }

    #[test]
    fn bad_references_never_parse_as_valid_prefixes() {
        for bad in [
            "",
            "A0",
            "XFE1",
            "Z1048577",
            "$$A$1",
            "A1_total",
            "B3(",
            "''!A1",
            "'[Book]S'!A1",
            "'open!D1",
            "A1:",
            "A1:B1:C1",
            "S!A1:T!A2",
            "A1:S!B1",
            "A1+1",
        ] {
            assert_eq!(parse_range(bad), Err(AuditError::InvalidReference), "{bad}");
        }
        assert!(parse_cell_ref("A1:A1").is_err());
    }

    #[test]
    fn volatility_uses_exact_calls_including_nested_and_unbound_calls() {
        let info = classify_formula(
            r#"=IF(NOW()>today (),_xlfn.RAND()+RandBetween(1,2),OFFSET(INDIRECT("B2"),1,0))&INFO("osversion")&cell("address",A1)&now()"#
        ).unwrap();
        assert_eq!(
            info.volatile_functions,
            BTreeSet::from([
                "NOW",
                "TODAY",
                "RAND",
                "RANDBETWEEN",
                "OFFSET",
                "INDIRECT",
                "INFO",
                "CELL"
            ])
        );
        assert!(info.unresolved);
        let quiet = classify_formula(
            r#"="NOW(""RAND()"")"&NOW&'TODAY()'!B3&BRAND()&my.CELL()&SEQUENCE(2)"#,
        )
        .unwrap();
        assert!(quiet.volatile_functions.is_empty());
        assert!(quiet.unresolved);
        assert!(matches!(
            classify_formula("=SUM("),
            Err(AuditError::InvalidFormula(_))
        ));
    }

    #[test]
    fn randarray_is_volatile_with_or_without_the_ooxml_prefix() {
        for formula in ["RANDARRAY(2)", "_xlfn.RANDARRAY(2)"] {
            let info = classify_formula(formula).unwrap();
            assert_eq!(
                info.volatile_functions,
                BTreeSet::from(["RANDARRAY"]),
                "{formula}"
            );
            assert!(!info.unresolved, "{formula}");
        }
    }

    #[test]
    fn non_builtin_calls_and_invoked_names_are_unresolved() {
        assert!(!classify_formula("sUm(A1)").unwrap().unresolved);
        for formula in ["MyLambda(A1)", "MyLambda (A1)", "SUM (A1)"] {
            assert!(classify_formula(formula).unwrap().unresolved, "{formula}");
        }
    }

    #[test]
    fn reversed_ranges_deduplicate_across_sheets_and_skip_string_literals() {
        let mut workbook = Workbook::new();
        workbook.add_sheet("Q1's data").unwrap();
        let source = at(0, "A1");
        workbook
            .set_formula(
                0,
                source.address,
                r#"=SUM('q1''s DATA'!$B2:A$1,'Q1''s data'!A1,LOG10(1E5),INDIRECT("C3"))"#,
            )
            .unwrap();
        let graph = DependencyGraph::build(&workbook, AuditLimits::default()).unwrap();
        let inputs = [at(1, "A1"), at(1, "B1"), at(1, "A2"), at(1, "B2")];
        assert_eq!(graph.precedents(source).collect::<Vec<_>>(), inputs);
        for input in inputs {
            assert_eq!(graph.dependents(input).collect::<Vec<_>>(), [source]);
        }
        assert_eq!(graph.evaluation_order(), Ok(vec![source]));
        let info = graph.formula_info(source).unwrap();
        assert_eq!(info.volatile_functions, BTreeSet::from(["INDIRECT"]));
        assert!(info.unresolved);
    }

    #[test]
    fn diamond_traces_once_and_schedules_the_smallest_ready_formula() {
        let workbook = book(&[
            ("D1", "=1"),
            ("C1", "D1"),
            ("B1", "D1+D1"),
            ("A1", "B1+C1"),
            ("E1", "2"),
        ]);
        let graph = DependencyGraph::build(&workbook, AuditLimits::default()).unwrap();
        let [a, b, c, d, e] = ["A1", "B1", "C1", "D1", "E1"].map(|s| at(0, s));
        assert_eq!(graph.trace_precedents(a), Ok(vec![b, c, d]));
        assert_eq!(graph.trace_dependents(d), Ok(vec![b, c, a]));
        assert_eq!(graph.evaluation_order(), Ok(vec![d, b, c, a, e]));
        assert_eq!(graph.trace_precedents(e), Ok(vec![]));
    }

    #[test]
    fn cycle_path_excludes_blocked_consumers_and_tracing_terminates() {
        let mut workbook = book(&[("A1", "B1")]);
        workbook.add_sheet("Other").unwrap();
        let b = at(0, "B1");
        let c = at(1, "C3");
        workbook.set_formula(0, b.address, "Other!$C$3").unwrap();
        workbook
            .set_formula(1, c.address, "SUM(Sheet1!B1:C1)")
            .unwrap();
        let graph = DependencyGraph::build(&workbook, AuditLimits::default()).unwrap();
        assert_eq!(
            graph.evaluation_order(),
            Err(AuditError::CircularReference(vec![b, c, b]))
        );
        assert_eq!(graph.trace_precedents(b), Ok(vec![c, at(0, "C1")]));
        let self_loop = book(&[("B2", "SUM(A1:B2)")]);
        let graph = DependencyGraph::build(&self_loop, AuditLimits::default()).unwrap();
        let cell = at(0, "B2");
        assert_eq!(
            graph.evaluation_order(),
            Err(AuditError::CircularReference(vec![cell, cell]))
        );
    }

    #[test]
    fn max_cells_counts_distinct_inputs_and_rejects_oversized_rectangles() {
        let limits = AuditLimits {
            max_cells: 3,
            max_depth: 1,
        };
        let exact = book(&[("C1", "SUM(A1:B1,A1,$A$1,B1)")]);
        assert!(DependencyGraph::build(&exact, limits).is_ok());
        for formula in ["SUM(A1:C1)", "SUM(XFD1048576:A1)", "SUM(B:B)", "SUM(1:1)"] {
            let workbook = book(&[("D1", formula)]);
            assert!(matches!(
                DependencyGraph::build(&workbook, limits),
                Err(AuditError::CellLimitExceeded)
            ));
        }
        let huge = book(&[("B1", "SUM(A:A)")]);
        assert!(matches!(
            DependencyGraph::build(
                &huge,
                AuditLimits {
                    max_cells: usize::MAX,
                    ..limits
                }
            ),
            Err(AuditError::WorkLimitExceeded)
        ));
    }

    #[test]
    fn rejects_syntax_errors_with_the_source_location() {
        let workbook = book(&[("B2", "1+")]);
        assert!(matches!(
            DependencyGraph::build(&workbook, AuditLimits::default()),
            Err(AuditError::InvalidFormula(reason)) if reason.contains("Sheet1!B2")
        ));
    }

    #[test]
    fn empty_graph_and_long_chains_have_exact_limits() {
        let empty = AuditLimits {
            max_cells: 0,
            max_depth: 0,
        };
        let graph = DependencyGraph::build(&Workbook::new(), empty).unwrap();
        assert_eq!(graph.evaluation_order(), Ok(vec![]));
        let mut workbook = Workbook::new();
        for row in 1..=1024 {
            let addr = CellAddr::new(row, 1).unwrap();
            workbook
                .set_formula(0, addr, &format!("A{}", row + 1))
                .unwrap();
        }
        let graph = DependencyGraph::build(&workbook, AuditLimits::default()).unwrap();
        assert_eq!(
            graph.evaluation_order(),
            Err(AuditError::DepthLimitExceeded)
        );
        let exact = AuditLimits {
            max_cells: 1025,
            max_depth: 1024,
        };
        let graph = DependencyGraph::build(&workbook, exact).unwrap();
        let order = graph.evaluation_order().unwrap();
        assert_eq!(order.len(), 1024);
        assert_eq!(order.first(), Some(&at(0, "A1024")));
        assert_eq!(order.last(), Some(&at(0, "A1")));
        assert_eq!(graph.trace_dependents(at(0, "A1025")), Ok(order));
    }

    #[test]
    fn depth_checks_longest_evaluation_path_and_shortest_trace_distance() {
        let workbook = book(&[("A1", "B1+C1"), ("B1", "C1"), ("C1", "D1")]);
        let limits = AuditLimits {
            max_cells: 4,
            max_depth: 2,
        };
        let graph = DependencyGraph::build(&workbook, limits).unwrap();
        let [a, b, c, d] = ["A1", "B1", "C1", "D1"].map(|s| at(0, s));
        assert_eq!(
            graph.evaluation_order(),
            Err(AuditError::DepthLimitExceeded)
        );
        assert_eq!(graph.trace_precedents(a), Ok(vec![b, c, d]));
        let tight = DependencyGraph::build(
            &workbook,
            AuditLimits {
                max_depth: 1,
                ..limits
            },
        )
        .unwrap();
        assert_eq!(
            tight.trace_dependents(d),
            Err(AuditError::DepthLimitExceeded)
        );
        assert_eq!(
            tight.trace_precedents(a),
            Err(AuditError::DepthLimitExceeded)
        );
        let exact = DependencyGraph::build(
            &workbook,
            AuditLimits {
                max_depth: 3,
                ..limits
            },
        )
        .unwrap();
        assert_eq!(exact.evaluation_order(), Ok(vec![c, b, a]));
    }
}
