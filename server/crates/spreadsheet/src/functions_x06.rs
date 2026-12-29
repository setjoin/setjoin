//! Lookup and reference functions. Keep addresses until a consumer actually
//! needs values: sparse ranges discard blanks and cannot encode positions.
use super::*;
use crate::formula::{quote_sheet_name, render_column};
use crate::pivot::{Item, PivotSnapshot};

type Outcome<T> = Result<T, String>;
const UNION: &str = "<union>"; // cannot be spelled as a function identifier
const MAX_AREAS: usize = 255;

// Only the scheduler publishes formula results. A missing target stays an
// internal cycle marker until its producer finishes or the queue stalls.
pub(super) fn read(ctx: &mut EvalContext<'_>, sheet: usize, address: CellAddr) -> Value {
    let value = read_cell_value(ctx.workbook, ctx.overlay, sheet, address);
    if let Some(depths) = ctx.dynamic_depths {
        let key = (sheet, address);
        if value.error_literal() == Some(ERR_CYCLE) {
            ctx.budget.pending_target.get_or_insert(key);
        } else if let Some(depth) = depths.get(&key) {
            ctx.budget.dynamic_depth = ctx.budget.dynamic_depth.max(depth + 1);
            if ctx.budget.dynamic_depth > MAX_FORMULA_DEPTH {
                ctx.budget.mark_truncated();
                ctx.truncated = true;
            }
        }
    }
    value
}

pub(super) fn parenthesized(parser: &mut Parser<'_>) -> Outcome<Expr> {
    let first = parser.parse_binary(1)?;
    parser.skip_whitespace();
    if parser.peek() != Some(',') {
        return Ok(first);
    }
    let mut args = vec![first];
    while parser.peek() == Some(',') {
        if args.len() >= MAX_AREAS {
            return Err("too many reference areas".into());
        }
        parser.pos += 1;
        args.push(parser.parse_binary(1)?);
        parser.skip_whitespace();
    }
    Ok(Expr::Call {
        name: UNION.into(),
        args,
    })
}

pub(crate) fn canonical(name: &str) -> &str {
    name.strip_prefix("_XLFN.").unwrap_or(name)
}

pub(super) fn bind_call(name: String, args: Vec<Expr>) -> Expr {
    // A literal A1 target is known to the graph even before evaluation.
    // Preserve dependency order and C04 ghost/anchor edges, and remember
    // that the target text cannot be translated by a structural edit.
    if name.eq_ignore_ascii_case("INDIRECT") || name.eq_ignore_ascii_case("_xlfn.INDIRECT") {
        if let [Expr::Text(text)] | [Expr::Text(text), Expr::Bool(true) | Expr::Missing] =
            args.as_slice()
        {
            if let Ok(Some(mut r)) = indirect_ref(text, None) {
                r.literal_indirect = true;
                return Expr::Reference(r);
            }
        }
    }
    Expr::Call { name, args }
}

pub(super) fn arity(name: &str) -> Option<std::ops::RangeInclusive<usize>> {
    Some(match canonical(name) {
        "GETPIVOTDATA" => 2..=254,
        "HLOOKUP" | "VLOOKUP" => 3..=4,
        "LOOKUP" | "MATCH" => 2..=3,
        "XLOOKUP" => 3..=6,
        "XMATCH" | "INDEX" => 2..=4,
        "ADDRESS" => 2..=5,
        "ROW" | "COLUMN" => 0..=1,
        "ROWS" | "COLUMNS" | "AREAS" | "FORMULATEXT" => 1..=1,
        "CHOOSE" => 2..=255,
        "INDIRECT" | "HYPERLINK" => 1..=2,
        "OFFSET" => 3..=5,
        _ => return None,
    })
}

pub(super) fn evaluate<'a>(
    name: &str,
    arity: std::ops::RangeInclusive<usize>,
    args: &'a [Expr],
    sheet: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    if !arity.contains(&args.len()) || (name == "GETPIVOTDATA" && !args.len().is_multiple_of(2)) {
        return malformed_arity_error(args, sheet, ctx, depth);
    }
    let mut call = Call {
        sheet,
        ctx,
        depth: depth + 1,
    };
    call.run(name, args).unwrap_or_else(Value::Error)
}

struct Call<'a, 'b> {
    sheet: usize,
    ctx: &'a mut EvalContext<'b>,
    depth: usize,
}

/// Either a view of a worksheet or an evaluated array literal / expression.
struct Grid {
    rows: u32,
    cols: u32,
    origin: Option<RangeOrigin>,
    values: Vec<Value>,
}

impl Grid {
    fn from_shape(sheet: usize, shape: RefShape) -> Self {
        let (r, s, c, d) = match shape {
            RefShape::Cells {
                start_row,
                end_row,
                start_column,
                end_column,
            } => (start_row, end_row, start_column, end_column),
            RefShape::WholeColumns { start, end } => (1, CellAddr::MAX_ROW, start, end),
            RefShape::WholeRows { start, end } => (start, end, 1, CellAddr::MAX_COLUMN),
        };
        Self::reference(RangeOrigin {
            sheet,
            row_start: r.min(s),
            row_end: r.max(s),
            column_start: c.min(d),
            column_end: c.max(d),
        })
    }

    fn position(&self, name: &str) -> Option<u32> {
        match name {
            "ROW" => Some(self.origin?.row_start),
            "COLUMN" => Some(self.origin?.column_start),
            "ROWS" => Some(self.rows),
            "COLUMNS" => Some(self.cols),
            _ => None,
        }
    }

    fn reference(origin: RangeOrigin) -> Self {
        Self {
            rows: origin.row_end - origin.row_start + 1,
            cols: origin.column_end - origin.column_start + 1,
            origin: Some(origin),
            values: Vec::new(),
        }
    }

    fn area(&self) -> Outcome<RangeOrigin> {
        self.origin.ok_or_else(|| ERR_VALUE.into())
    }

    fn get(&self, row: u32, col: u32, ctx: &mut EvalContext<'_>) -> Outcome<Value> {
        let value = if let Some(o) = self.origin {
            let addr =
                CellAddr::new(o.row_start + row, o.column_start + col).map_err(|_| ERR_REF)?;
            read(ctx, o.sheet, addr)
        } else {
            self.values
                .get((row * self.cols + col) as usize)
                .ok_or(ERR_REF)?
                .clone()
                .dereference()
        };
        if !ctx.charge(value_work_units(&value)) {
            return Err(ERR_VALUE.into());
        }
        Ok(value)
    }

    // One-based indices. Zero preserves the entire axis.
    fn select(self, row: u32, col: u32, ctx: &mut EvalContext<'_>) -> Outcome<Self> {
        if row > self.rows || col > self.cols {
            return Err(ERR_REF.into());
        }
        let rows = if row == 0 { self.rows } else { 1 };
        let cols = if col == 0 { self.cols } else { 1 };
        let r = row.saturating_sub(1);
        let c = col.saturating_sub(1);
        if let Some(o) = self.origin {
            return Ok(Self::reference(RangeOrigin {
                sheet: o.sheet,
                row_start: o.row_start + r,
                row_end: o.row_start + r + rows - 1,
                column_start: o.column_start + c,
                column_end: o.column_start + c + cols - 1,
            }));
        }
        if !ctx.charge_range_elements((rows * cols) as usize) {
            return Err(ERR_VALUE.into());
        }
        let mut values = Vec::new();
        for i in r..r + rows {
            for j in c..c + cols {
                values.push(self.get(i, j, ctx)?);
            }
        }
        Ok(Self {
            rows,
            cols,
            values,
            origin: None,
        })
    }

    fn value(mut self, ctx: &mut EvalContext<'_>) -> Value {
        if let Some(o) = self.origin {
            let reference = Reference {
                literal_indirect: false,
                sheet: None,
                shape: RefShape::Cells {
                    start_row: o.row_start,
                    end_row: o.row_end,
                    start_column: o.column_start,
                    end_column: o.column_end,
                },
            };
            return evaluate_reference(&reference, o.sheet, ctx);
        }
        if self.rows == 1 && self.cols == 1 {
            return self.values.pop().unwrap_or(Value::Empty);
        }
        Value::Array {
            rows: self.rows as usize,
            cols: self.cols as usize,
            values: self.values,
            origin: None,
        }
    }
}

impl<'b> Call<'_, 'b> {
    fn eval(&mut self, expr: &'b Expr) -> Value {
        evaluate_expr(expr, self.sheet, self.ctx, self.depth)
    }

    fn int(&mut self, args: &'b [Expr], i: usize, default: i32) -> Outcome<i32> {
        match args.get(i) {
            None | Some(Expr::Missing) => Ok(default),
            Some(expr) => Ok(self.eval(expr).coerce_number()? as i32),
        }
    }

    fn flag(&mut self, args: &'b [Expr], i: usize) -> Outcome<bool> {
        match args.get(i) {
            None | Some(Expr::Missing) => Ok(true),
            Some(expr) => self.eval(expr).coerce_bool(),
        }
    }

    fn caller(&self) -> Outcome<CellAddr> {
        self.ctx
            .current_cell
            .map(|(_, a)| a)
            .ok_or_else(|| ERR_REF.into())
    }

    fn reference(&self, reference: &Reference) -> Outcome<Grid> {
        let sheet = match &reference.sheet {
            Some(name) => self.ctx.workbook.sheet_index(name).ok_or(ERR_REF)?,
            None => self.sheet,
        };
        Ok(Grid::from_shape(sheet, reference.shape))
    }

    fn grid(&mut self, expr: &'b Expr) -> Outcome<Grid> {
        if self.depth > MAX_FORMULA_DEPTH {
            self.ctx.budget.mark_truncated();
            self.ctx.truncated = true;
            return Err(ERR_VALUE.into());
        }
        if !self.ctx.charge(1) {
            return Err(ERR_VALUE.into());
        }
        match expr {
            Expr::Reference(r) => return self.reference(r),
            Expr::StructuredRef(sref) => {
                let (sheet, start, end) = resolve_structured_ref(
                    sref,
                    &self.ctx.workbook.tables,
                    self.sheet,
                    self.ctx.current_cell.map(|(_, a)| a),
                )?;
                return Ok(Grid::reference(RangeOrigin {
                    sheet,
                    row_start: start.row(),
                    row_end: end.row(),
                    column_start: start.column(),
                    column_end: end.column(),
                }));
            }
            Expr::Name(name) => {
                let key = name.to_lowercase();
                // Only unshadowed definitions can take the reference shortcut.
                // Let evaluate_name handle local values and their copy budgets.
                if !self.ctx.lambdas.scope.contains_key(key.as_str()) {
                    let names = self.ctx.names;
                    if let Some(Some(Expr::Reference(r))) = names
                        .get(&(Some(self.sheet), key.clone()))
                        .or_else(|| names.get(&(None, key)))
                    {
                        return self.reference(r);
                    }
                }
            }
            Expr::Call { name, args } => {
                let upper = name.to_ascii_uppercase();
                let name = canonical(&upper);
                if matches!(name, "OFFSET" | "INDEX" | "INDIRECT")
                    && arity(name).is_some_and(|bounds| bounds.contains(&args.len()))
                {
                    self.depth += 1;
                    let result = self.resolve(name, args);
                    self.depth -= 1;
                    return result;
                }
            }
            _ => {}
        }
        match self.eval(expr) {
            Value::Reference(_, Some((sheet, addr))) => Ok(Grid::reference(RangeOrigin {
                sheet,
                row_start: addr.row(),
                row_end: addr.row(),
                column_start: addr.column(),
                column_end: addr.column(),
            })),
            Value::RangeRef { origin, .. } => Ok(Grid::reference(origin)),
            // Arithmetic arrays retain their source origin for intersection.
            // Lookup must search the computed elements, including errors.
            Value::Array {
                origin: Some(origin),
                ..
            } if matches!(expr, Expr::SpillRef { .. }) => Ok(Grid::reference(origin)),
            Value::Array {
                rows, cols, values, ..
            } if rows > 0 && cols > 0 => Ok(Grid {
                rows: rows as u32,
                cols: cols as u32,
                values,
                origin: None,
            }),
            Value::Error(e) => Err(e),
            _ => Err(ERR_VALUE.into()),
        }
    }

    fn run(&mut self, name: &str, args: &'b [Expr]) -> Outcome<Value> {
        match name {
            "GETPIVOTDATA" => self.pivot(args),
            "ADDRESS" => self.address(args),
            "ROW" | "ROWS" | "COLUMN" | "COLUMNS" => self.position(name, args),
            "AREAS" => {
                let areas = areas(&args[0]);
                for a in areas {
                    self.grid(a)?.area()?;
                }
                Ok(Value::Number(areas.len() as f64))
            }
            "FORMULATEXT" => {
                let o = self.grid(&args[0])?.area()?;
                let addr = CellAddr::new(o.row_start, o.column_start).map_err(|_| ERR_REF)?;
                let text = self
                    .ctx
                    .workbook
                    .cell(o.sheet, addr)
                    .and_then(|c| c.formula.as_deref())
                    .ok_or(ERR_NA)?;
                if !self.ctx.charge_text(text) {
                    return Err(ERR_VALUE.into());
                }
                Ok(Value::Text(format!(
                    "={}",
                    text.strip_prefix('=').unwrap_or(text)
                )))
            }
            "CHOOSE" => {
                let i = self.int(args, 0, 0)?;
                if i < 1 {
                    return Err(ERR_VALUE.into());
                }
                Ok(self.eval(args.get(i as usize).ok_or(ERR_VALUE)?))
            }
            "HYPERLINK" => {
                let target = self.eval(&args[0]).coerce_text()?;
                if !safe_link(&target) {
                    return Err(ERR_VALUE.into());
                }
                match args.get(1) {
                    None => Ok(Value::Text(target)),
                    Some(label) => self.eval(label).scalar(),
                }
            }
            "INDEX" | "OFFSET" | "INDIRECT" => Ok(self.resolve(name, args)?.value(self.ctx)),
            _ => self.lookup(name, args),
        }
    }

    fn position(&mut self, name: &str, args: &'b [Expr]) -> Outcome<Value> {
        let row = name.starts_with("ROW");
        let Some(arg) = args.first() else {
            let a = self.caller()?;
            return Ok(Value::Number(if row { a.row() } else { a.column() } as f64));
        };
        Ok(Value::Number(f64::from(
            self.grid(arg)?.position(name).ok_or(ERR_VALUE)?,
        )))
    }

    fn address(&mut self, args: &'b [Expr]) -> Outcome<Value> {
        let r = self.int(args, 0, 0)?;
        let c = self.int(args, 1, 0)?;
        let style = self.int(args, 2, 1)?;
        let a1 = self.flag(args, 3)?;
        if !(1..=4).contains(&style) || CellAddr::new(r as u32, c as u32).is_err() {
            return Err(ERR_VALUE.into());
        }
        let mut text = String::new();
        if let Some(sheet) = args.get(4).filter(|e| !matches!(e, Expr::Missing)) {
            let sheet = self.eval(sheet).coerce_text()?;
            if !sheet.is_empty() {
                if sheet.chars().all(is_unquoted_sheet_char)
                    && CellAddr::from_a1(&sheet).is_err()
                    && !sheet.starts_with(|ch: char| ch.is_ascii_digit())
                {
                    text.push_str(&sheet);
                } else {
                    text.push_str(&quote_sheet_name(&sheet));
                }
                text.push('!');
            }
        }
        let abs_row = style <= 2;
        let abs_col = style % 2 == 1;
        if a1 {
            if abs_col {
                text.push('$');
            }
            text.push_str(&render_column(c as u32));
            if abs_row {
                text.push('$');
            }
            text.push_str(&r.to_string());
        } else {
            for (axis, n, absolute) in [('R', r, abs_row), ('C', c, abs_col)] {
                text.push(axis);
                if absolute {
                    text.push_str(&n.to_string());
                } else {
                    text.push_str(&format!("[{n}]"));
                }
            }
        }
        if !self.ctx.charge_text(&text) || text.encode_utf16().count() > MAX_TEXT_UNITS {
            return Err(ERR_VALUE.into());
        }
        Ok(Value::Text(text))
    }

    fn resolve(&mut self, name: &str, args: &'b [Expr]) -> Outcome<Grid> {
        match name {
            "INDEX" if (2..=4).contains(&args.len()) => {
                let all = areas(&args[0]);
                let area = self.int(args, 3, 1)?;
                if area < 1 {
                    return Err(ERR_VALUE.into());
                }
                let grid = self.grid(all.get(area as usize - 1).ok_or(ERR_REF)?)?;
                let mut r = self.int(args, 1, 0)?;
                let mut c = self.int(args, 2, 0)?;
                if args.len() == 2 && grid.rows == 1 {
                    c = r;
                    r = 1;
                }
                if r < 0 || c < 0 {
                    return Err(ERR_VALUE.into());
                }
                grid.select(r as u32, c as u32, self.ctx)
            }
            "OFFSET" if (3..=5).contains(&args.len()) => {
                let g = self.grid(&args[0])?;
                let o = g.area()?;
                let r = o
                    .row_start
                    .checked_add_signed(self.int(args, 1, 0)?)
                    .ok_or(ERR_REF)?;
                let c = o
                    .column_start
                    .checked_add_signed(self.int(args, 2, 0)?)
                    .ok_or(ERR_REF)?;
                let rows = self.int(args, 3, g.rows as i32)?;
                let cols = self.int(args, 4, g.cols as i32)?;
                if rows <= 0 || cols <= 0 {
                    return Err(ERR_VALUE.into());
                }
                let end = CellAddr::new(
                    r.checked_add(rows as u32 - 1).ok_or(ERR_REF)?,
                    c.checked_add(cols as u32 - 1).ok_or(ERR_REF)?,
                )
                .map_err(|_| ERR_REF)?;
                if r == 0 || c == 0 {
                    return Err(ERR_REF.into());
                }
                Ok(Grid::reference(RangeOrigin {
                    sheet: o.sheet,
                    row_start: r,
                    column_start: c,
                    row_end: end.row(),
                    column_end: end.column(),
                }))
            }
            "INDIRECT" if (1..=2).contains(&args.len()) => {
                let text = self.eval(&args[0]).coerce_text()?;
                let base = if self.flag(args, 1)? {
                    None
                } else {
                    Some(self.caller()?)
                };
                if let Some(r) = indirect_ref(&text, base)? {
                    return self.reference(&r);
                }
                let key = text.to_lowercase();
                if let Some(Some(Expr::Reference(r))) = self
                    .ctx
                    .names
                    .get(&(Some(self.sheet), key.clone()))
                    .or_else(|| self.ctx.names.get(&(None, key)))
                {
                    return self.reference(r);
                }
                Err(ERR_REF.into())
            }
            _ => Err(ERR_VALUE.into()),
        }
    }

    fn pivot(&mut self, args: &'b [Expr]) -> Outcome<Value> {
        let measure = self.eval(&args[0]).coerce_text()?;
        let o = self.grid(&args[1])?.area()?;
        let book = self.ctx.workbook;
        let mut reports = book
            .pivot_tables()
            .iter()
            .filter_map(|p| p.current())
            .filter(|s| {
                let d = &s.definition;
                book.sheet_index(&d.sheet) == Some(o.sheet)
                    && d.anchor.row() <= o.row_start
                    && d.anchor.column() <= o.column_start
                    && o.row_start <= s.end.row()
                    && o.column_start <= s.end.column()
            });
        let report = reports.next().ok_or(ERR_REF)?;
        if reports.next().is_some() {
            return Err(ERR_REF.into());
        }
        let def = &report.definition;
        let mut measures = def.values.iter().enumerate().filter(|(i, (field, op))| {
            measure.eq_ignore_ascii_case(field)
                || measure.eq_ignore_ascii_case(&format!("{} of {field}", op.as_xml()))
                || measure.eq_ignore_ascii_case(&def.data_caption(*i))
        });
        let (index, _) = measures.next().ok_or(ERR_REF)?;
        if measures.next().is_some() {
            return Err(ERR_REF.into());
        }
        let mut selectors = BTreeMap::new();
        for pair in args[2..].as_chunks::<2>().0 {
            let field = self.eval(&pair[0]).coerce_text()?.to_lowercase();
            if selectors
                .insert(field, self.eval(&pair[1]).scalar()?)
                .is_some()
            {
                return Err(ERR_REF.into());
            }
        }
        let mut axis = |fields: &[String]| -> Outcome<Vec<Item>> {
            let mut key = Vec::new();
            for field in fields {
                let Some(v) = selectors.remove(&field.to_lowercase()) else {
                    break;
                };
                key.push(pivot_item(report, field, v, self.ctx)?);
            }
            Ok(key)
        };
        let key = (axis(&def.rows)?, axis(&def.columns)?);
        if !selectors.is_empty() {
            return Err(ERR_REF.into());
        }
        let value = report
            .grid
            .get(&key)
            .and_then(|v| v.get(index))
            .ok_or(ERR_REF)?;
        Ok(Value::from_cell_value(value))
    }
}

fn pivot_item(
    report: &PivotSnapshot,
    field: &str,
    value: Value,
    ctx: &mut EvalContext<'_>,
) -> Outcome<Item> {
    let items = report.items.get(field).ok_or(ERR_REF)?;
    let mut found = None;
    for item in items {
        let candidate = Value::from_cell_value(item.value());
        if !ctx.charge(value_work_units(&candidate) + value_work_units(&value)) {
            return Err(ERR_VALUE.into());
        }
        let matches = match (&value, &candidate) {
            (Value::Text(a), Value::Text(b)) => a.to_lowercase() == b.to_lowercase(),
            (Value::Text(s), Value::Empty) => s.is_empty() || s.eq_ignore_ascii_case("(blank)"),
            _ => value == candidate,
        };
        if matches && found.replace(item.clone()).is_some() {
            return Err(ERR_REF.into());
        }
    }
    found.ok_or_else(|| ERR_REF.into())
}

pub(crate) fn areas(expr: &Expr) -> &[Expr] {
    match expr {
        Expr::Call { name, args } if name == UNION => args,
        _ => std::slice::from_ref(expr),
    }
}

fn safe_link(target: &str) -> bool {
    if target.chars().any(char::is_control) || target.contains('\\') || target.trim() != target {
        return false;
    }
    if let Some(local) = target.strip_prefix('#') {
        return !local.is_empty() && !local.contains(['[', ']', '/']);
    }
    let Some((scheme, rest)) = target.split_once(':') else {
        return false;
    };
    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return false;
    }
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => rest
            .strip_prefix("//")
            .is_some_and(|s| !s.is_empty() && !s.starts_with(['/', '?', '#'])),
        "mailto" => rest.contains('@'),
        _ => false,
    }
}

// Parse a single local reference, never a formula, file path or URI.
// Only plain A1-mode identifiers may fall through to defined-name lookup.
fn indirect_ref(text: &str, base: Option<CellAddr>) -> Outcome<Option<Reference>> {
    if text.len() > 1024 || text.contains(['/', '\\']) || text.chars().any(char::is_control) {
        return Err(ERR_REF.into());
    }
    let (sheet, pos) = parse_qualifier_after_colon(text, 0).map_err(|_| ERR_REF)?;
    if sheet.as_ref().is_some_and(|s| s.contains(['[', ']', ':'])) {
        return Err(ERR_REF.into());
    }
    if let Some(caller) = base {
        let shape = r1c1(&text[pos..], caller).ok_or(ERR_REF)?;
        return Ok(Some(Reference {
            sheet,
            shape,
            literal_indirect: false,
        }));
    }
    let mut parser = Parser {
        bind_calls: true,
        align_sumif: true,
        formula: text,
        pos,
        depth: 0,
    };
    if let Ok(Expr::Reference(r)) = &parser.parse_reference_shape(sheet) {
        if parser.pos == text.len() {
            return Ok(Some(r.clone()));
        }
    }
    if text.chars().all(is_unquoted_sheet_char) {
        return Ok(None);
    }
    Err(ERR_REF.into())
}

fn r1c1(text: &str, caller: CellAddr) -> Option<RefShape> {
    fn axis(text: &str, base: u32) -> Option<u32> {
        if text.is_empty() {
            return Some(base);
        }
        if let Some(offset) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            base.checked_add_signed(offset.parse().ok()?)
        } else {
            text.parse().ok()
        }
    }
    let cell = |s: &str| {
        let (r, c) = s.strip_prefix('R')?.split_once('C')?;
        CellAddr::new(axis(r, caller.row())?, axis(c, caller.column())?).ok()
    };
    let upper = text.to_ascii_uppercase();
    let (a, b) = upper.split_once(':').unwrap_or((&upper, &upper));
    let first = cell(a)?;
    let last = cell(b)?;
    Some(RefShape::Cells {
        start_row: first.row(),
        start_column: first.column(),
        end_row: last.row(),
        end_column: last.column(),
    })
}

impl<'b> Call<'_, 'b> {
    fn lookup(&mut self, name: &str, args: &'b [Expr]) -> Outcome<Value> {
        let key = self.eval(&args[0]);
        let key = if name == "XLOOKUP" && is_array_like(&key) {
            if contains_cycle_error(&key) {
                return Err(ERR_CYCLE.into());
            }
            key
        } else {
            key.scalar()?
        };
        let table = self.grid(&args[1])?;
        let vertical = match name {
            "VLOOKUP" => true,
            "HLOOKUP" => false,
            "LOOKUP" if args.len() == 2 => table.rows >= table.cols,
            _ if table.rows > 1 && table.cols > 1 => return Err(ERR_VALUE.into()),
            _ => table.cols == 1,
        };
        let len = if vertical { table.rows } else { table.cols };
        let mut result = None;
        let mut index = if vertical { table.cols } else { table.rows };
        let (mode, search) = match name {
            "HLOOKUP" | "VLOOKUP" => {
                let n = self.int(args, 2, 0)?;
                if n < 1 {
                    return Err(ERR_VALUE.into());
                }
                if n as u32 > index {
                    return Err(ERR_REF.into());
                }
                index = n as u32;
                (if self.flag(args, 3)? { -1 } else { 2 }, 1)
            }
            "MATCH" => {
                let m = match self.int(args, 2, 1)? {
                    1 => -1,
                    -1 => 1,
                    0 => 2,
                    _ => return Err(ERR_NA.into()),
                };
                (m, 1)
            }
            "LOOKUP" => {
                if let Some(expr) = args.get(2) {
                    let g = self.grid(expr)?;
                    if g.rows.max(g.cols) != len || g.rows.min(g.cols) != 1 {
                        return Err(ERR_NA.into());
                    }
                    result = Some(g);
                }
                (-1, 1)
            }
            _ => {
                let mode_arg = if name == "XLOOKUP" {
                    let g = self.grid(&args[2])?;
                    if (if vertical { g.rows } else { g.cols }) != len {
                        return Err(ERR_VALUE.into());
                    }
                    result = Some(g);
                    4
                } else {
                    2
                };
                (
                    self.int(args, mode_arg, 0)?,
                    self.int(args, mode_arg + 1, 1)?,
                )
            }
        };
        let mut query = Search {
            table: &table,
            positions: None,
            mode,
            search,
            classic: !name.starts_with('X'),
            propagate_errors: name == "XLOOKUP" && mode == 0 && matches!(search, -1 | 1),
            vertical,
            len,
        };
        let fallback = args
            .get(3)
            .filter(|e| name == "XLOOKUP" && !matches!(e, Expr::Missing));
        if is_array_like(&key) {
            let result = result.as_ref().ok_or(ERR_VALUE)?;
            return self.xlookup_array(key, &mut query, result, fallback);
        }
        let Some(pos) = query.find(key, self.ctx)? else {
            if let Some(expr) = fallback {
                return Ok(self.eval(expr));
            }
            return Err(ERR_NA.into());
        };
        let n = pos + 1;
        match name {
            "MATCH" | "XMATCH" => Ok(Value::Number(n as f64)),
            _ => {
                if let Some(g) = result {
                    let down = if name == "LOOKUP" {
                        g.cols == 1
                    } else {
                        vertical
                    };
                    let (r, c) = if down { (n, 0) } else { (0, n) };
                    Ok(g.select(r, c, self.ctx)?.value(self.ctx))
                } else {
                    let (r, c) = if vertical {
                        (pos, index - 1)
                    } else {
                        (index - 1, pos)
                    };
                    table.get(r, c, self.ctx)
                }
            }
        }
    }

    fn xlookup_array(
        &mut self,
        keys: Value,
        query: &mut Search<'_>,
        result: &Grid,
        fallback: Option<&'b Expr>,
    ) -> Outcome<Value> {
        let (rows, cols, keys, _) = match materialize_value_to_array(keys, self.ctx) {
            Ok(array) => array,
            Err(error) => return Ok(error),
        };
        let mut values = match lambda::reserve(rows, cols, self.ctx) {
            Ok(values) => values,
            Err(error) => return Ok(error),
        };
        let mut missing = None;
        for (i, key) in keys.into_iter().enumerate() {
            let value = match key.scalar().and_then(|key| query.find(key, self.ctx)) {
                Ok(Some(pos)) => {
                    // Array keys produce one cell per key, taking the first
                    // element of the selected row or column.
                    let (r, c) = if query.vertical { (pos, 0) } else { (0, pos) };
                    result.get(r, c, self.ctx)?
                }
                Ok(None) => {
                    let array = missing.get_or_insert_with(|| {
                        let value = match fallback {
                            Some(expr) => self.eval(expr),
                            None => Value::error(ERR_NA),
                        };
                        if contains_cycle_error(&value) {
                            return Err(Value::error(ERR_CYCLE));
                        }
                        materialize_value_to_array(value, self.ctx)
                    });
                    let (height, width, cells) = match array {
                        Ok((h, w, cells, _)) => (*h, *w, cells),
                        Err(error) => return Ok(error.clone()),
                    };
                    // Broadcast singleton axes at the key's original position.
                    // The fallback never enlarges the lookup spill.
                    let row = if height == 1 { 0 } else { i / cols };
                    let col = if width == 1 { 0 } else { i % cols };
                    if height == 0 || width == 0 {
                        Value::error(ERR_CALC)
                    } else if row >= height || col >= width {
                        Value::error(ERR_NA)
                    } else {
                        let value = cells.get(row * width + col).ok_or(ERR_VALUE)?;
                        if !self.ctx.charge(value_work_units(value)) {
                            return Err(ERR_VALUE.into());
                        }
                        value.clone().dereference()
                    }
                }
                Err(error) => Value::Error(error),
            };
            if self.ctx.truncated {
                return Err(ERR_VALUE.into());
            }
            if contains_cycle_error(&value) {
                return Err(ERR_CYCLE.into());
            }
            values.push(value);
        }
        Ok(Value::Array {
            rows,
            cols,
            values,
            origin: None,
        })
    }
}

struct Search<'a> {
    table: &'a Grid,
    positions: Option<Vec<u32>>,
    mode: i32,
    search: i32,
    classic: bool,
    propagate_errors: bool,
    vertical: bool,
    len: u32,
}

impl Search<'_> {
    // Preserve physical offsets across holes. Long linear searches need only
    // explicit key cells and the portions of live spills that cross the axis.
    fn sparse_positions(&self, o: RangeOrigin, ctx: &mut EvalContext<'_>) -> Outcome<Vec<u32>> {
        let sheet = ctx.workbook.sheet(o.sheet).ok_or(ERR_REF)?;
        let mut positions = Vec::new();
        if self.vertical {
            for (&r, row) in sheet.rows.range(o.row_start..=o.row_end) {
                if !ctx.charge(1) {
                    return Err(ERR_VALUE.into());
                }
                if row.cells.contains_key(&o.column_start) {
                    positions.push(r - o.row_start);
                }
            }
        } else if let Some(row) = sheet.rows.get(&o.row_start) {
            for &c in row
                .cells
                .range(o.column_start..=o.column_end)
                .map(|(c, _)| c)
            {
                if !ctx.charge(1) {
                    return Err(ERR_VALUE.into());
                }
                positions.push(c - o.column_start);
            }
        }
        let explicit = positions.len();
        let first = CellAddr::new(1, 1).map_err(|_| ERR_REF)?;
        let last = CellAddr::new(o.row_end, CellAddr::MAX_COLUMN).map_err(|_| ERR_REF)?;
        for (_, spill) in ctx.spill_ranges.range((o.sheet, first)..=(o.sheet, last)) {
            if !ctx.charge(1) {
                return Err(ERR_VALUE.into());
            }
            let (base, end, start, stop) = if self.vertical {
                if !(spill.anchor.column()..=spill.end.column()).contains(&o.column_start) {
                    continue;
                }
                (o.row_start, o.row_end, spill.anchor.row(), spill.end.row())
            } else {
                if !(spill.anchor.row()..=spill.end.row()).contains(&o.row_start) {
                    continue;
                }
                (
                    o.column_start,
                    o.column_end,
                    spill.anchor.column(),
                    spill.end.column(),
                )
            };
            let (lo, hi) = (base.max(start), end.min(stop));
            if lo <= hi {
                if !ctx.charge((hi - lo + 1) as usize) {
                    return Err(ERR_VALUE.into());
                }
                positions.extend(lo - base..=hi - base);
            }
        }
        if positions.len() > explicit {
            positions.sort_unstable();
            positions.dedup();
        }
        Ok(positions)
    }

    fn probe(&self, i: u32, ctx: &mut EvalContext<'_>) -> Outcome<Option<Value>> {
        let (row, col) = if self.vertical { (i, 0) } else { (0, i) };
        match self.table.get(row, col, ctx)?.dereference() {
            Value::Error(e) if e == ERR_CYCLE || self.propagate_errors => Err(e),
            Value::Error(_) => Ok(None),
            value => Ok(Some(value)),
        }
    }

    fn find(&mut self, key: Value, ctx: &mut EvalContext<'_>) -> Outcome<Option<u32>> {
        if !matches!(self.mode, -1..=2)
            || !matches!(self.search, -2 | -1 | 1 | 2)
            || (self.mode == 2 && self.search.abs() == 2)
        {
            return Err(ERR_VALUE.into());
        }
        let pattern = match &key {
            Value::Text(s) if self.mode == 2 => Some(s.to_lowercase().chars().collect::<Vec<_>>()),
            _ => None,
        };
        let binary = self.search.abs() == 2;
        let blank = matches!(key, Value::Empty);
        // Share the sparse index across keys, but a blank key needs the gaps.
        let positions = match self.table.origin {
            Some(o) if !binary && !blank && self.len > 256 => {
                if self.positions.is_none() {
                    self.positions = Some(self.sparse_positions(o, ctx)?);
                }
                self.positions.as_deref()
            }
            _ => None,
        };
        let mut low = 0;
        let mut high = positions.map_or(self.len, |p| p.len() as u32);
        let mut best: Option<(u32, Value)> = None;
        let cost = value_work_units(&key);
        while low < high {
            let mid = if binary {
                low + (high - low) / 2
            } else if self.search == -1 {
                high -= 1;
                high
            } else {
                low += 1;
                low - 1
            };
            let mut i = positions.map_or(mid, |p| p[mid as usize]);
            // An error at a binary midpoint gives no ordering information.
            // Probe right through the error run, excluding that entire run
            // when narrowing the interval in either direction.
            let mut probe = self.probe(i, ctx)?;
            while binary && probe.is_none() && i + 1 < high {
                i += 1;
                probe = self.probe(i, ctx)?;
            }
            let Some(v) = probe else {
                if binary {
                    high = mid;
                }
                continue;
            };
            // A real blank is distinct from zero, FALSE and empty text.
            // Sorted vectors may have a blank tail in either direction.
            if matches!(v, Value::Empty) {
                if blank {
                    return Ok(Some(i));
                }
                if binary {
                    high = mid;
                }
                continue;
            }
            if blank {
                if binary {
                    low = i + 1;
                }
                continue;
            }
            if !ctx.charge(cost) {
                return Err(ERR_VALUE.into());
            }
            if let Some(pat) = &pattern {
                if let Value::Text(s) = &v {
                    if wildcard(pat, s, ctx)? {
                        return Ok(Some(i));
                    }
                }
                continue;
            }
            let cmp = compare_values(v.clone(), key.clone())?;
            if binary {
                match (cmp, self.search) {
                    (Ordering::Equal, _) => return Ok(Some(i)),
                    (Ordering::Less, 2) | (Ordering::Greater, -2) => low = i + 1,
                    _ => high = mid,
                }
            }
            if cmp == Ordering::Equal {
                if !self.classic || self.mode == 2 {
                    return Ok(Some(i));
                }
                best = Some((i, v));
                continue;
            }
            if !matches!(
                (self.mode, cmp),
                (-1, Ordering::Less) | (1, Ordering::Greater)
            ) || std::mem::discriminant(&key) != std::mem::discriminant(&v)
            {
                continue;
            }
            if let Some((_, prev)) = &best {
                if !ctx.charge(value_work_units(prev)) {
                    return Err(ERR_VALUE.into());
                }
                let order = compare_values(v.clone(), prev.clone())?;
                if !matches!(
                    (self.mode, order),
                    (-1, Ordering::Greater) | (1, Ordering::Less)
                ) && !(self.classic && order == Ordering::Equal)
                {
                    continue;
                }
            }
            best = Some((i, v));
        }
        Ok(best.map(|(i, _)| i))
    }
}

// Greedy matching with one saved star. Charge retries as well as input
// lengths to bound adversarial long partial matches without recursion.
fn wildcard(pattern: &[char], text: &str, ctx: &mut EvalContext<'_>) -> Outcome<bool> {
    let chars: Vec<_> = text.to_lowercase().chars().collect();
    // Keep whole-string lowercase for contextual forms such as final sigma.
    // Only '?' needs source boundaries when a character expands (İ → i + dot).
    // A zero marks a continuation where no source character starts.
    let mut widths = Vec::new();
    if chars.len() != text.chars().count() && pattern.contains(&'?') {
        for c in text.chars() {
            let width = c.to_lowercase().count();
            widths.push(width);
            widths.extend(std::iter::repeat_n(0, width - 1));
        }
    }
    let (mut p, mut t) = (0, 0);
    let mut star = None;
    while t < chars.len() {
        if !ctx.charge(1) {
            return Err(ERR_VALUE.into());
        }
        let mut token = pattern.get(p);
        if token == Some(&'*') {
            p += 1;
            star = Some((p, t));
            continue;
        }
        let escaped = token == Some(&'~') && matches!(pattern.get(p + 1), Some('*' | '?' | '~'));
        if escaped {
            token = pattern.get(p + 1);
        }
        let advance = if !escaped && token == Some(&'?') {
            widths.get(t).copied().unwrap_or(1)
        } else {
            usize::from(token == Some(&chars[t]))
        };
        if advance != 0 {
            p += 1 + usize::from(escaped);
            t += advance;
        } else if let Some((after, start)) = star {
            p = after;
            t = start + 1;
            star = Some((p, t));
        } else {
            return Ok(false);
        }
    }
    Ok(pattern[p..].iter().all(|&ch| ch == '*'))
}

#[cfg(test)]
mod tests {
    use crate::{
        CellAddr,
        CellValue::{self, Error, Number},
        Result, Workbook,
    };

    fn check(book: &Workbook, addr: &str, expected: CellValue) -> Result<()> {
        let actual = book.effective_value(0, CellAddr::from_a1(addr)?);
        assert_eq!(actual, Some(&expected), "{addr}");
        Ok(())
    }

    #[test]
    fn address_bounds_escaped_sheet_text_before_nested_evaluation() -> Result<()> {
        let mut book = Workbook::new();
        for (addr, count) in [("A1", 16_380), ("A2", 16_381)] {
            let formula = format!("LEN(ADDRESS(1,1,1,TRUE,REPT(\"'\",{count})))");
            book.set_formula(0, CellAddr::from_a1(addr)?, &formula)?;
        }
        book.recalculate()?;
        check(&book, "A1", Number(32_767.0))?;
        check(&book, "A2", Error("#VALUE!".into()))
    }

    #[test]
    fn local_references_shadow_workbook_and_sheet_names() -> Result<()> {
        let mut book = Workbook::new();
        for (addr, n) in [("A1", 10.0), ("A2", 20.0), ("B1", 30.0), ("B2", 40.0)] {
            book.set_cell_value(0, CellAddr::from_a1(addr)?, Number(n))?;
        }
        book.set_defined_name("data", "Sheet1!$A$1:$A$2")?;
        book.set_scoped_defined_name("localData", "Sheet1!$A$1:$A$2", Some(0))?;
        for (addr, formula) in [
            ("C1", "LET(data,B1:B2,INDEX(data,1))"),
            ("C2", "LAMBDA(data,INDEX(DATA,1))(B1:B2)"),
            ("C3", "LET(localData,B1,INDEX(localData,1))"),
            ("C4", "INDEX(data,1)"),
        ] {
            book.set_formula(0, CellAddr::from_a1(addr)?, formula)?;
        }
        book.recalculate()?;
        for addr in ["C1", "C2", "C3"] {
            check(&book, addr, Number(30.0))?;
        }
        book.set_cell_value(0, CellAddr::from_a1("B1")?, Number(35.0))?;
        book.recalculate_incremental()?;
        for addr in ["C1", "C2", "C3"] {
            check(&book, addr, Number(35.0))?;
        }
        check(&book, "C4", Number(10.0))
    }

    fn lookup_book() -> Result<Workbook> {
        let mut book = Workbook::new();
        for (addr, n) in [("A1", 1.0), ("A2", 2.0), ("B1", 10.0), ("B2", 20.0)] {
            book.set_cell_value(0, CellAddr::from_a1(addr)?, Number(n))?;
        }
        Ok(book)
    }

    #[test]
    fn xlookup_spills_literal_and_range_keys_in_place() -> Result<()> {
        let mut book = lookup_book()?;
        book.set_cell_value(0, CellAddr::from_a1("B3")?, Number(33.0))?;
        for (addr, formula) in [
            ("C1", "XLOOKUP({2;1},A1:A2,B1:B2)"),
            ("D1", "XLOOKUP(A1:A3,A1:A300,B1:B300,1/0)"),
            ("E1", "XLOOKUP({2,3;#REF!,1},{1,2},{10,20},99)"),
        ] {
            book.set_formula(0, CellAddr::from_a1(addr)?, formula)?;
        }
        book.recalculate()?;
        for (addr, expected) in [
            ("C1", Number(20.0)),
            ("C2", Number(10.0)),
            ("D1", Number(10.0)),
            ("D2", Number(20.0)),
            ("D3", Number(33.0)),
            ("E1", Number(20.0)),
            ("F1", Number(99.0)),
            ("E2", Error("#REF!".into())),
            ("F2", Number(10.0)),
        ] {
            check(&book, addr, expected)?;
        }
        Ok(())
    }

    #[test]
    fn exact_xlookup_stops_at_the_first_error_or_match_in_search_order() -> Result<()> {
        let mut book = lookup_book()?;
        book.set_formula(0, CellAddr::from_a1("A1")?, "1/0")?;
        for (addr, formula) in [
            ("C1", r#"XLOOKUP(2,A1:A2,B1:B2,"missing")"#),
            ("C2", r#"XLOOKUP(3,A1:A2,B1:B2,"missing")"#),
            ("D1", "XLOOKUP({2;3},A1:A2,B1:B2,99,0,-1)"),
        ] {
            book.set_formula(0, CellAddr::from_a1(addr)?, formula)?;
        }
        book.recalculate()?;
        for addr in ["C1", "C2", "D2"] {
            check(&book, addr, Error("#DIV/0!".into()))?;
        }
        check(&book, "D1", Number(20.0))
    }
}
