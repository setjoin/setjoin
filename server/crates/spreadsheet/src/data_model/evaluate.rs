use super::*;

/// None is a blank result, including DIVIDE by zero.
pub type Values = BTreeMap<String, Option<f64>>;

#[derive(Debug, PartialEq)]
pub struct Report {
    /// Model-wide integrity findings, including unmatched source rows.
    pub diagnostics: Vec<Diagnostic>,
    pub groups: BTreeMap<Item, Values>,
    /// Re-evaluated against the original context, including unfiltered orphans.
    pub total: Values,
}

fn finite(n: f64) -> Result<f64> {
    if n.is_finite() {
        Ok(n)
    } else {
        Err(ModelError::NonFinite)
    }
}

impl Model<'_> {
    fn check_context(&self, context: &Context) -> Result<()> {
        bound(context.len(), MAX_FILTERS, "filters")?;
        for (field, value) in context {
            let (_, _, kind) = self.field(field)?;
            check_type(value, kind, field)?;
        }
        Ok(())
    }

    fn expression(&self, measure: &str) -> Result<&Expr> {
        name(measure)?;
        self.definition
            .measures
            .get(measure)
            .ok_or_else(|| ModelError::UnknownMeasure(measure.into()))
    }

    pub(super) fn validate_measures(&self) -> Result<()> {
        let mut heights = BTreeMap::new();
        for measure in self.definition.measures.keys() {
            self.height(measure, &mut BTreeSet::new(), &mut heights)?;
        }
        Ok(())
    }

    // Memoize subtree height, including shared tails in every caller's limit.
    fn height(
        &self,
        measure: &str,
        visiting: &mut BTreeSet<String>,
        heights: &mut BTreeMap<String, usize>,
    ) -> Result<usize> {
        let expr = self.expression(measure)?;
        if let Some(&height) = heights.get(measure) {
            return Ok(height);
        }
        if !visiting.insert(measure.into()) {
            return Err(ModelError::MeasureCycle(measure.into()));
        }
        bound(visiting.len(), MAX_DEPTH, "expression depth")?;
        let height = match expr {
            Expr::Constant(n) => {
                finite(*n)?;
                1
            }
            Expr::Aggregate(aggregate, field)
            | Expr::Related {
                aggregate, field, ..
            } => {
                let (_, _, kind) = self.field(field)?;
                let supported = match aggregate {
                    Aggregate::CountA | Aggregate::DistinctCount => true,
                    Aggregate::Count => kind != Kind::Boolean,
                    _ => kind == Kind::Number,
                };
                if !supported {
                    return Err(ModelError::TypeMismatch(field.clone()));
                }
                if let Expr::Related { from, .. } = expr {
                    self.related_path(from, &field.table)?;
                }
                1
            }
            Expr::Arithmetic(_, left, right) => {
                1 + self
                    .height(left, visiting, heights)?
                    .max(self.height(right, visiting, heights)?)
            }
            Expr::Calculate { measure, overrides } => {
                self.check_context(overrides)?;
                1 + self.height(measure, visiting, heights)?
            }
        };
        bound(height, MAX_DEPTH, "expression depth")?;
        visiting.remove(measure);
        heights.insert(measure.into(), height);
        Ok(height)
    }

    pub fn evaluate(&self, measure: &str, context: &Context) -> Result<Option<f64>> {
        self.check_context(context)?;
        self.eval(measure, context, &mut Work(MAX_WORK))
    }

    /// Zero-based source row indices after direct and propagated predicates.
    pub fn visible_rows(&self, table: &str, context: &Context) -> Result<Vec<usize>> {
        self.check_context(context)?;
        let table = self.table(table)?;
        let mask = self.mask(table, None, context, &mut Work(MAX_WORK))?;
        Ok((0..self.definition.tables[table].rows.len())
            .filter(|&i| mask.as_ref().is_none_or(|m| m[i]))
            .collect())
    }

    /// One sorted row per visible axis item, plus an independent grand total.
    pub fn report(&self, axis: &Field, measures: &[&str], context: &Context) -> Result<Report> {
        bound(measures.len(), MAX_MEASURES, "report measures")?;
        self.check_context(context)?;
        let (table, column, _) = self.field(axis)?;
        let mut work = Work(MAX_WORK);
        let mut total = Values::new();
        for &measure in measures {
            let result = self.eval(measure, context, &mut work)?;
            if total.insert(measure.into(), result).is_some() {
                return Err(ModelError::DuplicateName(measure.into()));
            }
        }
        let mask = self.mask(table, None, context, &mut work)?;
        let mut groups = BTreeMap::new();
        for (i, row) in self.definition.tables[table].rows.iter().enumerate() {
            if mask.as_ref().is_none_or(|m| m[i]) {
                groups
                    .entry(row[column].clone())
                    .or_insert_with(Values::new);
                bound(groups.len(), MAX_GROUPS, "groups")?;
            }
        }
        let mut scoped = context.clone();
        for (item, values) in &mut groups {
            scoped.insert(axis.clone(), item.clone());
            bound(scoped.len(), MAX_FILTERS, "filters")?;
            for &measure in measures {
                let value = self.eval(measure, &scoped, &mut work)?;
                values.insert(measure.into(), value);
            }
        }
        Ok(Report {
            diagnostics: self.diagnostics.clone(),
            groups,
            total,
        })
    }

    fn eval(&self, measure: &str, context: &Context, work: &mut Work) -> Result<Option<f64>> {
        // Charge even constant nodes, including repeated DAG references.
        work.spend(64)?;
        let expr = self.expression(measure)?;
        match expr {
            Expr::Constant(n) => Ok(Some(*n)),
            Expr::Arithmetic(op, left, right) => {
                let a = self.eval(left, context, work)?;
                let b = self.eval(right, context, work)?;
                let (Some(a), Some(b)) = (a, b) else {
                    return Ok(None);
                };
                let n = match op {
                    Operation::Add => a + b,
                    Operation::Subtract => a - b,
                    Operation::Multiply => a * b,
                    Operation::Divide if b == 0.0 => return Ok(None),
                    Operation::Divide => a / b,
                };
                finite(n).map(Some)
            }
            Expr::Calculate { measure, overrides } => {
                let mut scoped = context.clone();
                scoped.extend(overrides.clone());
                bound(scoped.len(), MAX_FILTERS, "filters")?;
                self.eval(measure, &scoped, work)
            }
            Expr::Aggregate(aggregate, field)
            | Expr::Related {
                aggregate, field, ..
            } => {
                let (target, column, _) = self.field(field)?;
                let (source, path) = match expr {
                    Expr::Related { from, .. } => {
                        (self.table(from)?, self.related_path(from, &field.table)?)
                    }
                    _ => (target, Vec::new()),
                };
                let mask = self.mask(source, None, context, work)?;
                let count = self.definition.tables[source].rows.len();
                work.spend(count * (path.len() + 1))?;
                let items = (0..count)
                    .filter(|&i| mask.as_ref().is_none_or(|m| m[i]))
                    .map(|i| {
                        self.follow(i, &path)
                            .map(|row| &self.definition.tables[target].rows[row][column])
                    });
                fold(*aggregate, items)
            }
        }
    }
}

fn fold<'a>(
    aggregate: Aggregate,
    items: impl Iterator<Item = Option<&'a Item>>,
) -> Result<Option<f64>> {
    let mut count = 0usize;
    let mut distinct = BTreeSet::new();
    let mut value = 0.0;
    let mut correction = 0.0;
    for item in items {
        let present = item.filter(|i| !i.value().is_empty());
        if aggregate == Aggregate::DistinctCount {
            distinct.insert(present);
            continue;
        }
        let Some(item) = present else { continue };
        count += 1;
        if let CellValue::Number(n) = *item.value() {
            match aggregate {
                Aggregate::Min if count == 1 || n < value => value = n,
                Aggregate::Max if count == 1 || n > value => value = n,
                Aggregate::Sum | Aggregate::Average => {
                    let adjusted = n - correction;
                    let next = finite(value + adjusted)?;
                    correction = (next - value) - adjusted;
                    value = next;
                }
                _ => {}
            }
        }
    }
    Ok(match aggregate {
        Aggregate::Count | Aggregate::CountA => Some(count as f64),
        Aggregate::DistinctCount => Some(distinct.len() as f64),
        _ if count == 0 => None,
        Aggregate::Average => Some(value / count as f64),
        _ => Some(value),
    })
}
