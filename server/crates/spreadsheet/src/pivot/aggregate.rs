use super::{calculate::Plan, *};
use TotalsRowFunction as Function;

fn number(value: &CellValue) -> Option<f64> {
    match value {
        CellValue::Number(n) => Some(*n),
        CellValue::Date(d) => Some(d.serial()),
        _ => None,
    }
}

#[derive(Clone, Default)]
struct Acc {
    count: u32,
    numbers: u32,
    sum: crate::sum::CompensatedSum,
    min: f64,
    max: f64,
    error: Option<String>,
}

impl Acc {
    fn push(&mut self, value: &CellValue) {
        if !matches!(value, CellValue::Empty) {
            self.count += 1;
        }
        if let CellValue::Error(e) = value {
            self.error.get_or_insert_with(|| e.clone());
        }
        if let Some(n) = number(value) {
            if self.numbers == 0 {
                self.min = n;
                self.max = n;
            }
            self.numbers += 1;
            self.min = self.min.min(n);
            self.max = self.max.max(n);
            self.sum.add(n);
        }
    }

    fn result(&self, f: Function) -> CellValue {
        let n = match f {
            Function::Count => f64::from(self.count),
            Function::CountNums => f64::from(self.numbers),
            _ if self.error.is_some() => {
                return CellValue::Error(self.error.clone().unwrap_or_default())
            }
            Function::Average if self.numbers == 0 => return CellValue::Error("#DIV/0!".into()),
            Function::Average => self.sum.total() / f64::from(self.numbers),
            Function::Sum => self.sum.total(),
            Function::Min => self.min,
            Function::Max => self.max,
            _ => return CellValue::Empty,
        };
        if n.is_finite() {
            CellValue::Number(n)
        } else {
            CellValue::Error("#NUM!".into())
        }
    }
}

pub(super) fn group(book: &Workbook, v: &CellValue, group: Option<&Grouping>) -> Result<Item> {
    let Some(g) = group else {
        return Item::new(v.clone());
    };
    if v.is_empty()
        || matches!(v, CellValue::Error(_))
        || matches!(v,CellValue::Text(s) if s.is_empty())
    {
        return Item::new(v.clone());
    }
    let n = number(v).ok_or_else(|| invalid("non-numeric grouped item"))?;
    if let Grouping::Numeric { origin, width } = g {
        const MAX_INDEX: f64 = 9_007_199_254_740_991.0;
        let mut index = ((n - origin) / width).floor();
        if !index.is_finite() || index.abs() > MAX_INDEX {
            return Err(invalid("bucket overflow"));
        }
        let edge = |i: f64| i.mul_add(*width, *origin);
        // Subtraction or division can round across an integer boundary.
        // Check membership against the same endpoints used as bucket keys.
        if n < edge(index) {
            index -= 1.0;
        } else if n >= edge(index + 1.0) {
            index += 1.0;
        }
        let lower = edge(index);
        if index.abs() > MAX_INDEX || !(lower <= n && n < edge(index + 1.0)) {
            return Err(invalid("bucket overflow"));
        }
        return Item::new(CellValue::Number(lower));
    }
    let (year, month, day) = book.serial_day(n)?;
    let s = match g {
        Grouping::Year => year.to_string(),
        Grouping::Quarter => format!("{year}-Q{}", (month - 1) / 3 + 1),
        Grouping::Month => format!("{year}-{month:02}"),
        Grouping::Day => format!("{year}-{month:02}-{day:02}"),
        Grouping::Hour => {
            let seconds = (n.fract() * 86_400.0).round() as u32;
            if seconds == 86_400 {
                let (y, m, d) = book.serial_day(n.floor() + 1.0)?;
                format!("{y}-{m:02}-{d:02} 00")
            } else {
                format!("{year}-{month:02}-{day:02} {:02}", seconds / 3600)
            }
        }
        Grouping::Numeric { .. } => return Err(invalid("numeric grouping")),
    };
    Item::new(CellValue::Text(s))
}

fn validate(def: &PivotDefinition, fields: &[String]) -> Result<Plan> {
    bound(def.dimensions().count(), 16, "axis fields")?;
    let dims: BTreeSet<_> = def.dimensions().collect();
    bound(def.values.len(), 32, "values")?;
    bound(def.calculated_items.len(), 32, "calculated items")?;
    bound(
        fields.len() + def.calculated_fields.len() + def.groups.len(),
        MAX_FIELDS,
        "fields",
    )?;
    if dims.len() != def.dimensions().count()
        || dims.iter().any(|n| !fields.contains(n))
        || def.values.is_empty()
    {
        return Err(invalid("duplicate or missing dimensions or no values"));
    }
    for key in def
        .groups
        .keys()
        .chain(def.filters.keys())
        .chain(def.slicers.keys())
    {
        if !dims.contains(key) {
            return Err(invalid("unplaced group or filter field"));
        }
    }
    for selection in def.filters.values().chain(def.slicers.values()) {
        let (Selection::Include(items) | Selection::Exclude(items)) = selection;
        bound(items.len(), MAX_ITEMS, "selection")?;
    }
    for g in def.groups.values() {
        if let Grouping::Numeric { origin, width } = g {
            if !origin.is_finite() || !width.is_finite() || *width <= 0.0 {
                return Err(invalid("numeric bucket"));
            }
        }
    }
    let mut names: BTreeSet<_> = fields.iter().map(|s| s.to_lowercase()).collect();
    for name in def
        .calculated_fields
        .keys()
        .cloned()
        .chain(def.groups.keys().map(|n| format!("{n} (group)")))
    {
        label(&name)?;
        if !names.insert(name.to_lowercase()) {
            return Err(invalid("duplicate derived field name"));
        }
    }
    let mut measures = BTreeSet::new();
    for (name, f) in &def.values {
        if !measures.insert((name, f.as_xml())) {
            return Err(invalid("duplicate measure"));
        }
        if matches!(f, Function::None | Function::Custom)
            || (!fields.contains(name) && !def.calculated_fields.contains_key(name))
        {
            return Err(invalid("unknown data field or aggregation"));
        }
        if *f != Function::Sum
            && (def.calculated_fields.contains_key(name) || !def.calculated_items.is_empty())
        {
            return Err(Error::Unsupported(
                "pivot calculations require sum measures".into(),
            ));
        }
    }
    Plan::compile(&fields.iter().cloned().collect(), &def.calculated_fields)
}

type Groups = BTreeMap<(Vec<Item>, Vec<Item>), Vec<Acc>>;

struct Rollup<'a> {
    def: &'a PivotDefinition,
    inputs: Vec<usize>,
    groups: Groups,
    work: usize,
    cells: usize,
}

impl Rollup<'_> {
    fn push(&mut self, key: &[Item], values: &[CellValue]) -> Result<()> {
        let (rows, rest) = key.split_at(self.def.rows.len());
        let cols = &rest[..self.def.columns.len()];
        let n = self.inputs.len();
        self.work += (rows.len() + 1) * (cols.len() + 1) * (n + key.len());
        bound(self.work, MAX_WORK, "aggregation work")?;
        for i in 0..=rows.len() {
            for j in 0..=cols.len() {
                let entry = self.groups.entry((rows[..i].to_vec(), cols[..j].to_vec()));
                if matches!(entry, std::collections::btree_map::Entry::Vacant(_)) {
                    self.cells += n + 1;
                    bound(self.cells, MAX_CELLS, "grid cells")?;
                }
                let acc = entry.or_insert_with(|| vec![Acc::default(); n]);
                for (a, &index) in acc.iter_mut().zip(&self.inputs) {
                    a.push(&values[index]);
                }
            }
        }
        Ok(())
    }
}

// One item field per pivot. Accumulate each peer tuple before evaluating
// arithmetic, so a non-linear expression is evaluated once per intersection.
struct Items {
    axis: usize,
    has_visible_item: bool,
    formulas: BTreeMap<String, String>,
    peers: BTreeMap<Vec<Item>, BTreeMap<String, Vec<Acc>>>,
}

impl Items {
    fn new(def: &PivotDefinition) -> Result<Option<Self>> {
        let Some(first) = def.calculated_items.first() else {
            return Ok(None);
        };
        if def.groups.contains_key(&first.field) {
            return Err(Error::Unsupported(
                "calculated item on grouped field".into(),
            ));
        }
        let axis = def
            .rows
            .iter()
            .chain(&def.columns)
            .position(|n| n == &first.field)
            .ok_or_else(|| invalid("unplaced calculated item"))?;
        let mut formulas = BTreeMap::new();
        let mut has_visible_item = false;
        for item in &def.calculated_items {
            if first.field != item.field
                || formulas
                    .insert(item.name.clone(), item.formula.clone())
                    .is_some()
            {
                return Err(invalid("ambiguous calculated item"));
            }
            has_visible_item |= def.allows(
                &first.field,
                &Item::new(CellValue::Text(item.name.clone()))?,
            );
        }
        Ok(Some(Self {
            axis,
            has_visible_item,
            formulas,
            peers: BTreeMap::new(),
        }))
    }

    fn finish(self, roll: &mut Rollup<'_>, snapshot: &mut PivotSnapshot) -> Result<()> {
        let field = &roll.def.calculated_items[0].field;
        let items = snapshot
            .items
            .get_mut(field)
            .ok_or_else(|| invalid("missing item field"))?;
        let base = items
            .iter()
            .filter_map(|i| match i.value() {
                CellValue::Text(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        let plan = Plan::compile(&base, &self.formulas)?;
        let available = snapshot
            .available
            .get_mut(field)
            .ok_or_else(|| invalid("missing item field"))?;
        for name in self.formulas.keys() {
            let item = Item::new(CellValue::Text(name.clone()))?;
            items.insert(item.clone());
            if !self.peers.is_empty() {
                available.insert(item);
            }
        }
        bound(items.len(), MAX_ITEMS, "field items")?;
        for (mut key, peer) in self.peers {
            let mut rows = BTreeMap::<String, Vec<CellValue>>::new();
            for &i in &roll.inputs {
                roll.work += plan.work;
                bound(roll.work, MAX_WORK, "calculated items")?;
                let mut values = BTreeMap::new();
                for name in &plan.inputs {
                    let value = peer
                        .get(name)
                        .map(|v| v[i].result(Function::Sum))
                        .unwrap_or(CellValue::Empty);
                    values.insert(name.clone(), value);
                }
                plan.run(&mut values)?;
                for name in self.formulas.keys() {
                    let row = rows
                        .entry(name.clone())
                        .or_insert_with(|| vec![CellValue::Empty; snapshot.fields.len()]);
                    row[i] = values[name].clone();
                }
            }
            for (name, row) in rows {
                key[self.axis] = Item::new(CellValue::Text(name))?;
                if roll.def.allows(field, &key[self.axis]) {
                    roll.push(&key, &row)?;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn populate(
    book: &Workbook,
    def: &PivotDefinition,
    snapshot: &mut PivotSnapshot,
) -> Result<()> {
    let plan = validate(def, &snapshot.fields)?;
    let mut items = Items::new(def)?;
    let mut axes = vec![];
    let mut inputs = vec![];
    for (i, name) in snapshot.fields.iter().enumerate() {
        if plan.inputs.contains(name) || def.values.iter().any(|(n, _)| n == name) {
            inputs.push(i);
        }
    }
    for name in def.dimensions() {
        let i = snapshot
            .fields
            .iter()
            .position(|n| n == name)
            .ok_or_else(|| invalid("missing field"))?;
        axes.push((name, i));
        snapshot.items.insert(name.clone(), BTreeSet::new());
        snapshot.available.insert(name.clone(), BTreeSet::new());
    }
    if items.is_some() && inputs.is_empty() {
        return Err(invalid("calculated items require source measures"));
    }
    let mut roll = Rollup {
        def,
        inputs,
        groups: BTreeMap::new(),
        work: 0,
        cells: 0,
    };
    for row in &snapshot.records {
        let mut key = vec![];
        let mut hidden = vec![];
        for (name, i) in &axes {
            let grouping = def.groups.get(*name);
            let item = group(book, &row[*i], grouping)?;
            let set = snapshot.items.entry((*name).clone()).or_default();
            set.insert(item.clone());
            bound(
                set.len(),
                if grouping.is_some() {
                    MAX_BUCKETS
                } else {
                    MAX_ITEMS
                },
                "buckets",
            )?;
            if !def.allows(name, &item) {
                hidden.push(key.len());
            }
            key.push(item);
        }
        if hidden.is_empty() {
            roll.push(&key, row)?;
        }
        // Each text peer also contributes to every selected calculated item.
        // Account for that alternative before page fields leave the tuple.
        if let Some(calc) = &items {
            if calc.has_visible_item && matches!(key[calc.axis].value(), CellValue::Text(_)) {
                hidden.retain(|&axis| axis != calc.axis);
            }
        }
        for (axis, (name, _)) in axes.iter().enumerate() {
            if hidden.is_empty() || hidden == [axis] {
                snapshot
                    .available
                    .entry((*name).clone())
                    .or_default()
                    .insert(key[axis].clone());
            }
        }
        if let Some(calc) = &mut items {
            if hidden.is_empty() || hidden == [calc.axis] {
                key.truncate(def.rows.len() + def.columns.len());
                let name = match key[calc.axis].value() {
                    CellValue::Text(s) => s.clone(),
                    _ => continue,
                };
                key[calc.axis] = Item::new(CellValue::Empty)?;
                let peer = calc.peers.entry(key).or_default();
                let acc = peer
                    .entry(name)
                    .or_insert_with(|| vec![Acc::default(); row.len()]);
                for &i in &roll.inputs {
                    acc[i].push(&row[i]);
                }
            }
        }
    }
    if let Some(calc) = items {
        calc.finish(&mut roll, snapshot)?;
    }
    roll.groups
        .entry((vec![], vec![]))
        .or_insert_with(|| vec![Acc::default(); roll.inputs.len()]);
    bound(
        roll.groups.len() * (def.values.len() + plan.work),
        MAX_WORK,
        "calculated fields",
    )?;
    bound(
        roll.groups.len() * def.values.len(),
        MAX_CELLS,
        "result cells",
    )?;
    let map: BTreeMap<_, _> = roll
        .inputs
        .iter()
        .enumerate()
        .map(|(j, &i)| (&snapshot.fields[i], j))
        .collect();
    for (key, acc) in roll.groups {
        let mut calculated = BTreeMap::new();
        for name in &plan.inputs {
            calculated.insert(name.clone(), acc[map[name]].result(Function::Sum));
        }
        plan.run(&mut calculated)?;
        let mut values = vec![];
        for (name, f) in &def.values {
            values.push(match map.get(name) {
                Some(&i) => acc[i].result(*f),
                None => calculated
                    .get(name)
                    .ok_or_else(|| invalid("missing measure"))?
                    .clone(),
            });
        }
        snapshot.grid.insert(key, values);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sum_compensation_preserves_small_terms_and_first_error() {
        let mut a = Acc::default();
        for v in [1e16, 0.25, -1e16] {
            a.push(&CellValue::Number(v));
        }
        assert_eq!(a.result(Function::Sum), CellValue::Number(0.25));
        for e in ["#REF!", "#N/A"] {
            a.push(&CellValue::Error(e.into()));
        }
        assert_eq!(
            a.result(Function::Average),
            CellValue::Error("#REF!".into())
        );
        assert_eq!(a.result(Function::Count), CellValue::Number(5.));
        assert_eq!(a.result(Function::CountNums), CellValue::Number(3.));
    }

    #[test]
    fn numeric_bins_respect_half_open_edges_after_rounding() -> Result<()> {
        let book = Workbook::new();
        for (origin, width) in [(-1.0, 1.0), (0.0, 2.0)] {
            let bin = Grouping::Numeric { origin, width };
            for (input, expected) in [(-f64::from_bits(1), -width), (-0.0, 0.0), (0.0, 0.0)] {
                let item = group(&book, &CellValue::Number(input), Some(&bin))?;
                assert_eq!(item.value(), &CellValue::Number(expected));
            }
        }
        let bin = Grouping::Numeric {
            origin: 0.0,
            width: 0.1,
        };
        // The displayed lower bound must map back to its own bucket.
        let edge = CellValue::Number(4.3);
        assert_eq!(group(&book, &edge, Some(&bin))?.value(), &edge);
        Ok(())
    }

    #[test]
    fn rounded_hour_carries_midnight_into_the_next_serial_day() -> Result<()> {
        let book = Workbook::new();
        for (serial, expected) in [
            (59.999_99, "1900-02-28 23"),
            (59.999_999, "1900-02-29 00"),
            (60.999_999, "1900-03-01 00"),
        ] {
            let item = group(&book, &CellValue::Number(serial), Some(&Grouping::Hour))?;
            assert_eq!(item.caption(), expected);
        }
        Ok(())
    }

    #[test]
    fn invalid_bins_and_empty_items_do_not_coerce_into_numeric_zero() -> Result<()> {
        let book = Workbook::new();
        let bin = Grouping::Numeric {
            origin: 0.,
            width: 0.5,
        };
        assert_eq!(
            group(&book, &CellValue::Number(-0.1), Some(&bin))?.caption(),
            "-0.5"
        );
        assert!(group(&book, &CellValue::Number(f64::MAX), Some(&bin)).is_err());
        assert_eq!(
            group(&book, &CellValue::Text(String::new()), Some(&bin))?.caption(),
            "(blank)"
        );
        assert_eq!(
            group(&book, &CellValue::Error("#VALUE!".into()), Some(&bin))?.caption(),
            "#VALUE!"
        );
        Ok(())
    }
}
