use super::*;
use crate::ExcelDate;

fn valid_date(s: &str) -> bool {
    if s.len() != 10
        || !s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 4 | 7) {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return false;
    }
    // The shape check guarantees ASCII and fixed digit widths.
    ExcelDate::from_ymd(
        s[..4].parse().unwrap_or_default(),
        s[5..7].parse().unwrap_or_default(),
        s[8..].parse().unwrap_or_default(),
    )
    .is_ok()
}

impl Value {
    pub(super) fn parse(kind: Type, s: &str) -> Option<Self> {
        Some(match kind {
            Type::Text => Self::Text(s.to_owned()),
            Type::Integer => Self::Integer(s.parse().ok()?),
            Type::Logical => Self::Logical(s.parse().ok()?),
            Type::Date if valid_date(s) => Self::Date(s.to_owned()),
            Type::Date => return None,
        })
    }

    pub(super) fn literal(&self) -> String {
        match self {
            Self::Integer(n) => n.to_string(),
            Self::Logical(b) => b.to_string(),
            Self::Text(s) | Self::Date(s) => s.clone(),
        }
    }

    fn kind(&self) -> Type {
        match self {
            Self::Integer(_) => Type::Integer,
            Self::Logical(_) => Type::Logical,
            Self::Text(_) => Type::Text,
            Self::Date(_) => Type::Date,
        }
    }
}

#[derive(Default)]
pub(super) struct Budget {
    rows: usize,
    bytes: usize,
}

impl Budget {
    pub(super) fn check(&mut self, columns: &[Column], row: &[Value]) -> Result<(), Failure> {
        self.rows += 1;
        if self.rows > MAX_ROWS || row.len() > MAX_COLUMNS {
            return Err(Failure::Limit);
        }
        if columns.len() != row.len() {
            return Err(Failure::SchemaDrift);
        }
        for (column, value) in columns.iter().zip(row) {
            if value.kind() != column.kind {
                return Err(Failure::SchemaDrift);
            }
            let length = if let Value::Text(s) | Value::Date(s) = value {
                if s.len() > MAX_STRING {
                    return Err(Failure::Limit);
                }
                if s.chars().any(char::is_control) || (column.kind == Type::Date && !valid_date(s))
                {
                    return Err(Failure::SchemaDrift);
                }
                s.len()
            } else {
                0
            };
            // Reserve space for scalar casts, plus a tab and row terminator.
            self.bytes += (length + 2).max(32);
            if self.bytes > MAX_BYTES {
                return Err(Failure::Limit);
            }
        }
        Ok(())
    }
}

impl Query {
    pub(super) fn stage(
        &self,
        provider: &dyn SnapshotProvider,
        mode: Mode,
    ) -> Result<(Vec<Snapshot>, Table), Failure> {
        let mut budget = Budget::default();
        let mut bases = Vec::new();
        for (index, source) in self.sources.iter().enumerate() {
            let base = match mode {
                Mode::Full => None,
                Mode::Incremental => self.bases.get(index),
            };
            let next = provider
                .snapshot(source, base.map(|b| b.revision))
                .map_err(|err| match err {
                    Unavailable::Offline => Failure::Offline,
                    Unavailable::Revoked => Failure::Revoked,
                })?;
            if next.table.columns.len() > MAX_COLUMNS || next.table.rows.len() > MAX_ROWS {
                return Err(Failure::Limit);
            }
            if next.table.columns != self.input {
                return Err(Failure::SchemaDrift);
            }
            let prefix = match next.delta {
                None => &[][..],
                Some(delta) => base
                    .filter(|b| b.revision == delta.base && next.revision > delta.base)
                    .and_then(|b| b.table.rows.get(..delta.keep))
                    .ok_or(Failure::InvalidDelta)?,
            };
            let mut rows = Vec::new();
            for row in prefix.iter().chain(&next.table.rows) {
                budget.check(&self.input, row)?;
                rows.push(row.clone());
            }
            bases.push(Snapshot {
                revision: next.revision,
                delta: None,
                table: Table {
                    columns: self.input.clone(),
                    rows,
                },
            });
        }

        let mut rows: Vec<_> = bases
            .iter()
            .flat_map(|b| b.table.rows.iter().cloned())
            .collect();
        for step in &self.steps {
            step.apply(&mut rows)?;
        }
        if rows.len() > (self.end.row() - self.start.row()) as usize {
            return Err(Failure::TargetOverflow);
        }
        Ok((
            bases,
            Table {
                columns: self.output.clone(),
                rows,
            },
        ))
    }
}

impl Step {
    // Every index was resolved against the evolving schema at parse time,
    // and the input shape was checked before any transformation.
    fn apply(&self, rows: &mut Vec<Vec<Value>>) -> Result<(), Failure> {
        match *self {
            Self::Select(ref indices) => {
                for row in rows {
                    *row = indices.iter().map(|&i| row[i].clone()).collect();
                }
            }
            Self::Rename { .. } => {} // Already reflected in the output schema.
            Self::Filter {
                column,
                op,
                ref value,
            } => rows.retain(|row| match op {
                Comparison::Equal => row[column] == *value,
                Comparison::Less => row[column] < *value,
                Comparison::Greater => row[column] > *value,
            }),
            Self::Sort { column, descending } => rows.sort_by(|a, b| {
                let order = a[column].cmp(&b[column]);
                if descending {
                    order.reverse()
                } else {
                    order
                }
            }),
            Self::Cast { column, kind } => {
                for row in rows {
                    if row[column].kind() != kind {
                        row[column] = Value::parse(kind, &row[column].literal())
                            .ok_or(Failure::Conversion)?;
                    }
                }
            }
            Self::Limit(n) => rows.truncate(n),
        }
        Ok(())
    }
}
