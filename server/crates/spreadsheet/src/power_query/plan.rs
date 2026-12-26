use super::*;
use crate::validate_sheet_name;
use Refusal::{InvalidPlan, Limit};

impl Query {
    /// Parse and type-check every instruction without consulting a provider.
    /// Each Source imports one snapshot, concatenated in declaration order.
    pub fn parse(definition: &str) -> Result<Self, Refusal> {
        if definition.len() > MAX_PLAN {
            return Err(Limit);
        }
        let mut lines = definition
            .split_terminator('\n')
            .enumerate()
            .map(|(i, line)| {
                let fields: Vec<_> = line.split('\t').collect();
                if fields.iter().any(|f| f.len() > MAX_STRING) {
                    return Err(Limit);
                }
                if fields.iter().any(|f| f.chars().any(char::is_control)) {
                    return Err(InvalidPlan);
                }
                Ok((i + 1, fields))
            });
        let (_, target) = lines.next().ok_or(InvalidPlan)??;
        let ["Target", sheet, range] = target.as_slice() else {
            return Err(InvalidPlan);
        };
        validate_sheet_name(sheet).map_err(|_| InvalidPlan)?;
        let (first, last) = range.split_once(':').ok_or(InvalidPlan)?;
        let start = CellAddr::from_a1(first).map_err(|_| InvalidPlan)?;
        let end = CellAddr::from_a1(last).map_err(|_| InvalidPlan)?;
        if start.row() > end.row() || start.column() > end.column() {
            return Err(InvalidPlan);
        }

        let mut sources = Vec::new();
        let mut estimated_rows = 0;
        let mut input = Vec::new();
        let mut output = Vec::new();
        let mut steps = Vec::new();
        for line in lines {
            let (number, fields) = line?;
            match fields.as_slice() {
                ["Source", kind, endpoint, owner, privacy, estimate] if input.is_empty() => {
                    if sources.len() >= MAX_SOURCES {
                        return Err(Limit);
                    }
                    let source = source(kind, endpoint, owner, privacy)?;
                    if sources.contains(&source) {
                        return Err(InvalidPlan);
                    }
                    sources.push(source);
                    estimated_rows += count(estimate)?;
                    if estimated_rows > MAX_ROWS {
                        return Err(Limit);
                    }
                }
                ["Column", name, kind] if steps.is_empty() => {
                    if input.len() >= MAX_COLUMNS {
                        return Err(Limit);
                    }
                    let column = Column {
                        name: label(name)?,
                        kind: data_type(kind)?,
                    };
                    if input.iter().any(|c: &Column| c.name == column.name) {
                        return Err(InvalidPlan);
                    }
                    input.push(column.clone());
                    output.push(column);
                }
                _ => {
                    if steps.len() >= MAX_STEPS {
                        return Err(Limit);
                    }
                    let step = compile(&fields, &mut output, number)?;
                    if let Step::Limit(n) = step {
                        estimated_rows = estimated_rows.min(n);
                    }
                    steps.push(step);
                }
            }
        }
        if sources.is_empty()
            || input.is_empty()
            || output.len() > (end.column() - start.column() + 1) as usize
        {
            return Err(InvalidPlan);
        }
        Ok(Self {
            definition: definition.to_owned(),
            sources,
            input,
            output,
            steps,
            sheet: (*sheet).to_owned(),
            start,
            end,
            estimated_rows,
            bases: Vec::new(),
            result: None,
            stale: None,
        })
    }
}

fn count(s: &str) -> Result<usize, Refusal> {
    let n = s.parse().map_err(|_| InvalidPlan)?;
    if n > MAX_ROWS {
        return Err(Limit);
    }
    Ok(n)
}

fn label(s: &str) -> Result<String, Refusal> {
    if s.is_empty()
        || s.trim() != s
        || !s
            .chars()
            .all(|c| c.is_alphanumeric() || " _-.@".contains(c))
    {
        return Err(InvalidPlan);
    }
    Ok(s.to_owned())
}

fn data_type(s: &str) -> Result<Type, Refusal> {
    match s {
        "Integer" => Ok(Type::Integer),
        "Text" => Ok(Type::Text),
        "Date" => Ok(Type::Date),
        "Logical" => Ok(Type::Logical),
        _ => Err(InvalidPlan),
    }
}

// Deliberately narrow endpoint grammar. No ports, userinfo, escapes,
// query strings, traversal, fragments, implicit schemes or normalization.
fn endpoint_valid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && path.split('/').all(|part| {
            !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

fn source(kind: &str, endpoint: &str, owner: &str, privacy: &str) -> Result<Source, Refusal> {
    if !endpoint_valid(endpoint) {
        return Err(Refusal::InvalidEndpoint);
    }
    Ok(Source {
        kind: match kind {
            "Csv" => SourceKind::Csv,
            "OData" => SourceKind::OData,
            "Web" => SourceKind::Web,
            _ => return Err(InvalidPlan),
        },
        endpoint: endpoint.to_owned(),
        credential_owner: label(owner)?,
        privacy: match privacy {
            "Public" => Privacy::Public,
            "Organizational" => Privacy::Organizational,
            "Private" => Privacy::Private,
            "None" => Privacy::None,
            _ => return Err(InvalidPlan),
        },
    })
}

fn compile(fields: &[&str], schema: &mut Vec<Column>, line: usize) -> Result<Step, Refusal> {
    let index = |name: &str| {
        schema
            .iter()
            .position(|c| c.name == name)
            .ok_or(InvalidPlan)
    };
    match fields {
        ["Table.SelectColumns", names @ ..] if !names.is_empty() => {
            if names.len() > MAX_COLUMNS {
                return Err(Limit);
            }
            let mut indices = Vec::new();
            for name in names {
                let i = index(name)?;
                if indices.contains(&i) {
                    return Err(InvalidPlan);
                }
                indices.push(i);
            }
            *schema = indices.iter().map(|&i| schema[i].clone()).collect();
            Ok(Step::Select(indices))
        }
        ["Table.RenameColumns", old, new] => {
            let column = index(old)?;
            if index(new).is_ok() {
                return Err(InvalidPlan);
            }
            let name = label(new)?;
            schema[column].name.clone_from(&name);
            Ok(Step::Rename { column, name })
        }
        ["Table.SelectRows", name, op, literal] => {
            let column = index(name)?;
            let op = match *op {
                "=" => Comparison::Equal,
                ">" => Comparison::Greater,
                "<" => Comparison::Less,
                _ => return Err(Refusal::UnsupportedExpression { line }),
            };
            let value = Value::parse(schema[column].kind, literal).ok_or(InvalidPlan)?;
            Ok(Step::Filter { column, op, value })
        }
        ["Table.Sort", name, order @ ("Ascending" | "Descending")] => Ok(Step::Sort {
            column: index(name)?,
            descending: *order == "Descending",
        }),
        ["Table.TransformColumnTypes", name, kind] => {
            let column = index(name)?;
            let kind = data_type(kind)?;
            if schema[column].kind != kind
                && schema[column].kind != Type::Text
                && kind != Type::Text
            {
                return Err(InvalidPlan);
            }
            schema[column].kind = kind;
            Ok(Step::Cast { column, kind })
        }
        ["Table.FirstN", n] => Ok(Step::Limit(count(n)?)),
        _ => Err(Refusal::UnsupportedExpression { line }),
    }
}
