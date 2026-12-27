//! Versioned UTF-8 display snapshot. The plan defines the result schema.
//! Raw source rows, incremental revisions and approvals never cross reopen.
use super::transform::Budget;
use super::*;
use Refusal::InvalidCache;

const VERSION: &str = "C11/1\n";

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Revoked => "revoked",
            Self::SchemaDrift => "schema",
            Self::InvalidDelta => "delta",
            Self::Conversion => "conversion",
            Self::Limit => "limit",
            Self::TargetOverflow => "overflow",
        }
    }

    fn decode(code: &str) -> Result<Self, Refusal> {
        match code {
            "offline" => Ok(Self::Offline),
            "revoked" => Ok(Self::Revoked),
            "schema" => Ok(Self::SchemaDrift),
            "delta" => Ok(Self::InvalidDelta),
            "conversion" => Ok(Self::Conversion),
            "limit" => Ok(Self::Limit),
            "overflow" => Ok(Self::TargetOverflow),
            _ => Err(InvalidCache),
        }
    }
}

impl Query {
    /// Save only the definition, status and display table. All text fields
    /// reject control characters, so tabs and newlines are unambiguous.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("{VERSION}{}\n\n", self.definition.trim_end_matches('\n'));
        match &self.result {
            Some((at, t)) => out.push_str(&format!("{at}\t{}", t.rows.len())),
            None => out.push_str("-\t0"),
        }
        if let Some(stale) = self.stale {
            out.push_str(&format!(
                "\t{}\t{}",
                stale.attempted_at,
                stale.reason.code()
            ));
        }
        out.push('\n');
        if let Some(t) = self.cached() {
            for row in &t.rows {
                for value in row {
                    out.push('\t');
                    out.push_str(&value.literal());
                }
                out.push('\n');
            }
        }
        out.into_bytes()
    }

    /// Revalidate the plan and approvals before reading cached values.
    /// The first refresh after reopen always requests full snapshots.
    pub fn reopen(bytes: &[u8], policy: &Policy) -> Result<Self, Refusal> {
        if bytes.len() > MAX_BYTES + MAX_PLAN + 128 {
            return Err(Refusal::Limit);
        }
        let (definition, data) = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.strip_prefix(VERSION))
            .and_then(|s| s.split_once("\n\n"))
            .ok_or(InvalidCache)?;
        let mut query = Self::parse(definition)?;
        query.preview(policy).approval?;
        let mut lines = data.strip_suffix('\n').ok_or(InvalidCache)?.split('\n');
        let header = lines.next().ok_or(InvalidCache)?;
        if header.len() > 128 {
            return Err(InvalidCache);
        }
        let mut fields = header.split('\t');
        let last = fields.next().ok_or(InvalidCache)?;
        let count: usize = fields
            .next()
            .ok_or(InvalidCache)?
            .parse()
            .map_err(|_| InvalidCache)?;
        if count > MAX_ROWS
            || count > (query.end.row() - query.start.row()) as usize
            || count > query.row_limit()
        {
            return Err(InvalidCache);
        }
        if let Some(at) = fields.next() {
            query.stale = Some(Stale {
                attempted_at: at.parse().map_err(|_| InvalidCache)?,
                reason: Failure::decode(fields.next().ok_or(InvalidCache)?)?,
            });
            if fields.next().is_some() {
                return Err(InvalidCache);
            }
        }
        if last != "-" {
            let at = last.parse().map_err(|_| InvalidCache)?;
            let mut rows = Vec::new();
            let mut budget = Budget::default();
            for _ in 0..count {
                let line = lines
                    .next()
                    .and_then(|s| s.strip_prefix('\t'))
                    .ok_or(InvalidCache)?;
                let mut values = line.split('\t');
                let mut row = Vec::new();
                for c in &query.output {
                    let s = values.next().ok_or(InvalidCache)?;
                    if s.len() > MAX_STRING {
                        return Err(Refusal::Limit);
                    }
                    row.push(Value::parse(c.kind, s).ok_or(InvalidCache)?);
                }
                if values.next().is_some() {
                    return Err(InvalidCache);
                }
                budget
                    .check(&query.output, &row)
                    .map_err(|_| InvalidCache)?;
                rows.push(row);
            }
            query.result = Some((
                at,
                Table {
                    columns: query.output.clone(),
                    rows,
                },
            ));
        } else if count != 0 {
            return Err(InvalidCache);
        }
        if lines.next().is_some() {
            return Err(InvalidCache);
        }
        Ok(query)
    }

    fn row_limit(&self) -> usize {
        self.steps.iter().fold(MAX_ROWS, |max, step| match step {
            Step::Limit(n) => max.min(*n),
            _ => max,
        })
    }
}
