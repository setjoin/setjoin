//! Every ledger must be an exact prefix of the shipped catalog, including
//! the historical gaps in its version numbers.
use crate::MIGRATIONS;

#[derive(Debug, PartialEq, Eq)]
pub struct SchemaState {
    pub current: i32,
    pub expected: i32,
    pub pending: Vec<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LedgerError {
    Empty,
    Ahead { actual: i32, expected: i32 },
    Invalid { index: usize, actual: i32 },
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("database has no baseline (schema version 0)"),
            Self::Ahead { actual, expected } => write!(
                f,
                "database schema is ahead of this binary (current={actual} expected={expected})"
            ),
            Self::Invalid { index, actual } => write!(
                f,
                "incomplete or invalid schema ledger (row {} contains version {actual})",
                index + 1
            ),
        }
    }
}

impl std::error::Error for LedgerError {}

/// Compare the complete ascending ledger without sorting or deduplicating it.
pub fn compare_ledger(versions: &[i32]) -> Result<SchemaState, LedgerError> {
    let current = *versions.last().ok_or(LedgerError::Empty)?;
    let expected = MIGRATIONS.last().map_or(0, |m| m.0);
    if current > expected {
        return Err(LedgerError::Ahead {
            actual: current,
            expected,
        });
    }
    for (index, &actual) in versions.iter().enumerate() {
        if MIGRATIONS.get(index).map(|m| m.0) != Some(actual) {
            return Err(LedgerError::Invalid { index, actual });
        }
    }
    let pending = MIGRATIONS[versions.len()..].iter().map(|m| m.1).collect();
    Ok(SchemaState {
        current,
        expected,
        pending,
    })
}
