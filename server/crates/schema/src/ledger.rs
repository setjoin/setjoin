//! Every ledger must belong to the current baseline and be an exact prefix of the shipped catalog.
use crate::MIGRATIONS;

/// Owner-controlled ledger identity. Version numbers alone overlap pre-GA catalogs.
pub const SCHEMA_GENERATION: &str = "setjoin.schema.v1.771";
pub const SCHEMA_LEDGER_SQL: &str = "SELECT version,
    pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
    FROM public.schema_migrations ORDER BY version";

pub fn verify_generation(marker: Option<&str>) -> Result<(), LedgerError> {
    if marker == Some(SCHEMA_GENERATION) {
        Ok(())
    } else {
        Err(LedgerError::Generation)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SchemaState {
    pub current: i32,
    pub expected: i32,
    pub pending: Vec<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LedgerError {
    Empty,
    Generation,
    Ahead { actual: i32, expected: i32 },
    Invalid { index: usize, actual: i32 },
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("database has no baseline (schema version 0)"),
            Self::Generation => f.write_str("unsupported database schema generation"),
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
    compare_catalog(versions, MIGRATIONS)
}

fn compare_catalog(
    versions: &[i32],
    catalog: &[(i32, &'static str, &str)],
) -> Result<SchemaState, LedgerError> {
    let current = *versions.last().ok_or(LedgerError::Empty)?;
    let expected = catalog.last().map_or(0, |m| m.0);
    if current > expected {
        return Err(LedgerError::Ahead {
            actual: current,
            expected,
        });
    }
    for (index, &actual) in versions.iter().enumerate() {
        if catalog.get(index).map(|m| m.0) != Some(actual) {
            return Err(LedgerError::Invalid { index, actual });
        }
    }
    let pending = catalog[versions.len()..].iter().map(|m| m.1).collect();
    Ok(SchemaState {
        current,
        expected,
        pending,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &[(i32, &str, &str)] = &[
        (1, "V001__baseline.sql", ""),
        (2, "V002__patch.sql", ""),
        (3, "V003__next.sql", ""),
    ];

    #[test]
    fn full_ordered_prefix_across_future_patches() {
        let state = compare_catalog(&[1], CATALOG).unwrap();
        assert_eq!((state.current, state.expected), (1, 3));
        assert_eq!(state.pending, ["V002__patch.sql", "V003__next.sql"]);
        assert_eq!(
            compare_catalog(&[1, 2], CATALOG).unwrap().pending,
            ["V003__next.sql"]
        );
        assert!(compare_catalog(&[1, 2, 3], CATALOG)
            .unwrap()
            .pending
            .is_empty());
        assert_eq!(compare_catalog(&[], CATALOG), Err(LedgerError::Empty));
        assert_eq!(
            compare_catalog(&[1, 3], CATALOG),
            Err(LedgerError::Invalid {
                index: 1,
                actual: 3
            })
        );
        assert!(matches!(
            compare_catalog(&[1, 2, 2, 3], CATALOG),
            Err(LedgerError::Invalid { .. })
        ));
        assert!(matches!(
            compare_catalog(&[1, 3, 2], CATALOG),
            Err(LedgerError::Invalid { .. })
        ));
        assert!(matches!(
            compare_catalog(&[2], CATALOG),
            Err(LedgerError::Invalid { .. })
        ));
        assert_eq!(
            compare_catalog(&[1, 2, 3, 4], CATALOG),
            Err(LedgerError::Ahead {
                actual: 4,
                expected: 3
            })
        );
    }

    #[test]
    fn overlapping_ledger_versions_require_the_current_generation() {
        assert!(verify_generation(Some(SCHEMA_GENERATION)).is_ok());
        assert_eq!(verify_generation(None), Err(LedgerError::Generation));
        assert_eq!(
            verify_generation(Some("setjoin.schema.unknown")),
            Err(LedgerError::Generation)
        );
    }
}
