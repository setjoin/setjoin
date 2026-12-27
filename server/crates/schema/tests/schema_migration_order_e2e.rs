#![forbid(unsafe_code)]

use setjoin_schema::{compare_ledger, migration_body, LedgerError, SchemaState, MIGRATIONS};

#[test]
fn forward_migrations_are_contiguous_and_executable_in_order() {
    assert_eq!(MIGRATIONS[0].1, "V001__baseline.sql");
    assert_eq!(migration_body(1), None);
    for (index, &(version, name, raw)) in MIGRATIONS.iter().enumerate() {
        assert_eq!(version, i32::try_from(index + 1).unwrap(), "{name}");
        assert!(name.starts_with(&format!("V{version:03}__")), "{name}");
        if version > 1 {
            let body = migration_body(version).unwrap();
            assert!(!body.trim().is_empty() && raw.contains(body), "{name}");
        }
    }
    assert_eq!(migration_body(0), None);
    assert_eq!(migration_body(MIGRATIONS.last().unwrap().0 + 1), None);
}

#[test]
fn first_forward_migration_preserves_checksum_input() {
    // Pin the original V002 bytes independently of the checkout. This Adler-32
    // regression check covers the input to mailctl's separate SHA-256 verifier.
    let (version, name, raw) = MIGRATIONS[1];
    assert_eq!((version, name), (2, "V002__atomic_overwrite_import.sql"));
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in raw.bytes() {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    assert_eq!((b << 16) | a, 0xeba1_bbef, "{name} checksum mismatch");
    // V002 has no transaction wrapper, so its execution range is the full file.
    assert_eq!(migration_body(version), Some(raw));
}

#[test]
fn missing_rows_are_rejected_even_when_the_latest_version_is_present() {
    assert_eq!(compare_ledger(&[]), Err(LedgerError::Empty));
    let latest = MIGRATIONS.last().unwrap().0;
    for missing in 1..latest {
        let versions: Vec<_> = (1..=latest).filter(|&v| v != missing).collect();
        assert_eq!(
            compare_ledger(&versions),
            Err(LedgerError::Invalid {
                index: usize::try_from(missing - 1).unwrap(),
                actual: missing + 1,
            })
        );
    }
}

#[test]
fn ledger_rejects_reordering_duplicates_and_future_versions() {
    for (versions, actual) in [([1, 3, 2], 3), ([1, 1, 2], 1)] {
        assert_eq!(
            compare_ledger(&versions),
            Err(LedgerError::Invalid { index: 1, actual })
        );
    }
    let expected = MIGRATIONS.last().unwrap().0;
    let actual = expected + 1;
    let ahead: Vec<_> = (1..=actual).collect();
    assert_eq!(
        compare_ledger(&ahead),
        Err(LedgerError::Ahead { actual, expected })
    );
}

#[test]
fn retries_plan_only_the_unapplied_suffix_and_finish_with_no_work() {
    let expected = i32::try_from(MIGRATIONS.len()).unwrap();
    let mut ledger = vec![1];
    for current in 1..=expected {
        let pending = MIGRATIONS[ledger.len()..].iter().map(|m| m.1).collect();
        let plan = compare_ledger(&ledger).unwrap();
        assert_eq!(
            plan,
            SchemaState {
                current,
                expected,
                pending
            }
        );
        assert_eq!(compare_ledger(&ledger), Ok(plan));
        if current < expected {
            ledger.push(current + 1);
        }
    }
}
