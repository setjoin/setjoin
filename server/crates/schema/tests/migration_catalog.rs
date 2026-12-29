//! Exercise the actual catalog generator against isolated source trees.
#![forbid(unsafe_code)]

#[path = "../build.rs"]
mod generator;

use std::{fs, io};

fn source_tree() -> io::Result<tempfile::TempDir> {
    let root = tempfile::tempdir()?;
    fs::create_dir_all(root.path().join("sql/dbschema"))?;
    fs::write(
        root.path().join("sql/dbschema/V001__baseline.sql"),
        "\\echo bootstrap",
    )?;
    fs::create_dir_all(root.path().join("archive"))?;
    fs::write(root.path().join("archive/V001__old.sql"), "SELECT 1;")?;
    Ok(root)
}

#[test]
fn only_live_numbered_files_ship_in_numeric_order() -> io::Result<()> {
    let root = source_tree()?;
    let dir = root.path().join("sql/dbschema");
    fs::write(dir.join("V003__next.sql"), "SELECT 3;")?;
    fs::write(dir.join("V002__patch.sql"), "SELECT 2;")?;
    fs::write(dir.join("README.md"), "not SQL")?;
    fs::write(dir.join("V9__not.sql.bak"), "SELECT 9;")?;
    let source = generator::migration_source(root.path())?;
    let names: Vec<_> = source
        .lines()
        .filter(|line| line.contains("include_str!"))
        .collect();
    assert_eq!(names.len(), 3);
    assert!(names[0].contains("(1, \"V001__baseline.sql\""));
    assert!(names[1].contains("(2, \"V002__patch.sql\""));
    assert!(names[2].contains("(3, \"V003__next.sql\""));
    assert!(!source.contains("V001__old.sql"));
    Ok(())
}

#[test]
fn a_numbered_directory_cannot_ship_as_a_migration() -> io::Result<()> {
    let root = source_tree()?;
    fs::create_dir(root.path().join("sql/dbschema/V004__directory.sql"))?;
    let error = generator::migration_source(root.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("V004__directory.sql"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_redirect_into_archived_sql_refuses_the_build() -> io::Result<()> {
    let root = source_tree()?;
    std::os::unix::fs::symlink(
        root.path().join("archive/V001__old.sql"),
        root.path().join("sql/dbschema/V001__old.sql"),
    )?;
    let error = generator::migration_source(root.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("V001__old.sql"));
    Ok(())
}

#[test]
fn a_malformed_version_identifies_the_offending_file() -> io::Result<()> {
    for name in [
        "Vbroken__entry.sql",
        "V002_patch.sql",
        "V+002__patch.sql",
        "V2__patch.sql",
        "V0002__patch.sql",
    ] {
        let root = source_tree()?;
        fs::write(root.path().join("sql/dbschema").join(name), "SELECT 2;")?;
        let error = generator::migration_source(root.path()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}");
        assert_eq!(
            error.to_string(),
            format!("invalid migration version: {name}")
        );
    }
    Ok(())
}

#[test]
fn duplicate_migration_version_refuses_the_build() -> io::Result<()> {
    let root = source_tree()?;
    let dir = root.path().join("sql/dbschema");
    fs::write(dir.join("V002__first.sql"), "SELECT 1;")?;
    fs::write(dir.join("V002__second.sql"), "SELECT 2;")?;
    let error = generator::migration_source(root.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("duplicate"));
    Ok(())
}

#[test]
fn migration_cannot_end_the_callers_transaction() -> io::Result<()> {
    let root = source_tree()?;
    let path = root.path().join("sql/dbschema/V002__transaction.sql");
    fs::write(
        path,
        "SELECT 1; /* nested /* COMMIT; */ comment */ COMMIT; SELECT 2;",
    )?;
    let error = generator::migration_source(root.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("V002__transaction.sql"));
    Ok(())
}

#[test]
fn removes_exactly_one_outer_pair_and_keeps_body_bytes() {
    let body = "\r\n/* BEGIN /* without END */; */\r\n\
        DO $fn$ BEGIN PERFORM 'COMMIT;'; END $fn$;\r\n\
        SELECT 'BEGIN; 結束', \"COMMIT\"; -- ROLLBACK;\n";
    let wrapped = format!("/* 前言 */ BeGiN /* x */;{body}cOmMiT; -- trailer");
    let (start, end) = generator::migration::execution_range(&wrapped).unwrap();
    assert_eq!(&wrapped[start..end], body);
    assert_eq!(
        generator::migration::execution_range(body),
        Ok((0, body.len()))
    );
}

#[test]
fn rejects_unbalanced_framing_and_nontransactional_work() {
    for sql in [
        "BEGIN; SELECT 1;",
        "SELECT 1; COMMIT;",
        "BEGIN; BEGIN; SELECT 1; COMMIT; COMMIT;",
        "BEGIN; SELECT 1; COMMIT; SELECT 2;",
        "SELECT 1; END TRANSACTION;",
        "START TRANSACTION; SELECT 1; END;",
        "ROLLBACK WORK;",
        "SAVEPOINT x;",
        "ABORT;",
        "PREPARE TRANSACTION 'x';",
        "BEGIN; COMMIT;",
        "; BEGIN; SELECT 1; COMMIT;",
        "BEGIN; SELECT 1; COMMIT",
        "ALTER SYSTEM SET search_path = public;",
        "VACUUM;",
        "CREATE INDEX CONCURRENTLY ix ON t(c);",
        "CREATE DATABASE x;",
        "DROP TABLESPACE t;",
        "ALTER TYPE t ADD VALUE 'x';",
        "CALL worker();",
        "SELECT $$unterminated",
    ] {
        assert!(generator::migration::execution_range(sql).is_err(), "{sql}");
    }
}

#[test]
fn historical_ledger_gaps_are_not_migrations() {
    use setjoin_schema::{compare_ledger, migration_body, MIGRATIONS};
    let versions: Vec<i32> = MIGRATIONS.iter().map(|m| m.0).collect();
    assert_eq!(versions.first(), Some(&1));
    assert!(versions.windows(2).all(|pair| pair[1] == pair[0] + 1));
    let head = *versions.last().unwrap();
    let state = compare_ledger(&versions).unwrap();
    assert_eq!((state.current, state.expected), (head, head));
    assert!(state.pending.is_empty());
    assert!(compare_ledger(&[]).is_err());
    let mut malformed = versions.clone();
    malformed.insert(0, 1);
    assert!(matches!(
        compare_ledger(&malformed),
        Err(setjoin_schema::LedgerError::Invalid { .. })
    ));
    malformed = versions;
    malformed.push(head + 1);
    assert!(matches!(
        compare_ledger(&malformed),
        Err(setjoin_schema::LedgerError::Ahead { .. })
    ));
    assert!(migration_body(1).is_none());
    for &(version, name, sql) in &MIGRATIONS[1..] {
        let body = migration_body(version).unwrap();
        assert!(!body.is_empty() && sql.contains(body), "{name}");
    }
}

#[test]
fn missing_canonical_bootstrap_and_version_gaps_are_rejected() -> io::Result<()> {
    let root = source_tree()?;
    let dir = root.path().join("sql/dbschema");
    fs::write(dir.join("V003__patch.sql"), "SELECT 3;")?;
    assert!(generator::migration_source(root.path())
        .unwrap_err()
        .to_string()
        .contains("version gap"));
    fs::remove_file(dir.join("V001__baseline.sql"))?;
    assert!(generator::migration_source(root.path())
        .unwrap_err()
        .to_string()
        .contains("must start with V001"));
    Ok(())
}

#[test]
fn external_manifest_rescans_backdated_checkouts_with_a_shared_target() -> io::Result<()> {
    use std::process::Command;

    let cwd = tempfile::tempdir()?;
    let first = source_tree()?;
    let second = source_tree()?;
    for (root, head) in [(&first, 2), (&second, 3)] {
        let pkg = root.path().join("server/crates/schema");
        fs::create_dir_all(pkg.join("src"))?;
        fs::create_dir(root.path().join("scripts"))?;
        fs::write(
            root.path().join("scripts/provision-roles.sql"),
            format!("-- === SETJOIN_PROVISION_ROLES_DB_LOCAL_PASS ===\nSELECT {head};"),
        )?;
        for version in 2..=head {
            fs::write(
                root.path()
                    .join(format!("sql/dbschema/V{version:03}__step.sql")),
                format!("SELECT {version};"),
            )?;
        }
        for file in ["build.rs", "migration.rs"] {
            fs::copy(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file),
                pkg.join(file),
            )?;
        }
        let dependencies = include_str!("../Cargo.toml")
            .split("[build-dependencies]")
            .nth(1)
            .unwrap()
            .split("[dev-dependencies]")
            .next()
            .unwrap();
        fs::write(pkg.join("Cargo.toml"), format!(
            "[package]\nname='catalog-probe'\nversion='0.0.0'\nedition='2021'\n[build-dependencies]\n{dependencies}"
        ))?;
        fs::write(
            pkg.join("src/main.rs"),
            r#"
            include!(concat!(env!("OUT_DIR"), "/migrations.rs"));
            include!(concat!(env!("OUT_DIR"), "/provision_roles.rs"));
            fn main() {
                let &(version, _, sql) = MIGRATIONS.last().unwrap();
                assert!(PROVISION_ROLES_DB_LOCAL_SQL.ends_with(sql));
                print!("{version}");
            }
        "#,
        )?;
    }
    // Both source trees already exist before the first build. No mtime
    // changes can rescue a stale cache on either subsequent invocation.
    for (root, expected) in [(&first, "2"), (&second, "3"), (&first, "2")] {
        let output = Command::new(env!("CARGO"))
            .current_dir(cwd.path())
            .env("CARGO_TARGET_DIR", cwd.path().join("target"))
            .args(["run", "--offline", "--quiet", "--manifest-path"])
            .arg(root.path().join("server/crates/schema/Cargo.toml"))
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected.as_bytes());
    }
    Ok(())
}
