//! Exercise the actual catalog generator against isolated source trees.
#![forbid(unsafe_code)]

#[path = "../build.rs"]
mod generator;

use std::{fs, io};

fn source_tree() -> io::Result<tempfile::TempDir> {
    let root = tempfile::tempdir()?;
    fs::create_dir_all(root.path().join("sql/dbschema"))?;
    fs::create_dir_all(root.path().join("archive"))?;
    fs::write(root.path().join("archive/V001__old.sql"), "SELECT 1;")?;
    Ok(root)
}

#[test]
fn only_live_numbered_files_ship_in_numeric_order() -> io::Result<()> {
    let root = source_tree()?;
    let dir = root.path().join("sql/dbschema");
    fs::write(dir.join("V10__next.sql"), "SELECT 10;")?;
    fs::write(dir.join("V2__base.sql"), "SELECT 2;")?;
    fs::write(dir.join("README.md"), "not SQL")?;
    fs::write(dir.join("V9__not.sql.bak"), "SELECT 9;")?;
    let source = generator::migration_source(root.path())?;
    let names: Vec<_> = source
        .lines()
        .filter(|line| line.contains("include_str!"))
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names[0].contains("(2, \"V2__base.sql\""));
    assert!(names[1].contains("(10, \"V10__next.sql\""));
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
    let root = source_tree()?;
    fs::write(
        root.path().join("sql/dbschema/Vbroken__entry.sql"),
        "SELECT 3;",
    )?;
    let error = generator::migration_source(root.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("Vbroken__entry.sql"));
    Ok(())
}
