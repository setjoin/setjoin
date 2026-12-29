use std::{fs, io, path::Path};

#[path = "migration.rs"]
pub(crate) mod migration;

pub(crate) fn migration_source(root: &Path) -> io::Result<String> {
    let dir = root.canonicalize()?.join("sql/dbschema");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut migrations = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|v| v.to_str()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid migration filename")
        })?;
        if name.starts_with('V') && name.ends_with(".sql") {
            // A malformed final migration would otherwise leave no gap to detect.
            let number = name[1..]
                .split_once("__")
                .and_then(|(version, _)| version.parse::<i32>().ok())
                .filter(|number| name.starts_with(&format!("V{number:03}__")))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid migration version: {name}"),
                    )
                })?;
            // Embedded migration bytes must come from the canonical directory.
            if !path.is_file() || path.canonicalize()? != path {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "migration must be a regular file in sql/dbschema: {}",
                        path.display()
                    ),
                ));
            }
            migrations.push((number, name.to_owned(), path));
        }
    }
    migrations.sort_by_key(|m| m.0);
    if !migrations
        .first()
        .is_some_and(|(version, name, _)| *version == 1 && name == "V001__baseline.sql")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "migration catalog must start with V001__baseline.sql",
        ));
    }
    let mut source = "pub const MIGRATIONS: &[(i32, &str, &str)] = &[\n".to_owned();
    let mut ranges = Vec::new();
    for (index, (version, name, path)) in migrations.into_iter().enumerate() {
        if version <= 0 || ranges.last().is_some_and(|&(v, _, _)| v == version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate or invalid migration version: {name}"),
            ));
        }
        if usize::try_from(version).ok() != Some(index + 1) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("migration catalog has a version gap before {name}"),
            ));
        }
        println!("cargo:rerun-if-changed={}", path.display());
        // V001 is a psql bootstrap script. It can never be selected for DDL.
        let (start, end) = if version == 1 {
            (0, 0)
        } else {
            let sql = fs::read_to_string(&path)?;
            migration::execution_range(&sql).map_err(|reason| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{name}: {reason}"))
            })?
        };
        ranges.push((version, start, end));
        source.push_str(&format!(
            "({version}, {name:?}, include_str!({:?})),\n",
            path
        ));
    }
    source.push_str("];\n");
    source.push_str(&format!(
        "const EXECUTION_RANGES: &[(i32, usize, usize)] = &{ranges:?};\n"
    ));
    Ok(source)
}

#[cfg(not(test))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, path::PathBuf};

    // Cargo fingerprints path dependencies relative to the workspace. With a
    // shared target, fixed caller cwd and backdated inputs, even an absolute
    // rerun-if-changed can keep watching the *previous* checkout. An absent
    // input forces catalog discovery on every invocation (including additions).
    println!(
        "cargo:rerun-if-changed={}/catalog-rescan",
        env::var("OUT_DIR")?
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=migration.rs");
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("../../..");
    let out = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out.join("migrations.rs"), migration_source(&root)?)?;

    // Single source of truth for native-RLS role/grant provisioning (#545).
    let provision_path = root.join("scripts/provision-roles.sql").canonicalize()?;
    println!("cargo:rerun-if-changed={}", provision_path.display());
    let provision_sql = fs::read_to_string(&provision_path)?;
    const MARKER: &str = "-- === SETJOIN_PROVISION_ROLES_DB_LOCAL_PASS ===";
    let matches: Vec<_> = provision_sql.match_indices(MARKER).collect();
    assert_eq!(
        matches.len(),
        1,
        "scripts/provision-roles.sql must contain exactly one `{MARKER}` section marker"
    );
    let split_at = matches[0].0;
    let cluster_sql = &provision_sql[..split_at];
    let db_local_sql = &provision_sql[split_at..];
    let provision_rs = format!(
        "pub const PROVISION_ROLES_SECTION_MARKER: &str = {MARKER:?};\n\
         pub const PROVISION_ROLES_SQL: &str = include_str!({:?});\n\
         pub const PROVISION_ROLES_CLUSTER_SQL: &str = {cluster_sql:?};\n\
         pub const PROVISION_ROLES_DB_LOCAL_SQL: &str = {db_local_sql:?};\n",
        provision_path
    );
    fs::write(out.join("provision_roles.rs"), provision_rs)?;
    Ok(())
}
