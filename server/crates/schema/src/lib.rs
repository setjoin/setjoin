//! Canonical SQL migration catalog and embedded role-provisioning script shared
//! by mailctl and setjoind.
#![forbid(unsafe_code)]
pub mod erp_schema_invariants;
pub mod feature_registry;
mod ledger;
pub mod migration_manifest;
pub use ledger::{
    compare_ledger, verify_generation, LedgerError, SchemaState, SCHEMA_GENERATION,
    SCHEMA_LEDGER_SQL,
};

/// Product build shared by the server, CLI and package verifier.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalVerError;

impl std::fmt::Display for CalVerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("expected a release version YYYY.M.P")
    }
}

impl std::error::Error for CalVerError {}

/// Compare releases by the returned tuple. The unpublished BUILD_VERSION
/// "0.0.0" is never an admissible release.
pub fn parse_calver(version: &str) -> Result<(u16, u8, u16), CalVerError> {
    let mut parts = version.split('.');
    let year = parts.next().ok_or(CalVerError)?;
    let month = parts.next().ok_or(CalVerError)?;
    let patch = parts.next().ok_or(CalVerError)?;
    if parts.next().is_some()
        || year.len() != 4
        || month.starts_with('0')
        || (patch.len() > 1 && patch.starts_with('0'))
        || ![year, month, patch]
            .iter()
            .all(|s| s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CalVerError);
    }
    let month = month.parse().map_err(|_| CalVerError)?;
    if !(1..=12).contains(&month) {
        return Err(CalVerError);
    }
    Ok((
        year.parse().map_err(|_| CalVerError)?,
        month,
        patch.parse().map_err(|_| CalVerError)?,
    ))
}

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));
include!(concat!(env!("OUT_DIR"), "/provision_roles.rs"));

/// SQL for execution inside a migration transaction. Hash the original bytes
/// in [`MIGRATIONS`] for package verification and provenance.
pub fn migration_body(version: i32) -> Option<&'static str> {
    let index = EXECUTION_RANGES
        .binary_search_by_key(&version, |m| m.0)
        .ok()?;
    let (_, start, end) = EXECUTION_RANGES[index];
    (start < end)
        .then(|| MIGRATIONS[index].2.get(start..end))
        .flatten()
}

/// Return `(cluster_global_pass, db_local_pass)` split from the canonical
/// `scripts/provision-roles.sql` embedded at build time.
pub fn provision_roles_passes() -> (&'static str, &'static str) {
    (PROVISION_ROLES_CLUSTER_SQL, PROVISION_ROLES_DB_LOCAL_SQL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_versions_are_canonical_and_order_numerically() {
        assert_eq!(BUILD_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(parse_calver("2026.1.0"), Ok((2026, 1, 0)));
        assert_eq!(parse_calver("2026.12.65535"), Ok((2026, 12, 65535)));
        assert!(parse_calver("2026.10.1").unwrap() > parse_calver("2026.9.99").unwrap());
        assert!(parse_calver("2026.1.10").unwrap() > parse_calver("2026.1.9").unwrap());
        for bad in [
            "0.0.0",
            "202.1.0",
            "20266.1.1",
            "2026.01.1",
            "2026.0.1",
            "2026.13.1",
            "2026.1.01",
            "2026.1.-1",
            "2026.1.+1",
            "2026.1.65536",
            "v2026.1.0",
            "2026.1.0-rc1",
            "2026.1.0+build",
            "2026.1.",
            "2026.1.1.",
            "2026.1.1 ",
            "+026.1.0",
            "2026..1",
        ] {
            assert_eq!(parse_calver(bad), Err(CalVerError), "{bad}");
        }
    }

    #[test]
    fn embedded_migrations_match_the_canonical_sql_tree() -> std::io::Result<()> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../sql/dbschema");
        let files = std::fs::read_dir(&dir)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()?;
        let sql_files = files
            .iter()
            .filter(|p| p.extension().is_some_and(|s| s == "sql"));
        assert_eq!(MIGRATIONS.len(), sql_files.count());
        assert_eq!(MIGRATIONS[0].1, "V001__baseline.sql");
        let mut previous = 0;
        for &(version, name, sql) in MIGRATIONS {
            assert!(
                version > previous,
                "duplicate or unordered migration {name}"
            );
            assert!(name.starts_with(&format!("V{version:03}__")), "{name}");
            let path = dir.join(name);
            assert!(path.is_file() && !path.is_symlink(), "{name}");
            assert!(std::fs::read(path)? == sql.as_bytes(), "{name}");
            previous = version;
        }
        Ok(())
    }

    #[test]
    fn provision_roles_sql_splits_cleanly_at_canonical_marker() {
        let (cluster, db_local) = provision_roles_passes();
        assert_eq!(
            format!("{cluster}{db_local}"),
            PROVISION_ROLES_SQL,
            "pass 1 + pass 2 must reconstruct provision-roles.sql byte-for-byte"
        );
        assert!(db_local.starts_with(PROVISION_ROLES_SECTION_MARKER));
        // Pass 1 holds all cluster-global role DDL and membership grants.
        for role in ["setjoin_owner", "setjoin_app", "setjoin_worker"] {
            assert!(
                cluster.contains(&format!("CREATE ROLE {role}")),
                "pass 1 missing CREATE ROLE {role}"
            );
            assert!(
                cluster.contains(&format!("ALTER ROLE {role}")),
                "pass 1 missing ALTER ROLE {role}"
            );
        }
        assert!(cluster.contains("GRANT setjoin_worker TO setjoin_owner;"));
        assert!(!cluster.contains("GRANT SELECT, INSERT, UPDATE, DELETE"));

        // Pass 2 holds owner-safe DB-local grants, revokes, carve-outs, and ownership.
        assert!(!db_local.contains("CREATE ROLE"));
        assert!(!db_local.contains("ALTER ROLE"));
        assert!(db_local.contains("GRANT USAGE ON SCHEMA public TO setjoin_app, setjoin_worker;"));
        assert!(db_local.contains("REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;"));
        assert!(db_local.contains("REVOKE ALL ON FUNCTION %s FROM setjoin_app"));
        assert!(db_local.contains("antiphish_contact_graph"));
        assert!(db_local.contains("deploy_remote_fence"));
        assert!(db_local.contains("saml_assertion_replay"));
    }
}
