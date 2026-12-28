//! Stage B database admission for resolved host settings and all-subsystem boot.
use setjoin_pg::rls_preflight::{dsn_username, DsnRoleSummary};
use setjoin_pg::workers::DirectListener;
use setjoin_schema::LedgerError;
use std::ffi::OsString;

pub(super) const OWNER_FORBIDDEN: &str = "DB_OWNER_DSN must be absent from runtime units";

pub(super) struct RuntimeDatabase {
    pub app: String,
    pub worker: String,
    pub roles: DsnRoleSummary,
}

impl std::fmt::Debug for RuntimeDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RuntimeDatabase([redacted])")
    }
}

pub(super) fn from_env() -> Result<Option<RuntimeDatabase>, &'static str> {
    read_database(|key| std::env::var_os(key))
}

fn read_database(
    read: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<RuntimeDatabase>, &'static str> {
    if read("DB_OWNER_DSN").is_some() {
        return Err(OWNER_FORBIDDEN);
    }
    let app = read("DB_DSN");
    let direct = read("DB_DIRECT_DSN");
    let worker = read("DB_WORKER_DSN");
    // Only a completely unconfigured front door can skip database preflight.
    if app.is_none() && direct.is_none() && worker.is_none() {
        return Ok(None);
    }
    let decode = |raw: Option<OsString>| {
        raw.unwrap_or_default()
            .into_string()
            .map_err(|_| "runtime database DSNs must be valid UTF-8")
    };
    let app = decode(app)?;
    let worker = decode(worker)?;
    let roles = validate(&app, &decode(direct)?, &worker, false)?;
    Ok(Some(RuntimeDatabase { app, worker, roles }))
}

pub(super) fn validate(
    app: &str,
    direct: &str,
    worker: &str,
    owner_present: bool,
) -> Result<DsnRoleSummary, &'static str> {
    if owner_present {
        return Err(OWNER_FORBIDDEN);
    }
    if app.trim().is_empty() {
        return Err("DB_DSN is required");
    }
    if direct.trim().is_empty() {
        return Err("DB_DIRECT_DSN is required");
    }
    if worker.trim().is_empty() {
        return Err("DB_WORKER_DSN is required");
    }
    let pool = check_dsn(app).map_err(|_| "database pool failed")?;
    let listen = check_dsn(direct).map_err(|_| "invalid DB_DIRECT_DSN")?;
    let _ = check_dsn(worker).map_err(|_| "worker database pool failed")?;
    let roles = DsnRoleSummary::from_dsns(Some(app), Some(worker), None);
    let direct_role = dsn_username(direct);
    let (Some(request), Some(listener), Some(background)) = (
        roles.app_role.as_deref(),
        direct_role.as_deref(),
        roles.worker_role.as_deref(),
    ) else {
        return Err("runtime database DSNs require explicit logins");
    };
    for role in [request, listener, background] {
        if role.trim() != role || role.len() > 63 || role.chars().any(char::is_control) {
            return Err("invalid runtime database login");
        }
        if role == "setjoin_owner" {
            return Err("schema owner login forbidden in runtime units");
        }
    }
    if request == background {
        return Err("DB_DSN and DB_WORKER_DSN share role");
    }
    if listener == background {
        return Err("DB_DIRECT_DSN and DB_WORKER_DSN share role");
    }
    // DEPLOY-004 uses the constrained app login on both PgBouncer and PostgreSQL.
    // Password, database and query changes alone cannot separate those routes.
    if request == listener && !matches!((pool, listen), (Some(a), Some(b)) if a != b) {
        return Err("DB_DSN and DB_DIRECT_DSN must be distinct");
    }
    Ok(roles)
}

// Check the driver's grammar first. The role summary and driver must agree
// about where the login ends, including when a URI carries query parameters.
fn check_dsn(dsn: &str) -> Result<Option<(String, u16)>, ()> {
    if dsn.chars().any(char::is_control) {
        return Err(());
    }
    DirectListener::validate_dsn(dsn).map_err(|_| ())?;
    let Some(rest) = dsn
        .strip_prefix("postgres://")
        .or_else(|| dsn.strip_prefix("postgresql://"))
    else {
        // The role summary splits unquoted keywords on ASCII whitespace
        // without interpreting backslash escapes. Fail closed on ambiguity.
        if dsn.contains('\\') || dsn.chars().any(|c| c.is_whitespace() && c != ' ') {
            return Err(());
        }
        return Ok(None);
    };
    let uri = reqwest::Url::parse(dsn).map_err(|_| ())?;
    let authority = rest.split(['/', '?']).next().ok_or(())?;
    if authority.matches('@').count() != 1
        || uri.fragment().is_some()
        || uri.port() == Some(0)
        || uri
            .query_pairs()
            .any(|(key, _)| matches!(key.as_ref(), "user" | "host" | "hostaddr" | "port"))
    {
        return Err(());
    }
    let host = uri.host_str().ok_or(())?.trim_end_matches('.');
    if host.is_empty() || host.contains([',', '%']) {
        return Ok(None);
    }
    Ok(Some((
        host.to_ascii_lowercase(),
        uri.port().unwrap_or(5432),
    )))
}

pub(super) fn verify_schema(
    versions: &[i32],
    generation: Option<&str>,
) -> Result<(), &'static str> {
    let state = setjoin_schema::compare_ledger(versions).map_err(|error| match error {
        LedgerError::Empty => "database has no schema — refusing to start",
        LedgerError::Ahead { .. } => "database schema is ahead of this binary — refusing to start",
        _ => "incomplete or invalid schema ledger — refusing to start",
    })?;
    if state.current <= 0 || state.current != state.expected {
        return Err("database schema is behind this binary — refusing to start");
    }
    setjoin_schema::verify_generation(generation)
        .map_err(|_| "unsupported database schema generation — refusing to start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_schema::{MIGRATIONS, SCHEMA_GENERATION};

    const APP: &str = "postgres://app@db.example.org:6432/mail";
    const DIRECT: &str = "postgresql://app@db.example.org/mail";
    const WORKER: &str = "host=db.example.org user='worker' dbname=mail";
    const SETTINGS: [(&str, &str); 3] = [
        ("DB_DSN", APP),
        ("DB_DIRECT_DSN", DIRECT),
        ("DB_WORKER_DSN", WORKER),
    ];

    #[test]
    fn only_total_absence_is_bare_and_complete_settings_are_redacted() {
        for mask in 0..8 {
            let result = read_database(|name| {
                SETTINGS
                    .iter()
                    .enumerate()
                    .find_map(|(index, &(key, value))| {
                        (key == name && mask & (1 << index) != 0).then(|| OsString::from(value))
                    })
            });
            match mask {
                0 => assert!(result.unwrap().is_none()),
                7 => {
                    let db = result.unwrap().unwrap();
                    assert_eq!(format!("{db:?}"), "RuntimeDatabase([redacted])");
                    assert!(db.roles.distinct_roles);
                    assert!(!db.roles.owner_dsn_configured);
                }
                _ => assert!(result.is_err()),
            }
        }
    }

    #[test]
    fn owner_presence_always_refuses_even_without_an_app_dsn() {
        for value in ["", " ", APP, "host=db.example.org user=operator"] {
            let result = read_database(|key| (key == "DB_OWNER_DSN").then(|| value.into()));
            assert_eq!(result.unwrap_err(), OWNER_FORBIDDEN);
        }
        for app in ["", "  ", APP] {
            assert_eq!(
                validate(app, DIRECT, WORKER, true).unwrap_err(),
                OWNER_FORBIDDEN
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_settings_never_become_absent() {
        use std::os::unix::ffi::OsStringExt;
        for name in ["DB_DSN", "DB_DIRECT_DSN", "DB_WORKER_DSN", "DB_OWNER_DSN"] {
            let result = read_database(|key| (key == name).then(|| OsString::from_vec(vec![255])));
            assert_eq!(
                result.unwrap_err(),
                if name == "DB_OWNER_DSN" {
                    OWNER_FORBIDDEN
                } else {
                    "runtime database DSNs must be valid UTF-8"
                }
            );
        }
    }

    #[test]
    fn malformed_implicit_and_owner_logins_fail_in_every_slot() {
        for bad in [
            "",
            "  ",
            "\t",
            "host=db.example.org",
            "user='' host=db.example.org",
            "postgres://db.example.org/mail",
            "postgres://other@db.example.org:invalid/mail",
            "postgres://other@db.example.org:0/mail",
            "postgres://other@extra@db.example.org/mail",
            "user=other\u{00a0}user=worker host=db.example.org",
            "postgres://other@db.example.org/mail?user=worker",
            "postgres://other@db.example.org/mail?%75ser=worker",
            "postgres://other%00@db.example.org/mail",
            "postgres://%20@db.example.org/mail",
            "postgres://setjoin%5Fowner@db.example.org/mail",
            "user=setjoin_owner host=db.example.org",
        ] {
            for result in [
                validate(bad, DIRECT, WORKER, false),
                validate(APP, bad, WORKER, false),
                validate(APP, DIRECT, bad, false),
            ] {
                let error = result.unwrap_err();
                assert!(!error.contains("db.example.org"));
                assert!(!error.contains("other"));
            }
        }
        let longest = format!("user={} host=db.example.org", "a".repeat(63));
        let truncated = format!("user={} host=db.example.org", "a".repeat(64));
        assert!(validate(APP, &longest, WORKER, false).is_ok());
        assert!(validate(APP, &truncated, WORKER, false).is_err());
    }

    #[test]
    fn all_three_collisions_fail_across_dsn_spellings() {
        let listen = "user=listener host=db.example.org";
        assert!(validate(APP, listen, WORKER, false).is_ok());
        assert!(validate(APP, APP, WORKER, false).is_err());
        assert!(validate(APP, listen, APP, false).is_err());
        assert!(validate(APP, WORKER, WORKER, false).is_err());
        let same_app = "host=other.example.org user='app'";
        let same_worker = "postgresql://%77orker@other.example.org/mail";
        assert!(validate(APP, listen, same_app, false).is_err());
        assert!(validate(APP, same_worker, WORKER, false).is_err());
        assert!(validate(same_worker, DIRECT, WORKER, false).is_err());
    }

    #[test]
    fn pooled_and_direct_app_routes_must_be_distinguishable() {
        assert!(validate(APP, DIRECT, WORKER, false).is_ok());
        let pool = "postgres://app@pool.example.org/mail";
        assert!(validate(pool, DIRECT, WORKER, false).is_ok());
        for alias in [
            "postgres://%61pp@DB.example.org:5432/mail",
            "postgres://app@db.example.org./other?application_name=other",
            "postgres://app@db.example.org:6432/mail?port=5432",
            "postgres://app@pool.example.org/mail?host=db.example.org",
            "user=app host=db.example.org port=5432",
        ] {
            assert!(validate(alias, DIRECT, WORKER, false).is_err());
        }
    }

    #[test]
    fn exact_head_requires_every_positive_version_and_the_current_generation() {
        let valid: Vec<_> = MIGRATIONS.iter().map(|migration| migration.0).collect();
        let generation = Some(SCHEMA_GENERATION);
        assert!(verify_schema(&valid, generation).is_ok());
        for marker in [None, Some(""), Some("legacy")] {
            assert!(verify_schema(&valid, marker).is_err());
        }
        assert!(verify_schema(&[], generation)
            .unwrap_err()
            .contains("no schema"));
        for version in [i32::MIN, -1, 0, i32::MAX] {
            assert!(verify_schema(&[version], generation).is_err());
        }
        let mut ahead = valid.clone();
        ahead.push(valid.last().unwrap() + 1);
        assert!(verify_schema(&ahead, generation)
            .unwrap_err()
            .contains("ahead"));
        let mut duplicate = valid.clone();
        duplicate.insert(0, valid[0]);
        assert!(verify_schema(&duplicate, generation).is_err());
        if valid.len() > 1 {
            let behind = &valid[..valid.len() - 1];
            assert!(verify_schema(behind, generation)
                .unwrap_err()
                .contains("behind"));
            assert!(verify_schema(&valid[1..], generation).is_err());
            let mut reordered = valid;
            reordered.swap(0, 1);
            assert!(verify_schema(&reordered, generation).is_err());
        }
    }
}
