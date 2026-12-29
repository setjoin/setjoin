//! Local operator CLI: database authorities and process behavior.
use setjoin_pg::operator::{LockedSchema, OperatorConnection};
use std::collections::BTreeMap;
mod bootstrap;
mod migration;
mod push;
pub mod rls;
mod scim;
mod search;
mod smime;
mod sources;
mod work;

use setjoin_schema::MIGRATIONS;

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

async fn database(owner: bool) -> Result<OperatorConnection, String> {
    let keys: &[&str] = if owner {
        &[
            "DB_DIRECT_OWNER_DSN",
            "DB_OWNER_DSN",
            "DB_DIRECT_DSN",
            "DB_DSN",
        ]
    } else {
        &["DB_DSN"]
    };
    let dsn = keys.iter().map(|k| env(k)).find(|s| !s.is_empty()).ok_or_else(|| {
        if owner { "DB_DIRECT_OWNER_DSN, DB_OWNER_DSN, DB_DIRECT_DSN or DB_DSN environment variable is required" }
        else { "DB_DSN environment variable is required" }.to_owned()
    })?;
    OperatorConnection::connect(&dsn).await
}

/// Explicit single-host PostgreSQL URI. Reject overrides understood
/// differently by libpq and the operator driver, including service files.
pub(crate) fn endpoint(raw: &str, role: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(raw).map_err(|_| "expected a direct PostgreSQL URL")?;
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url.username() != role
        || url.host_str().is_none_or(|s| s.contains([',', '%']))
        || url.port() == Some(6432)
        || url.path().len() < 2
        || url.path()[1..].contains('/')
        || url.fragment().is_some()
        || url.query_pairs().any(|(k, _)| {
            !matches!(
                k.as_ref(),
                "sslmode" | "connect_timeout" | "application_name" | "password" | "channel_binding"
            )
        })
    {
        return Err(format!("direct {role} PostgreSQL URL required"));
    }
    Ok(url)
}
fn owner_input() -> Result<(String, String), String> {
    let mut direct = env("DB_DIRECT_OWNER_DSN");
    let mut owner = env("DB_OWNER_DSN");
    let mut imported = false;
    let dir = std::path::Path::new("/etc/setjoin");
    let file = dir.join("db-credentials.d/db-credentials.env");
    if owner.is_empty()
        && direct.is_empty()
        && file
            .try_exists()
            .map_err(|_| "cannot inspect owner credential store")?
    {
        crate::package::ancestry(&dir.join("db-credentials.d"))?;
        rls::validate_deploy004_namespace(dir)?;
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&file)
            .map_err(|_| "missing owner store")?
            .uid()
            != 0
        {
            return Err("owner credential store must be root-owned".into());
        }
        let store = rls::read_env_map_nofollow(&file)?;
        owner = store.get("DB_OWNER_DSN").cloned().unwrap_or_default();
        direct = store
            .get("DB_DIRECT_OWNER_DSN")
            .cloned()
            .unwrap_or_default();
        imported = true;
    }
    if owner.is_empty() {
        return Err("schema changes require a direct DB_OWNER_DSN".into());
    }
    let selected = if direct.is_empty() { &owner } else { &direct };
    let database = setjoin_pg::operator::schema_database(selected)?;
    let target = endpoint(selected, "setjoin_owner")?;
    if !direct.is_empty() {
        let old = url::Url::parse(&owner).map_err(|_| "invalid split owner DSN")?;
        if setjoin_pg::operator::schema_database(&owner)? != database
            || old.host_str() != target.host_str()
            || (!imported && owner != direct && old.port() != Some(6432))
        {
            return Err("contradictory split owner credentials".into());
        }
    }
    for (key, role) in [
        ("DB_DSN", "setjoin_app"),
        ("DB_DIRECT_DSN", "setjoin_app"),
        ("DB_WORKER_DSN", "setjoin_worker"),
    ] {
        let raw = env(key);
        if !raw.is_empty() {
            let other = url::Url::parse(&raw).map_err(|_| format!("invalid {key}"))?;
            if other.username() != role
                || other.path() != target.path()
                || (key == "DB_DIRECT_DSN"
                    && (other.host_str() != target.host_str()
                        || other.port().unwrap_or(5432) != target.port().unwrap_or(5432)))
            {
                return Err(format!(
                    "{key} must use the separate {role} role on the target database"
                ));
            }
        }
    }
    Ok((selected.clone(), database))
}

pub(crate) async fn lock_owner() -> Result<LockedSchema, String> {
    let (dsn, database) = owner_input()?;
    let mut db = OperatorConnection::connect(&dsn)
        .await?
        .lock_schema(&database)
        .await?;
    let tx = db.read_only().await?;
    let rows = tx
        .query(
            "SELECT datdba=current_user::regrole
           FROM pg_catalog.pg_database WHERE datname=current_database()",
            &[],
        )
        .await?;
    if rows.len() != 1 || rows[0].try_get::<_, bool>(0).ok() != Some(true) {
        return Err("setjoin_owner must own the target database".into());
    }
    tx.commit().await?;
    Ok(db)
}

pub fn run(cmd: &str, action: &str, args: &[String]) -> i32 {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    match runtime.block_on(execute(cmd, action, args)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    }
}

async fn execute(cmd: &str, action: &str, args: &[String]) -> Result<i32, String> {
    match (cmd, action) {
        ("push", _) => {
            push::execute(action, args).await?;
            Ok(0)
        }
        ("smime", _) => {
            smime::execute(action, args).await?;
            Ok(0)
        }
        ("sources", _) => {
            sources::execute(action, args).await?;
            Ok(0)
        }
        ("bootstrap-admin", _) => {
            bootstrap::execute(action, args).await?;
            Ok(0)
        }
        ("scim", _) => {
            scim::execute(action, args).await?;
            Ok(0)
        }
        ("work" | "workq", _) => {
            work::execute(action, args).await?;
            Ok(0)
        }
        ("search", _) => search::execute(action, args).await,
        ("schema", "apply") => {
            let fs = crate::flags::parse(
                "schema apply",
                args,
                &["package"],
                &["yes", "y", "handoff"],
                false,
            );
            if !fs.positional.is_empty() {
                return Err("schema apply does not accept positional arguments".into());
            }
            let yes = fs.boolean_alias(&["yes", "y"]).unwrap_or(false);
            if fs.boolean("handoff") && !yes {
                return Err("--handoff requires --yes".into());
            }
            if fs.set("package") && !yes {
                return Err("package apply requires --yes".into());
            }
            if fs.set("package") || fs.boolean("handoff") {
                return migration::execute(&fs, true).await;
            }
            let mut db = lock_owner().await?;
            let state = db.ledger().await?;
            let (current, expected, pending) = (state.current, state.expected, state.pending);
            if pending.is_empty() {
                db.provision_and_verify().await?;
                println!("database schema is up to date (version {current})");
                return Ok(0);
            }
            if crate::package::managed()? {
                return Err(
                    "managed schema changes require a verified package and setjoinctl upgrade"
                        .into(),
                );
            }
            println!(
                "pending (current={current} → target={expected}): {}",
                pending.join(", ")
            );
            let opts = crate::Options {
                json: false,
                quiet: false,
                yes,
            };
            opts.confirm(&format!(
                "apply {} database schema migration(s)",
                pending.len()
            ))
            .map_err(|_| "aborted")?;
            for &(version, name, _) in &MIGRATIONS[MIGRATIONS.len() - pending.len()..] {
                db.apply_batch(&[version], None, |_| Ok(())).await?;
                println!("  applied {name}");
            }
            db.provision_and_verify().await?;
            println!("database schema is now at version {expected}");
            Ok(0)
        }
        ("schema", "check") => {
            let fs = crate::flags::parse("schema check", args, &[], &["json"], false);
            if !fs.positional.is_empty() {
                return Err("schema check accepts flags only".into());
            }
            let db = database(true).await?;
            let setjoin_schema::SchemaState {
                current,
                expected,
                pending,
            } = db.schema_status().await?;
            let advisory = rls::advisory_check(&db).await;
            if fs.boolean("json") {
                println!(
                    "{}",
                    serde_json::json!({"current":current,"expected":expected,"pending":pending,"up_to_date":current==expected})
                );
            } else {
                println!("database schema version: current={current} expected={expected}");
                if current == expected {
                    println!("up to date");
                } else {
                    println!(
                        "BEHIND by {} migration(s): {}\napply with: mailctl schema apply",
                        pending.len(),
                        pending.join(", ")
                    );
                }
                if let Some(report) = advisory {
                    let failures = report.fail_closed_errors();
                    if !failures.is_empty() {
                        eprintln!(
                            "ERROR: native-RLS preflight reported {} failure(s) (server will refuse to start) — run 'mailctl schema preflight' for details",
                            failures.len()
                        );
                    }
                }
            }
            Ok(if current == expected { 0 } else { 1 })
        }
        ("schema", "preflight") => rls::preflight(args).await,
        ("schema", "provision-roles") => rls::provision_roles(args).await,
        ("schema", _) => Err(format!(
            "unknown schema action: {action}. Try: check, apply, preflight, provision-roles"
        )),
        _ => unreachable!(),
    }
}

fn parse_silent(
    args: &[String],
    strings: &[&str],
    bools: &[&str],
) -> Result<(BTreeMap<String, String>, Vec<String>), String> {
    let mut values = BTreeMap::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            return Ok((values, args[i + 1..].to_vec()));
        }
        if arg == "-" || !arg.starts_with('-') {
            return Ok((values, args[i..].to_vec()));
        }
        let raw = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap();
        let (name, inline) = raw
            .split_once('=')
            .map(|(k, v)| (k, Some(v)))
            .unwrap_or((raw, None));
        if matches!(name, "h" | "help") {
            return Err("flag: help requested".into());
        }
        if !strings.contains(&name) && !bools.contains(&name) {
            return Err(format!("flag provided but not defined: -{name}"));
        }
        let value = if bools.contains(&name) {
            let value = inline.unwrap_or("true");
            if !matches!(
                value,
                "true"
                    | "false"
                    | "1"
                    | "0"
                    | "t"
                    | "f"
                    | "T"
                    | "F"
                    | "TRUE"
                    | "FALSE"
                    | "True"
                    | "False"
            ) {
                return Err(format!(
                    "invalid boolean value {value:?} for -{name}: parse error"
                ));
            }
            value
        } else if let Some(v) = inline {
            v
        } else {
            i += 1;
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| format!("flag needs an argument: -{name}"))?
        };
        let key = if name == "y" && bools.contains(&"yes") {
            "yes"
        } else {
            name
        };
        values.insert(key.to_owned(), value.to_owned());
        i += 1;
    }
    Ok((values, Vec::new()))
}
fn value<'a>(fs: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    fs.get(key).map(String::as_str).unwrap_or("")
}
fn truth(value: &str) -> bool {
    matches!(value, "true" | "1" | "t" | "T" | "TRUE" | "True")
}
fn random_hex() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "random generation failed")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
