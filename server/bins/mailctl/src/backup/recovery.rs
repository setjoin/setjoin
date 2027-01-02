//! Application recovery sets: authenticated API + exported worker snapshot.
use super::*;
use crate::{
    client::{Api, Failure},
    Options,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use setjoin_backup::recovery::{self as format, Counts, Envelope, Manifest, ProtectedKey};
use setjoin_contracts::json::{parse_json, Object};
use setjoin_pg::operator::OperatorConnection;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
mod operator;
use operator::Operator;
pub(crate) use operator::{registered, restore_proof};
pub(crate) const REMEDY: &str = "mailctl backup create && setjoinctl upgrade";

struct Opts {
    socket: String,
    dsn: String,
    password: String,
    store: Store,
    recovery_key: Vec<u8>,
    protected_key: Vec<u8>,
    protected_id: String,
    reason: String,
    timeout: Duration,
    id: String,
    json: bool,
}
fn defaults(f: &flags::Flags, key: &str, default: &str) -> String {
    if f.set(key) {
        f.get(key).into()
    } else {
        default.into()
    }
}
fn stable(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn opts(action: &str, args: &[String]) -> Result<Opts, Failure> {
    let f = flags::parse(
        &format!("backup {action}"),
        args,
        &[
            "unix-socket",
            "provider",
            "endpoint",
            "region",
            "bucket",
            "access-key-file",
            "secret-key-file",
            "recovery-key-file",
            "protected-key-file",
            "protected-key-id",
            "reason",
            "timeout",
        ],
        &["pre-upgrade", "json"],
        false,
    );
    let reason = defaults(
        &f,
        "reason",
        "create pre-upgrade application recovery point",
    );
    if !(8..=1024).contains(&reason.trim().chars().count()) || reason.chars().any(char::is_control)
    {
        return Err("--reason must contain 8-1024 safe characters".into());
    }
    let timeout = crate::part_b::duration(&defaults(&f, "timeout", "10m"))
        .filter(|d| *d >= Duration::from_secs(1) && *d <= Duration::from_secs(3600))
        .ok_or("--timeout must be between 1s and 1h")?;
    let (dsn, password) = if action == "create" {
        backup_dsn()?
    } else {
        Default::default()
    };
    let key_file = field(&f, "recovery-key-file", "RECOVERY_SET_HMAC_KEY_FILE");
    let protected_file = field(&f, "protected-key-file", "DB_ENCRYPTION_KEY_FILE");
    if key_file.is_empty() || protected_file.is_empty() {
        return Err("--recovery-key-file and --protected-key-file are required".into());
    }
    let protected_id = field(&f, "protected-key-id", "RECOVERY_PROTECTED_KEY_ID");
    let protected_id = if protected_id.is_empty() && !f.set("protected-key-id") {
        "db-encryption-key".to_owned()
    } else {
        protected_id
    };
    if !stable(&protected_id) {
        return Err("invalid --protected-key-id".into());
    }
    let bucket = field(&f, "bucket", "BACKUP_BUCKET");
    let mut access = field(&f, "access-key", "BACKUP_ACCESS_KEY");
    let mut secret = field(&f, "secret-key", "BACKUP_SECRET_KEY");
    let access_file = field(&f, "access-key-file", "BACKUP_ACCESS_KEY_FILE");
    let secret_file = field(&f, "secret-key-file", "BACKUP_SECRET_KEY_FILE");
    if bucket.is_empty()
        || (access.is_empty() && access_file.is_empty())
        || (secret.is_empty() && secret_file.is_empty())
    {
        return Err(
            "backup bucket and access/secret credentials (prefer 0600 files) are required".into(),
        );
    }
    let id = if action == "verify" {
        if f.positional.len() != 1 {
            return Err("exactly one recovery-set ID is required".into());
        }
        let id = &f.positional[0];
        if !format::uuid(id) {
            return Err("recovery-set ID must be a canonical UUID".into());
        }
        id.clone()
    } else {
        if !f.positional.is_empty() {
            return Err("backup create accepts no positional arguments".into());
        }
        String::new()
    };
    let recovery_key = private_file(&key_file, "recovery HMAC key", 32, 16384)?;
    let protected_key = private_file(&protected_file, "protected configuration key", 32, 16384)?;
    if !access_file.is_empty() {
        access = credential_file(&access_file, "backup access key")?;
    }
    if !secret_file.is_empty() {
        secret = credential_file(&secret_file, "backup secret key")?;
    }
    let store = Store::new(
        &field(&f, "endpoint", "BACKUP_ENDPOINT"),
        &field(&f, "region", "BACKUP_REGION"),
        &bucket,
        &access,
        &secret,
    )?;
    Ok(Opts {
        socket: operator::socket(&f),
        dsn,
        password,
        store,
        recovery_key,
        protected_key,
        protected_id,
        reason: reason.trim().into(),
        timeout,
        id,
        json: f.boolean("json"),
    })
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ConfigEntry {
    value: String,
    encrypted: bool,
}
type ConfigInventory = BTreeMap<String, Object<ConfigEntry>>;
#[derive(Serialize)]
struct Toggle {
    key: String,
    enabled: bool,
}
struct Snapshot {
    installation: String,
    timeline: String,
    schema: i32,
    counts: Counts,
    hashes: Vec<String>,
    config: BTreeMap<String, ConfigEntry>,
    feature: String,
    representative: Option<Vec<String>>,
}
pub(crate) fn backup_dsn() -> Result<(String, String), String> {
    let raw = env("DB_BACKUP_DSN");
    if raw.is_empty() {
        return Err("direct DB_BACKUP_DSN is required".into());
    }
    crate::direct::endpoint(&raw, "setjoin_worker")?;
    split_dsn(&raw)
}
pub(crate) async fn worker(tx: &setjoin_pg::operator::OperatorSnapshot<'_>) -> Result<(), String> {
    let rows = tx
        .query(
            "SELECT session_user='setjoin_worker' AND current_user=session_user
                AND rolbypassrls AND NOT rolsuper
                AND current_setting('transaction_read_only')='on' AND NOT pg_is_in_recovery()
           FROM pg_catalog.pg_roles WHERE rolname=current_user",
            &[],
        )
        .await?;
    if rows.len() != 1 || rows[0].try_get::<_, bool>(0).ok() != Some(true) {
        return Err("backup requires a direct read-only setjoin_worker snapshot".into());
    }
    Ok(())
}
async fn backup_connection(opts: &Opts) -> Result<OperatorConnection, Failure> {
    OperatorConnection::connect_password(&opts.dsn, &opts.password)
        .await
        .map_err(|e| format!("connect direct backup database: {e}").into())
}

async fn backup_schema(
    tx: &setjoin_pg::operator::OperatorSnapshot<'_>,
    expected: i32,
) -> Result<(), Failure> {
    worker(tx).await?;
    let rows = tx.query(setjoin_schema::SCHEMA_LEDGER_SQL, &[]).await?;
    let versions = rows
        .iter()
        .map(|r| r.try_get::<_, i32>(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid schema ledger")?;
    let schema = setjoin_schema::compare_ledger(&versions)
        .map_err(|e| e.to_string())?
        .current;
    let marker = rows
        .first()
        .ok_or("missing backup ledger")?
        .try_get(1)
        .map_err(|_| "invalid backup schema marker")?;
    setjoin_schema::verify_generation(marker).map_err(|e| e.to_string())?;
    if schema != expected {
        return Err(
            "operator DSN and authenticated server resolve to different recovery context".into(),
        );
    }
    Ok(())
}

async fn snapshot(opts: &Opts, dump: &Path, list: &Path, schema: i32) -> Result<Snapshot, Failure> {
    let mut db = backup_connection(opts).await?;
    let tx = db
        .backup_snapshot()
        .await
        .map_err(|e| format!("begin recovery snapshot: {e}"))?;
    backup_schema(&tx, schema).await?;
    let exported: String = tx
        .query("SELECT pg_export_snapshot()", &[])
        .await
        .map_err(|e| format!("export PostgreSQL snapshot: {e}"))?[0]
        .get(0);
    let identity = tx
        .query("SELECT installation_id::text,timeline_id::text FROM public.installation_identity_read()", &[])
        .await?;
    let [identity] = identity.as_slice() else {
        return Err("missing backup identity".into());
    };
    let users: i64 = tx
        .query("SELECT count(*) FROM users", &[])
        .await
        .map_err(|e| format!("count users: {e}"))?[0]
        .get(0);
    let mailboxes: i64 = tx
        .query("SELECT count(*) FROM mailboxes", &[])
        .await
        .map_err(|e| format!("count mailboxes: {e}"))?[0]
        .get(0);
    let blobs = tx
        .query(
            "SELECT sha256,size_bytes FROM public.blob_live_catalog() ORDER BY sha256",
            &[],
        )
        .await
        .map_err(|e| format!("read blob inventory: {e}"))?;
    let hashes = blobs.iter().map(|r| r.get(0)).collect::<Vec<String>>();
    let bytes = blobs.iter().try_fold(0_i64, |sum, row| {
        let size: i64 = row.try_get(1).map_err(|_| "invalid blob size")?;
        if size < 0 {
            return Err("negative blob size");
        }
        sum.checked_add(size).ok_or("blob size overflow")
    })?;
    let config = tx
        .query(
            "SELECT key,value::text,encrypted FROM system_config ORDER BY key",
            &[],
        )
        .await
        .map_err(|e| format!("read protected configuration inventory: {e}"))?
        .into_iter()
        .map(|r| {
            (
                r.get(0),
                ConfigEntry {
                    value: r.get(1),
                    encrypted: r.get(2),
                },
            )
        })
        .collect();
    let toggles = tx
        .query("SELECT key,enabled FROM feature_toggles ORDER BY key", &[])
        .await
        .map_err(|e| format!("read feature-toggle inventory: {e}"))?
        .into_iter()
        .map(|r| Toggle {
            key: r.get(0),
            enabled: r.get(1),
        })
        .collect::<Vec<_>>();
    let feature = setjoin_backup::digest(
        setjoin_backup::json(&if toggles.is_empty() {
            None
        } else {
            Some(toggles)
        })
        .as_bytes(),
    );
    let mut representative = vec![];
    for query in [
        "SELECT 'user:'||id::text FROM users ORDER BY id LIMIT 4",
        "SELECT 'mailbox:'||id::text FROM mailboxes ORDER BY id LIMIT 4",
        "SELECT 'blob:'||sha256 FROM public.blob_live_catalog() ORDER BY sha256 LIMIT 4",
    ] {
        for row in tx
            .query(query, &[])
            .await
            .map_err(|e| format!("read representative IDs: {e}"))?
        {
            representative.push(row.get::<_, String>(0));
        }
    }
    let result = tokio::process::Command::new("pg_dump")
        .kill_on_drop(true)
        .env_clear()
        .envs(
            [
                "PATH",
                "HOME",
                "PGPASSFILE",
                "PGPASSWORD",
                "PGSSLROOTCERT",
                "PGSSLCERT",
                "PGSSLKEY",
            ]
            .into_iter()
            .filter_map(|key| std::env::var_os(key).map(|val| (key, val))),
        )
        .env("PGOPTIONS", "-c default_transaction_read_only=on")
        .args([
            "--format=custom",
            &format!("--file={}", dump.display()),
            &format!("--snapshot={exported}"),
            &opts.dsn,
        ])
        .envs(if opts.password.is_empty() {
            vec![]
        } else {
            vec![("PGPASSWORD", opts.password.as_str())]
        })
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "pg_dump recovery snapshot failed: exit status {}: {}",
            result.status.code().unwrap_or(1),
            String::from_utf8_lossy(&result.stderr)
                .trim()
                .chars()
                .take(4096)
                .collect::<String>()
        )
        .into());
    }
    validate_dump(dump)?;
    let output = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(list)
        .map_err(|e| format!("create pg_restore list: {e}"))?;
    let result = tokio::process::Command::new("pg_restore")
        .kill_on_drop(true)
        .env_clear()
        .envs(
            ["PATH", "HOME", "LANG", "LC_ALL", "TZ"]
                .into_iter()
                .filter_map(|key| std::env::var_os(key).map(|val| (key, val))),
        )
        .arg("--list")
        .arg(dump)
        .stdout(Stdio::from(output))
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?
        .wait_with_output()
        .await
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "produce pg_restore list: exit status {}: {}",
            result.status.code().unwrap_or(1),
            String::from_utf8_lossy(&result.stderr)
                .trim()
                .chars()
                .take(4096)
                .collect::<String>()
        )
        .into());
    }
    tx.commit()
        .await
        .map_err(|e| format!("finish exported recovery snapshot: {e}"))?;
    Ok(Snapshot {
        installation: identity
            .try_get(0)
            .map_err(|_| "invalid backup installation")?,
        timeline: identity.try_get(1).map_err(|_| "invalid backup timeline")?,
        schema,
        counts: Counts {
            blobs: hashes.len() as i64,
            blob_bytes: bytes,
            users,
            mailboxes,
        },
        hashes,
        config,
        feature,
        representative: if representative.is_empty() {
            None
        } else {
            Some(representative)
        },
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    #[serde(rename = "timestamp")]
    _timestamp: String,
    #[serde(rename = "type")]
    _kind: String,
    hashes: Vec<String>,
    #[serde(default, rename = "primary_keys")]
    _primary_keys: BTreeMap<String, String>,
    count: i64,
    total_size: i64,
}
fn parse_inventory(raw: &[u8]) -> Result<Inventory, Failure> {
    parse_json::<Object<Inventory>>(raw)
        .map(|inventory| inventory.0)
        .map_err(|_| "backup blob inventory is malformed".into())
}
async fn read_object(store: &Store, key: &str) -> Result<Vec<u8>, Failure> {
    let size = store.head(key).await?;
    if size > 256 << 20 {
        return Err("recovery component exceeds size limit".into());
    }
    let raw = store.get(key, 256 << 20).await?;
    if raw.len() as u64 != size {
        return Err("recovery component size changed while reading".into());
    }
    Ok(raw)
}
async fn compare(
    store: &Store,
    blob_key: &str,
    config_key: &str,
    snapshot: &Snapshot,
) -> Result<(String, String), Failure> {
    let raw = read_object(store, blob_key)
        .await
        .map_err(|e| format!("read immutable blob inventory: {e}"))?;
    let i = parse_inventory(&raw)?;
    let mut got = i.hashes;
    got.sort();
    if i.count != got.len() as i64
        || i.count != snapshot.counts.blobs
        || i.total_size != snapshot.counts.blob_bytes
        || got != snapshot.hashes
    {
        return Err(Failure::from("gateway blob backup and exported PostgreSQL snapshot differ; rerun after write activity settles").exit(2));
    }
    let inventory_hash = setjoin_backup::digest(&raw);
    let raw = read_object(store, config_key)
        .await
        .map_err(|e| format!("read immutable configuration backup: {e}"))?;
    let config: ConfigInventory =
        crate::offline::strict(&raw).map_err(|_| "backup configuration inventory is malformed")?;
    if config
        .iter()
        .map(|(key, entry)| (key, &entry.0))
        .ne(&snapshot.config)
    {
        return Err(Failure::from("gateway configuration backup and exported PostgreSQL snapshot differ; rerun after configuration changes settle").exit(2));
    }
    Ok((inventory_hash, setjoin_backup::digest(&raw)))
}
impl Opts {
    fn keys(&self) -> format::Keys<'_> {
        format::Keys {
            hmac: &self.recovery_key,
            protected_id: &self.protected_id,
            protected_key: &self.protected_key,
        }
    }
}
pub(crate) async fn verify_registered(
    row: &Value,
    installation: &str,
    timeline: &str,
    schema: i32,
    source: &str,
    now: jiff::Timestamp,
) -> Result<format::VerifiedSet, String> {
    let id = row["recoverySetId"].as_str().ok_or("no recovery point")?;
    if !format::uuid(id) {
        return Err("invalid recovery set ID".into());
    }
    let digest = row["manifestDigest"]
        .as_str()
        .ok_or("missing recovery digest")?;
    let opts = opts("verify", &[id.into()]).map_err(|e| e.to_string())?;
    let set = format::verify_for_context(
        &opts.store,
        opts.keys(),
        format::ExpectedSet {
            recovery_set_id: id,
            installation_id: installation,
            timeline_id: timeline,
            schema_version: schema,
            source_release_id: source,
            manifest_digest: Some(digest),
        },
        now,
    )
    .await?;
    registered(row, set.envelope())?;
    Ok(set)
}
fn output(options: &Options, v: &Value) {
    if options.json || options.quiet {
        options.output(v);
        return;
    }
    let mut v = v.clone();
    for k in ["createdAt", "expiresAt"] {
        if let Some(s) = v[k].as_str() {
            if let Ok(t) = s.parse::<jiff::Timestamp>() {
                let mut s = t
                    .to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%Y-%m-%d %H:%M:%S")
                    .to_string();
                let nanos = t.subsec_nanosecond();
                if nanos != 0 {
                    s.push('.');
                    s.push_str(format!("{nanos:09}").trim_end_matches('0'));
                }
                s.push_str(" +0000 UTC");
                v[k] = s.into();
            }
        }
    }
    options.output(&v);
}
pub(super) fn run(
    api: &Api,
    options: &Options,
    action: &str,
    args: &[String],
) -> Result<(), Failure> {
    let opts = opts(action, args)?;
    let options = Options {
        json: options.json || opts.json,
        quiet: options.quiet,
        yes: options.yes,
    };
    let op = Operator::new(api, &opts.socket)?;
    let context = op.context()?;
    let installation = &context.installation_id;
    let timeline = &context.timeline_id;
    let schema = context.schema_version;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    if action == "verify" {
        let set = rt
            .block_on(format::verify_for_context(
                &opts.store,
                opts.keys(),
                format::ExpectedSet {
                    recovery_set_id: &opts.id,
                    installation_id: installation,
                    timeline_id: timeline,
                    schema_version: schema,
                    source_release_id: &context.source_release_id,
                    manifest_digest: None,
                },
                jiff::Timestamp::now(),
            ))
            .map_err(|e| {
                Failure::from(format!("pre-upgrade recovery set is not eligible: {e}")).exit(2)
            })?;
        set.check_fresh(jiff::Timestamp::now())
            .map_err(|e| Failure::from(e).exit(2))?;
        let e = set.envelope();
        op.register(e, &opts.reason, true)?;
        output(
            &options,
            &json!({"status":"verified","recoverySetId":e.manifest.recovery_set_id,"manifestDigest":e.manifest_sha256,"fresh":true,"createdAt":e.manifest.created_at,"expiresAt":e.manifest.expires_at}),
        );
        return Ok(());
    }
    binary("pg_dump")?;
    binary("pg_restore")?;
    let start = Instant::now();
    rt.block_on(async {
        let mut db = backup_connection(&opts).await?;
        let tx = db.backup_snapshot().await?;
        backup_schema(&tx, schema).await?;
        tx.commit().await?;
        Ok::<(), Failure>(())
    })?;
    let created = api
        .with_headers(
            "POST",
            "/admin/system/backup",
            None,
            true,
            &[("X-Audit-Reason", opts.reason.clone())],
            16 << 10,
        )
        .map_err(|e| format!("enqueue gateway blob/config backup: {e}"))?;
    let id = created["run_id"].as_i64().unwrap_or(0);
    if id <= 0 {
        return Err("gateway returned an invalid backup run ID".into());
    }
    let stamp = loop {
        let runs = api
            .with_headers("GET", "/admin/system/backup/list", None, true, &[], 1 << 20)
            .map_err(|e| format!("read backup run: {e}"))?;
        let mut stamp = None;
        for run in runs
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["id"] == id)
        {
            match run["status"].as_str().unwrap_or("") {
                "completed" => {
                    let s = run["manifest_timestamp"].as_str().unwrap_or("");
                    if s.len() != 16
                        || !s.bytes().enumerate().all(|(i, b)| {
                            if i == 8 {
                                b == b'T'
                            } else if i == 15 {
                                b == b'Z'
                            } else {
                                b.is_ascii_digit()
                            }
                        })
                    {
                        return Err(
                            "completed backup lacks a canonical immutable manifest timestamp"
                                .into(),
                        );
                    }
                    stamp = Some(s.to_owned());
                }
                "failed" => return Err("gateway blob/config backup failed".into()),
                "pending" | "running" => {}
                s => return Err(format!("gateway returned unknown backup state {s:?}").into()),
            }
        }
        if let Some(stamp) = stamp {
            break stamp;
        }
        if start.elapsed() >= opts.timeout {
            return Err("wait for gateway backup: context deadline exceeded".into());
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "synchronous mailctl CLI backup poll loop"
        )]
        std::thread::sleep(
            Duration::from_secs(1).min(opts.timeout.saturating_sub(start.elapsed())),
        );
    };
    let dump = TempFile::new("mailctl-recovery-set-", ".dump")?;
    let list = TempFile::new("mailctl-recovery-set-", ".list")?;
    let now = jiff::Timestamp::from_microsecond(jiff::Timestamp::now().as_microsecond())
        .map_err(|_| "invalid creation clock")?;
    let snapshot = rt
        .block_on(async {
            tokio::time::timeout(
                opts.timeout.saturating_sub(start.elapsed()),
                snapshot(&opts, &dump.path, &list.path, schema),
            )
            .await
        })
        .map_err(|_| "pg_dump recovery snapshot failed: context deadline exceeded")??;
    let mut samples = snapshot.representative.clone().unwrap_or_default();
    samples.sort();
    let mut expected = context.representative_ids;
    expected.sort();
    if samples != expected
        || json!(snapshot.counts) != json!(context.counts)
        || snapshot.installation != *installation
        || snapshot.timeline != *timeline
        || snapshot.schema != schema
    {
        return Err(
            "operator DSN and authenticated server resolve to different recovery context".into(),
        );
    }
    let blob_key = format!("manifests/incr-{stamp}.json");
    let config_key = format!("config-{stamp}.json");
    let set_id = crate::part_b::new_uuid()?;
    let components = rt.block_on(async {
        let (inventory_hash, config_hash) = compare(&opts.store, &blob_key, &config_key, &snapshot)
            .await
            .map_err(|e| e.exit(2))?;
        let db_key = format!("recovery-sets/{set_id}/database.dump");
        let list_key = format!("recovery-sets/{set_id}/database.list");
        let database_hash = setjoin_backup::file_digest(&dump.path)?;
        let list_hash = setjoin_backup::file_digest(&list.path)?;
        opts.store
            .put_file(&db_key, &dump.path)
            .await
            .map_err(|e| format!("upload {db_key}: {e}"))?;
        opts.store
            .put_file(&list_key, &list.path)
            .await
            .map_err(|e| format!("upload {list_key}: {e}"))?;
        let components = (
            format::artifact(&opts.store, &db_key).await?,
            format::artifact(&opts.store, &list_key).await?,
            format::artifact(&opts.store, &blob_key).await?,
            format::artifact(&opts.store, &config_key).await?,
        );
        if components.0.sha256 != database_hash.0
            || components.0.size as u64 != database_hash.1
            || components.1.sha256 != list_hash.0
            || components.1.size as u64 != list_hash.1
            || components.2.sha256 != inventory_hash
            || components.3.sha256 != config_hash
        {
            return Err(Failure::from("published objects differ from exported snapshot").exit(2));
        }
        Ok::<_, Failure>(components)
    })?;
    let m = Manifest {
        version: format::MANIFEST_VERSION,
        recovery_set_id: set_id,
        installation_id: snapshot.installation,
        timeline_id: snapshot.timeline,
        source_release_id: context.source_release_id,
        schema_version: snapshot.schema,
        created_at: format::time(now),
        expires_at: format::time(
            now.checked_add(jiff::SignedDuration::from_hours(24))
                .map_err(|_| "invalid creation clock")?,
        ),
        database: components.0,
        database_restore_list: components.1,
        blobs: components.2,
        configuration: components.3,
        protected_key_evidence: ProtectedKey {
            mode: "external".into(),
            key_id: opts.protected_id,
            fingerprint: setjoin_backup::digest(&opts.protected_key),
        },
        feature_toggle_sha256: snapshot.feature,
        counts: snapshot.counts,
        representative_ids: snapshot.representative,
    };
    let e = rt
        .block_on(format::commit(&opts.store, m, &opts.recovery_key))
        .map_err(|e| format!("commit recovery set: {e}"))?;
    format::check_fresh(&e.manifest, jiff::Timestamp::now())?;
    op.register(&e, &opts.reason, false)?;
    output(
        &options,
        &json!({"status":"verified","recoverySetId":e.manifest.recovery_set_id,"manifestDigest":e.manifest_sha256,"createdAt":e.manifest.created_at,"expiresAt":e.manifest.expires_at}),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_inventory_requires_named_fields_even_for_an_empty_snapshot() {
        let valid = br#"{
            "timestamp":"20260825T000000Z","type":"incr","hashes":[],"count":0,"total_size":0
        }"#;
        assert!(parse_inventory(valid).is_ok());
        assert!(parse_inventory(br#"["20260825T000000Z","incr",[],{},0,0]"#).is_err());
        assert!(parse_inventory(b"[]").is_err());
        assert!(parse_inventory(b"{}").is_err());
    }

    #[test]
    fn configuration_inventory_requires_named_value_and_encryption_flag() {
        let parse = crate::offline::strict::<ConfigInventory>;
        assert!(parse(br#"{"item":{"value":"1","encrypted":false}}"#).is_ok());
        assert!(parse(br#"{"item":["1",false]}"#).is_err());
        assert!(parse(br#"{"item":{"value":"1"}}"#).is_err());
        assert!(parse(br#"{"item":{"value":"1","encrypted":false,"extra":0}}"#).is_err());
    }
}
