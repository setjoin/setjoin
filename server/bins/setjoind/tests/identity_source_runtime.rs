//! The catalog manager syncs with real loopback LDAP and Active Directory peers.
//! Verify each request, durable row and lease against the original directory entries.
#[path = "identity_source/checks.rs"]
mod checks;
use base64::Engine;
use serde_json::json;
use setjoin_conformance::ldap_fake::{Entry, FakeLdap, Transport, CA_PEM};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_worker_adapters::directory_sync_workers::catalog::{
    IdentitySourceRuntime, SourceConfig,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;
use common::BoxError;

const KEY: &str = "22";
const PW: &str = "pw";
const BASE: &str = "DC=corp,DC=example,DC=test";

type Opt = Result<(), BoxError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Secret {
    Set,
    /// An envelope without the `bindPassword` secret.
    Missing,
    /// No envelope at all (what the seeded `legacy:ad` row has).
    NoEnvelope,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Up,
    /// Nothing listens on the source's port.
    Down,
    /// The directory rejects the bind password.
    BadPassword,
}

#[derive(Clone, Copy)]
struct Src {
    key: &'static str,
    kind: &'static str,
    state: &'static str,
    starttls: bool,
    secret: Secret,
    reach: Reach,
    subject: &'static str,
    filter: &'static str,
    /// Committed cursor JSON seeded on the source row.
    cursor: Option<&'static str>,
    dir: u8,
}

const fn src(key: &'static str, kind: &'static str, state: &'static str, dir: u8) -> Src {
    Src {
        key,
        kind,
        state,
        starttls: false,
        secret: Secret::Set,
        reach: Reach::Up,
        subject: if matches!(kind.as_bytes(), b"ad") {
            "objectGUID"
        } else {
            "entryUUID"
        },
        filter: "",
        cursor: None,
        dir,
    }
}

fn sources(case: &str) -> Vec<Src> {
    let mut all = vec![
        src("ldap:alpha", "ldap", "active", 1),
        src("ad:beta", "ad", "active", 2),
        Src {
            starttls: true,
            filter: "(&(objectClass=person)(mail=*))",
            ..src("ldap:gamma", "ldap", "active", 3)
        },
        Src {
            subject: "msDS-ConsistencyGuid",
            filter: "(&(objectClass=user)(objectCategory=person)(department=Eng*))",
            ..src("ad:consist", "ad", "active", 4)
        },
        src("ldap:paused", "ldap", "paused", 1),
        src("ad:retired", "ad", "retired", 2),
        Src {
            secret: Secret::Missing,
            ..src("ldap:nosecret", "ldap", "active", 1)
        },
        Src {
            secret: Secret::NoEnvelope,
            ..src("ad:noenvelope", "ad", "active", 2)
        },
        src("ldap:draft", "ldap", "draft", 1),
    ];
    match case {
        "incremental" => {
            all[0].cursor = Some("{\"modifyTimestamp\":\"20260101000002Z\"}");
            all[1].cursor = Some("{\"usn\":\"1002\"}");
        }
        "failures" => {
            all[0].reach = Reach::Down;
            all[1].reach = Reach::BadPassword;
        }
        _ => {}
    }
    all
}

fn guid(dir: u8, n: u8) -> [u8; 16] {
    let mut g = [0u8; 16];
    for (i, b) in g.iter_mut().enumerate() {
        *b = (dir << 4) | (n.wrapping_add(i as u8) & 0x0f);
    }
    g[0] = 0x40 + dir;
    g[1] = n;
    g
}

fn entries(s: &Src, dom: &str) -> Vec<Entry> {
    let dn = |cn: &str| format!("CN={cn},OU=People,{BASE}");
    let ldap_person = |cn: &str, n: u32, extra: &[(&str, &str)]| {
        let mail = format!("{cn}@{dom}");
        let uuid = format!("uuid-{}-{cn}", s.dir);
        let stamp = format!("202601010000{:02}Z", n);
        let mut attrs: Vec<(&str, &str)> = vec![
            ("objectClass", "person"),
            ("cn", cn),
            ("mail", &mail),
            ("displayName", cn),
            ("entryUUID", &uuid),
            ("modifyTimestamp", &stamp),
        ];
        attrs.extend_from_slice(extra);
        Entry::new(&dn(cn), &attrs)
    };
    let ad_person = |cn: &str, n: u8, usn: u32, extra: &[(&str, &str)]| {
        let mail = format!("{cn}@{dom}");
        let usn = usn.to_string();
        let mut attrs: Vec<(&str, &str)> = vec![
            ("objectClass", "user"),
            ("objectCategory", "person"),
            ("sAMAccountName", cn),
            ("mail", &mail),
            ("displayName", cn),
            ("uSNChanged", &usn),
        ];
        attrs.extend_from_slice(extra);
        Entry::new(&dn(cn), &attrs).with_bin(s.subject, &guid(s.dir, n))
    };
    match s.dir {
        1 => vec![
            ldap_person(
                "ann",
                1,
                &[("title", "Engineer"), ("department", "Engineering")],
            ),
            ldap_person("bob", 2, &[("manager", &dn("ann"))]),
            ldap_person("cat", 3, &[("nsAccountLock", "TRUE")]),
            Entry::new(
                &dn("nomail"),
                &[
                    ("objectClass", "person"),
                    ("cn", "nomail"),
                    ("entryUUID", "uuid-1-nomail"),
                    ("modifyTimestamp", "20260101000004Z"),
                ],
            ),
        ],
        2 => vec![
            ad_person(
                "amy",
                1,
                1001,
                &[("givenName", "Amy"), ("sn", "A"), ("manager", &dn("abe"))],
            ),
            ad_person(
                "abe",
                2,
                1002,
                &[("userAccountControl", "514"), ("department", "Ops")],
            ),
            ad_person(
                "ada",
                3,
                1003,
                &[("userPrincipalName", "ada@corp.example.test")],
            ),
        ],
        3 => vec![
            ldap_person("gus", 5, &[("manager", &dn("gina"))]),
            ldap_person("gina", 6, &[]),
            Entry::new(
                &dn("nobody"),
                &[
                    ("objectClass", "person"),
                    ("cn", "nobody"),
                    ("entryUUID", "uuid-3-nobody"),
                    ("modifyTimestamp", "20260101000007Z"),
                ],
            ),
        ],
        _ => vec![
            ad_person("dee", 1, 2001, &[("department", "Eng"), ("title", "Dev")]),
            ad_person("dan", 2, 2002, &[("department", "Sales")]),
        ],
    }
}

fn codec(deployment: &str) -> Result<Arc<setjoin_config_secret::ConfigSecretCodec>, BoxError> {
    let keyring = setjoin_config_secret::keyring_from_lookup(deployment, |name| match name {
        "DB_ENCRYPTION_KEY" => Some(KEY.repeat(32)),
        _ => None,
    })?;
    Ok(Arc::new(setjoin_config_secret::ConfigSecretCodec::new(
        keyring,
    )?))
}

fn decode(
    codec: Option<&setjoin_config_secret::ConfigSecretCodec>,
    key: &str,
    kind: &str,
    envelope: &[u8],
) -> Result<SourceConfig, String> {
    let c = setjoin_admin_identity::idv2_source::decode_runtime(codec, key, kind, envelope)?;
    Ok(SourceConfig {
        source_key: c.source_key,
        kind: c.kind,
        host: c.host,
        port: c.port,
        transport: c.transport,
        base_dn: c.base_dn,
        bind_dn: c.bind_dn,
        subject_attribute: c.subject_attribute,
        user_filter: c.user_filter,
        group_filter: c.group_filter,
        password: c.password,
    })
}

fn envelope(
    codec: &setjoin_config_secret::ConfigSecretCodec,
    s: &Src,
    port: u16,
) -> Result<Vec<u8>, BoxError> {
    let mut spec = json!({
        "type": s.kind,
        "endpoint": {"host": "127.0.0.1", "port": port, "tls": if s.starttls { "starttls" } else { "ldaps" }},
        "subjectAttribute": s.subject,
        "baseDN": BASE,
        "bindDN": format!("CN=svc,{BASE}"),
    });
    if !s.filter.is_empty() {
        spec["userFilter"] = json!(s.filter);
    }
    let document = json!({
        "apiVersion": "setjoin.io/v1", "kind": "IdentitySource",
        "metadata": {"sourceKey": s.key, "displayName": s.key},
        "spec": spec,
    });
    let mut secrets = std::collections::BTreeMap::new();
    if s.secret == Secret::Set {
        secrets.insert(
            "bindPassword".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(PW),
        );
    }
    let plain =
        setjoin_admin_identity::idv2_source::stored_plaintext(&document.to_string(), &secrets);
    Ok(codec.encrypt(&format!("identity_source.{}", s.key), plain.as_bytes())?)
}

struct Directory {
    fake: Option<FakeLdap>,
    port: u16,
}

async fn directory(s: &Src, dom: &str) -> Result<Directory, BoxError> {
    let listener = setjoin_conformance::ports::listener().await;
    let port = listener.local_addr()?.port();
    if s.reach == Reach::Down {
        drop(listener);
        return Ok(Directory { fake: None, port });
    }
    let fake = FakeLdap::on(
        listener,
        if s.starttls {
            Transport::StartTls
        } else {
            Transport::Ldaps
        },
    )?;
    fake.set_credentials(
        &format!("CN=svc,{BASE}"),
        if s.reach == Reach::BadPassword {
            "other"
        } else {
            PW
        },
    );
    fake.set_entries(entries(s, dom));
    Ok(Directory {
        fake: Some(fake),
        port,
    })
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Setup {
    db: Db,
    owner: tokio_postgres::Client,
    account: fixture::Account,
    domain: String,
    codec: Arc<setjoin_config_secret::ConfigSecretCodec>,
    saved: Vec<(String, String)>,
    audit_start: i64,
    log_after: i64,
    prior_ca: Option<std::ffi::OsString>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        if let Some(prior) = self.prior_ca.take() {
            std::env::set_var("SSL_CERT_FILE", prior);
        } else {
            std::env::remove_var("SSL_CERT_FILE");
        }
    }
}

async fn setup() -> Result<Option<Setup>, BoxError> {
    let Some(db) = Db::for_case("identity-source-runtime") else {
        return Ok(None);
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "is7-admin").await?;
    let domain: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&account.domain])
        .await?
        .get(0);
    let deployment: String = owner
        .query_one(
            "SELECT value #>> '{}' FROM system_config WHERE key='identity.deployment_id'",
            &[],
        )
        .await?
        .get(0);
    let saved: Vec<(String, String)> = owner
        .query("SELECT source_key,state FROM identity_sources WHERE source_key IN ('legacy:ad','legacy:ldap','legacy:scim')", &[])
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let log_after: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM identity_sync_log", &[])
        .await?
        .get(0);
    let codec = codec(&deployment)?;
    let ca = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/directory-sync/ldap-fixture/ca.pem")
        .canonicalize()?;
    assert_eq!(std::fs::read_to_string(&ca)?, CA_PEM);
    let prior_ca = std::env::var_os("SSL_CERT_FILE");
    std::env::set_var("SSL_CERT_FILE", ca);
    Ok(Some(Setup {
        prior_ca,
        db,
        owner,
        account,
        domain,
        codec,
        saved,
        audit_start,
        log_after,
    }))
}

async fn seed(st: &Setup, list: &[Src], dirs: &[Directory]) -> Opt {
    let o = &st.owner;
    // Baseline: the legacy catalog rows as the schema seeds them, so only the new sources matter.
    o.batch_execute("UPDATE identity_sources SET state='active' WHERE source_key='legacy:ad'; UPDATE identity_sources SET state='paused' WHERE source_key='legacy:ldap'").await?;
    for (s, d) in list.iter().zip(dirs) {
        let env = if s.secret == Secret::NoEnvelope {
            None
        } else {
            Some(envelope(&st.codec, s, d.port)?)
        };
        o.execute(
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state,config_envelope) \
             VALUES($1,$1,$2,'{\"authenticate\":false,\"provision_lifecycle\":true,\"stable_immutable_subject\":true}'::jsonb,$3,$4)",
            &[&s.key, &s.kind, &s.state, &env],
        )
        .await?;
        if let Some(cursor) = s.cursor {
            o.execute(
                "UPDATE identity_sources SET committed_cursor=$1::text::jsonb, committed_cursor_digest=digest($1::text,'sha256') WHERE source_key=$2",
                &[&cursor, &s.key],
            )
            .await?;
        }
    }
    // This conflicting local account must never be adopted by the directory.
    o.execute(
        "INSERT INTO users(username,email,domain_id,display_name,password_hash,sync_source,enabled) VALUES($1,$1,$2,'Bob Local','x','local',true)",
        &[&format!("bob@{}", st.domain), &st.account.domain],
    )
    .await?;
    Ok(())
}

async fn cleanup(st: &Setup, keys: &[String]) -> Opt {
    let o = &st.owner;
    // The seeded legacy rows are restored, never deleted.
    let keys: Vec<String> = keys
        .iter()
        .filter(|k| !k.starts_with("legacy:"))
        .cloned()
        .collect();
    let ids: Vec<i64> = o
        .query(
            "SELECT id FROM users WHERE domain_id=$1",
            &[&st.account.domain],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mailboxes: Vec<i64> = o
        .query(
            "SELECT id FROM mailboxes WHERE domain_id=$1",
            &[&st.account.domain],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let boxes = mailboxes
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    o.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{}; DELETE FROM mailbox_audit_log WHERE mailbox_id=ANY('{{{boxes}}}'); COMMIT;", st.audit_start)).await?;
    o.execute("DELETE FROM sync_conflicts WHERE user_id=ANY($1)", &[&ids])
        .await?;
    o.execute("DELETE FROM field_policy WHERE user_id=ANY($1)", &[&ids])
        .await?;
    let quoted = keys
        .iter()
        .map(|k| format!("'{k}'"))
        .collect::<Vec<_>>()
        .join(",");
    // The same list inside a `format()` literal needs doubled quotes.
    let in_literal = quoted.replace('\'', "''");
    o.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DO $c$ DECLARE r record; BEGIN \
        FOR r IN SELECT k.conrelid::regclass AS t, a.attname AS c FROM pg_constraint k \
            JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=k.conkey[1] \
            WHERE k.contype='f' AND k.confrelid='user_identity_links'::regclass AND k.conrelid<>'user_identity_links'::regclass LOOP \
          EXECUTE format('DELETE FROM %s WHERE %I IN (SELECT id FROM user_identity_links WHERE user_id = ANY(ARRAY[{list}]::bigint[]) OR source_id IN (SELECT id FROM identity_sources WHERE source_key IN ({in_literal})))', r.t, r.c); \
        END LOOP; \
        FOR r IN SELECT k.conrelid::regclass AS t, a.attname AS c FROM pg_constraint k \
            JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=k.conkey[1] \
            WHERE k.contype='f' AND k.confrelid='identity_sources'::regclass LOOP \
          EXECUTE format('DELETE FROM %s WHERE %I IN (SELECT id FROM identity_sources WHERE source_key IN ({in_literal}))', r.t, r.c); \
        END LOOP; \
        DELETE FROM user_identity_links WHERE user_id = ANY(ARRAY[{list}]::bigint[]); \
        DELETE FROM identity_sources WHERE source_key IN ({quoted}); \
      END $c$; COMMIT;")).await?;
    o.execute("DELETE FROM identity_sync_log WHERE id>$1 AND source_id IS NULL AND source IN ('ldap','ad')", &[&st.log_after]).await?;
    o.execute(
        "DELETE FROM departments WHERE path IN ('Engineering','Ops','Eng','Sales')",
        &[],
    )
    .await?;
    for (key, state) in &st.saved {
        o.execute(
            "UPDATE identity_sources SET state=$1, last_failure_at=NULL, last_error_code=NULL WHERE source_key=$2",
            &[state, key],
        )
        .await?;
    }
    o.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE user_id=ANY($1)", &[&ids]).await?;
    o.execute(
        "DELETE FROM admin_role_assignments WHERE user_id=ANY($1)",
        &[&ids],
    )
    .await?;
    o.batch_execute(&format!("BEGIN; DELETE FROM messages WHERE mailbox_id=ANY('{{{boxes}}}'); DELETE FROM mailboxes WHERE domain_id={0}; DELETE FROM users WHERE domain_id={0}; COMMIT;", st.account.domain)).await?;
    o.execute("DELETE FROM domains WHERE id=$1", &[&st.account.domain])
        .await?;
    Ok(())
}

async fn run(case: &str) -> Opt {
    let _serial = SERIAL.lock().await;
    let Some(st) = setup().await? else {
        return Ok(());
    };
    let mut list = sources(case);
    let inactive = case == "inactive";
    if inactive {
        for source in &mut list {
            if source.state == "active" {
                source.state = "paused";
            }
        }
    }
    let mut keys: Vec<String> = list.iter().map(|s| s.key.to_owned()).collect();
    keys.push("legacy:ad".into());
    let mut dirs = Vec::new();
    for source in &list {
        dirs.push(directory(source, &st.domain).await?);
    }
    let result=async {
        seed(&st,&list,&dirs).await?;
        if inactive {
            st.owner.execute("UPDATE identity_sources SET state='paused' WHERE source_key='legacy:ad'",&[]).await?;
        }
        checks::catalog(&st,&list,&dirs,&keys,inactive,false).await?;
        let runtime=IdentitySourceRuntime::with_parts(
            setjoin_pg::WorkerPool::from_dsn(st.db.worker_dsn(),4).map_err(|e|e.0)?,
            Some(st.codec.clone()),decode,15,15,
        );
        runtime.start().await?;
        let workers=runtime.running().await;
        let expected=st.owner.query("SELECT id,generation FROM identity_sources WHERE source_key=ANY($1) AND state='active' AND source_key IN ('ldap:alpha','ad:beta','ldap:gamma','ad:consist') ORDER BY id",&[&keys]).await?
            .iter().map(|r|(r.get::<_,i64>(0),r.get::<_,i64>(1))).collect::<Vec<_>>();
        assert_eq!(workers,expected);
        let finished=until("catalog outcomes and lease release",||async {
            st.owner.query_one("SELECT NOT EXISTS (
                SELECT 1 FROM identity_sources s
                LEFT JOIN identity_source_leases l ON l.source_id=s.id
                WHERE s.source_key=ANY($1) AND (l.source_id IS NOT NULL OR
                    (s.state='active' AND s.last_success_at IS NULL AND s.last_failure_at IS NULL)))",&[&keys])
                .await.is_ok_and(|row|row.get::<_,bool>(0))
        }).await;
        runtime.stop().await;
        finished?;
        assert!(runtime.running().await.is_empty());
        checks::catalog(&st,&list,&dirs,&keys,inactive,true).await
    }.await;
    cleanup(&st, &keys).await?;
    result
}

#[tokio::test]
async fn tick_seeded_catalog() -> Opt {
    run("tick").await
}
#[tokio::test]
async fn tick_incremental_cursors() -> Opt {
    run("incremental").await
}
#[tokio::test]
async fn tick_failing_directories() -> Opt {
    run("failures").await
}
#[tokio::test]
async fn inactive_catalog_has_no_directory_or_database_effects() -> Opt {
    run("inactive").await
}

async fn until<F, Fut>(what: &str, mut check: F) -> Opt
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(90);
    while !check().await {
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

/// A notification wakes the manager. Moving to a new generation replaces the
/// worker. Pausing a source stops it.
#[tokio::test]
async fn manager_follows_the_catalog() -> Opt {
    let _serial = SERIAL.lock().await;
    let Some(st) = setup().await? else {
        return Ok(());
    };
    let list = sources("tick");
    let mut keys: Vec<String> = list.iter().map(|s| s.key.to_owned()).collect();
    keys.push("legacy:ad".into());
    let mut dirs = vec![];
    for s in &list {
        dirs.push(directory(s, &st.domain).await?);
    }
    let result = async {
        seed(&st, &list, &dirs).await?;
        let id = |key: &str| {
            let owner = &st.owner;
            let key = key.to_owned();
            async move {
                owner
                    .query_one(
                        "SELECT id FROM identity_sources WHERE source_key=$1",
                        &[&key],
                    )
                    .await
                    .map(|r| r.get::<_, i64>(0))
            }
        };
        let (alpha, beta, gamma, consist) = (
            id("ldap:alpha").await?,
            id("ad:beta").await?,
            id("ldap:gamma").await?,
            id("ad:consist").await?,
        );
        // A long poll: only the trigger can wake the manager inside this test.
        let runtime = Arc::new(
            IdentitySourceRuntime::with_parts(
                setjoin_pg::WorkerPool::from_dsn(st.db.worker_dsn(), 4).map_err(|e| e.0)?,
                Some(st.codec.clone()),
                decode,
                15,
                15,
            )
            .with_poll(Duration::from_secs(3600)),
        );
        runtime.start().await?;
        let mut expected = vec![(alpha, 1), (beta, 1), (gamma, 1), (consist, 1)];
        expected.sort_unstable();
        assert_eq!(
            runtime.running().await,
            expected,
            "active sources with usable secrets run"
        );

        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let looped = runtime.clone();
        let task = tokio::spawn(async move {
            looped
                .run_until(async move {
                    let _ = stopped.await;
                })
                .await
        });

        // Pause one source and notify: it stops at once.
        st.owner
            .execute(
                "UPDATE identity_sources SET state='paused' WHERE id=$1",
                &[&gamma],
            )
            .await?;
        runtime.trigger.notify_one();
        until("the paused source to stop", || async {
            runtime.running().await.iter().all(|(i, _)| *i != gamma)
        })
        .await?;

        // A moved generation replaces the worker, which runs its first cycle again.
        let binds = |d: &Directory| {
            d.fake
                .as_ref()
                .map(|f| f.log().iter().filter(|l| l.starts_with("bind")).count())
                .unwrap_or(0)
        };
        let consist_dir = &dirs[3];
        // The generation is moved by a plain UPDATE (not the upsert reducer that retires a
        // source's open batch), so let the first generation's cycle finish: a cycle still
        // running when it moves leaves a generation-1 batch that blocks every later cycle.
        until("the first generation's cycle to finish", || async {
            binds(consist_dir) > 0
                && st
                    .owner
                    .query_one(
                        "SELECT count(*) FROM identity_source_leases WHERE source_id=$1",
                        &[&consist],
                    )
                    .await
                    .map(|r| r.get::<_, i64>(0) == 0)
                    .unwrap_or(false)
        })
        .await?;
        let before = binds(consist_dir);
        st.owner
            .execute(
                "UPDATE identity_sources SET generation=2 WHERE id=$1",
                &[&consist],
            )
            .await?;
        runtime.trigger.notify_one();
        until("the new generation to run", || async {
            runtime.running().await.contains(&(consist, 2))
        })
        .await?;
        until("the replacement worker's first cycle", || async {
            binds(consist_dir) > before
        })
        .await?;

        // Pausing all active catalog sources stops every worker.
        st.owner
            .execute(
                "UPDATE identity_sources SET state='paused' WHERE state='active' AND kind IN ('ad','ldap') AND source_key NOT LIKE 'legacy:%'",
                &[],
            )
            .await?;
        runtime.trigger.notify_one();
        until("the paused catalog to stop everything", || async {
            runtime.running().await.is_empty()
        })
        .await?;
        let _ = stop.send(());
        task.await?;
        Ok::<_, BoxError>(())
    }
    .await;
    cleanup(&st, &keys).await?;
    result
}

/// With no notification at all the poll still sees the catalog change.
#[tokio::test]
async fn poll_closes_the_lost_notification_window() -> Opt {
    let _serial = SERIAL.lock().await;
    let Some(st) = setup().await? else {
        return Ok(());
    };
    let list = sources("tick");
    let mut keys: Vec<String> = list.iter().map(|s| s.key.to_owned()).collect();
    keys.push("legacy:ad".into());
    let mut dirs = vec![];
    for s in &list {
        dirs.push(directory(s, &st.domain).await?);
    }
    let result = async {
        seed(&st, &list, &dirs).await?;
        let runtime = Arc::new(
            IdentitySourceRuntime::with_parts(
                setjoin_pg::WorkerPool::from_dsn(st.db.worker_dsn(), 4).map_err(|e| e.0)?,
                Some(st.codec.clone()),
                decode,
                15,
                15,
            )
            .with_poll(Duration::from_millis(300)),
        );
        runtime.start().await?;
        assert_eq!(runtime.running().await.len(), 4);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let looped = runtime.clone();
        let task = tokio::spawn(async move {
            looped
                .run_until(async move {
                    let _ = stopped.await;
                })
                .await
        });
        st.owner
            .execute(
                "UPDATE identity_sources SET state='paused' WHERE state='active' AND kind IN ('ad','ldap') AND source_key NOT LIKE 'legacy:%'",
                &[],
            )
            .await?;
        until("the poll to stop everything", || async {
            runtime.running().await.is_empty()
        })
        .await?;
        st.owner
            .execute(
                "UPDATE identity_sources SET state='active' WHERE source_key IN ('ldap:alpha','ad:beta','ldap:gamma','ad:consist')",
                &[],
            )
            .await?;
        until("the poll to restart the sources", || async {
            runtime.running().await.len() == 4
        })
        .await?;
        let _ = stop.send(());
        task.await?;
        assert!(
            runtime.running().await.is_empty(),
            "shutdown joins every worker"
        );
        Ok::<_, BoxError>(())
    }
    .await;
    cleanup(&st, &keys).await?;
    result
}

/// Cancellation releases the source lease so a replacement instance can
/// run immediately instead of waiting through a full interval (#472).
#[tokio::test]
async fn a_stopped_workers_lease_is_released() -> Opt {
    let _serial = SERIAL.lock().await;
    let Some(st) = setup().await? else {
        return Ok(());
    };
    let list = sources("tick");
    let mut keys: Vec<String> = list.iter().map(|s| s.key.to_owned()).collect();
    keys.push("legacy:ad".into());
    let mut dirs = vec![];
    for s in &list {
        dirs.push(directory(s, &st.domain).await?);
    }
    let result = async {
        seed(&st, &list, &dirs).await?;
        let (source, generation): (i64, i64) = {
            let row = st
                .owner
                .query_one(
                    "SELECT id,generation FROM identity_sources WHERE source_key='ad:consist'",
                    &[],
                )
                .await?;
            (row.get(0), row.get(1))
        };
        let instance = "6f0c7a52-2a47-4d6e-9c0e-5a1f0f7a9b11";
        let held: bool = st
            .owner
            .query_one(
                "SELECT identity_source_lease_acquire($1,$2,$3::text::uuid,45)",
                &[&source, &generation, &instance],
            )
            .await?
            .get(0);
        assert!(held, "the abandoned cycle held the lease");
        let other = "0b1a2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
        let db = setjoin_pg::WorkerPool::from_dsn(st.db.worker_dsn(), 2).map_err(|e| e.0)?;
        setjoin_worker_adapters::directory_sync_workers::ldap_normalized::release_abandoned(
            &db, other,
        )
        .await?;
        let still: i64 = st
            .owner
            .query_one(
                "SELECT count(*) FROM identity_source_leases WHERE source_id=$1",
                &[&source],
            )
            .await?
            .get(0);
        assert_eq!(still, 1, "another instance's lease is left alone");
        setjoin_worker_adapters::directory_sync_workers::ldap_normalized::release_abandoned(
            &db, instance,
        )
        .await?;
        let left: i64 = st
            .owner
            .query_one(
                "SELECT count(*) FROM identity_source_leases WHERE source_id=$1",
                &[&source],
            )
            .await?
            .get(0);
        assert_eq!(left, 0, "the stopped worker's lease is released");
        Ok::<_, BoxError>(())
    }
    .await;
    cleanup(&st, &keys).await?;
    result
}

/// Wave 3C (#186): one active catalog source with a build error (for example an invalid
/// LDAP userFilter that passes document decode) must be isolated at boot so server startup
/// still succeeds, the failing source records `last_failure_at`/`last_error_code`, and
/// healthy sibling sources still run and sync.
#[tokio::test]
async fn bad_catalog_source_does_not_block_boot_and_records_failure() -> Opt {
    let _serial = SERIAL.lock().await;
    let Some(st) = setup().await? else {
        return Ok(());
    };
    let list = vec![
        Src {
            filter: "((unbalanced",
            ..src("ldap:badbuild", "ldap", "active", 3)
        },
        Src {
            secret: Secret::Missing,
            ..src("ldap:badenv", "ldap", "active", 1)
        },
        Src {
            subject: "msDS-ConsistencyGuid",
            filter: "(&(objectClass=user)(objectCategory=person)(department=Eng*))",
            ..src("ad:healthy", "ad", "active", 4)
        },
    ];
    let mut keys: Vec<String> = list.iter().map(|s| s.key.to_owned()).collect();
    keys.push("legacy:ad".into());
    let mut dirs = vec![];
    for s in &list {
        dirs.push(directory(s, &st.domain).await?);
    }
    let result = async {
        seed(&st, &list, &dirs).await?;
        let runtime = IdentitySourceRuntime::with_parts(
            setjoin_pg::WorkerPool::from_dsn(st.db.worker_dsn(), 4).map_err(|e| e.0)?,
            Some(st.codec.clone()),
            decode,
            15,
            15,
        );
        // Must NOT fail boot even though `ldap:badbuild` fails `build()` and `ldap:badenv` fails decode.
        runtime.start().await?;
        assert_eq!(
            runtime.running().await.len(),
            1,
            "only the healthy sibling source should be running"
        );
        for key in ["ldap:badbuild", "ldap:badenv"] {
            let row = st
                .owner
                .query_one(
                    "SELECT last_failure_at IS NOT NULL, last_error_code \
                     FROM identity_sources WHERE source_key = $1",
                    &[&key],
                )
                .await?;
            assert!(
                row.get::<_, bool>(0),
                "bad catalog source {key} must stamp last_failure_at"
            );
            assert_eq!(
                row.get::<_, Option<String>>(1).as_deref(),
                Some("SOURCE_BUILD_FAILED"),
                "bad catalog source {key} must stamp last_error_code"
            );
        }
        // Wait for the healthy sibling source to finish its initial sync cycle.
        until("healthy sibling source to record last_success_at", || async {
            st.owner
                .query_one(
                    "SELECT last_success_at IS NOT NULL FROM identity_sources WHERE source_key = 'ad:healthy'",
                    &[],
                )
                .await
                .map(|r| r.get::<_, bool>(0))
                .unwrap_or(false)
        })
        .await?;
        runtime.stop().await;
        Ok::<_, BoxError>(())
    }
    .await;
    cleanup(&st, &keys).await?;
    result
}
