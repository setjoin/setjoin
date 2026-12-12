//! Test gateway dispatch and worker cycles against real PostgreSQL roles and
//! a loopback LDAPS directory. Each invocation has its own observation window.
mod expectations;
use crate::common::admin_cases as admin;
mod scenarios;

use crate::common::{self, BoxError};
use hyper::Request;
use scenarios::{Discovery, Reach, Scenario, Seed};
use serde_json::{json, Value};
use setjoin_admin_adapters::directory_sync::DirectorySyncRoute;
use setjoin_conformance::dns_fake::FakeDns;
use setjoin_conformance::ldap_fake::{FakeLdap, Transport};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_directory_sync::ad::NameServerResolver;
use setjoin_http_adapters::TrustedProxies;
use setjoin_worker_adapters::directory_sync_workers::AdRuntime;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;
fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signed = format!("{}.{payload}", fields[0]);
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

const KEY: &str = "22";

fn codec(deployment: &str) -> Result<Arc<setjoin_config_secret::ConfigSecretCodec>, BoxError> {
    let keyring = setjoin_config_secret::keyring_from_lookup(deployment, |name| match name {
        "DB_ENCRYPTION_KEY" => Some(KEY.repeat(32)),
        _ => None,
    })?;
    Ok(Arc::new(setjoin_config_secret::ConfigSecretCodec::new(
        keyring,
    )?))
}

/// Cases share fixed global state (the shared source row, config keys), so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(route, case, false).await
}

/// Run a sync case through the Rust worker loop instead of the route.
pub async fn run_worker(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(route, case, true).await
}

async fn rows(
    c: &tokio_postgres::Client,
    sql: &str,
    args: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Vec<Value>, BoxError> {
    c.query(sql, args)
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

// Compare configuration in memory. Never include a stored value in a failure.
async fn config_rows(
    c: &tokio_postgres::Client,
    codec: &setjoin_config_secret::ConfigSecretCodec,
) -> Result<Value, BoxError> {
    let mut config = serde_json::Map::new();
    for row in c
        .query(
            "SELECT key,value::text,encrypted FROM system_config WHERE starts_with(key,'ad_sync_')",
            &[],
        )
        .await?
    {
        let (name, raw, sealed): (String, String, bool) = (row.get(0), row.get(1), row.get(2));
        if sealed != (name == "ad_sync_password_enc") {
            return Err("unexpected AD sealing flag".into());
        }
        let encoded = if sealed {
            codec
                .decrypt(&name, raw.as_bytes())
                .map_err(|_| "stored AD value did not open")?
        } else {
            raw.into_bytes()
        };
        config.insert(
            name,
            serde_json::from_slice(&encoded).map_err(|_| "invalid AD config JSON")?,
        );
    }
    Ok(Value::Object(config))
}
async fn snapshot(
    c: &tokio_postgres::Client,
    codec: &setjoin_config_secret::ConfigSecretCodec,
    domain: i64,
    log_after: i64,
) -> Result<Value, BoxError> {
    Ok(json!({
        "users": rows(c, "SELECT jsonb_build_object('email',u.email,'sync_source',u.sync_source,'enabled',u.enabled,\
            'display_name',u.display_name,'first_name',u.first_name,'last_name',u.last_name,'job_title',u.job_title,\
            'phone',u.phone,'krb5_principal',u.krb5_principal,'ad_upn',u.ad_upn,'ad_object_guid',u.ad_object_guid::text,'username',u.username,\
            'manager',(SELECT m.email FROM users m WHERE m.id=u.manager_id),\
            'department',(SELECT d.path FROM departments d WHERE d.id=u.department_id),\
            'local_overrides',u.local_overrides)::text FROM users u WHERE u.domain_id=$1 ORDER BY u.email", &[&domain]).await?,
        "conflicts": rows(c, "SELECT jsonb_build_object('user',(SELECT email FROM users WHERE id=k.user_id),'field',k.field,\
            'local_value',k.local_value,'remote_value',k.remote_value,'source',k.source,'resolution',k.resolution,\
            'resolved',k.resolved_at IS NOT NULL)::text FROM sync_conflicts k \
            WHERE k.user_id IN (SELECT id FROM users WHERE domain_id=$1) ORDER BY 1", &[&domain]).await?,
        "links": rows(c, "SELECT jsonb_build_object('subject',l.external_subject,'user',u.email,'state',l.state,\
            'purposes',l.purposes)::text FROM user_identity_links l JOIN users u ON u.id=l.user_id \
            WHERE u.domain_id=$1 ORDER BY 1", &[&domain]).await?,
        "departments": rows(c, "SELECT jsonb_build_object('path',path,'ldap_ou',ldap_ou)::text FROM departments \
            WHERE path IN ('Engineering','Ops') ORDER BY 1", &[]).await?,
        "sync_log": rows(c, "SELECT jsonb_build_object('source',source,'checked',users_checked,'created',users_created,\
            'updated',users_updated,'disabled',users_disabled,'skipped',fields_skipped,'error',error,'details',details)::text \
            FROM identity_sync_log WHERE id>$1 AND source='ad' ORDER BY id", &[&log_after]).await?,
        "source": rows(c, "SELECT jsonb_build_object('state',state,'generation',generation,'cursor',committed_cursor)::text \
            FROM identity_sources WHERE source_key='legacy:ad'", &[]).await?,
        "quarantine": rows(c, "SELECT jsonb_build_object('object_key',object_key,'reason',reason_code,\
            'occurrences',occurrences)::text FROM identity_source_quarantines q JOIN identity_sources s ON s.id=q.source_id \
            WHERE s.source_key='legacy:ad' ORDER BY 1", &[]).await?,
        "inbox": rows(c, "SELECT jsonb_build_object('object_key',i.object_key,'state',i.state)::text \
            FROM identity_source_inbox i JOIN identity_sources s ON s.id=i.source_id WHERE s.source_key='legacy:ad' ORDER BY 1", &[]).await?,
        "config": config_rows(c, codec).await?,
    }))
}

struct Seeded {
    domain: String,
    domain_id: i64,
}

async fn seed_users(
    owner: &tokio_postgres::Client,
    s: &Scenario,
    d: &Seeded,
) -> Result<(), BoxError> {
    let user = |name: &str, source: &str, enabled: bool, display: &str| {
        let email = format!("{name}@{}", d.domain);
        let (source, display, domain) = (source.to_owned(), display.to_owned(), d.domain_id);
        async move {
            owner
                .query_one(
                    "INSERT INTO users(username,email,domain_id,display_name,password_hash,sync_source,enabled) \
                     VALUES($1,$1,$2,$3,'x',$4,$5) RETURNING id",
                    &[&email, &domain, &display, &source, &enabled],
                )
                .await
                .map(|r| r.get::<_, i64>(0))
        }
    };
    match s.seed {
        Seed::Linked => {
            // Linked accounts need a primary mailbox: provision them the way sync does.
            let mut ids = vec![];
            for (name, display) in [("bob", "Bob Old"), ("dave", "Dave"), ("hank", "Hank")] {
                let email = format!("{name}@{}", d.domain);
                let id: i64 = owner
                    .query_one(
                        "SELECT (provision_account(p_email => $1, p_display_name => $2, p_sync_source => 'ad', p_enabled => true)->>'user_id')::bigint",
                        &[&email, &display],
                    )
                    .await?
                    .get(0);
                ids.push(id);
            }
            let (bob, dave, hank) = (ids[0], ids[1], ids[2]);
            owner.execute("UPDATE users SET local_overrides='{\"job_title\":\"Local Title\"}'::jsonb, krb5_principal='bob@CORP.EXAMPLE' WHERE id=$1", &[&bob]).await?;
            owner.execute("INSERT INTO field_policy(user_id,field,policy) VALUES($1,'phone','local_only')", &[&bob]).await?;
            for (id, n) in [(bob, 2u8), (dave, 4), (hank, 8)] {
                let subject =
                    setjoin_directory_sync::ad::client::guid_to_string(&scenarios::guid(n));
                owner.execute("INSERT INTO user_identity_links(user_id,source_id,external_subject,purposes,state,link_method) SELECT $1,id,$2,ARRAY['provision'],'active','legacy_backfill' FROM identity_sources WHERE source_key='legacy:ad'", &[&id, &subject]).await?;
                owner.execute("INSERT INTO user_lifecycle_authorities(user_id,authority_kind,link_id) SELECT $1,'source',l.id FROM user_identity_links l WHERE l.user_id=$1 AND l.external_subject=$2 ON CONFLICT (user_id) DO UPDATE SET authority_kind='source', link_id=EXCLUDED.link_id", &[&id, &subject]).await?;
            }
        }
        Seed::Conflicts => {
            let bob = user("bob", "ad", true, "Bob").await?;
            owner.execute("INSERT INTO sync_conflicts(user_id,field,local_value,remote_value,source) VALUES($1,'title','a','b','ad'),($1,'phone','c','d','ad'),($1,'title','e','f','ldap')", &[&bob]).await?;
            owner.execute("UPDATE sync_conflicts SET resolved_at=now(), resolution='kept_local' WHERE user_id=$1 AND field='phone'", &[&bob]).await?;
            owner.execute("INSERT INTO identity_sync_log(sync_at,source,users_checked,users_created,users_updated,users_disabled,fields_skipped,duration_ms,details) VALUES('2026-10-01T10:00:00Z','ad',5,1,2,3,4,10,'{}'::jsonb)", &[]).await?;
        }
        Seed::LogError => {
            owner.execute("INSERT INTO identity_sync_log(sync_at,source,users_checked,users_created,users_updated,users_disabled,fields_skipped,duration_ms,error,details) VALUES('2026-10-01T10:00:00Z','ad',5,1,2,3,4,10,'2 directory entries failed','{}'::jsonb)", &[]).await?;
        }
        Seed::None => {}
    }
    Ok(())
}

async fn run_inner(route: &str, case: &str, worker: bool) -> Result<(), BoxError> {
    let ca = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/directory-sync/ldap-fixture/ca.pem")
        .canonicalize()?;
    let _ca = TestCa::set(&ca);
    let s = scenarios::scenario(route, case);
    let Some(db) = Db::for_case("ad-runtime") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "ad6-admin").await?;
    let domain: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&a.domain])
        .await?
        .get(0);
    let seeded = Seeded {
        domain: domain.clone(),
        domain_id: a.domain,
    };
    let permissions: Vec<&str> = if s.revoked {
        vec![]
    } else {
        vec!["users.read", "identity.write"]
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL) RETURNING id",
            &[&format!("ad6-{}", a.user), &permissions],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    let fake = if s.reach == Reach::Down {
        None
    } else {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:636")
            .await
            .map_err(|e| format!("fake AD needs 127.0.0.1:636: {e}"))?;
        let fake = FakeLdap::on(listener, Transport::Ldaps)?;
        fake.set_credentials(&format!("CN=svc,{}", scenarios::BASE), "pw");
        fake.set_entries(scenarios::entries(s.dir, &domain));
        fake.fail_search(s.fail_search);
        Some(fake)
    };
    let dns_addr: std::net::SocketAddr = "127.0.0.77:0".parse()?;
    let dns = if s.discovery == Discovery::Host {
        None
    } else {
        let zone = if s.discovery == Discovery::Srv {
            vec![(
                format!("_ldap._tcp.{}", scenarios::DOMAIN),
                vec![(0u16, 0u16, 636u16, "localhost.".to_owned())],
            )]
        } else {
            vec![]
        };

        Some(FakeDns::start(dns_addr, zone).await?)
    };
    let dns_addr = dns.as_ref().map_or(dns_addr, |d| d.addr);
    let deployment: String = owner
        .query_one(
            "SELECT value #>> '{}' FROM system_config WHERE key='identity.deployment_id'",
            &[],
        )
        .await?
        .get(0);
    let codec = codec(&deployment)?;
    let saved_config = owner
        .query(
            "SELECT key,value::text,encrypted,description FROM system_config WHERE starts_with(key,'ad_sync_')",
            &[],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM system_config WHERE starts_with(key,'ad_sync_')",
            &[],
        )
        .await?;
    if s.configured {
        let password = if s.reach == Reach::BadPassword {
            "wrong"
        } else {
            "pw"
        };
        let sealed = String::from_utf8(
            codec.encrypt("ad_sync_password_enc", format!("\"{password}\"").as_bytes())?,
        )?;
        let mut config: Vec<(&str, String, bool)> = vec![
            ("ad_sync_domain", format!("\"{}\"", s.domain), false),
            (
                "ad_sync_bind_dn",
                format!("\"CN=svc,{}\"", scenarios::BASE),
                false,
            ),
            ("ad_sync_password_enc", sealed, true),
        ];
        if s.discovery == Discovery::Host {
            config.push(("ad_sync_ldap_host", "\"127.0.0.1\"".into(), false));
        }
        for (key, value, encrypted) in config {
            owner
                .execute(
                    "INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,$3)",
                    &[&key, &value, &encrypted],
                )
                .await?;
        }
    }
    let body = s.body.to_owned();
    if case == "put-preserve" {
        let sealed = String::from_utf8(codec.encrypt("ad_sync_password_enc", b"\"pw\"")?)?;
        owner
            .execute("INSERT INTO system_config(key,value,encrypted) VALUES('ad_sync_password_enc',$1::text::jsonb,true) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", &[&sealed])
            .await?;
    }
    // Baseline of the seeded schema: the source row paused with no cursors, identity v2 writes off.
    let baseline = common::identity_baseline_save(&owner).await?;
    reset_source(&owner).await?;
    if s.activate_source {
        owner
            .execute(
                "UPDATE identity_sources SET state='active' WHERE source_key='legacy:ad'",
                &[],
            )
            .await?;
    }
    if let Some(cursor) = s.cursor {
        owner
            .execute(
                "UPDATE identity_sources SET committed_cursor=$1::text::jsonb, committed_cursor_digest=digest($1::text,'sha256') WHERE source_key='legacy:ad'",
                &[&cursor],
            )
            .await?;
    }
    seed_users(&owner, &s, &seeded).await?;
    let log_after: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM identity_sync_log", &[])
        .await?
        .get(0);
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F02'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let result = async {
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys(KEY.repeat(32), String::new());
        let worker_exec = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys(KEY.repeat(32), String::new());
        let runtime = Arc::new(AdRuntime::with_parts(
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?,
            Some(codec.clone()),
            s.enabled,
            Default::default(),
            Arc::new(NameServerResolver(dns_addr)),
        ));
        let adapter = DirectorySyncRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker_exec)),
            exec,
            worker: Some(worker_exec),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            ldap: None,
            ad: Some(runtime.clone()),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let uri = format!("/api{}", s.path);

        for turn in 0..=u8::from(s.repeat) {
            let case = if s.repeat && turn == 0 {
                if route == "sync" {
                    "success"
                } else {
                    "put-repeat"
                }
            } else {
                case
            };
            let before = snapshot(&owner, &codec, a.domain, log_after).await?;
            if let Some(f) = &fake {
                f.clear_log();
            }
            if let Some(d) = &dns {
                d.clear_log();
            }

            let window = admin::Window::open(&db, &owner).await?;
            if worker {
                // Wait for a real worker cycle before requesting shutdown.
                let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                let looped = runtime.clone();
                let task = tokio::spawn(async move {
                    looped
                        .run_until(async move {
                            let _ = stopped.await;
                        })
                        .await
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                while runtime.cycles.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    if std::time::Instant::now() > deadline {
                        return Err("worker did not finish a cycle".into());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                let _ = stop.send(());
                task.await?;
            } else {
                let token = admin_token(a.user);
                let response = common::send(
                    address,
                    Request::builder()
                        .method(s.method)
                        .uri(uri.clone())
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("content-type", "application/json")
                        .header("x-request-id", admin::REQUEST)
                        .header("authorization", format!("Bearer {token}"))
                        .body(common::full(body.clone()))?,
                )
                .await;

                expectations::response(route, case, &s, admin::Reply::read(response).await?)?;
            }
            let window = window.collect().await?;
            let after = snapshot(&owner, &codec, a.domain, log_after).await?;
            if let Some(d) = &dns {
                let expected = format!("dns type=33 name=_ldap._tcp.{}", scenarios::DOMAIN);
                if !d.log().contains(&expected) {
                    return Err("AD discovery skipped the SRV query".into());
                }
            }
            let ops = fake.as_ref().map(|f| f.log()).unwrap_or_default();
            expectations::directory(route, case, &ops)?;
            expectations::effects(route, case, &s, &seeded, before, after, &window).await?;
        }
        if !worker {
            let metrics = common::send(
                address,
                Request::get("/_gateway/metrics").body(common::full(""))?,
            )
            .await;
            let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
            if !setjoin_conformance::active_metrics(&metrics) {
                return Err(format!("invalid host metrics {metrics}").into());
            }
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup touches only this case's rows.
    cleanup(
        &owner,
        &a,
        &seeded,
        log_after,
        audit_start,
        &receipts,
        role,
        &saved_config,
        &baseline,
    )
    .await?;
    result
}
#[allow(clippy::too_many_arguments)]
async fn cleanup(
    owner: &tokio_postgres::Client,
    a: &fixture::Account,
    d: &Seeded,
    log_after: i64,
    audit_start: i64,
    receipts: &[String],
    role: i64,
    saved_config: &[tokio_postgres::Row],
    baseline: &(String, String),
) -> Result<(), BoxError> {
    let ids: Vec<i64> = owner
        .query("SELECT id FROM users WHERE domain_id=$1", &[&d.domain_id])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mailboxes: Vec<i64> = owner
        .query(
            "SELECT id FROM mailboxes WHERE domain_id=$1",
            &[&d.domain_id],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; DELETE FROM mailbox_audit_log WHERE mailbox_id=ANY('{{{}}}'); COMMIT;", mailboxes.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).await?;
    owner
        .execute("DELETE FROM sync_conflicts WHERE user_id=ANY($1)", &[&ids])
        .await?;
    owner
        .execute("DELETE FROM field_policy WHERE user_id=ANY($1)", &[&ids])
        .await?;
    owner
        .execute(
            "DELETE FROM identity_sync_log WHERE id>$1 AND source='ad'",
            &[&log_after],
        )
        .await?;
    owner.execute("DELETE FROM identity_sync_log WHERE source='ad' AND sync_at < '2026-10-02' AND sync_at >= '2026-10-01'", &[]).await?;
    // Identity rows this case's runs created: children of its links, then of the source row.
    let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DO $c$ DECLARE r record; BEGIN \
        FOR r IN SELECT k.conrelid::regclass AS t, a.attname AS c FROM pg_constraint k \
            JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=k.conkey[1] \
            WHERE k.contype='f' AND k.confrelid='user_identity_links'::regclass AND k.conrelid<>'user_identity_links'::regclass LOOP \
          EXECUTE format('DELETE FROM %s WHERE %I IN (SELECT id FROM user_identity_links WHERE user_id = ANY(ARRAY[{list}]::bigint[]))', r.t, r.c); \
        END LOOP; \
        FOR r IN SELECT unnest(ARRAY['identity_source_quarantines','identity_source_leases','identity_source_inbox','identity_source_batches','identity_link_events','identity_source_operations','identity_jobs','identity_transitions','identity_match_candidates','identity_shadow_divergences']) AS t LOOP \
          EXECUTE format('DELETE FROM %I WHERE source_id IN (SELECT id FROM identity_sources WHERE source_key=''legacy:ad'')', r.t); \
        END LOOP; \
        DELETE FROM user_identity_links WHERE user_id = ANY(ARRAY[{list}]::bigint[]); \
      END $c$; COMMIT;")).await?;
    common::identity_baseline_restore(owner, baseline).await?;
    owner
        .execute(
            "DELETE FROM departments WHERE path IN ('Engineering','Ops')",
            &[],
        )
        .await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F02' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .execute(
            "DELETE FROM system_config WHERE starts_with(key,'ad_sync_')",
            &[],
        )
        .await?;
    for row in saved_config {
        owner.execute("INSERT INTO system_config(key,value,encrypted,description) VALUES($1,$2::text::jsonb,$3,$4) ON CONFLICT (key) DO NOTHING", &[&row.get::<_, String>(0), &row.get::<_, String>(1), &row.get::<_, bool>(2), &row.get::<_, Option<String>>(3)]).await?;
    }
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner.batch_execute(&format!("BEGIN; DELETE FROM messages WHERE mailbox_id=ANY('{{{0}}}'); DELETE FROM mailboxes WHERE domain_id={1}; DELETE FROM users WHERE domain_id={1}; COMMIT;", mailboxes.iter().map(i64::to_string).collect::<Vec<_>>().join(","), d.domain_id)).await?;
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&a.domain])
        .await?;
    Ok(())
}

async fn reset_source(owner: &tokio_postgres::Client) -> Result<(), BoxError> {
    owner.batch_execute("UPDATE identity_sources SET state='paused', committed_cursor=NULL, committed_cursor_digest=NULL, pending_cursor=NULL, pending_cursor_digest=NULL, last_success_at=NULL, last_failure_at=NULL, last_error_code=NULL WHERE source_key='legacy:ad';").await?;
    Ok(())
}

// The TLS library reads the fixture trust path from the process environment.
// The serial guard outlives this scope, including errors during setup.
struct TestCa(Option<std::ffi::OsString>);
impl TestCa {
    fn set(path: &std::path::Path) -> Self {
        let prior = Self(std::env::var_os("SSL_CERT_FILE"));
        std::env::set_var("SSL_CERT_FILE", path);
        prior
    }
}
impl Drop for TestCa {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            std::env::set_var("SSL_CERT_FILE", path);
        } else {
            std::env::remove_var("SSL_CERT_FILE");
        }
    }
}
