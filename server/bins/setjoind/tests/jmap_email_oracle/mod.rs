//! Exercise real JMAP and message routes. Every request, including the
//! first of a repeated pair, gets its own database and event baseline.
mod cases;
use crate::{jmap_checks as wire, jmap_effects as effects};
mod expected;
mod preflight;
mod storage;
mod transfer;
use common::commit::CommitCut;
use effects::{Effects, Scope};
use futures_util::FutureExt;
use setjoin_conformance::check;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::BodyExt;
use hyper::Request;
use p256::ecdsa::{signature::Signer, SigningKey};
use serde_json::{json, Value};
use setjoin_conformance::harness::{BoxError, Db};
use setjoin_http_adapters::jmap::jwks::{jwk, Jwks};
use setjoin_http_adapters::jmap::{JmapCommands, JmapRoute};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio::net::TcpListener;
use tokio_postgres::{types::Type, Client};

use crate::common;
pub use cases::{spec, Fx, Seed, Spec};

const KEY_ID: &str = "test-es256-1";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TOGGLES: [&str; 6] = [
    "feature.device_trust_enforcement",
    "feature.conditional_access",
    "feature.device_lockdown",
    "feature.biometric_unlock",
    "feature.windows_sso_unlock",
    "dengbao.sod_mode",
];

const REQUEST_ID: &str = "jmap-mail-request";

macro_rules! mail_case {
    ($name:ident, $case:literal) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), setjoin_conformance::harness::BoxError> {
            let db = setjoin_conformance::harness::Db::for_case(stringify!($name))
                .ok_or("database required")?;
            $crate::jmap_email_oracle::run(&db, $case, None).await
        }
    };
}
pub(crate) use mail_case;

fn public(key: &SigningKey) -> setjoin_http_adapters::jmap::token::VerifyingKey {
    setjoin_http_adapters::jmap::token::VerifyingKey::from_sec1(
        key.verifying_key().to_sec1_point(false).as_bytes(),
    )
    .unwrap()
}

fn token(key: &SigningKey, user: i64, native: bool, admin: bool) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = json!({"uid":user, "email":"x@test", "typ":"access", "jti":format!("jti-{user}"),
        "fam":format!("fam-{user}"), "iss":"mailserver", "aud":["mailserver-gateway"], "iat":now-10, "exp":now+if native {60}else{600}});
    if native {
        claims["device"] = json!({"id":"gofree-jmap2-device","platform":"desktop","trust_tier":"managed","compliance_status":"compliant","wipe_requested":false});
    }
    if admin {
        claims["admin"] = json!(true);
        claims["perms"] = json!(["stale.signed.permission"]);
    }
    let header = json!({"alg":"ES256", "kid":KEY_ID, "typ":"JWT"});
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(claims.to_string());
    let sig: p256::ecdsa::Signature = key.sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

pub async fn run(db: &Db, case: &str, cut: Option<CommitCut>) -> Result<(), BoxError> {
    run_case(db, case, cut, None).await
}

pub async fn malformed_submission(db: &Db, result: &str) -> Result<(), BoxError> {
    run_case(db, "submission-set", None, Some(result)).await
}

async fn run_case(
    db: &Db,
    case: &str,
    cut: Option<CommitCut>,
    malformed: Option<&str>,
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let spec = spec(case);
    let owner = db.connect().await?;
    let mut saved = Vec::new();
    let mut config_keys = vec![
        "brand_name",
        "brand_logo_url",
        "help_email",
        "apps_caps_strict",
    ];
    if matches!(spec.seed, Seed::SessionPurge { .. }) {
        config_keys.extend(["deleted_items_purge_days", "spam_purge_days"]);
    }
    let config = owner
        .query_typed(
            "SELECT to_jsonb(c)::text FROM system_config c WHERE key=ANY($1::text[])",
            &[(&config_keys, Type::TEXT_ARRAY)],
        )
        .await?;

    for key in TOGGLES {
        let rows = owner
            .query_typed(
                "SELECT enabled FROM feature_toggles WHERE key = $1",
                &[(&key, Type::TEXT)],
            )
            .await?;
        saved.push((key, rows.first().map(|r| r.get::<_, bool>(0))));
    }

    // Disjoint ranges expose accidental user, mailbox, tag or message swaps.
    for (sequence, floor) in [
        ("users", 1_000_000),
        ("mailboxes", 2_000_000),
        ("tags", 3_000_000),
        ("messages", 4_000_000),
        ("message_attachments", 5_000_000),
        ("domains", 6_000_000),
        ("user_devices", 7_000_000),
        ("devices", 8_000_000),
        ("offline_policies", 9_000_000),
        ("aliases", 10_000_000),
    ] {
        owner
            .batch_execute(&format!(
                "SELECT setval('{sequence}_id_seq', GREATEST((SELECT last_value FROM {sequence}_id_seq), {floor}))"
            ))
            .await?;
    }
    let fault = match spec.case {
        "submission-set" if malformed.is_some() => {
            Some("jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)")
        }
        "submission-set-database-fault" => {
            Some("jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)")
        }
        "identity-set-database-fault" => Some("jmap_identity_set_destroy(bigint,bigint[])"),
        "mailbox-set-database-fault" => Some("jmap_mailbox_set_create(bigint,jsonb)"),
        "mailbox-get-database-fault" => Some("jmap_mailbox_get(bigint,bigint[],text[])"),
        _ => None,
    };
    let definition = if let Some(function) = fault {
        let source: String = owner
            .query_typed(
                "SELECT pg_get_functiondef($1::text::regprocedure)",
                &[(&function, Type::TEXT)],
            )
            .await?[0]
            .get(0);
        let injected = if let Some(result) = malformed {
            // Run the real scheduled send, corrupting only its final response.
            source.replacen(
                "RETURN jsonb_build_object(",
                &format!("RETURN '{result}'::jsonb; RETURN jsonb_build_object("),
                1,
            )
        } else {
            source.replacen(
                "BEGIN",
                "BEGIN\nRAISE EXCEPTION 'injected database cancellation' USING ERRCODE='57014';",
                1,
            )
        };
        if injected == source {
            return Err("could not inject reducer cancellation".into());
        }
        owner.batch_execute(&injected).await?;
        Some(source)
    } else {
        None
    };

    // Each case owns a disposable database. Start IMAP modseqs at one.
    owner
        .batch_execute("SELECT setval('imap_modseq_seq',1,false)")
        .await?;
    let mut fx = cases::fixture(&owner, &spec).await?;

    let result = AssertUnwindSafe(execute(
        db,
        &owner,
        &mut fx,
        &spec,
        cut,
        malformed.is_some(),
    ))
    .catch_unwind()
    .await;
    let mut cleanup = Vec::new();
    if let Some(definition) = definition {
        owner.batch_execute(&definition).await?;
    }

    owner
        .query_typed(
            "DELETE FROM system_config WHERE key=ANY($1::text[])",
            &[(&config_keys, Type::TEXT_ARRAY)],
        )
        .await?;
    for row in config {
        // Restore the exact fixture row, including purge-key descriptions and flags.
        let original: String = row.get(0);
        owner
            .query_typed(
                "INSERT INTO system_config SELECT * FROM jsonb_populate_record(NULL::system_config,$1::text::jsonb)",
                &[(&original, Type::TEXT)],
            )
            .await?;
    }
    for (key, old) in saved {
        let r = match old {
            Some(value) => owner.query_typed("INSERT INTO feature_toggles (key, enabled) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET enabled = EXCLUDED.enabled", &[(&key, Type::TEXT), (&value, Type::BOOL)]).await,
            None => owner.query_typed("DELETE FROM feature_toggles WHERE key = $1", &[(&key, Type::TEXT)]).await,
        };
        if let Err(e) = r {
            cleanup.push(e.to_string());
        }
    }
    if let Err(e) = cases::remove(&owner, &fx).await {
        cleanup.push(e.to_string());
    }
    if !cleanup.is_empty() {
        return Err(format!("case cleanup failed: {}", cleanup.join("; ")).into());
    }
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn scope(fx: &Fx, spec: &Spec) -> Scope {
    let accounts = std::iter::once(&fx.a).chain(fx.f.iter());
    let mut scope = Scope::new(
        accounts.clone().map(|a| a.mailbox).collect(),
        accounts.map(|a| a.user).collect(),
    );
    scope.mail();
    scope.mailbox(&[
        "aliases",
        "mailbox_delegates",
        "scheduled_actions",
        "outbound_queue",
        "outbound_queue_hot",
    ]);
    scope.include("users", "id=ANY($2)");
    if spec.seed == Seed::Identities {
        scope.mailbox(&["mailbox_address_claims"]);
        scope.include("recipient_smime_certs", "owner_user_id=ANY($2)");
    }
    for table in [
        "user_devices",
        "user_sender_list",
        "focus_sender_overrides",
        "blob_user_charges",
        "blob_user_usage",
    ] {
        scope.include(table, "user_id=ANY($2)");
    }
    scope.include("message_recalls", "recalled_by=ANY($2)");
    if spec.route == "POST /jmap EmailSubmission/set" {
        scope.mailbox(&["push_intents"]);
        scope.include(
            "webhook_publications",
            "subject_mailbox_id=ANY($1) OR subject_user_id=ANY($2)",
        );
        scope.include(
            "message_trace",
            "details->>'mailbox_id'=ANY($1::bigint[]::text[])",
        );
    }
    scope.include("installation_identity", "singleton");
    if spec.route == "GET /.well-known/jmap" {
        scope.include("feature_toggles","key IN ('feature.caldav','feature.carddav','feature.tasks','feature.drive','feature.chat','feature.meet','feature.external_sender_warn','feature.agent_access','feature.guest_accounts','approval.guest_invite')");
        scope.include("user_app_entitlements", "user_id=ANY($2)");
        scope.include(
            "offline_policies",
            "scope_type='global' OR (scope_type='user' AND scope_id=ANY($2))",
        );
        scope.include("admin_role_assignments", "user_id=ANY($2)");
    }
    scope.include(
        "work_items",
        "payload->>'sha256'=encode(sha256(convert_to(E'JMAP2 uploaded body\\n','UTF8')),'hex')",
    );
    scope.include(
        "blob_gc_state",
        "blob_sha256=encode(sha256(convert_to(E'JMAP2 uploaded body\\n','UTF8')),'hex')",
    );
    // Content-addressed blobs and the orphan queue have no mailbox column.
    // Include exactly the fixture inputs even if no reference survives.
    scope.include("orphaned_message_blobs", "raw_ref IN ('raw-two-labels','raw-inbox-only','raw-foreign-two-labels','raw-foreign-inbox-only')");
    scope.include("blobs",r"sha256 IN (
        encode(sha256(convert_to(E'JMAP2 attachment body\n','UTF8')),'hex'),
        encode(sha256(convert_to(E'JMAP2 foreign attachment\n','UTF8')),'hex'),
        encode(sha256(convert_to(E'JMAP2 uploaded body\n','UTF8')),'hex'),
        repeat('e',64),repeat('d',64)) OR sha256 IN (SELECT blob_sha256 FROM blob_user_charges WHERE user_id=ANY($2))");
    scope
}

async fn execute(
    db: &Db,
    owner: &Client,
    fx: &mut Fx,
    spec: &Spec,
    cut: Option<CommitCut>,
    malformed: bool,
) -> Result<(), BoxError> {
    for key in TOGGLES {
        let enabled = false;
        owner.query_typed("INSERT INTO feature_toggles (key, enabled) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET enabled = EXCLUDED.enabled", &[(&key, Type::TEXT), (&enabled, Type::BOOL)]).await?;
    }
    cases::seed(owner, fx, spec.seed).await?;
    if matches!(
        spec.case,
        "submission-set"
            | "submission-set-repeat"
            | "submission-set-database-fault"
            | "submission-identity-mixed"
            | "submission-attachment-deferred"
            | "submission-attachment-canonical"
            | "submission-smime-canonical"
            | "submission-smime-deferred"
    ) {
        for id in [fx.a.inbox_only, fx.a.two_labels] {
            owner.execute(
                "UPDATE messages SET from_addr=mb.email, to_addrs='[{\"email\":\"receiver@outside.test\"}]',
                    cc_addrs='[]',bcc_addrs='[]' FROM mailboxes mb
                  WHERE messages.mailbox_id=mb.id AND mb.id=$1 AND messages.id=$2",
                &[&fx.a.mailbox,&id]).await?;
            let evidence=owner.query_one(
                "SELECT mail_source_fingerprint(mailbox_id,id,received_at),mail_policy_fingerprint(mailbox_id),
                 encode(sha256(convert_to(raw_ref,'UTF8')),'hex') FROM messages
                 WHERE mailbox_id=$1 AND id=$2",&[&fx.a.mailbox,&id]).await?;
            fx.schedule_evidence.insert(
                id,
                (
                    evidence.try_get(0)?,
                    evidence.try_get(1)?,
                    evidence.try_get(2)?,
                ),
            );
        }
    }
    if spec.case == "email-nudge-dismiss-preserves-preferences" {
        owner
            .execute(
                "UPDATE users SET view_prefs = coalesce(view_prefs,'{}'::jsonb) || jsonb_build_object(
               'theme','dark','nudgeDismissed',jsonb_build_array('already-hidden'))
             WHERE id = $1",
                &[&fx.a.user],
            )
            .await?;
    }
    if spec.case == "jmap-attachment-token-policy-denied" {
        owner
            .query_typed(
                "UPDATE user_devices SET offline_approval='denied' WHERE user_id=$1",
                &[(&fx.a.user, Type::INT8)],
            )
            .await?;
    }
    let key = SigningKey::from_slice(&[0x11; 32])?;
    let doc = json!({"keys": [jwk(KEY_ID, &public(&key))]})
        .to_string()
        .into_bytes();
    let keys = Jwks::with_fetch(Box::new(move || {
        let doc = doc.clone();
        Box::pin(async move { Ok(doc) })
    }));

    // A single dedicated session fixture also exercises the owner-backed
    // variant. Every other case goes through the application principal.
    let app = if spec.owner_pool {
        &db.dsn
    } else {
        db.app.as_deref().ok_or("DB_APP_DSN required")?
    };
    let exec = common::patient_exec(app, 4)?;
    let worker = db.worker.as_deref().ok_or("DB_WORKER_DSN required")?;
    let storage = if spec.http.is_some()
        || matches!(
            spec.case,
            "submission-attachment-canonical"
                | "submission-smime-canonical"
                | "submission-identity-mixed"
        ) {
        Some(storage::Storage::start().await)
    } else {
        None
    };
    if let Some(store) = &storage {
        store.put(cases::OWN_BLOB, b"JMAP2 attachment body\n");
        store.put(cases::FOREIGN_BLOB, b"JMAP2 foreign attachment\n");
        if spec.case == "submission-attachment-canonical" {
            // Only the attachment is missing. The draft must be readable first.
            store.put(storage::DRAFT_KEY, storage::DRAFT);
        }
        if matches!(spec.seed, Seed::RawDownloadLarge | Seed::ZipLarge) {
            store.put(cases::LARGE_BLOB, &cases::large_bytes());
        }
    }
    let mut services = setjoin_http_adapters::jmap::JmapServices::new(
        common::patient_worker(worker, 4)?,
        "mail.test".into(),
        52428800,
    );
    if let Some(storage) = &storage {
        services.store = Some(Arc::new(setjoin_worker_adapters::blob_store::S3Store::new(
            &format!("http://{}", storage.addr),
            "mailblobs",
            "test-access",
            "test-secret",
        )?));
    }
    services.attachment_signer = Some(Arc::new(
        setjoin_http_adapters::jmap::transfer::Signer::from_master(
            b"blobs1-test-jwt-secret-for-recording",
        )?,
    ));
    if spec.case == "jmap-upload-over-quota" {
        services.quota = 1;
    }

    let (worker_dsn, mut barrier) = if let Some(cut) = cut {
        let (dsn, task) = common::commit::commit_cut_proxy(worker, cut).await;
        (dsn, Some((cut, task)))
    } else {
        (worker.to_owned(), None)
    };
    let worker = Some(common::patient_worker(&worker_dsn, 1)?);
    let handler = JmapRoute::new(Arc::new(JmapCommands {
        tx_factory: common::tx_factory_with(&exec, &worker),
        services: Some(Arc::new(services)),
        worker,
        denylist: Some(common::loaded_denylist(db).await?),
        exec: exec.clone(),
        keys,
        issuer: "mailserver".into(),
    }));
    let routes = RouteTable::default().with(handler);
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        routes,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));

    let result = AssertUnwindSafe(async {
        let scope = scope(fx, spec);
        let mut channels = scope
            .mailboxes
            .iter()
            .map(|id| format!("tag:{id}"))
            .collect::<Vec<_>>();
        if spec.seed == Seed::Identities {
            channels.extend(scope.mailboxes.iter().map(|id| format!("identity:{id}")));
        }
        let a = &fx.a;
        let generation = if spec.seed == Seed::Transfer {
            let raw: String = owner
                .query_typed(
                    "SELECT offline_effective_policy_snapshot($1,$2)::text",
                    &[
                        (&a.mailbox, Type::INT8),
                        (&fx.extra["native-device"], Type::INT8),
                    ],
                )
                .await?[0]
                .get(0);
            Some(format!(
                "{:x}",
                <sha2::Sha256 as sha2::Digest>::digest(raw.as_bytes())
            ))
        } else {
            None
        };
        let body = (spec.body)(fx);
        let token = token(
            &key,
            a.user,
            matches!(spec.seed, Seed::SessionNative | Seed::Transfer)
                && spec.case != "jmap-attachment-token-browser",
            spec.seed == Seed::SessionAdmin,
        );
        let (verb, path) = spec
            .http
            .map(|h| (h.verb, (h.path)(fx)))
            .unwrap_or(("POST", (spec.path)(fx)));
        let request = || {
            let mut builder = Request::builder()
                .method(verb)
                .uri(path.as_str())
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header(
                    "x-setjoin-native-platform",
                    if spec.seed == Seed::SessionNative {
                        "desktop"
                    } else {
                        ""
                    },
                )
                .header("x-request-id", REQUEST_ID);
            for (key, value) in spec.http.map(|h| h.headers).unwrap_or(&[]) {
                builder = builder.header(*key, *value);
            }
            builder.body(common::full(body.clone()))
        };
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
        let connection = tokio::spawn(async move {
            let _ = conn.await;
        });

        let outcome = AssertUnwindSafe(async {
            let mut minted = Vec::new();
            for turn in 0..if spec.repeat { 2 } else { 1 } {
                if let Some(store) = &storage {
                    store.clear_log();
                }
                let session = wire::session(owner, a.user, a.mailbox).await?;
                let receipts = "SELECT count(*) FROM rust_operation_receipts
                    WHERE family='jmap' AND command='submission.set'";
                let before_receipts = match spec.case {
                    "submission-identity-mixed"
                    | "submission-set-db-nul"
                    | "submission-set-database-fault" => {
                        Some(owner.query_one(receipts, &[]).await?.try_get::<_, i64>(0)?)
                    }
                    _ => None,
                };
                let watch = scope.watch(db, owner, &channels).await?;
                sender.ready().await?;
                let response = sender.send_request(request()?).await?;
                let status = response.status().as_u16();
                let headers = response.headers().clone();
                let bytes = response.into_body().collect().await?.to_bytes();
                common::problem_bytes::check_if_problem(
                    status,
                    headers.get("content-type").and_then(|v| v.to_str().ok()),
                    &bytes,
                );

                let unknown = if let Some((cut, mut task)) = barrier.take() {
                    let reached =
                        match tokio::time::timeout(std::time::Duration::from_secs(30), &mut task)
                            .await
                        {
                            Ok(result) => result??,
                            Err(_) => {
                                task.abort();
                                let _ = task.await;
                                return Err("COMMIT barrier not reached".into());
                            }
                        };
                    if reached != cut {
                        return Err("wrong COMMIT barrier".into());
                    }

                    let body: Value = serde_json::from_slice(&bytes)?;
                    let detail = body["methodResponses"][0][1]["detail"]
                        .as_str()
                        .ok_or("unknown detail missing")?;
                    let hex = detail
                        .strip_prefix("commit outcome unknown; look up operation ")
                        .ok_or("fault claimed success")?;
                    if status != 200
                        || hex.len() != 32
                        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err("invalid unknown-commit response".into());
                    }
                    let mut operation = [0; 16];
                    for (i, byte) in operation.iter_mut().enumerate() {
                        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
                    }
                    let factory = setjoin_authz::principals::TxFactory::new(exec.clone());
                    let mb = factory
                        .mint_capability_primary_mailbox(
                            setjoin_contracts::ids::ActorId::new(fx.a.user).map_err(|_| "actor")?,
                            "",
                            "127.0.0.1",
                        )
                        .await
                        .map_err(|error| format!("mint mailbox failed: {error:?}"))?;
                    let cap = mb
                        .require_submit()
                        .map_err(|error| format!("submit cap failed: {error:?}"))?;
                    let outcome = factory
                        .lookup_submission(&cap, setjoin_contracts::ids::OperationId(operation))
                        .await
                        .map_err(|error| format!("receipt lookup failed: {error:?}"))?;
                    let expected = if cut == common::commit::CommitCut::AfterCommit {
                        setjoin_pg::OperationLookup::Committed
                    } else {
                        setjoin_pg::OperationLookup::Absent
                    };
                    if outcome != expected {
                        return Err("receipt lookup disagrees with COMMIT barrier".into());
                    }
                    let other = fx.f.as_ref().ok_or("foreign test account")?;
                    let foreign = factory
                        .mint_capability_primary_mailbox(
                            setjoin_contracts::ids::ActorId::new(other.user)
                                .map_err(|_| "actor")?,
                            "",
                            "127.0.0.1",
                        )
                        .await
                        .map_err(|_| "mint foreign mailbox failed")?;
                    let foreign_cap = foreign.require_submit().map_err(|_| "foreign submit cap")?;
                    let foreign_lookup = factory
                        .lookup_submission(
                            &foreign_cap,
                            setjoin_contracts::ids::OperationId(operation),
                        )
                        .await
                        .map_err(|_| "foreign lookup failed")?;
                    assert_eq!(foreign_lookup, setjoin_pg::OperationLookup::Absent);
                    Some((cut, hex.to_owned()))
                } else {
                    None
                };

                let mut effects = watch.finish(&scope, owner).await?;
                if let Some(before) = before_receipts {
                    let committed = spec.case == "submission-identity-mixed"
                        && !matches!(unknown, Some((CommitCut::BeforeCommit, _)));
                    let after: i64 = owner.query_one(receipts, &[]).await?.try_get(0)?;
                    assert_eq!(after - before, i64::from(committed), "{}", spec.case);
                    if unknown.is_none() {
                        assert!(!headers.contains_key("x-operation-id"));
                    }
                }
                if malformed {
                    let body: Value = serde_json::from_slice(&bytes)?;
                    assert_eq!(body["methodResponses"][0][0], "error");
                    assert_eq!(
                        body["methodResponses"][0][1],
                        wire::problem("serverFail", 500, "database error")
                    );
                    assert!(!headers.contains_key("x-operation-id"));
                    effects.verify()?;
                    continue;
                }
                let reply = Reply {
                    status,
                    headers: &headers,
                    bytes: &bytes,
                };
                let step = Step {
                    spec,
                    fx,
                    session: &session,
                    turn,
                    path: &path,
                    body: &body,
                };
                if let Some(generation) = &generation {
                    transfer::check(
                        std::str::from_utf8(&bytes)?,
                        &token,
                        fx,
                        generation,
                        &mut minted,
                    )?;
                }
                if let Some(store) = &storage {
                    store.verify(spec)?;
                }
                step.check(&reply, &mut effects, unknown.as_ref())?;
                effects.verify()?;
            }
            sender.ready().await?;
            let metrics = sender
                .send_request(
                    Request::get("/_gateway/metrics")
                        .header("host", "mail.test")
                        .body(common::full(""))?,
                )
                .await?;
            let bytes = metrics.into_body().collect().await?.to_bytes();
            let metrics = std::str::from_utf8(&bytes)?;
            assert!(setjoin_conformance::active_metrics(metrics), "{metrics}");

            Ok::<_, BoxError>(())
        })
        .catch_unwind()
        .await;
        connection.abort();
        match outcome {
            Ok(r) => r,
            Err(e) => std::panic::resume_unwind(e),
        }
    })
    .catch_unwind()
    .await;
    server.abort();
    if let Some((_, task)) = barrier {
        task.abort();
    }
    match result {
        Ok(r) => r,
        Err(e) => std::panic::resume_unwind(e),
    }
}

struct Step<'a> {
    spec: &'a Spec,
    fx: &'a Fx,
    session: &'a str,
    turn: usize,
    path: &'a str,
    body: &'a str,
}
struct Reply<'a> {
    status: u16,
    headers: &'a hyper::HeaderMap,
    bytes: &'a [u8],
}
impl Reply<'_> {
    fn framed(&self, status: u16, media: &str, extra: &[(&str, &str)]) -> effects::Result<()> {
        wire::framed(
            self.status,
            self.headers,
            self.bytes,
            status,
            media,
            REQUEST_ID,
            extra,
        )
    }
    fn problem(&self, status: u16, detail: &str) -> effects::Result<()> {
        self.framed(status, "application/problem+json", &[])?;
        check::same(
            "problem",
            &check::problem(status, "", detail),
            &serde_json::from_slice(self.bytes)?,
        )?;
        Ok(())
    }
    fn json(&self, status: u16, wanted: &Value) -> effects::Result<()> {
        self.framed(status, "application/json", &[])?;
        check::same("response", wanted, &serde_json::from_slice(self.bytes)?)?;
        Ok(())
    }
}

fn zip_listing(bytes: &[u8]) -> Result<String, BoxError> {
    use std::io::Write;
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/jmap/zip_listing.py");
    let mut process = std::process::Command::new("python3")
        .arg("-I")
        .arg(script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let mut stdin = process.stdin.take().ok_or("zip observer stdin")?;
    let input = bytes.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = process.wait_with_output()?;
    let _ = writer.join();
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(String::from_utf8(output.stdout)?)
}
