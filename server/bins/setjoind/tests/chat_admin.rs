//! The channel compliance console operates on any owner's channel using live grants.
use crate::chat_contract::{principal_pair, remove_principal, Principal};
use crate::{
    chat_contract::{self, Reply, Window, SERIAL},
    common::{self, BoxError},
};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio_postgres::Client;

mod faults;
mod request;

fn token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"email":"chat-admin@test","admin":true,"perms":["chat.compliance_manage"],"jti":"chat1-test","fam":"chat1-test"}),
    )
}

crate::chat_contract::cases! {
    hold_success => ("hold", "success"),
    hold_foreign => ("hold", "foreign"),
    hold_invalid => ("hold", "invalid"),
    hold_repeat => ("hold", "repeat"),
    retention_success => ("retention", "success"),
    retention_foreign => ("retention", "foreign"),
    retention_invalid => ("retention", "invalid"),
    retention_repeat => ("retention", "repeat"),
    classification_success => ("classification", "success"),
    classification_foreign => ("classification", "foreign"),
    classification_invalid => ("classification", "invalid"),
    classification_repeat => ("classification", "repeat"),
    list_success => ("list", "success"),
    list_foreign => ("list", "foreign"),
    list_invalid => ("list", "invalid"),
    list_repeat => ("list", "repeat"),
    audit_success => ("audit", "success"),
    audit_foreign => ("audit", "foreign"),
    audit_invalid => ("audit", "invalid"),
    audit_repeat => ("audit", "repeat"),
    verify_success => ("verify", "success"),
    verify_foreign => ("verify", "foreign"),
    verify_invalid => ("verify", "invalid"),
    hold_disabled => ("hold", "disabled"),
    audit_csv => ("audit", "csv"),
    hold_rejects_ambiguous_keys => ("hold", "ambiguous-keys"),
    classification_bad_days => ("classification", "bad-days"),
    classification_bad_worm => ("classification", "bad-worm"),
    classification_duplicate => ("classification", "duplicate"),
    classification_identity => ("classification", "identity"),
    classification_null_days => ("classification", "null-days"),
    classification_trailing => ("classification", "trailing"),
    classification_disabled => ("classification", "disabled"),
    classification_revoked_while_waiting => ("classification", "revoked"),
    classification_concurrent => ("classification", "concurrent"),
    hold_null_on => ("hold", "null-on"),
    classification_federated => ("classification", "federated"),
    verify_broken => ("verify", "broken"),
    verify_notarized => ("verify", "notarized"),
    verify_truncated => ("verify", "truncated"),
    verify_notary_mismatch => ("verify", "notary-mismatch"),
    verify_anchors => ("verify", "anchors"),
    hold_rollback => ("hold", "rollback"),
    classification_commit_refused => ("classification", "deferred-fault"),
    classification_without_receipt_insert => ("classification", "receipt-fault"),
    classification_rollback => ("classification", "rollback"),
    list_audit_fault => ("list", "audit-fault"),
    retention_pg_range => ("retention", "pg-range"),
    hold_surrogate => ("hold", "surrogate"),
    hold_unknown_number => ("hold", "unknown-number"),
    retention_commit_after => ("retention", "commit-after"),
    retention_commit_before => ("retention", "commit-before"),
    retention_missing_key => ("retention", "missing-key"),
    retention_clear_override => ("retention", "clear"),
    hold_commit_after => ("hold", "commit-after"),
    hold_commit_before => ("hold", "commit-before"),
    classification_commit_after => ("classification", "commit-after"),
    classification_commit_before => ("classification", "commit-before"),
    hold_stays_local_with_remote_auth => ("hold", "remote-auth"),
    retention_stays_local_with_remote_auth => ("retention", "remote-auth"),
    classification_stays_local_with_remote_auth => ("classification", "remote-auth"),
    list_stays_local_with_remote_auth => ("list", "remote-auth"),
    audit_stays_local_with_remote_auth => ("audit", "remote-auth"),
    verify_stays_local_with_remote_auth => ("verify", "remote-auth"),
    list_offset_overflow => ("list", "offset-overflow"),
    retention_gxp_floor => ("retention", "gxp-floor"),
    hold_bad_json => ("hold", "bad-json"),
    retention_bad_json => ("retention", "bad-json"),
    classification_bad_json => ("classification", "bad-json"),
    hold_encoded_id => ("hold", "encoded-id"),
    hold_request_ids => ("hold", "request-ids"),
    list_query_fault => ("list", "query-fault"),
    audit_csv_fault => ("audit", "csv-fault"),
    verify_query_fault => ("verify", "verify-fault"),
    hold_bad_id => ("hold", "bad-id"),
    retention_bad_id => ("retention", "bad-id"),
    classification_bad_id => ("classification", "bad-id"),
    audit_bad_id => ("audit", "bad-id"),
    classification_pg_range => ("classification", "pg-range"),
    list_parse_fault => ("list", "parse-fault"),
    audit_parse_fault => ("audit", "parse-fault"),
    audit_read_fault => ("audit", "read-fault"),
    verify_notary_fault => ("verify", "notary-fault"),
    verify_live_fault => ("verify", "live-fault"),
    verify_notary_row_fault => ("verify", "notary-row-fault"),
    verify_anchor_parse_fault => ("verify", "anchor-parse-fault"),
    verify_anchor_fault => ("verify", "anchor-fault"),
    hold_encoded_bad_id => ("hold", "encoded-bad-id"),
    hold_invalid_utf8 => ("hold", "invalid-utf8"),
    list_invalid_query_utf8 => ("list", "invalid-query-utf8"),
    hold_encoded_mount => ("hold", "encoded-mount"),
}

#[tokio::test]
async fn invalid_auth_base_is_rejected_for_all_six_routes() -> Result<(), BoxError> {
    for route in [
        "hold",
        "retention",
        "classification",
        "list",
        "audit",
        "verify",
    ] {
        run(route, "invalid-auth-base").await?;
    }
    Ok(())
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let (method, canonical) = match route {
        "hold" => ("POST", "/admin/chat-channels/{id}/hold"),
        "retention" => ("PUT", "/admin/chat-channels/{id}/retention"),
        "classification" => ("POST", "/admin/chat-channels/{id}/classification"),
        "list" => ("GET", "/admin/chat-channels"),
        "audit" => ("GET", "/admin/chat-channels/{id}/audit"),
        "verify" => ("GET", "/admin/chat-channels/{id}/audit/verify"),
        _ => unreachable!(),
    };
    common::assert_native_route(12, method, canonical);
    let db = Db::for_case("chat-admin").ok_or("missing Chat test DB")?;
    let mut owner = db.connect().await?;
    let (account, foreign) = principal_pair(&owner, "chat1-admin", "chat1-foreign").await?;
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions)
             VALUES ($1,ARRAY['chat.compliance_view','chat.compliance_manage'])
             RETURNING id",
            &[&format!("chat1-{}", account.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES ($1,$2)",
            &[&account.user, &role],
        )
        .await?;
    let settings = chat_contract::ComplianceSettings::open(&owner).await?;
    chat_contract::ComplianceSettings::set(&owner, case != "disabled").await?;
    let channel_owner = if case == "foreign" {
        account.user
    } else {
        foreign.user
    };
    let channel: i64 = owner
        .query_one(
            "INSERT INTO chat_channels(kind,name,created_by)
             VALUES ('channel','chat1-fixture',$1)
             RETURNING id",
            &[&channel_owner],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES ($1,$2,'owner')",
            &[&channel, &channel_owner],
        )
        .await?;
    if matches!(route, "audit" | "verify") {
        owner
            .execute(
                "SELECT chat_channel_set_hold($1,$2,true,$3)",
                &[
                    &account.user,
                    &channel,
                    &if matches!(case, "csv" | "csv-fault") {
                        "=SUM(1,2)"
                    } else {
                        "chat1-matter"
                    },
                ],
            )
            .await?;
    }
    if case == "federated" {
        owner
            .execute(
                "UPDATE chat_channels SET federated_room_id='chat1-room' WHERE id=$1",
                &[&channel],
            )
            .await?;
    }
    if case == "broken" {
        owner
            .execute(
                "UPDATE chat_audit_log SET notes='tampered' WHERE channel_id=$1",
                &[&channel],
            )
            .await?;
    }
    if matches!(case, "notarized" | "notary-row-fault") {
        notarize(&owner, channel, account.user, false).await?;
    }
    if case == "truncated" {
        notarize(&owner, channel, account.user, false).await?;
        owner
            .execute(
                "DELETE FROM chat_audit_log WHERE channel_id=$1",
                &[&channel],
            )
            .await?;
    }
    if case == "notary-mismatch" {
        notarize(&owner, channel, account.user, true).await?;
    }
    if case == "anchors" {
        owner.execute(r#"SELECT chat_access_audit($1,$2,'chain.anchor','channel',$2,NULL,'{"idFrom":1,"idTo":1,"count":1,"digest":"wrong-digest"}'::jsonb,
             NULL,NULL)"#,&[&account.user,&channel]).await?;
    }
    if matches!(case, "clear" | "missing-key") {
        owner
            .execute(
                "UPDATE chat_channels SET retention_days=90 WHERE id=$1",
                &[&channel],
            )
            .await?;
    }
    if case == "gxp-floor" {
        owner
            .execute(
                "UPDATE chat_channels SET retention_days=30,worm_mode='governance' WHERE id=$1",
                &[&channel],
            )
            .await?;
        owner
            .execute(
                "SELECT chat_channel_set_classification($1,$2,'gxp')",
                &[&account.user, &channel],
            )
            .await?;
    }
    let fault = faults::WriteFault::install(&mut owner, case, account.user, channel).await?;

    let mut app_dsn = db.app_dsn().to_owned();
    let mut worker_dsn = db
        .worker
        .as_deref()
        .ok_or("missing Chat worker pool")?
        .to_owned();
    let mut cut_task = None;
    if case.starts_with("commit-") {
        let target = if route == "classification" {
            &mut worker_dsn
        } else {
            &mut app_dsn
        };
        let (dsn, task) = common::commit::commit_cut_proxy(
            target,
            if case.ends_with("after") {
                common::commit::CommitCut::AfterCommit
            } else {
                common::commit::CommitCut::BeforeCommit
            },
        )
        .await;
        *target = dsn;
        cut_task = Some(task);
    }
    let mut fault_schema = None;
    // Release the owned test data even if a transport assertion panics.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        fault_schema = faults::install(&owner, &mut worker_dsn, route, case, account.user).await?;
        let remote_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = remote_hits.clone();
        let endpoint = common::fake_upstream(move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async {
                Response::builder()
                    .status(418)
                    .body(common::full("unexpected auth call"))
                    .unwrap()
            }
        })
        .await;
        let gateway = host(&app_dsn, &worker_dsn)?;
        let seed = Fixture {
            actor: &account,
            other: &foreign,
            channel,
            channel_owner,
        };
        let channels = [
            format!("chat:{}", account.user),
            format!("chat:{}", foreign.user),
            format!("tag:{}", account.mailbox),
            format!("tag:{}", foreign.mailbox),
            "admin".to_owned(),
            "config_changed".to_owned(),
        ];
        if case == "invalid-auth-base" {
            common::assert_admin_routes(12, &["/admin/chat-channels"], 6);
            let before = seed.snapshot(&owner).await?;
            let window = Window::open(&db, &owner, &channels).await?;
            if gateway
                .with_rust_auth_upstream(format!("http://{endpoint}/admin").parse()?)
                .is_ok()
                || remote_hits.load(std::sync::atomic::Ordering::SeqCst) != 0
            {
                return Err("invalid auth base accepted".into());
            }
            check::same("rejected auth base", &before, &seed.snapshot(&owner).await?)?;
            window.audit(&owner, &[]).await?;
            return window.quiet(&owner).await;
        }
        let gateway = gateway.with_rust_auth_upstream(format!("http://{endpoint}").parse()?)?;
        let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listen.local_addr()?;
        let mut server = tokio::task::JoinSet::new();
        server.spawn(gateway.serve(listen));
        let path = request::path(route, case, channel, channel_owner);
        let wire_body = request::body(route, case);
        let mut prior_id = String::new();
        let attempts = if matches!(case, "repeat" | "request-ids") {
            2
        } else {
            1
        };
        let outcome = async {
            for attempt in 0..attempts {
                let mut expected = seed.snapshot(&owner).await?;
                let window = Window::open(&db, &owner, &channels).await?;
                let actor = if case == "foreign" {
                    foreign.user
                } else {
                    account.user
                };
                let request_id = if case == "request-ids" {
                    ""
                } else {
                    "chat-admin"
                };
                let wire_body = if route == "classification" && attempt > 0 {
                    request::body(route, "different")
                } else {
                    wire_body.clone()
                };
                let request = Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", format!("Bearer {}", token(actor)))
                    .header("x-request-id", request_id)
                    .header("content-type", "application/json")
                    .body(common::full(wire_body))?;
                let reply = if matches!(case, "concurrent" | "revoked") {
                    seed.contended(&db, &owner, address, request, case == "revoked")
                        .await?
                } else {
                    Reply::receive(common::send(address, request).await).await
                };
                let id = if request_id.is_empty() {
                    let new_id = reply.header("x-request-id")?;
                    if new_id == prior_id
                        || new_id.len() != 36
                        || new_id.as_bytes()[14] != b'4'
                        || setjoin_contracts::ids::parse_uuid(new_id).is_none()
                    {
                        return Err("distinct UUIDv4s required for generated request ids".into());
                    }
                    prior_id = new_id.to_owned();
                    new_id
                } else {
                    request_id
                };
                if remote_hits.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                    return Err("unexpected remote auth request".into());
                }
                if case.starts_with("commit-") {
                    let task = cut_task.take().ok_or("wire proxy missing")?;
                    let cut =
                        tokio::time::timeout(std::time::Duration::from_secs(10), task).await???;
                    let committed = cut == common::commit::CommitCut::AfterCommit;
                    if committed != case.ends_with("after") {
                        return Err("unexpected commit boundary".into());
                    }
                }
                let step = if matches!(case, "concurrent" | "receipt-fault")
                    || (attempt == 0 && attempts > 1)
                {
                    "success"
                } else {
                    case
                };
                let call = Call {
                    route,
                    case: step,
                    path: path
                        .trim_start_matches("/api")
                        .split('?')
                        .next()
                        .unwrap()
                        .replace("%5C", "\\"),
                };
                let audit = call
                    .check(&seed, &reply, id, &window, &mut expected, &owner)
                    .await?;
                check::same(
                    "chat console effects",
                    &expected,
                    &seed.snapshot(&owner).await?,
                )?;
                window.audit(&owner, &audit).await?;
                window.quiet(&owner).await?;
            }
            chat_contract::metrics(address).await
        }
        .await;
        server.shutdown().await;
        outcome?;
        if case.starts_with("commit-") {
            let normal = host(db.app_dsn(), db.worker_dsn())?;
            let db = &db;
            let owner = &owner;
            chat_contract::on_host(normal, |address| async move {
                seed.read_channel(db, owner, address, &channels, route, case == "commit-after")
                    .await?;
                seed.set_retention(db, owner, address, &channels).await
            })
            .await?;
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if let Some(schema) = fault_schema {
        owner
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    if let Some(task) = cut_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(fault) = fault {
        fault.finish(&owner).await?;
    }
    owner
        .batch_execute(&format!(
            "BEGIN;
             SET LOCAL session_replication_role=replica;
             DELETE FROM chat_channel_members
             WHERE channel_id={channel};
             DELETE FROM chat_audit_log
             WHERE channel_id={channel};
             DELETE FROM chat_channels
             WHERE id={channel};
             DELETE FROM admin_audit_log
             WHERE user_id={} OR (user_id IS NULL
             AND before_state->>'actor'='chat-admin@test');
             COMMIT;",
            account.user
        ))
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    settings.restore(&owner).await?;
    remove_principal(&owner, &account).await?;
    remove_principal(&owner, &foreign).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn host(app_dsn: &str, worker_dsn: &str) -> Result<Gateway, BoxError> {
    let exec = common::patient_exec(app_dsn, 1)?.with_audit_keys("22".repeat(32), String::new());
    let worker =
        common::patient_worker(worker_dsn, 2)?.with_audit_keys("22".repeat(32), String::new());
    let adapter = setjoin_http_adapters::chat::ChatRoute {
        tx_factory: common::tx_factory_with(&exec, &worker),
        exec,
        worker,
        keys: std::sync::Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(adapter),
    )?;

    Ok(gateway)
}

async fn notarize(
    owner: &tokio_postgres::Client,
    channel: i64,
    user: i64,
    bad: bool,
) -> Result<(), BoxError> {
    let mut checksum: String = owner
        .query_one(
            "SELECT after_state->>'_checksum' FROM chat_audit_log WHERE channel_id=$1 AND id=1",
            &[&channel],
        )
        .await?
        .get(0);
    if bad {
        checksum = "wrong-notary-checksum".into();
    }
    let mut heads = serde_json::Map::new();
    heads.insert(channel.to_string(), json!({"id":1,"checksum":checksum}));
    let after = json!({"heads":heads}).to_string();
    owner
        .execute(
            "SELECT audit_write($1,'chat.chain_notary','chat',NULL,NULL,$2::text::jsonb,
             NULL,'chat1-fixture','core')",
            &[&user, &after],
        )
        .await?;
    Ok(())
}

struct Fixture<'a> {
    actor: &'a Principal,
    other: &'a Principal,
    channel: i64,
    channel_owner: i64,
}

impl Fixture<'_> {
    /// Hold the channel until the real worker transactions have reached its lock.
    /// The second request uses a different preset and cannot overwrite the winner.
    async fn contended(
        &self,
        db: &Db,
        owner: &Client,
        address: std::net::SocketAddr,
        first: Request<common::TestBody>,
        revoke: bool,
    ) -> Result<Reply, BoxError> {
        async fn wait_for_workers(observer: &Client, count: i64) -> Result<(), BoxError> {
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let blocked: i64 = observer
                        .query_one(
                            "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                             AND usename='setjoin_worker' AND wait_event_type='Lock'",
                            &[],
                        )
                        .await?
                        .try_get(0)?;
                    if blocked == count {
                        return Ok(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await?
        }

        let mut connection = db.connect().await?;
        let blocker = connection.transaction().await?;
        blocker
            .query_one(
                "SELECT id FROM chat_channels WHERE id=$1 FOR UPDATE",
                &[&self.channel],
            )
            .await?;
        let release = async {
            wait_for_workers(owner, 1).await?;
            if revoke {
                assert_eq!(
                    blocker
                        .execute(
                            "DELETE FROM admin_role_assignments WHERE user_id=$1",
                            &[&self.actor.user]
                        )
                        .await?,
                    1
                );
                blocker.commit().await?;
                return Ok::<_, BoxError>(());
            }
            let path = format!("/admin/chat-channels/{}/classification", self.channel);
            let second = Request::post(format!("/api{path}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header(
                    "authorization",
                    format!("Bearer {}", token(self.actor.user)),
                )
                .header("content-type", "application/json")
                .header("x-request-id", "contender")
                .body(common::full(request::body("classification", "different")))?;
            let unlock = async {
                wait_for_workers(owner, 2).await?;
                blocker.commit().await?;
                Ok::<_, BoxError>(())
            };
            let (second, result) = tokio::join!(common::send(address, second), unlock);
            result?;
            Reply::receive(second).await.json(
                "contender",
                422,
                &chat_contract::reducer_problem(&path, "BZ195").1,
                &[("content-language", "en")],
            )
        };
        let (first, result) = tokio::join!(common::send(address, first), release);
        result?;
        Ok(Reply::receive(first).await)
    }

    async fn read_channel(
        &self,
        db: &Db,
        owner: &Client,
        address: std::net::SocketAddr,
        channels: &[String],
        action: &str,
        committed: bool,
    ) -> Result<(), BoxError> {
        let before = self.snapshot(owner).await?;
        let window = Window::open(db, owner, channels).await?;
        let req = Request::get(request::path(
            "list",
            "success",
            self.channel,
            self.channel_owner,
        ))
        .header("host", "mail.test")
        .header(
            "authorization",
            format!("Bearer {}", token(self.actor.user)),
        )
        .header("x-request-id", "fresh-list")
        .body(common::full(""))?;
        let reply = Reply::receive(common::send(address, req).await).await;
        let mut entry = json!({
            "id":self.channel,"kind":"channel","name":"chat1-fixture","classification":"regular",
            "legalHold":false,"lastPurgedSeq":0,"memberCount":1,"caseHoldCount":0,
            "participants":before["profile"]
        });
        if committed {
            if action == "hold" {
                entry["legalHold"] = json!(true);
                entry["legalHoldReason"] = json!("chat1-matter");
            } else {
                entry["retentionDays"] = json!(30);
                entry["effectiveRetentionDays"] = json!(30);
                if action == "classification" {
                    entry["classification"] = json!("gxp");
                    entry["wormMode"] = json!("governance");
                }
            }
        }
        reply.json("fresh-list", 200, &json!([entry]), &[])?;
        check::same("fresh channel read", &before, &self.snapshot(owner).await?)?;
        let mut audit = chat_contract::audit(
            Some(self.actor.user),
            "chat_channel_admin_list",
            "chat_channel",
            None,
        );
        audit["ip"] = json!("127.0.0.1");
        audit["notes"] = json!("");
        window.audit(owner, &[audit]).await?;
        window.quiet(owner).await
    }

    async fn set_retention(
        &self,
        db: &Db,
        c: &Client,
        address: std::net::SocketAddr,
        channels: &[String],
    ) -> Result<(), BoxError> {
        let path = format!("/admin/chat-channels/{}/retention", self.channel);
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api{path}"))
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header(
                "authorization",
                format!("Bearer {}", token(self.actor.user)),
            )
            .header("content-type", "application/json")
            .header("x-request-id", "fresh-retention")
            .body(common::full(r#"{"retentionDays":60}"#))?;
        let mut before = self.snapshot(c).await?;
        let window = Window::open(db, c, channels).await?;
        let reply = Reply::receive(common::send(address, request).await).await;
        let call = Call {
            route: "retention",
            case: "fresh",
            path,
        };
        let audit = call
            .check(self, &reply, "fresh-retention", &window, &mut before, c)
            .await?;
        check::same(
            "subsequent retention operation",
            &before,
            &self.snapshot(c).await?,
        )?;
        window.audit(c, &audit).await?;
        window.quiet(c).await
    }

    async fn snapshot(&self, c: &Client) -> Result<Value, BoxError> {
        use chat_contract::rows;
        let users = &[self.actor.user, self.other.user][..];
        let owner = self.channel_owner;
        let channel = self.channel;
        Ok(json!({
            "settings":chat_contract::ComplianceSettings::snapshot(c).await?,
            "mailboxes":rows(c,"SELECT to_jsonb(m)::text FROM mailboxes m WHERE user_id=ANY($1) ORDER BY id",&[&users]).await?,
            "channels":rows(c,"SELECT to_jsonb(ch)::text
                 FROM chat_channels ch
                 WHERE created_by=ANY($1)
                 ORDER BY id",&[&users]).await?,
            "members":rows(c,"SELECT to_jsonb(m)::text
                 FROM chat_channel_members m
                 WHERE channel_id=$1 OR user_id=ANY($2)
                 ORDER BY channel_id,user_id",&[&channel,&users]).await?,
            "audit":rows(c, "SELECT to_jsonb(a)::text
                 FROM chat_audit_log a
                 WHERE channel_id=$1 OR user_id=ANY($2)
                 ORDER BY channel_id,id",&[&channel,&users]).await?,
            "profile":rows(c,"SELECT jsonb_build_object('email',email,'displayName',display_name,'userId',
                 id)::text FROM users
                 WHERE id=$1",&[&owner]).await?,
            "notary":rows(c,"SELECT (after_state->'heads'->$1::text)::text
                 FROM admin_audit_log
                 WHERE action='chat.chain_notary'
                 AND user_id=$2 ORDER BY id",&[&channel.to_string(),&self.actor.user]).await?
        }))
    }

    async fn channel_audit(
        &self,
        c: &Client,
        state: &mut Value,
        window: &Window,
        action: &str,
        old: Value,
        new: Value,
    ) -> Result<(), BoxError> {
        let id = state["audit"]
            .as_array()
            .ok_or("expected audit array")?
            .len() as i64
            + 1;
        let row = c
            .query_one(
                "SELECT to_jsonb(occurred_at)::text, after_state->>'_checksum'
                 FROM chat_audit_log
                 WHERE channel_id=$1
                 AND id=$2 AND user_id=$3",
                &[&self.channel, &id, &self.actor.user],
            )
            .await?;
        let stamp = window.generated(&serde_json::from_str(&row.try_get::<_, String>(0)?)?)?;
        let sum: String = row.try_get(1)?;
        if sum.len() != 64 || !sum.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("missing channel chain digest".into());
        }
        let mut after = new;
        after["_checksum"] = json!(sum);
        state["audit"].as_array_mut().unwrap().push(json!({
            "channel_id":self.channel,"id":id,"occurred_at":stamp,"user_id":self.actor.user,
            "ip":null,"action":action,"target_type":"channel","target_id":self.channel,
            "before_state":old,"after_state":after,"notes":(action=="hold.set").then_some("chat1-matter")
        }));
        Ok(())
    }
}

struct Call<'a> {
    route: &'a str,
    case: &'a str,
    path: String,
}

impl Call<'_> {
    fn problem(&self) -> Option<Value> {
        let basic = |status, detail| Some(check::problem(status, &self.path, detail));
        let reducer = |code: &str| Some(crate::chat_contract::reducer_problem(&self.path, code).1);
        match (self.route, self.case) {
            (_, "disabled") => Some(check::problem(404, "", "not found")),
            (_, "foreign" | "revoked") => Some(check::problem(403, "", "Forbidden")),
            (
                _,
                "bad-json" | "ambiguous-keys" | "surrogate" | "unknown-number" | "invalid-utf8"
                | "duplicate" | "identity" | "trailing" | "null-days" | "null-on" | "missing-key",
            ) => basic(400, "invalid JSON"),
            (_, "bad-id" | "encoded-bad-id") | ("verify", "invalid") => {
                basic(400, "invalid channel id")
            }
            ("list", "invalid") => basic(400, "invalid userId"),
            ("list", "invalid-query-utf8") => Some(check::problem(400, "", "invalid URL encoding")),
            ("audit", "invalid") => basic(400, "invalid beforeId"),
            ("classification", "invalid") => basic(
                400,
                "classification must be gxp (the only reducer-valid transition)",
            ),
            ("classification", "bad-days") => {
                basic(400, "retentionDays must be a positive integer")
            }
            ("classification", "bad-worm") => {
                basic(400, "wormMode must be governance or compliance")
            }
            ("classification", "federated") => reducer("BZ210"),
            ("retention", "gxp-floor") => reducer("BZ192"),
            ("hold" | "retention", "invalid") | ("classification", "repeat") => reducer("BZ195"),
            (_, "commit-before" | "commit-after") => basic(503, "chat command outcome unknown"),
            (
                _,
                "query-fault" | "verify-fault" | "parse-fault" | "read-fault" | "notary-fault"
                | "live-fault" | "notary-row-fault" | "anchor-parse-fault" | "anchor-fault"
                | "pg-range" | "rollback" | "deferred-fault",
            ) => basic(500, "database error"),
            _ => None,
        }
    }

    async fn check(
        &self,
        seed: &Fixture<'_>,
        reply: &Reply,
        id: &str,
        window: &Window,
        state: &mut Value,
        c: &Client,
    ) -> Result<Vec<Value>, BoxError> {
        let mut audits = Vec::new();
        let channel = seed.channel;
        let user = seed.actor.user;
        let profile = &state["profile"];
        let first = &state["audit"][0];
        let time = || -> Result<String, BoxError> {
            let t = first["occurred_at"]
                .as_str()
                .ok_or("missing audit time")?
                .parse::<jiff::Timestamp>()?;
            Ok(t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
        };
        if let Some(error) = self.problem() {
            let status = error["status"].as_u64().ok_or("problem status")? as u16;
            let mut extra = Vec::new();
            if error["instance"] != "" {
                extra.push(("content-language", "en"));
            }
            reply.json(id, status, &error, &extra)?;
            if matches!(self.case, "foreign" | "revoked") {
                let permission = if matches!(self.route, "list" | "audit" | "verify") {
                    "chat.compliance_view|chat.compliance_manage"
                } else {
                    "chat.compliance_manage"
                };
                let mut denial = chat_contract::audit(None, "console.denied", "console", None);
                denial["before_state"] = json!({"actor":"chat-admin@test","target":self.path,"missingPermission":permission});
                denial["notes"] = json!(self.path);
                audits.push(denial);
            }
        } else {
            match (self.route, self.case) {
                ("hold", "encoded-id" | "encoded-mount") => {
                    reply.api(id, 404, Some("text/plain; charset=utf-8"), &[])?;
                    if reply.bytes != b"404 page not found\n" {
                        return Err("wrong unmatched route body".into());
                    }
                }
                (
                    "hold" | "retention" | "classification",
                    "success" | "remote-auth" | "request-ids" | "repeat" | "clear" | "fresh",
                ) => reply.api(id, 204, None, &[])?,
                (
                    "list",
                    "success" | "remote-auth" | "repeat" | "audit-fault" | "offset-overflow",
                ) => {
                    let listing = if self.case == "offset-overflow" {
                        json!([])
                    } else {
                        json!([{
                            "id":channel,"kind":"channel","name":"chat1-fixture","classification":"regular",
                            "legalHold":false,"lastPurgedSeq":0,"memberCount":1,"caseHoldCount":0,"participants":profile
                        }])
                    };
                    reply.json(id, 200, &listing, &[])?;
                }
                ("audit", "success" | "remote-auth" | "repeat") => {
                    reply.json(id,200,&json!([{"id":1,"action":"hold.set","occurredAt":time()?,"userId":user,
                        "targetType":"channel","targetId":channel,"notes":"chat1-matter","beforeState":{"legalHold":false},
                        "afterState":{"legalHold":true,"_checksum":first["after_state"]["_checksum"]}}]),&[])?;
                }
                ("audit", "csv" | "csv-fault") => {
                    let body = std::str::from_utf8(&reply.bytes)?;
                    let summary = if self.case == "csv-fault" {
                        "# verification,error computing chain validity".to_owned()
                    } else {
                        let at = body
                            .lines()
                            .next()
                            .and_then(|l| l.split_once("verifiedAt="))
                            .ok_or("missing CSV verification time")?
                            .1;
                        window.generated(&json!(at))?;
                        format!("# chain verification,valid=true,checked=1,keyVersion=v2,verifiedAt={at}")
                    };
                    let filename = reply.header("content-disposition")?;
                    let date = filename
                        .strip_prefix(&format!("attachment; filename=chat-audit-{channel}-"))
                        .and_then(|s| s.strip_suffix(".csv"))
                        .ok_or("bad CSV filename")?;
                    let today = |stamp: jiff::Timestamp| {
                        stamp
                            .to_zoned(jiff::tz::TimeZone::system())
                            .strftime("%Y%m%d")
                            .to_string()
                    };
                    if date != today(window.since) && date != today(jiff::Timestamp::now()) {
                        return Err("wrong CSV date".into());
                    }
                    reply.api(
                        id,
                        200,
                        Some("text/csv"),
                        &[("content-disposition", filename)],
                    )?;
                    if body!=format!("{summary}\nID,Occurred At,User ID,IP,Action,Target Type,Target ID,Notes\n1,{},{}\
                        ,,hold.set,channel,{},\"'=SUM(1,2)\"\n",time()?,user,channel){return Err("audit CSV differs".into());}
                }
                (
                    "verify",
                    "success" | "remote-auth" | "broken" | "notarized" | "truncated"
                    | "notary-mismatch" | "anchors",
                ) => {
                    let ts = window.generated(&reply.body()?["verifiedAt"])?;
                    let broken = self.case == "broken";
                    let truncated = matches!(self.case, "truncated" | "notary-mismatch");
                    let count = match self.case {
                        "truncated" => 0,
                        "anchors" => 2,
                        _ => 1,
                    };
                    let mut result = json!({"channelId":channel,"checked":count,"fromId":(count>0).then_some(1),"toId":(count>0).then_some(count),
                        "chainValid":!broken,"firstInvalid":broken.then_some(1),"keyVersion":"v2","truncationDetected":truncated,"verifiedAt":ts});
                    if count > 0 {
                        result["liveHead"] = json!({"id":count,"checksum":state["audit"][count as usize-1]["after_state"]["_checksum"]});
                    }
                    if truncated || self.case == "notarized" {
                        result["notarizedHead"] = state["notary"][0].clone();
                    }
                    if !broken && !truncated {
                        result["anchors"] = if self.case == "anchors" {
                            json!([{"anchorId":2,"idFrom":1,"idTo":1,"valid":false,"reconciledFromPurge":0,"revisionsUnchained":0}])
                        } else {
                            json!([])
                        };
                    }
                    reply.json(id, 200, &result, &[])?;
                }
                _ => {
                    return Err(format!(
                        "unspecified chat console case {}/{}",
                        self.route, self.case
                    )
                    .into())
                }
            }
            if matches!(self.route, "list" | "audit") && self.case != "audit-fault" {
                let (action, target) = if self.route == "list" {
                    ("chat_channel_admin_list", None)
                } else {
                    ("chat_channel_audit_read", Some(channel))
                };
                let mut audit = chat_contract::audit(Some(user), action, "chat_channel", target);
                audit["ip"] = json!("127.0.0.1");
                audit["notes"] = json!("");
                audits.push(audit);
            }
        }

        let ch = check::row_mut(&mut state["channels"], "id", &json!(channel))?;
        let success = matches!(self.case, "success" | "remote-auth" | "commit-after");
        match self.route {
            "hold" if success => {
                ch["legal_hold"] = json!(true);
                ch["legal_hold_reason"] = json!("chat1-matter");
                seed.channel_audit(
                    c,
                    state,
                    window,
                    "hold.set",
                    json!({"legalHold":false}),
                    json!({"legalHold":true}),
                )
                .await?;
            }
            "retention" if success || matches!(self.case, "repeat" | "clear" | "fresh") => {
                let before = ch["retention_days"].clone();
                let days = match self.case {
                    "clear" => None,
                    "fresh" => Some(60),
                    _ => Some(30),
                };
                ch["retention_days"] = json!(days);
                seed.channel_audit(
                    c,
                    state,
                    window,
                    "retention.change",
                    json!({"retentionDays":before}),
                    json!({"retentionDays":days}),
                )
                .await?;
            }
            "classification" if success => {
                ch["retention_days"] = json!(30);
                ch["worm_mode"] = json!("governance");
                ch["classification"] = json!("gxp");
                seed.channel_audit(
                    c,
                    state,
                    window,
                    "classification.change",
                    json!({"classification":"regular"}),
                    json!({"classification":"gxp"}),
                )
                .await?;
            }
            _ => {}
        }
        chat_contract::verify_chain(c, channel, self.case != "broken").await?;
        Ok(audits)
    }
}
