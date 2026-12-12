//! Local WORM retries, two region changes, terminal refusal and disabled uploads.
use super::*;
use chat_contract::{audit, signed_get};
use futures_util::FutureExt;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub(super) async fn verify() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("discovery-worm").ok_or("database required")?;
    let owner = db.connect().await?;
    let receipts = Receipts::open(&owner, "F04").await?;
    struct Cleanup {
        account: Option<fixture::Account>,
        role: Option<i64>,
        blob_hash: Option<String>,
        attachment_id: Option<i64>,
    }
    let mut cleanup = Cleanup {
        account: None,
        role: None,
        blob_hash: None,
        attachment_id: None,
    };
    let result = std::panic::AssertUnwindSafe(async {
        cleanup.account = Some(fixture::account(&owner, "compl1-forward").await?);
        let a = cleanup.account.as_ref().unwrap();
        let role: i64 = owner
            .query_one(
                "INSERT INTO admin_role_groups(name,permissions)
                 VALUES ('compl1-forward','{compliance.write}')
                 RETURNING id",
                &[],
            )
            .await?
            .get(0);
        cleanup.role = Some(role);
        owner
            .execute(
                "INSERT INTO admin_role_assignments(role_group_id,user_id) VALUES($1,$2)",
                &[&role, &a.user],
            )
            .await?;
        let blob_hash = format!("{:064x}", a.two_labels);
        owner
            .execute(
                "INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type) VALUES($1,$1,12,'text/plain')",
                &[&blob_hash],
            )
            .await?;
        cleanup.blob_hash = Some(blob_hash.clone());
        let attachment_id: i64 = owner
            .query_one(
                "INSERT INTO message_attachments(message_id,received_at,blob_sha256,filename,
                 content_type,disposition,size_bytes) SELECT id,received_at,$1,'hold.txt','text/plain',
                 'attachment',12 FROM messages
                 WHERE id=$2 AND mailbox_id=$3
                 RETURNING id",
                &[&blob_hash, &a.two_labels, &a.mailbox],
            )
            .await?
            .get(0);
        cleanup.attachment_id = Some(attachment_id);
        run(&db, &owner, a, &blob_hash).await
    })
    .catch_unwind()
    .await;
    if let (Some(a), Some(blob_hash)) = (&cleanup.account, &cleanup.blob_hash) {
        if let Some(attachment_id) = cleanup.attachment_id {
            owner
                .execute(
                    "DELETE FROM message_attachments ma \
                     WHERE ma.id=$1 AND ma.message_id=$2 AND ma.blob_sha256=$3 \
                     AND EXISTS (SELECT 1 FROM messages m WHERE m.id=ma.message_id AND m.received_at=ma.received_at AND m.mailbox_id=$4)",
                    &[&attachment_id, &a.two_labels, blob_hash, &a.mailbox],
                )
                .await?;
        }
        owner
            .execute(
                "DELETE FROM blobs WHERE sha256=$1 AND NOT public.blob_has_live_reference($1)",
                &[blob_hash],
            )
            .await?;
    }
    if let Some(a) = &cleanup.account {
        owner
            .execute(
                "UPDATE messages SET held=false WHERE mailbox_id=$1",
                &[&a.mailbox],
            )
            .await?;
        owner
            .batch_execute(&format!(
                "BEGIN;
                 SET LOCAL session_replication_role=replica;
                 DELETE FROM admin_audit_log
                 WHERE user_id={};
                 COMMIT;",
                a.user
            ))
            .await?;
    }
    receipts.cleanup(&owner).await?;
    if let Some(role) = cleanup.role {
        owner
            .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
            .await?;
    }
    if let Some(a) = &cleanup.account {
        fixture::remove(&owner, a).await?;
    }
    match result {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

async fn object_store(events: export::Calls) -> SocketAddr {
    let attempts = Arc::new(AtomicUsize::new(0));
    common::fake_upstream(move |r| {
        let events = events.clone();
        let attempts = attempts.clone();
        async move {
            let (parts, body) = r.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let request = Request::from_parts(parts, ());
            let mut observation =
                common::s3::observe(&request, &bytes).unwrap_or_else(|_| json!({"signature_valid":false}));
            if request.uri().query() == Some("location=") {
                events.lock().unwrap().push(observation);
                return Response::builder()
                            .header("content-type","application/xml")
                            .body(common::full(r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>"#))
                            .unwrap();
            }
            observation["xml"] = json!(std::str::from_utf8(&bytes).ok());
            for name in ["content-md5", "content-length", "content-type"] {
                observation[name] = json!(request.headers().get(name).and_then(|v| v.to_str().ok()));
            }
            events.lock().unwrap().push(observation);
            match attempts.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    Response::new(common::full(""))
                }
                1 => Response::builder()
                    .status(400)
                    .header("content-type", "application/xml")
                    .body(common::full(
                        "<Error><Code>SlowDownWrite</Code><Message>Slow down</Message></Error>",
                    ))
                    .unwrap(),
                2 => Response::builder()
                    .status(307)
                    .header("location", "http://127.0.0.1:9/redirected-never-follow")
                    .header("x-amz-bucket-region", "eu-west-1")
                    .body(common::full(""))
                    .unwrap(),
                3 | 6 => Response::builder()
                    .status(403)
                    .header("content-type", "application/xml")
                    .header("x-amz-bucket-region", "ap-southeast-1")
                    .body(common::full(
                        "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>",
                    ))
                    .unwrap(),
                4 | 5 | 7 => Response::builder()
                    .status(204)
                    .body(common::full(""))
                    .unwrap(),
                _ => Response::builder()
                    .status(400)
                    .body(common::full("unexpected call"))
                    .unwrap(),
            }
        }
    })
    .await
}

fn put(key: &str, on: bool, region: &str) -> Value {
    let (status, checksum) = if on {
        ("ON", "oK1+ndJbG6HuGA87LDxznw==")
    } else {
        ("OFF", "An8G3mv4SfhAibzslQjGDw==")
    };
    let xml = format!("<LegalHold><Status>{status}</Status></LegalHold>");
    json!({
        "method":"PUT","uri":format!("/mailblobs/{key}?legal-hold="),
        "xml":xml,"body":{"sha256":format!("{:x}",Sha256::digest(xml.as_bytes())),"length":xml.len()},
        "sha256":format!("{:x}",Sha256::digest(xml.as_bytes())),
        "content-type":"application/xml","content-length":xml.len().to_string(),"content-md5":checksum,
        "scope":format!("test-access/<date>/{region}/s3/aws4_request"),"signature_valid":true,
        "signed_headers":"content-length;content-md5;content-type;host;x-amz-content-sha256;x-amz-date"
    })
}

struct Session<'a> {
    db: &'a Db,
    owner: &'a Client,
    a: &'a fixture::Account,
    address: SocketAddr,
    events: &'a export::Calls,
}

impl Session<'_> {
    async fn call(
        &self,
        action: &str,
        body: String,
        expected: Expected,
        events: &[Value],
    ) -> Result<(), BoxError> {
        let a = self.a;
        let c = self.owner;
        let mut before = snapshot(c, a).await?;
        let receipts = Receipts::open(c, "F04").await?;
        let window = Window::open(
            self.db,
            c,
            &[
                "admin:alert".into(),
                format!("tag:{}", a.mailbox),
                "work".into(),
                "sync".into(),
            ],
        )
        .await?;
        let request = Request::post(format!("/api/admin/ediscovery/{action}"))
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", token(a.user)))
            .body(common::full(body))?;
        let reply = Reply::receive(common::send(self.address, request).await).await;
        let id = reply.header("x-request-id")?;
        if setjoin_contracts::ids::parse_nonzero_uuid(id).as_deref() != Some(id) {
            return Err("expected generated request ID".into());
        }
        expected.check(id, &reply, None, &[])?;
        if matches!(action, "hold" | "release") {
            before["messages"][0]["held"] = json!(action == "hold");
        }
        check::same(action, &before, &snapshot(c, a).await?)?;
        receipts.check(c, &window, &expected.commands, None).await?;
        if let Some(command) = expected.commands.first() {
            // Request IDs are the operation UUID with the UUIDv4 version
            // and variant bits set. All remaining bytes must match.
            let operation: String = c
                .query_one(
                    "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F04'
                     AND command=$1 ORDER BY committed_at DESC LIMIT 1",
                    &[command],
                )
                .await?
                .get(0);
            let mut bytes = operation.into_bytes();
            bytes[14] = b'4';
            bytes[19] =
                b"89ab"[((bytes[19] as char).to_digit(16).ok_or("receipt UUID")? & 3) as usize];
            if bytes != id.as_bytes() {
                return Err("generated HTTP ID does not match receipt".into());
            }
        }
        window.audit(c, &expected.audits).await?;
        window.quiet(c).await?;
        let seen = std::mem::take(&mut *self.events.lock().unwrap());
        check::same("signed legal hold requests", &json!(events), &json!(seen))?;
        Ok(())
    }

    async fn change(&self, on: bool, count: usize, events: &[Value]) -> Result<(), BoxError> {
        let a = self.a;
        let ids = json!([a.two_labels]);
        let (command, request, action, body) = if on {
            (
                "message.hold",
                "hold",
                "ediscovery_hold",
                json!({"held":1,"legal_hold_objects":count,"total":1}),
            )
        } else {
            (
                "message.release",
                "release",
                "ediscovery_release",
                json!({"released":1,"total":1}),
            )
        };
        let mut log = audit(Some(a.user), action, "message", None);
        log["ip"] = json!("127.0.0.1");
        log["notes"] = json!("");
        log["before_state"] = ids.clone();
        self.call(
            request,
            json!({"ids":ids}).to_string(),
            Expected::json(200, body).command(command).audit(log),
            events,
        )
        .await
    }

    async fn enabled(&self, key: &str) -> Result<(), BoxError> {
        // Keep the original malformed request. Also send a valid JSON
        // envelope to reach the KQL validator independently (#436).
        self.call(
            "search",
            r#"{"name":"NUL","keywords":"oracle","kql":"\"a\u0000b\"","createdBy":-42} trailing"#
                .into(),
            Expected::error(400, "invalid request"),
            &[],
        )
        .await?;
        self.call(
            "search",
            r#"{"name":"NUL","keywords":"oracle","kql":"\"a\u0000b\""}"#.into(),
            Expected::error(400, "invalid KQL query: query contains a NUL character"),
            &[],
        )
        .await?;
        self.change(
            true,
            1,
            &[
                signed_get("/mailblobs/?location="),
                put(key, true, "us-east-1"), // request timeout
                put(key, true, "us-east-1"), // SlowDownWrite
                put(key, true, "us-east-1"), // regional redirect
                put(key, true, "eu-west-1"), // region refresh on AccessDenied
                put(key, true, "ap-southeast-1"),
            ],
        )
        .await?;
        self.change(false, 0, &[put(key, false, "ap-southeast-1")])
            .await?;
        // An AccessDenied from the current region terminates the retry loop.
        self.change(true, 0, &[put(key, true, "ap-southeast-1")])
            .await?;
        self.change(false, 0, &[put(key, false, "ap-southeast-1")])
            .await
    }
}

async fn run(db: &Db, owner: &Client, a: &fixture::Account, key: &str) -> Result<(), BoxError> {
    let events = export::Calls::default();
    let s3 = object_store(events.clone()).await;
    let store = Arc::new(
        S3Store::new(
            &format!("http://{s3}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?
        .with_request_timeout(Duration::from_millis(500)),
    );
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let hits = auth_hits.clone();
    let auth = common::fake_upstream(move |_| {
        hits.fetch_add(1, Ordering::SeqCst);
        async {
            Response::builder()
                .status(299)
                .body(common::full("unexpected remote request"))
                .unwrap()
        }
    })
    .await;
    for enabled in [true, false] {
        use setjoin_http_adapters::configuration::Settings;
        let mut settings = vec![("WORM_MODE".into(), "governance".into())];
        if !enabled {
            settings.push(("WORM_LEGAL_HOLD_ENABLED".into(), "yes".into()));
        }
        let config = WormConfig::from_settings(&Settings::parse_ordered("", &settings)?);
        assert!(config.mode_enabled);
        assert_eq!(config.legal_hold_enabled, enabled);
        let host = gateway(
            db.app_dsn(),
            db.worker_dsn(),
            db.worker_dsn(),
            Some(store.clone()),
            Some(config),
        )?;
        let host = common::with_auth_probe(host, Some(auth));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut server = tokio::task::JoinSet::new();
        server.spawn(host.serve(listener));
        let session = Session {
            db,
            owner,
            a,
            address,
            events: &events,
        };
        let result = if enabled {
            session.enabled(key).await
        } else {
            // With uploads disabled the attachment is still counted.
            session.change(true, 1, &[]).await
        };
        let metrics = chat_contract::metrics(address).await;
        server.shutdown().await;
        result?;
        metrics?;
    }
    if auth_hits.load(Ordering::SeqCst) != 0 {
        return Err("WORM reached remote auth".into());
    }
    Ok(())
}
