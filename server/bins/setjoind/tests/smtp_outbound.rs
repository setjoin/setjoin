//! Named outbound worker selection on the unified host.
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
use std::os::unix::process::CommandExt;
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().expect("reap owned gofree-smtp4 gateway");
    }
}
#[test]
fn outbound_worker_requires_database_before_ready() {
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_setjoind"))
            .arg("--subsystems=workers")
            .arg0("gofree-smtp4-gateway-guard")
            .env_clear()
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|path| ("LLVM_PROFILE_FILE", path)))
            .env("GATEWAY_LISTEN", "127.0.0.1:0")
            .env("RUST_WORKERS_ON", "outbound-mail")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_boot()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "synchronous test harness polling/teardown"
        )]
        std::thread::sleep(Duration::from_millis(10));
    };
    if status.is_none() {
        let _ = child.0.kill();
    }
    let _ = child.0.wait();
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.0.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert_eq!(status.and_then(|s| s.code()), Some(1), "{stderr}");
    assert!(
        stderr.contains("invalid DB_WORKER_DSN for outbound-mail"),
        "{stderr}"
    );
}

use crate::outbound_oracle;
#[tokio::test]
async fn stored_raw_blobs_use_native_s3_and_relay_opaque_bytes() {
    outbound_oracle::replay(
        include_str!("../../../crates/protocols/smtp/oracle/outbound-requests.json"),
        "all-delivered-repeat",
    )
    .await;
    for (count, corpus) in [
        (
            2,
            include_str!("../../../crates/protocols/smtp/oracle/outbound-blobs-requests.json"),
        ),
        (
            1,
            include_str!(
                "../../../crates/protocols/smtp/oracle/outbound-blobs-valid-requests.json"
            ),
        ),
    ] {
        let cases = outbound_oracle::cases(corpus, count);
        let factory = |address| -> std::sync::Arc<dyn setjoin_smtp::outbound::RawSource> {
            std::sync::Arc::new(setjoin_worker_adapters::smtp_outbound::BlobSource(
                setjoin_worker_adapters::blob_store::S3Store::new(
                    &format!("http://{address}"),
                    "mail",
                    "smtp3-access",
                    "smtp3-secret",
                )
                .unwrap()
                .with_region("us-east-1".into()),
            ))
        };
        for case in cases {
            outbound_oracle::replay_with(
                corpus,
                case["name"].as_str().unwrap(),
                Some(&factory),
                &|worker, _| worker,
            )
            .await
        }
    }
}

#[tokio::test]
async fn all_transport_security_features_start_the_real_worker_on_its_worker_credential() {
    use futures_util::FutureExt;
    let _serial = outbound_oracle::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-process") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/protocols/smtp/oracle");
    let cleanup = std::fs::read_to_string(root.join("outbound-cleanup.sql")).unwrap();
    owner.batch_execute(&cleanup).await.unwrap();
    owner
        .batch_execute(&std::fs::read_to_string(root.join("seed.sql")).unwrap())
        .await
        .unwrap();
    let cases: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("outbound-requests.json")).unwrap(),
    )
    .unwrap();
    owner
        .batch_execute(cases[0]["sql"].as_str().unwrap())
        .await
        .unwrap();
    owner
        .batch_execute("UPDATE outbound_queue SET rcpt_addrs=ARRAY['invalid'] WHERE id=9350011;")
        .await
        .unwrap();
    let backlog: serde_json::Value = serde_json::from_str(include_str!(
        "../../../crates/protocols/smtp/oracle/outbound-backlog-requests.json"
    ))
    .unwrap();
    let sql = backlog[0]["sql"].as_str().unwrap();
    let future = sql.rfind("INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,status,next_attempt_at)").unwrap();
    owner.batch_execute(&sql[future..]).await.unwrap();
    let names = vec![
        "feature.mta_sts",
        "feature.tls_rpt",
        "feature.dane",
        "feature.dnssec",
    ];
    let previous = owner
        .query(
            "SELECT row_to_json(t)::text FROM feature_toggles t WHERE key=ANY($1)",
            &[&names],
        )
        .await
        .unwrap();
    for name in &names {
        owner.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,true) ON CONFLICT(key) DO UPDATE SET enabled=true",&[name]).await.unwrap();
    }
    let request_role = format!("gofree_boot_smtp_request_{}", std::process::id());
    eprintln!("owned temporary request role {request_role}");
    let mut role_created = false;
    let result = std::panic::AssertUnwindSafe(async {
        // Boot must lock/upgrade global secrets. Grant that narrow authority
        // while keeping the request role unable to mutate the worker queue.
        owner.batch_execute(&format!("BEGIN; CREATE ROLE {request_role} LOGIN PASSWORD 'gofree-boot-test'; GRANT USAGE ON SCHEMA public TO {request_role}; GRANT SELECT ON ALL TABLES IN SCHEMA public TO {request_role}; GRANT UPDATE ON system_config TO {request_role}; GRANT INSERT ON health_history TO {request_role}; GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {request_role}; GRANT EXECUTE ON FUNCTION boot_config_secret_apply(jsonb) TO {request_role}; GRANT EXECUTE ON FUNCTION public.feature_registry_classify(text) TO {request_role}; COMMIT")).await.unwrap();
        role_created = true;
        let mut request_dsn = reqwest::Url::parse(&db.dsn).unwrap();
        request_dsn.set_username(&request_role).unwrap();
        request_dsn.set_password(Some("gofree-boot-test")).unwrap();
        let request_dsn = request_dsn.to_string();
        let (request, request_conn) =
            tokio_postgres::connect(&request_dsn, tokio_postgres::NoTls)
                .await
                .unwrap();
        let _request_driver = tokio::spawn(request_conn);
        let denied = request.query_one(
            "UPDATE outbound_queue SET status='sending' WHERE id=9350011 AND mailbox_id=9348021 RETURNING id",
            &[],
        ).await.expect_err("request connection must not mutate the worker's queue item");
        assert_eq!(denied.code().map(|c| c.code()), Some("42501"));
        let addr = setjoin_conformance::ports::address();
        let mut process = Process(
            Command::new(env!("CARGO_BIN_EXE_setjoind")).arg("--subsystems=workers")
                .arg0("gofree-smtp4-gateway-worker")
                .env_clear()
                .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|path| ("LLVM_PROFILE_FILE",path)))
                .env("GATEWAY_LISTEN", addr.to_string())
                .env("RUST_WORKERS_ON", "outbound-mail")
                .env("DB_DSN", &request_dsn)
                .env("DB_WORKER_DSN", db.worker_dsn())
                .env("DB_DIRECT_DSN", &db.direct)
                .env("S3_ENDPOINT", "http://127.0.0.1:1")
                .env("S3_BUCKET", "mail")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn_boot()
                .unwrap(),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if process.0.try_wait().unwrap().is_some() {
                let mut error = String::new();
                std::io::Read::read_to_string(process.0.stderr.as_mut().unwrap(), &mut error)
                    .unwrap();
                panic!("gateway startup failed: {error}")
            }
            let row = owner
                .query_one(
                    "SELECT status,attempt_count,last_error FROM outbound_queue WHERE id=9350011",
                    &[],
                )
                .await
                .unwrap();
            if row.get::<_, String>(0) == "deferred" {
                assert_eq!(row.get::<_, i32>(1), 1);
                assert_eq!(
                    row.get::<_, String>(2),
                    "all recipients failed: invalid recipient address: invalid"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "selected executable never processed its outbound queue"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(Command::new("kill")
            .arg0("gofree-smtp4-worker-stop")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "gateway did not drain its outbound worker"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut stderr = String::new();
        std::io::Read::read_to_string(process.0.stderr.as_mut().unwrap(), &mut stderr).unwrap();
        assert!(stderr.contains("outbound queue backlog depth=1001"),"missing backlog warning");
    })
    .catch_unwind()
    .await;
    if role_created {
        owner
            .batch_execute(&format!(
                "DROP OWNED BY {request_role}; DROP ROLE {request_role}"
            ))
            .await
            .unwrap();
    }
    owner
        .execute("DELETE FROM feature_toggles WHERE key=ANY($1)", &[&names])
        .await
        .unwrap();
    for row in previous {
        owner.execute("INSERT INTO feature_toggles SELECT * FROM json_populate_record(NULL::feature_toggles,$1::text::json)",&[&row.get::<_,String>(0)]).await.unwrap();
    }
    owner.batch_execute(&cleanup).await.unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error)
    }
}

async fn preparation(corpus: &str, count: usize) {
    let cases = outbound_oracle::cases(corpus, count);
    let factory = |address| -> std::sync::Arc<dyn setjoin_smtp::outbound::RawSource> {
        std::sync::Arc::new(setjoin_worker_adapters::smtp_outbound::BlobSource(
            setjoin_worker_adapters::blob_store::S3Store::new(
                &format!("http://{address}"),
                "mail",
                "smtp3-access",
                "smtp3-secret",
            )
            .unwrap()
            .with_region("us-east-1".into()),
        ))
    };
    for case in cases {
        outbound_oracle::replay_with(
            corpus,
            case["name"].as_str().unwrap(),
            Some(&factory),
            &|worker, case| {
                worker.with_forward_transform(std::sync::Arc::new(
                    setjoin_worker_adapters::smtp_outbound::ForwardPreparation(
                        setjoin_http_adapters::link_protect::TokenKeys::new(
                            case["link_secret"].as_str().unwrap_or_default().as_bytes(),
                            case["link_previous"]
                                .as_str()
                                .unwrap_or_default()
                                .as_bytes(),
                            case["link_version"].as_i64().unwrap_or(1),
                        ),
                    ),
                ))
            },
        )
        .await
    }
}

#[tokio::test]
async fn forwarded_links_are_unwrapped_before_signing() {
    preparation(
        include_str!("../../../crates/protocols/smtp/oracle/outbound-preparation-requests.json"),
        16,
    )
    .await
}
#[tokio::test]
async fn forwarded_binary_and_unknown_mime_contexts_preserve_bytes() {
    preparation(FORWARD_EDGES, 6).await
}

const FORWARD_EDGES: &str =
    include_str!("../../../crates/protocols/smtp/oracle/outbound-preparation-edge-requests.json");

#[tokio::test]
async fn forwarded_transfer_requires_matching_extensions() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    let examples = outbound_oracle::cases(FORWARD_EDGES, 6);
    let seed = |name: &str| examples.iter().find(|c| c["name"] == name).unwrap().clone();
    let plain = seed("unwrap-edge-binary-plain");
    let unknown = seed("unwrap-edge-binary-unknown");
    // Keep the original protected link in both leaves. Only the plain text
    // leaf may change. NUL, a dot line and an unterminated epilogue must all
    // survive the binary handoff exactly.
    let mut binary = plain.clone();
    let object = &mut binary["blobs"]["blobs/forward-raw"];
    let original = STANDARD.decode(object.as_str().unwrap()).unwrap();
    let mut message = b"From: sender@smtp3.test\r\nContent-Type: multipart/mixed; boundary=part\r\n\r\n--part\r\n".to_vec();
    message.extend_from_slice(&original);
    message.extend_from_slice(
        b"--part\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n\0\xff\r\n.\r\n",
    );
    message.extend_from_slice(&original);
    message.extend_from_slice(b"--part--\r\nepilogue");
    *object = json!(STANDARD.encode(message));
    let mut variants = vec![];
    for (source, name, offers) in [
        (&plain, "unwrap-no-8bitmime", json!(["SMTPUTF8"])),
        (&unknown, "unwrap-no-smtputf8", json!(["8BITMIME"])),
        (&binary, "unwrap-no-chunking", json!(["BINARYMIME"])),
        (&binary, "unwrap-no-binarymime", json!(["CHUNKING"])),
        (&binary, "unwrap-bdat", json!(["CHUNKING", "BINARYMIME"])),
    ] {
        let mut case = source.clone();
        case["name"] = json!(name);
        case["extensions"] = offers;
        variants.push(case);
    }
    preparation(&serde_json::to_string(&variants).unwrap(), 5).await;
}
