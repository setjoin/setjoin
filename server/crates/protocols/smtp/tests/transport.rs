//! Delivery policy is observed through seed + tick + remote wire and DB effects.
use crate::support;

#[tokio::test]
async fn dane_lookup_failure_defers_before_opening_a_remote_session_like_go() {
    support::replay_with(
        include_str!("../oracle/transport-dane-failure-go.json"),
        "dane-lookup-failure",
        None,
        &|worker, _| {
            worker.with_transport_security(std::sync::Arc::new(
                setjoin_smtp::outbound::transport::TransportSecurity::new(std::sync::Arc::new(
                    FailedLookup,
                )),
            ))
        },
    )
    .await;
}

struct FailedLookup;
impl setjoin_smtp::outbound::transport::TlsaLookup for FailedLookup {
    fn lookup<'a>(
        &'a self,
        _: &'a str,
    ) -> futures_util::future::BoxFuture<
        'a,
        Result<setjoin_smtp::outbound::transport::TlsaAnswer, String>,
    > {
        Box::pin(async { Err("fixture TLSA lookup failure".into()) })
    }
}

#[tokio::test]
async fn dane_certificate_starttls_and_pool_decisions_match_recorded_go() {
    let corpus = include_str!("../oracle/transport-dane-go.json");
    let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
    for recorded in cases.as_array().unwrap() {
        if diverged(
            "transport-dane-go.json",
            recorded["case"]["name"].as_str().unwrap(),
        ) {
            continue;
        }
        support::replay_with(
            corpus,
            recorded["case"]["name"].as_str().unwrap(),
            None,
            &|worker, case| {
                worker.with_transport_security(std::sync::Arc::new(
                    setjoin_smtp::outbound::transport::TransportSecurity::new(std::sync::Arc::new(
                        Answers {
                            values: case["tlsa"].as_array().unwrap().clone(),
                            next: Default::default(),
                        },
                    )),
                ))
            },
        )
        .await;
    }
}
/// Recorded Go verdicts that were security bugs (`oracle/divergences.json`, #500).
fn diverged(corpus: &str, name: &str) -> bool {
    let records: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/divergences.json")).unwrap();
    records.as_array().unwrap().iter().any(|r| {
        r["case"] == name
            && r["go_replay"] == "skipped"
            && r["corpus"].as_array().unwrap().iter().any(|c| c == corpus)
    })
}

#[tokio::test]
async fn dane_certificate_decisions_require_chain_linkage_and_never_label_unmatched_sessions() {
    let corpus = include_str!("../oracle/secfix-transport.json");
    let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
    for recorded in cases.as_array().unwrap() {
        support::replay_with(
            corpus,
            recorded["case"]["name"].as_str().unwrap(),
            None,
            &|worker, case| {
                worker.with_transport_security(std::sync::Arc::new(
                    setjoin_smtp::outbound::transport::TransportSecurity::new(std::sync::Arc::new(
                        Answers {
                            values: case["tlsa"].as_array().unwrap().clone(),
                            next: Default::default(),
                        },
                    )),
                ))
            },
        )
        .await;
    }
}
struct Answers {
    values: Vec<serde_json::Value>,
    next: std::sync::atomic::AtomicUsize,
}
impl setjoin_smtp::outbound::transport::TlsaLookup for Answers {
    fn lookup<'a>(
        &'a self,
        _: &'a str,
    ) -> futures_util::future::BoxFuture<
        'a,
        Result<setjoin_smtp::outbound::transport::TlsaAnswer, String>,
    > {
        use setjoin_smtp::outbound::transport::{TlsaAnswer, TlsaRecord};
        Box::pin(async move {
            let i = self
                .next
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .min(self.values.len() - 1);
            let v = &self.values[i];
            if v.is_string() {
                return Err("fixture TLSA lookup failure".into());
            }
            Ok(TlsaAnswer {
                authenticated: v["ad"].as_bool().unwrap(),
                rcode: v["rcode"].as_u64().unwrap() as u16,
                records: v["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| {
                        let mut parts = r.as_str().unwrap().split_whitespace();
                        let usage = parts.next().unwrap().parse().unwrap();
                        let selector = parts.next().unwrap().parse().unwrap();
                        let matching = parts.next().unwrap().parse().unwrap();
                        let bytes = parts.next().unwrap_or("").as_bytes();
                        let association = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| {
                                u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()
                            })
                            .collect();
                        TlsaRecord {
                            usage,
                            selector,
                            matching,
                            association,
                        }
                    })
                    .collect(),
            })
        })
    }
}

#[tokio::test]
async fn persisted_mta_sts_mx_and_tls_requirements_match_recorded_go() {
    let corpus = include_str!("../oracle/transport-mta-cache-go.json");
    let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
    for recorded in cases.as_array().unwrap() {
        support::replay_with(
            corpus,
            recorded["case"]["name"].as_str().unwrap(),
            None,
            &|worker, case| {
                let mut security = setjoin_smtp::outbound::transport::TransportSecurity::new(
                    std::sync::Arc::new(FailedLookup),
                )
                .with_dane(false);
                if case["transport"]["feature.mta_sts"] == true {
                    security = security.with_mta_sts(
                        setjoin_pg::workers::WorkerDatabase::new(
                            &std::env::var("TEST_DB_DSN").unwrap(),
                        )
                        .unwrap(),
                    );
                }
                worker.with_transport_security(std::sync::Arc::new(security))
            },
        )
        .await;
    }
}

use crate::auth_dns;
struct PolicyResponse {
    body: String,
    status: u64,
    seen: std::sync::Mutex<Vec<String>>,
}
impl setjoin_smtp::outbound::PolicyFetch for PolicyResponse {
    fn get<'a>(
        &'a self,
        url: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let (host, path) = url
                .strip_prefix("https://")
                .unwrap()
                .split_once('/')
                .unwrap();
            self.seen
                .lock()
                .unwrap()
                .push(format!("GET {host} /{path}"));
            if ![0, 200].contains(&self.status) {
                return Err(format!("HTTP {}", self.status));
            }
            Ok(self.body.as_bytes().to_vec())
        })
    }
}
#[tokio::test]
async fn fetched_mta_sts_persists_and_reuses_the_policy_like_go() {
    for corpus in [
        include_str!("../oracle/transport-mta-fetch-go.json"),
        include_str!("../oracle/transport-mta-errors-go.json"),
        include_str!("../oracle/transport-mta-gzip-go.json"),
    ] {
        let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
        for recorded in cases.as_array().unwrap() {
            let peer = std::sync::Arc::new(PolicyResponse {
                body: recorded["case"]["policy_body"].as_str().unwrap().into(),
                status: recorded["case"]["policy_status"].as_u64().unwrap_or(0),
                seen: Default::default(),
            });
            support::replay_with(
                corpus,
                recorded["case"]["name"].as_str().unwrap(),
                None,
                &|worker, case| {
                    worker.with_transport_security(std::sync::Arc::new(
                        setjoin_smtp::outbound::transport::TransportSecurity::new(
                            std::sync::Arc::new(FailedLookup),
                        )
                        .with_dane(false)
                        .with_policy_fetch(
                            setjoin_pg::workers::WorkerDatabase::new(
                                &std::env::var("TEST_DB_DSN").unwrap(),
                            )
                            .unwrap(),
                            std::sync::Arc::new(auth_dns::FixtureDns(case["dns"].clone())),
                            peer.clone(),
                        ),
                    ))
                },
            )
            .await;
            let seen = peer.seen.lock().unwrap().clone();
            match recorded["case"]["name"].as_str().unwrap() {
                "id-without-version-fetches" => {
                    assert!(
                        seen.is_empty(),
                        "id-without-version-fetches: TXT without v=STSv1 must not fetch (#282): {seen:?}"
                    );
                }
                "duration-overflow-disables-cache" => {
                    assert_eq!(
                        seen,
                        vec!["GET mta-sts.dest.test /.well-known/mta-sts.txt"],
                        "duration-overflow-disables-cache: i128 max_age avoids int64 wrap and reuses cache (#282)"
                    );
                }
                "unknown-mode-is-cached" | "empty-mx-is-still-a-field" => {
                    assert_eq!(
                        seen,
                        vec![
                            "GET mta-sts.dest.test /.well-known/mta-sts.txt",
                            "GET mta-sts.dest.test /.well-known/mta-sts.txt",
                        ],
                        "{}: rejected policy must not be cached (#282)",
                        recorded["case"]["name"]
                    );
                }
                _ => assert_eq!(
                    serde_json::json!(seen),
                    recorded["policy_requests"],
                    "{}: HTTPS policy I/O",
                    recorded["case"]["name"]
                ),
            }
        }
    }
}

#[tokio::test]
async fn tls_rpt_aggregates_dane_failures_like_recorded_go() {
    support::replay_with(
        include_str!("../oracle/transport-report-go.json"),
        "tls-rpt-dane-failure-aggregates",
        None,
        &|worker, case| {
            worker.with_transport_security(std::sync::Arc::new(
                setjoin_smtp::outbound::transport::TransportSecurity::new(std::sync::Arc::new(
                    FailedLookup,
                ))
                .with_reporting(
                    setjoin_pg::workers::WorkerDatabase::new(
                        &std::env::var("TEST_DB_DSN").unwrap(),
                    )
                    .unwrap(),
                    std::sync::Arc::new(auth_dns::FixtureDns(case["dns"].clone())),
                ),
            ))
        },
    )
    .await;
}

#[tokio::test]
async fn tls_rpt_outcomes_and_uri_discovery_match_recorded_go() {
    let corpus = include_str!("../oracle/transport-report-matrix-go.json");
    let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
    for recorded in cases.as_array().unwrap() {
        support::replay_with(
            corpus,
            recorded["case"]["name"].as_str().unwrap(),
            None,
            &|worker, case| {
                let lookup: std::sync::Arc<dyn setjoin_smtp::outbound::transport::TlsaLookup> =
                    if let Some(values) = case["tlsa"].as_array() {
                        std::sync::Arc::new(Answers {
                            values: values.clone(),
                            next: Default::default(),
                        })
                    } else {
                        std::sync::Arc::new(FailedLookup)
                    };
                let db = setjoin_pg::workers::WorkerDatabase::new(
                    &std::env::var("TEST_DB_DSN").unwrap(),
                )
                .unwrap();
                let dns = std::sync::Arc::new(auth_dns::FixtureDns(case["dns"].clone()));
                let mut security =
                    setjoin_smtp::outbound::transport::TransportSecurity::new(lookup).with_dane(
                        case["transport"]["feature.dane"] == true
                            && case["transport"]["feature.dnssec"] == true,
                    );
                if case["transport"]["feature.mta_sts"] == true {
                    security = security.with_mta_sts(db.clone());
                }
                if case["transport"]["feature.tls_rpt"] == true {
                    security = security.with_reporting(db, dns);
                }
                worker.with_transport_security(std::sync::Arc::new(security))
            },
        )
        .await;
    }
}

#[tokio::test]
async fn live_dane_enable_rechecks_the_idle_pool_before_the_next_tick_like_go() {
    support::replay_with(
        include_str!("../oracle/transport-live-go.json"),
        "dane-live-enable-closes-idle-plaintext",
        None,
        &|worker, _| {
            worker.with_transport_security(std::sync::Arc::new(
                setjoin_smtp::outbound::transport::TransportSecurity::new(std::sync::Arc::new(
                    FailedLookup,
                ))
                .with_dane(false)
                .with_live_features(
                    setjoin_pg::workers::WorkerDatabase::new(
                        &std::env::var("TEST_DB_DSN").unwrap(),
                    )
                    .unwrap(),
                ),
            ))
        },
    )
    .await;
}

#[tokio::test]
async fn cached_mta_sts_json_aliases_nulls_and_type_errors_match_recorded_go() {
    let corpus = include_str!("../oracle/transport-mta-cache-edge-go.json");
    let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
    for recorded in cases.as_array().unwrap() {
        support::replay_with(
            corpus,
            recorded["case"]["name"].as_str().unwrap(),
            None,
            &|worker, _| {
                worker.with_transport_security(std::sync::Arc::new(
                    setjoin_smtp::outbound::transport::TransportSecurity::new(std::sync::Arc::new(
                        FailedLookup,
                    ))
                    .with_dane(false)
                    .with_mta_sts(
                        setjoin_pg::workers::WorkerDatabase::new(
                            &std::env::var("TEST_DB_DSN").unwrap(),
                        )
                        .unwrap(),
                    ),
                ))
            },
        )
        .await;
    }
}

/// #282 items 4 & 5: MTA-STS wildcard MX patterns match single-label subdomains
/// and a DNS `_mta-sts` TXT `id` change triggers a re-fetch of the cached policy.
#[tokio::test]
async fn mta_sts_txt_id_change_refetches_cached_policy_and_matches_wildcard_mx() {
    use futures_util::future::BoxFuture;
    use setjoin_pg::workers::WorkerDatabase;
    use setjoin_smtp::{
        mail_auth::{Dns, DnsError, DnsType},
        outbound::{transport::TransportSecurity, Network, OutboundWorker, PolicyFetch, RawSource},
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
    };

    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-mtasts-refresh") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
    owner
        .execute("DELETE FROM mta_sts_policies WHERE domain = 'wildcard.test'", &[])
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "INSERT INTO folders(id,mailbox_id,name,path,role) VALUES (9350021,9348021,'Sent','Sent','sent');\
             INSERT INTO messages(id,mailbox_id,folder_id,thread_id,message_id,received_at,subject,from_addr,raw_ref) \
               VALUES (9350001,9348021,9350021,'thread-wc','<wc1@smtp3.test>',now(),'WC','sender@smtp3.test','fixture');\
             INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
               VALUES (9350011,'<wc1@smtp3.test>','sender@smtp3.test',ARRAY['u@wildcard.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001);",
        )
        .await
        .unwrap();

    struct RotatingDns {
        id: Mutex<String>,
    }
    impl Dns for RotatingDns {
        fn lookup<'a>(
            &'a self,
            kind: DnsType,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
            let txt = format!("v=STSv1; id={}", self.id.lock().unwrap());
            Box::pin(async move {
                if kind == DnsType::Txt && name == "_mta-sts.wildcard.test" {
                    Ok(vec![txt])
                } else {
                    Ok(vec![])
                }
            })
        }
    }
    struct CountingFetch {
        calls: AtomicUsize,
        body: Mutex<String>,
    }
    impl PolicyFetch for CountingFetch {
        fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let body = self.body.lock().unwrap().as_bytes().to_vec();
            Box::pin(async move { Ok(body) })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut io = BufReader::new(socket);
                let _ = io.write_all(b"220 ready\r\n").await;
                let mut line = String::new();
                while matches!(io.read_line(&mut line).await, Ok(n) if n > 0) {
                    let cmd = line.trim_end_matches(['\r', '\n']).to_owned();
                    line.clear();
                    if cmd.starts_with("EHLO ") {
                        let _ = io.write_all(b"250-mx1.wildcard.test\r\n250 PIPELINING\r\n").await;
                    } else if cmd == "DATA" {
                        let _ = io.write_all(b"354 go\r\n").await;
                        let mut part = Vec::new();
                        while matches!(io.read_until(b'\n', &mut part).await, Ok(n) if n > 0) {
                            let done = part == b".\r\n";
                            part.clear();
                            if done {
                                break;
                            }
                        }
                        let _ = io.write_all(b"250 queued\r\n").await;
                    } else {
                        let _ = io.write_all(b"250 ok\r\n").await;
                    }
                }
            });
        }
    });

    struct StaticNet(std::net::SocketAddr);
    impl Network for StaticNet {
        fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async { Ok(vec!["mx1.wildcard.test.".into()]) })
        }
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
            let addr = self.0;
            Box::pin(async move { TcpStream::connect(addr).await.map_err(|e| e.to_string()) })
        }
    }
    struct NoRaw;
    impl RawSource for NoRaw {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("inline".into()) })
        }
    }

    let dns = Arc::new(RotatingDns {
        id: Mutex::new("v1".into()),
    });
    let fetch = Arc::new(CountingFetch {
        calls: AtomicUsize::new(0),
        body: Mutex::new(
            "version: STSv1\nmode: testing\nmx: *.wildcard.test\nmax_age: 86400\n".into(),
        ),
    });
    let security = Arc::new(
        TransportSecurity::new(Arc::new(FailedLookup))
            .with_dane(false)
            .with_policy_fetch(
                WorkerDatabase::new(&db.dsn).unwrap(),
                dns.clone(),
                fetch.clone(),
            ),
    );
    let worker = OutboundWorker::new(
        WorkerDatabase::new(&db.dsn).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticNet(addr)),
        "fixture.local".into(),
    )
    .with_transport_security(security);

    // Tick 1: fetches v1 policy (testing + *.wildcard.test), delivers.
    worker.tick().await.unwrap();
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 1);
    let status1: String = owner
        .query_one("SELECT status FROM outbound_queue WHERE id=9350011", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(status1, "delivered");

    // Tick 2 with SAME id: reuses cache, no second HTTPS fetch.
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
             VALUES (9350012,'<wc2@smtp3.test>','sender@smtp3.test',ARRAY['u@wildcard.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001)",
            &[],
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 1);

    // Rotate TXT id to v2 with enforce + *.other.test (so mx1.wildcard.test is now rejected!).
    *dns.id.lock().unwrap() = "v2".into();
    *fetch.body.lock().unwrap() =
        "version: STSv1\nmode: enforce\nmx: *.other.test\nmax_age: 86400\n".into();
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
             VALUES (9350013,'<wc3@smtp3.test>','sender@smtp3.test',ARRAY['u@wildcard.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001)",
            &[],
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    worker.close().await;
    server.abort();

    assert_eq!(
        fetch.calls.load(Ordering::SeqCst),
        2,
        "DNS TXT id rotation must trigger policy re-fetch even before max_age expires (#282)"
    );
    let row3 = owner
        .query_one(
            "SELECT status, last_error FROM outbound_queue WHERE id=9350013",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row3.get::<_, String>(0), "deferred");
    assert!(
        row3.get::<_, Option<String>>(1)
            .unwrap_or_default()
            .contains("MX mx1.wildcard.test. not in policy"),
        "refetched enforce policy must reject non-matching MX: {:?}",
        row3.get::<_, Option<String>>(1)
    );

    owner
        .execute("DELETE FROM mta_sts_policies WHERE domain = 'wildcard.test'", &[])
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
}

/// #282 B2 + Polish 2:
/// - When DNS TXT `id` rotates and the HTTPS policy refresh fails, the valid non-expired
///   cached `enforce` policy MUST be retained (never downgraded to cleartext, RFC 8461 §5.1).
/// - When a fetched policy transitions to `mode: none`, the persisted DB row is deleted so
///   restarts do not resurrect stale `enforce` rows.
#[tokio::test]
async fn mta_sts_txt_id_rotation_fetch_failure_retains_cached_enforce_policy_and_mode_none_clears_db(
) {
    use futures_util::future::BoxFuture;
    use setjoin_pg::workers::WorkerDatabase;
    use setjoin_smtp::{
        mail_auth::{Dns, DnsError, DnsType},
        outbound::{transport::TransportSecurity, Network, OutboundWorker, PolicyFetch, RawSource},
    };
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::net::TcpStream;

    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-mtasts-downgrade") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
    owner
        .execute("DELETE FROM mta_sts_policies WHERE domain = 'strict.test'", &[])
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "INSERT INTO folders(id,mailbox_id,name,path,role) VALUES (9350021,9348021,'Sent','Sent','sent');\
             INSERT INTO messages(id,mailbox_id,folder_id,thread_id,message_id,received_at,subject,from_addr,raw_ref) \
               VALUES (9350001,9348021,9350021,'thread-b2','<b2-1@smtp3.test>',now(),'B2','sender@smtp3.test','fixture');\
             INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
               VALUES (9350011,'<b2-1@smtp3.test>','sender@smtp3.test',ARRAY['u@strict.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001);",
        )
        .await
        .unwrap();

    struct RotatingDns(Mutex<String>);
    impl Dns for RotatingDns {
        fn lookup<'a>(
            &'a self,
            kind: DnsType,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
            let txt = format!("v=STSv1; id={}", self.0.lock().unwrap());
            Box::pin(async move {
                if kind == DnsType::Txt && name == "_mta-sts.strict.test" {
                    Ok(vec![txt])
                } else {
                    Ok(vec![])
                }
            })
        }
    }
    struct FlakyFetch {
        calls: AtomicUsize,
        fail: AtomicBool,
        body: Mutex<String>,
    }
    impl PolicyFetch for FlakyFetch {
        fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail.load(Ordering::SeqCst);
            let body = self.body.lock().unwrap().as_bytes().to_vec();
            Box::pin(async move {
                if fail {
                    Err("simulated HTTPS outage".into())
                } else {
                    Ok(body)
                }
            })
        }
    }
    struct NeverConnectNet;
    impl Network for NeverConnectNet {
        fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async { Ok(vec!["rogue.evil.test.".into()]) })
        }
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
            Box::pin(async { Err("must not dial rogue MX when enforce policy is active".into()) })
        }
    }
    struct NoRaw;
    impl RawSource for NoRaw {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("inline".into()) })
        }
    }

    let dns = Arc::new(RotatingDns(Mutex::new("v1".into())));
    let fetch = Arc::new(FlakyFetch {
        calls: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        body: Mutex::new(
            "version: STSv1\nmode: enforce\nmx: *.strict.test\nmax_age: 86400\n".into(),
        ),
    });
    let security = Arc::new(
        TransportSecurity::new(Arc::new(FailedLookup))
            .with_dane(false)
            .with_policy_fetch(
                WorkerDatabase::new(&db.dsn).unwrap(),
                dns.clone(),
                fetch.clone(),
            ),
    );
    let worker = OutboundWorker::new(
        WorkerDatabase::new(&db.dsn).unwrap(),
        Arc::new(NoRaw),
        Arc::new(NeverConnectNet),
        "fixture.local".into(),
    )
    .with_transport_security(security);

    // Tick 1: fetches enforce policy (*.strict.test) -> rejects rogue.evil.test before dial.
    worker.tick().await.unwrap();
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 1);
    let err1: String = owner
        .query_one("SELECT last_error FROM outbound_queue WHERE id=9350011", &[])
        .await
        .unwrap()
        .get(0);
    assert!(err1.contains("MTA-STS enforce: MX rogue.evil.test. not in policy"));

    // Tick 2: rotate TXT id to v2 AND fail HTTPS refresh -> MUST retain cached enforce policy (B2)!
    *dns.0.lock().unwrap() = "v2".into();
    fetch.fail.store(true, Ordering::SeqCst);
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
             VALUES (9350012,'<b2-2@smtp3.test>','sender@smtp3.test',ARRAY['u@strict.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001)",
            &[],
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 2);
    let err2: String = owner
        .query_one("SELECT last_error FROM outbound_queue WHERE id=9350012", &[])
        .await
        .unwrap()
        .get(0);
    assert!(
        err2.contains("MTA-STS enforce: MX rogue.evil.test. not in policy"),
        "failed refresh after TXT id change must keep cached enforce policy (RFC 8461 §5.1 / B2): {err2}"
    );

    // Tick 3: rotate TXT id to v3 with valid `mode: none` -> clears cached & persisted DB row!
    *dns.0.lock().unwrap() = "v3".into();
    fetch.fail.store(false, Ordering::SeqCst);
    *fetch.body.lock().unwrap() = "version: STSv1\nmode: none\nmax_age: 86400\n".into();
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
             VALUES (9350013,'<b2-3@smtp3.test>','sender@smtp3.test',ARRAY['u@strict.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001)",
            &[],
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    worker.close().await;

    let persisted: i64 = owner
        .query_one(
            "SELECT COUNT(*) FROM mta_sts_policies WHERE domain = 'strict.test'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(persisted, 0, "mode: none must delete persisted mta_sts_policies row");

    owner
        .execute("DELETE FROM mta_sts_policies WHERE domain = 'strict.test'", &[])
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
}

/// #282 item 11: after a successful STARTTLS handshake, an SMTP-layer 550 rejection
/// must record a TLS-RPT `success` rather than misclassifying the mail rejection as a TLS failure.
#[tokio::test]
async fn tls_rpt_post_tls_smtp_550_is_not_classified_as_tls_failure() {
    use futures_util::future::BoxFuture;
    use setjoin_pg::workers::WorkerDatabase;
    use setjoin_smtp::outbound::{transport::TransportSecurity, Network, OutboundWorker, RawSource};
    use std::sync::Arc;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        ServerConfig,
    };

    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-tlsrpt-550") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS tls_rpt_sessions (\
                id BIGSERIAL PRIMARY KEY, policy_domain TEXT NOT NULL, policy_type TEXT NOT NULL DEFAULT 'sts',\
                mx_host TEXT NOT NULL, mx_ip TEXT, result TEXT NOT NULL, failure_reason TEXT,\
                session_count INT NOT NULL DEFAULT 1, report_uri TEXT, report_date DATE NOT NULL,\
                created_at TIMESTAMPTZ NOT NULL DEFAULT now());\
             CREATE UNIQUE INDEX IF NOT EXISTS tls_rpt_sessions_uniq_idx \
                ON tls_rpt_sessions(policy_domain, mx_host, mx_ip, result, report_date);\
             DELETE FROM tls_rpt_sessions;",
        )
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "INSERT INTO folders(id,mailbox_id,name,path,role) VALUES (9350021,9348021,'Sent','Sent','sent');\
             INSERT INTO messages(id,mailbox_id,folder_id,thread_id,message_id,received_at,subject,from_addr,raw_ref) \
               VALUES (9350001,9348021,9350021,'thread-550','<tls550@smtp3.test>',now(),'Subj','sender@smtp3.test','fixture');\
             INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
               VALUES (9350011,'<tls550@smtp3.test>','sender@smtp3.test',ARRAY['nosuch@dest.test']::text[],'From: sender@smtp3.test\r\n\r\nhi\r\n',0,9348021,9350001);",
        )
        .await
        .unwrap();

    let cert = CertificateDer::pem_slice_iter(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/server.pem"
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/server.p8"
    ))
    .unwrap();
    let tls_cfg = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut io = BufReader::new(socket);
        io.write_all(b"220 ready\r\n").await.unwrap();
        let mut line = String::new();
        io.read_line(&mut line).await.unwrap();
        io.write_all(b"250-localhost\r\n250-STARTTLS\r\n250 PIPELINING\r\n")
            .await
            .unwrap();
        line.clear();
        io.read_line(&mut line).await.unwrap();
        io.write_all(b"220 go ahead\r\n").await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(tls_cfg)
            .accept(io.into_inner())
            .await
            .unwrap();
        let mut tls_io = BufReader::new(tls);
        loop {
            line.clear();
            if !matches!(tls_io.read_line(&mut line).await, Ok(n) if n > 0) {
                break;
            }
            let cmd = line.trim_end_matches(['\r', '\n']);
            if cmd.starts_with("EHLO ") {
                let _ = tls_io.write_all(b"250 ok\r\n").await;
            } else if cmd.starts_with("RCPT TO:") {
                let _ = tls_io.write_all(b"550 no such user\r\n").await;
            } else {
                let _ = tls_io.write_all(b"250 ok\r\n").await;
            }
        }
    });

    struct StaticNet(std::net::SocketAddr);
    impl Network for StaticNet {
        fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async { Ok(vec!["localhost.".into()]) })
        }
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
            let addr = self.0;
            Box::pin(async move { TcpStream::connect(addr).await.map_err(|e| e.to_string()) })
        }
    }
    struct NoRaw;
    impl RawSource for NoRaw {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("inline".into()) })
        }
    }

    let ca = CertificateDer::from_pem_slice(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/ca.pem"
    ))
    .unwrap();
    let dns = Arc::new(auth_dns::FixtureDns(serde_json::json!({
        "txt:_smtp._tls.dest.test": ["v=TLSRPTv1; rua=https://reports.dest.test"]
    })));
    let security = Arc::new(
        TransportSecurity::new(Arc::new(FailedLookup))
            .with_dane(false)
            .with_reporting(WorkerDatabase::new(&db.dsn).unwrap(), dns),
    );
    let worker = OutboundWorker::new(
        WorkerDatabase::new(&db.dsn).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticNet(addr)),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![ca])
    .with_transport_security(security);
    worker.tick().await.unwrap();
    worker.close().await;
    server.abort();

    let rows = owner
        .query(
            "SELECT result, COALESCE(failure_reason, '') FROM tls_rpt_sessions WHERE policy_domain = 'dest.test'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "expected 1 TLS-RPT session row");
    assert_eq!(
        rows[0].get::<_, String>(0),
        "success",
        "post-TLS SMTP 550 must not be classified as TLS failure"
    );
    assert_eq!(rows[0].get::<_, String>(1), "");

    owner
        .batch_execute("DROP TABLE IF EXISTS tls_rpt_sessions")
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
}
