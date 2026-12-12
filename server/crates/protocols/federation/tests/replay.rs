//! Scripted federation peers drive a real TLS listener. The client checks
//! every response and the database state, including silence and no effects.
#[path = "peer_contract.rs"]
mod contract;
use crate::common;
use common::*;
use contract::{Contract, Reply};
use serde_json::Value;
use setjoin_federation::{
    db::{FedDb, WorkerPool},
    flags::Flags,
    log::Logger,
    service::{Config, Service},
};
use setjoin_pg::WorkerPool as PgWorkerPool;
use std::{
    sync::{atomic::AtomicBool, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout_at, Instant},
};
use tokio_postgres::Client;
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_util::sync::CancellationToken;

type Conn = TlsStream<TcpStream>;

struct Peer {
    conn: Option<Conn>,
}

async fn dial(
    addr: &str,
    id: &setjoin_federation::trust::Identity,
    wait: Duration,
) -> Option<Conn> {
    let connect = async {
        let tcp = TcpStream::connect(addr).await.ok()?;
        TlsConnector::from(client_config(id))
            .connect(
                rustls_pki_types::ServerName::try_from("zulu.test").unwrap(),
                tcp,
            )
            .await
            .ok()
    };
    tokio::time::timeout(wait, connect).await.ok().flatten()
}

#[derive(Debug)]
enum Read {
    Frame(String),
    Timeout,
    Eof,
}

async fn read_frame(conn: &mut Conn, deadline: Instant) -> Read {
    let mut hdr = [0u8; 4];
    match timeout_at(deadline, conn.read_exact(&mut hdr)).await {
        Err(_) => return Read::Timeout,
        Ok(Err(_)) => return Read::Eof,
        Ok(Ok(_)) => {}
    }
    let count = u32::from_be_bytes(hdr) as usize;
    assert!(
        (1..=16 << 20).contains(&count),
        "bad server frame length {count}"
    );
    let mut body = vec![0u8; count];
    match timeout_at(deadline, conn.read_exact(&mut body)).await {
        Err(_) => Read::Timeout,
        Ok(Err(_)) => Read::Eof,
        Ok(Ok(_)) => Read::Frame(String::from_utf8(body).expect("utf-8 server frame")),
    }
}

async fn exec_all(owner: &Client, sql: &str) {
    owner
        .batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn run_case(
    db: &setjoin_conformance::harness::Db,
    owner: &Client,
    observe: &[(String, String)],
    cleanup: &str,
    req: &Value,
) {
    let name = req["name"].as_str().unwrap();
    exec_all(owner, cleanup).await;
    for s in req["sql"].as_array().unwrap() {
        exec_all(owner, s.as_str().unwrap()).await;
    }
    for a in req["allow"].as_array().unwrap() {
        let pem = ca_pem(a["ca"].as_str().unwrap());
        owner
            .execute(
                "INSERT INTO federation_allowlist (peer_domain, peer_anchor, scope, enabled) VALUES ($1,$2,$3,$4)",
                &[&a["domain"].as_str().unwrap(), &pem, &a["scope"].as_str().unwrap(), &a["enabled"].as_bool().unwrap()],
            )
            .await
            .unwrap();
    }
    exec_all(
        owner,
        "UPDATE feature_toggles SET enabled = true WHERE key = 'feature.federation'",
    )
    .await;

    let flag_on = req["flag_initial"].as_bool().unwrap_or(true);
    let flags = Arc::new(AtomicBool::new(flag_on));
    let pool: Arc<dyn FedDb> = Arc::new(WorkerPool::new(
        PgWorkerPool::from_dsn(db.worker_dsn(), 8).unwrap(),
    ));
    let mut cfg = Config::new("zulu.test");
    cfg.direct_dsn = Some(db.direct.clone());
    let svc = Service::new(
        cfg,
        pool,
        flags.clone() as Arc<dyn Flags>,
        identity("zulu"),
        Logger::discard(),
    )
    .unwrap();
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let ctx = CancellationToken::new();
    let run = tokio::spawn(svc.clone().run_with_listener(ctx.clone(), ln));

    let id = identity(req["identity"].as_str().unwrap());
    let mut peers: std::collections::HashMap<usize, Peer> = Default::default();
    let mut contract = Contract::default();
    let mut checked = 0;
    let steps = req["steps"].as_array().unwrap();
    for (i, s) in steps.iter().enumerate() {
        let conn_ix = s["conn"].as_u64().unwrap_or(0) as usize;
        let op = s["op"].as_str().unwrap();
        macro_rules! peer {
            () => {{
                if !peers.contains_key(&conn_ix) {
                    let c = dial(&addr, &id, Duration::from_secs(5)).await;
                    peers.insert(conn_ix, Peer { conn: c });
                }
                peers.get_mut(&conn_ix).unwrap()
            }};
        }
        match op {
            "send" | "raw_hex" => {
                let raw = if op == "send" {
                    let b = s["body"].as_str().unwrap().as_bytes();
                    let mut v = (b.len() as u32).to_be_bytes().to_vec();
                    v.extend_from_slice(b);
                    v
                } else {
                    unhex(s["hex"].as_str().unwrap())
                };
                contract.send(name, conn_ix, s["body"].as_str());
                let p = peer!();
                let stream = p
                    .conn
                    .as_mut()
                    .unwrap_or_else(|| panic!("{name} step {i}: no TLS stream"));
                tokio::time::timeout(Duration::from_secs(5), stream.write_all(&raw))
                    .await
                    .unwrap()
                    .unwrap();
            }
            "quiet" => {
                contract.quiet(conn_ix);
                let deadline = Instant::now() + Duration::from_millis(s["ms"].as_u64().unwrap());
                let read = read_frame(peer!().conn.as_mut().unwrap(), deadline).await;
                assert!(
                    matches!(read, Read::Timeout),
                    "{name} step {i}: expected silence, got {read:?}"
                );
                checked += 1;
            }
            "read" => {
                let n = s["n"].as_u64().unwrap();
                assert!(n > 0);
                let wait = s["timeout_ms"].as_u64().unwrap().max(20_000);
                let deadline = Instant::now() + Duration::from_millis(wait);
                for _ in 0..n {
                    let peer = peer!();
                    let actual = read_frame(peer.conn.as_mut().unwrap(), deadline).await;
                    match (contract.next(conn_ix), actual) {
                        (Reply::Closed, Read::Eof) => peer.conn = None,
                        (Reply::Frame(expected), Read::Frame(raw)) => {
                            let observed: Value = serde_json::from_str(&raw).unwrap();
                            assert_eq!(observed, expected, "{name} step {i}");
                            if expected["stanzaId"] == "st<h>&4" {
                                // jsonb expands the exponent. Do not allow f64 rounding.
                                assert!(raw.contains("123456789012345678901234567890500"));
                                assert!(raw.contains("st<h>&4"));
                            }
                            if name == "chat_ack_echoes_stanza_special" && expected["kind"] == "ack"
                            {
                                assert!(raw.contains("s<1>&é"));
                            }
                        }
                        (Reply::Closed, other) => {
                            panic!("{name} step {i}: expected close, got {other:?}")
                        }
                        (Reply::Frame(expected), other) => {
                            panic!("{name} step {i}: expected {expected}, got {other:?}")
                        }
                    }
                }
                checked += 1;
            }
            "sql" => {
                let since_id: i64 = owner
                    .query_one(
                        "SELECT COALESCE(MAX(id), 0)::bigint FROM public.notify_intents",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                let sql = s["sql"].as_str().unwrap();
                contract.sql(sql);
                exec_all(owner, sql).await;
                // Wave 2.1 (#548): app_notify writes notify_intents; flush federation
                // intents emitted by this SQL step since the standalone service runs
                // without NotifyIntentDrain.
                let rows = owner
                    .query(
                        "WITH batch AS ( \
                           DELETE FROM public.notify_intents \
                            WHERE id IN ( \
                                SELECT id FROM public.notify_intents \
                                 WHERE id > $1 \
                                   AND (channel = 'federation_allowlist_changed' \
                                        OR channel LIKE 'federation_outbox:%') \
                                 ORDER BY id \
                                 FOR UPDATE SKIP LOCKED \
                            ) \
                            RETURNING id, channel, payload \
                         ) \
                         SELECT channel, payload FROM batch ORDER BY id",
                        &[&since_id],
                    )
                    .await
                    .unwrap();
                for row in rows {
                    let ch: String = row.get(0);
                    let payload: String = row.get(1);
                    owner
                        .execute("SELECT pg_notify($1, $2)", &[&ch, &payload])
                        .await
                        .unwrap();
                }
            }
            "sleep" => tokio::time::sleep(Duration::from_millis(s["ms"].as_u64().unwrap())).await,
            "reconnect" => {
                contract.disconnect(0);
                peers.remove(&0);
                tokio::time::sleep(Duration::from_millis(300)).await;
                let c = dial(&addr, &id, Duration::from_secs(5)).await;
                peers.insert(0, Peer { conn: c });
            }
            "open" => {
                peers.remove(&conn_ix);
                let c = dial(&addr, &id, Duration::from_secs(5)).await;
                peers.insert(conn_ix, Peer { conn: c });
            }
            "flag" => {
                if s["value"] == false {
                    contract.evict(conn_ix);
                }
                flags.store(
                    s["value"].as_bool().unwrap(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                svc.wake();
            }
            "connect_timeout" => {
                let c = dial(&addr, &id, Duration::from_millis(s["ms"].as_u64().unwrap())).await;
                assert!(c.is_none(), "{name}: disabled feature accepted a peer");
                checked += 1;
            }
            other => panic!("{name}: unknown op {other}"),
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(peers);
    tokio::time::sleep(Duration::from_millis(200)).await;
    ctx.cancel();
    tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .unwrap_or_else(|_| panic!("{name}: service did not stop"))
        .unwrap();

    let planned = steps
        .iter()
        .filter(|s| matches!(s["op"].as_str(), Some("read" | "quiet" | "connect_timeout")))
        .count();
    assert!(planned > 0);
    assert_eq!(checked, planned, "{name}: observation count");
    let mut effects = std::collections::BTreeMap::new();
    for (key, sql) in observe {
        let row = owner.query_one(sql.as_str(), &[]).await.unwrap();
        let got: Value = serde_json::from_str(row.get::<_, String>(0).as_str()).unwrap();
        assert!(effects.insert(key.clone(), got).is_none());
    }
    contract.verify(name, &effects);
}

/// The cases share fixed ids and one database: libtest's parallel threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn exercise(name: &'static str) {
    use futures_util::FutureExt;
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case(name).expect("disposable PostgreSQL");
    let requests: Value = serde_json::from_str(include_str!("../oracle/v2-requests.json")).unwrap();
    let req = requests["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap();
    let observe: Vec<(String, String)> =
        serde_json::from_str(include_str!("../oracle/observe.json")).unwrap();
    let cleanup = include_str!("../oracle/cleanup.sql");
    let owner = db.connect().await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(run_case(&db, &owner, &observe, cleanup, req))
        .catch_unwind()
        .await;
    exec_all(&owner, cleanup).await;
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
}

// Give each script its own executable selector and ensure that a new input
// cannot be added without being exercised, or silently replace another one.
macro_rules! peer_sessions {
    ($($case:ident),+ $(,)?) => {
        #[test]
        fn each_script_runs_once() {
            use std::collections::BTreeSet;
            let names=[$(stringify!($case)),+];
            assert_eq!(names.len(),108);
            let requests:Value=serde_json::from_str(include_str!("../oracle/v2-requests.json")).unwrap();
            let cases=requests["cases"].as_array().unwrap();
            assert_eq!(cases.len(),names.len());
            let actual=cases.iter().map(|r|r["name"].as_str().unwrap()).collect::<BTreeSet<_>>();
            assert_eq!(actual,BTreeSet::from(names));
        }

        $(
            #[tokio::test(flavor="multi_thread",worker_threads=2)]
            async fn $case() { exercise(stringify!($case)).await }
        )+
    }
}

peer_sessions!(
    hs_ok_ed25519_no_eku,
    hs_ok_p256_server_client_eku,
    hs_ok_rsa_email_eku_only,
    hs_reject_case_insensitive_keys,
    hs_reject_unicode_fold_keys,
    hs_reject_extra_fields,
    hs_ok_whitespace_frame,
    hs_unknown_domain_no_row,
    hs_impostor_cert_wrong_ca,
    hs_expired_cert,
    hs_not_yet_valid_cert,
    hs_cert_san_mismatch,
    hs_hello_claims_other_domain,
    hs_row_disabled,
    hs_row_room_scope_ok,
    hs_first_frame_not_hello,
    hs_hello_malformed_json,
    hs_hello_array_frame,
    hs_hello_null_frame,
    hs_hello_null_payload,
    hs_hello_missing_payload,
    hs_hello_payload_not_object,
    hs_hello_kind_wrong_type,
    hs_oversize_length_prefix,
    hs_zero_length_frame,
    hs_lone_surrogate_domain,
    hs_hello_then_hello_again,
    chat_applied,
    chat_duplicate_acked,
    chat_sequence_run,
    chat_gap_requests_replay,
    chat_gap_after_progress,
    chat_stale_seq_below_cursor,
    chat_poison_spoofed_from,
    chat_poison_unknown_recipient,
    chat_poison_missing_body,
    chat_poison_long_client_msg_id,
    chat_poison_long_from,
    chat_poison_body_over_64k,
    chat_body_64k_exact,
    chat_quarantine_mixed_charset,
    chat_quarantine_fake_html,
    chat_html_and_unicode_body,
    chat_nul_escape_in_body,
    chat_lone_surrogate_in_body,
    chat_valid_surrogate_pair_body,
    chat_nul_in_stanza_id,
    chat_nul_in_content_type,
    chat_ack_echoes_stanza_special,
    chat_invalid_utf8_closes_stream,
    chat_payload_null,
    chat_payload_missing,
    chat_peerseq_zero,
    chat_two_peers_independent_cursors,
    chat_big_peerseq_gap,
    unknown_content_type_redacted,
    unknown_content_type_dup,
    unknown_content_type_gap,
    unknown_content_type_nul_payload,
    unknown_content_type_empty,
    unknown_content_type_big,
    room_message_unknown_room,
    room_invite_unknown_room,
    room_advisory_frame,
    room_spam_scan_body,
    room_gap,
    room_nul_payload,
    eph_typing_dm,
    eph_non_typing_dropped,
    eph_malformed_dropped,
    eph_storm_throttled,
    unknown_kind_ignored,
    bad_empty_kind_halts,
    hello_midstream_ignored,
    bad_envelope_array_halts,
    bad_envelope_no_payload_halts,
    bad_envelope_float_seq_halts,
    bad_ack_payload_halts,
    bad_ack_missing_payload_halts,
    bad_json_midstream_halts,
    ack_empty_object_halts,
    out_drain_in_order,
    out_ack_advances,
    out_ack_then_new_rows,
    out_new_row_wakes_sender,
    out_ack_forged_future_halts,
    out_ack_negative_halts,
    out_ack_before_send_halts,
    out_receipt_acts_as_ack,
    out_replay_req_rewinds,
    out_replay_req_from_one,
    out_replay_req_future_halts,
    out_replay_req_at_next_ok,
    out_replay_clamped_to_ack,
    out_replay_negative_halts,
    out_reconnect_resumes_after_ack,
    out_reconnect_unacked_resends_all,
    out_window_256,
    out_and_in_interleaved,
    out_payload_shapes,
    out_other_peer_rows_not_sent,
    dyn_evict_on_disable,
    dyn_evict_on_delete,
    dyn_flag_off_evicts,
    dyn_flag_off_then_on_reaccepts,
    dyn_supersede_old_stream_closed,
    dyn_flag_off_at_boot_never_accepts,
    dyn_reconnect_continues_inbox,
);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn immediate_revocation_survives_slow_initial_notification_connection() {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    let mut db = setjoin_conformance::harness::Db::for_case("federation_slow_listen")
        .expect("disposable PostgreSQL");
    // Delay the real PostgreSQL connection, rather than a private service
    // method. The protocol transcript and committed effects stay unchanged.
    let mut dsn = url::Url::parse(&db.direct).expect("test direct DSN is a PostgreSQL URL");
    let target = (
        dsn.host_str().unwrap().to_string(),
        dsn.port().unwrap_or(5432),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    dsn.set_host(Some("127.0.0.1")).unwrap();
    dsn.set_port(Some(listener.local_addr().unwrap().port()))
        .unwrap();
    db.direct = dsn.into();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let proxy = tokio::spawn(async move {
        let mut sockets = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                connection = listener.accept() => {
                    let (mut downstream, _) = connection.unwrap();
                    let target = target.clone();
                    sockets.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        let mut upstream = TcpStream::connect(target).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                    });
                }
            }
        }
        sockets.abort_all();
        while sockets.join_next().await.is_some() {}
    });
    let read = |name: &str| -> Value {
        serde_json::from_slice(&std::fs::read(oracle_dir().join(name)).unwrap()).unwrap()
    };
    let requests = read("v2-requests.json");
    let name = "dyn_evict_on_disable";
    let req = requests["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap();
    let observe = serde_json::from_slice::<Vec<(String, String)>>(
        &std::fs::read(oracle_dir().join("observe.json")).unwrap(),
    )
    .unwrap();
    let cleanup = std::fs::read_to_string(oracle_dir().join("cleanup.sql")).unwrap();
    let owner = db.connect().await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(run_case(&db, &owner, &observe, &cleanup, req))
        .catch_unwind()
        .await;
    cancel.cancel();
    proxy.await.unwrap();
    exec_all(&owner, &cleanup).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}
