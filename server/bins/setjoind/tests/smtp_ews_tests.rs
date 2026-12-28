//! Exercise the gateway's real SMTP, implicit TLS and authenticated submission
//! listeners against a single signed cutover in the disposable smtp5 fixture.
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use setjoin_contracts::ids::ActorId;
use setjoin_mailboxes::write_fence::{self, FenceScope};
use setjoin_smtp::EwsApproverKeys;
use setjoind::smtp_runtime::{self, ListenerServices};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
use tokio_postgres::Client;

#[path = "../../../crates/protocols/smtp/tests/support/auth_blobs.rs"]
mod auth_blobs;
#[path = "../../../crates/protocols/smtp/tests/support/auth_dns.rs"]
mod auth_dns;
#[path = "../../../crates/protocols/smtp/tests/support/ews_fence.rs"]
#[allow(dead_code)]
mod ews_fence;
#[path = "../../../crates/protocols/smtp/tests/support/smtp_peer.rs"]
#[allow(dead_code)]
mod smtp_peer;
use ews_fence::{A, ALICE, B, BOB};
use smtp_peer::{fixture, Peer};

const SENDER: &str = "sender@listener-ews.test";
const CLEANUP: &str = include_str!("../../../crates/protocols/smtp/oracle/submission-cleanup.sql");
const SEED: &str = include_str!("../../../crates/protocols/smtp/oracle/submission-seed.sql");
type Pair = [(ActorId, [u8; 32]); 2];

#[derive(Default)]
struct Resolver {
    binding: Mutex<Option<(FenceScope, Pair)>>,
    calls: Mutex<Vec<FenceScope>>,
}

impl EwsApproverKeys for Resolver {
    fn approvers(
        &self,
        tenant_id: i64,
        mailbox_id: i64,
        run_id: i64,
        holder_id: i64,
    ) -> Option<Pair> {
        let scope = FenceScope {
            tenant_id,
            mailbox_id,
            run_id,
            holder_id,
        };
        self.calls.lock().unwrap().push(scope);
        let (trusted, pair) = (*self.binding.lock().unwrap())?;
        (scope == trusted).then_some(pair)
    }
}

async fn inbound(address: SocketAddr, implicit: bool) -> Peer {
    let mut peer = Peer::connect(address).await;
    if implicit {
        peer = peer.tls().await;
    }
    peer.reply(220, "mailserver ESMTP").await;
    peer.send(b"EHLO listener-ews.test\r\n").await;
    peer.ehlo((!implicit).then_some("STARTTLS")).await;
    peer
}

async fn submission(address: SocketAddr) -> Peer {
    let mut peer = Peer::submission(address, "AUTH LOGIN PLAIN").await;
    let auth = STANDARD.encode(b"\0alice@smtp5.test\0smtp5-app-token-valid");
    peer.send(format!("AUTH PLAIN {auth}\r\n").as_bytes()).await;
    peer.reply(235, "Authentication successful").await;
    peer
}

async fn state(owner: &Client, scope: FenceScope) -> String {
    owner.query_one(
        "SELECT jsonb_build_array(
           h.journal_sequence, h.version_sha256, h.journal_sha256, j.progress,
           (SELECT count(*) FROM ews_target_write_journal w
              WHERE w.run_id=h.run_id AND w.mailbox_id=h.mailbox_id AND w.tenant_id=h.tenant_id),
           (SELECT count(*) FROM messages WHERE mailbox_id IN (9501021,9501022)),
           (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id IN (9501021,9501022)),
           (SELECT count(*) FROM webhook_publications WHERE subject_mailbox_id IN (9501021,9501022)),
           (SELECT count(*) FROM rust_operation_receipts WHERE family='smtp')
         )::text
         FROM ews_cutover_heads h JOIN migration_jobs j ON j.id=h.run_id
           AND j.target_mailbox_id=h.mailbox_id AND j.user_id=h.holder_id
         WHERE h.run_id=$1 AND h.tenant_id=$2 AND h.mailbox_id=$3 AND h.holder_id=$4",
        &[&scope.run_id, &scope.tenant_id, &scope.mailbox_id, &scope.holder_id],
    ).await.unwrap().get(0)
}

async fn send(peer: &mut Peer, from: &str, to: &str, name: &str, accepted: bool) {
    peer.send(format!("MAIL FROM:<{from}>\r\n").as_bytes())
        .await;
    peer.reply(250, "OK").await;
    peer.send(format!("RCPT TO:<{to}>\r\n").as_bytes()).await;
    peer.reply(250, "OK").await;
    peer.send(b"DATA\r\n").await;
    peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
        .await;
    let data = format!(
        "From: <{from}>\r\nTo: <{to}>\r\nSubject: {name}\r\n\
         Message-ID: <{name}@listener-ews.test>\r\n\r\nbody\r\n.\r\n"
    );
    peer.send(data.as_bytes()).await;
    if accepted {
        peer.reply(250, "OK").await;
    } else {
        peer.reply(451, "4.3.0 Temporary failure, please try again later")
            .await;
    }
}

async fn listeners(db: &Db, owner: &Client, scope: FenceScope, resolver: Option<Arc<Resolver>>) {
    let pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let gate = setjoin_threat::Gate::load(
        pool.clone(),
        setjoin_threat::WorkerPools::from_dsns(db.app_dsn(), Some(db.worker_dsn())).unwrap(),
        setjoin_threat::Config::default(),
        None,
    )
    .await
    .unwrap();
    assert!(gate.enabled("feature.smtp_inbound") && gate.enabled("feature.smtp_submission"));
    let mut services = ListenerServices::default().with_test_io(
        Arc::new(auth_blobs::Blobs::default()),
        Arc::new(auth_dns::FixtureDns(serde_json::Value::Null)),
    );
    let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(pool.clone()));
    services.shared_tx = Some(setjoin_authz::principals::TxFactory::with_admin_pool(
        pool,
        setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
        groups,
    ));
    if let Some(keys) = &resolver {
        services.ews_approver_keys = Some(keys.clone());
    }
    let get = |name: &str| match name {
        "DB_DSN" => Some(db.app_dsn().to_owned()),
        "DB_WORKER_DSN" => Some(db.worker_dsn().to_owned()),
        "DB_DIRECT_DSN" => Some(db.direct.clone()),
        "TLS_CERT" => Some(fixture("server.pem").to_str().unwrap().to_owned()),
        "TLS_KEY" => Some(fixture("server.p8").to_str().unwrap().to_owned()),
        _ => None,
    };
    let smtp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtps = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let msa = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = [&smtp, &smtps, &msa].map(|s| s.local_addr().unwrap());
    let cache = Arc::new(setjoin_mail_security::smime::trust::TrustCache::new());
    cache.set_cached(false);
    let runtime = smtp_runtime::start_with_services(
        Some(smtp),
        Some(smtps),
        Some(msa),
        &get,
        Some(gate),
        super::hooks(),
        cache,
        services,
    )
    .unwrap()
    .expect("all gateway sockets activated");
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(runtime.run(shutdown));
    let result = std::panic::AssertUnwindSafe(async {
        let peers = [
            (inbound(addresses[0], false).await, SENDER, "smtp"),
            (inbound(addresses[1], true).await, SENDER, "smtps"),
            (submission(addresses[2]).await, ALICE, "submission"),
        ];
        for (mut peer, from, protocol) in peers {
            if let Some(keys) = &resolver {
                let [customer, release] = ews_fence::approvers();
                let mut stale = release;
                stale.1[0] ^= 1;
                let valid = [customer, release];
                let denied = [
                    (
                        "tenant",
                        FenceScope {
                            tenant_id: scope.tenant_id + 1,
                            ..scope
                        },
                        valid,
                    ),
                    (
                        "mailbox",
                        FenceScope {
                            mailbox_id: A,
                            ..scope
                        },
                        valid,
                    ),
                    (
                        "run",
                        FenceScope {
                            run_id: scope.run_id + 1,
                            ..scope
                        },
                        valid,
                    ),
                    (
                        "holder",
                        FenceScope {
                            holder_id: scope.holder_id + 1,
                            ..scope
                        },
                        valid,
                    ),
                    ("wrong-role", scope, [release, customer]),
                    (
                        "duplicate-actor",
                        scope,
                        [customer, (customer.0, release.1)],
                    ),
                    ("duplicate-key", scope, [customer, (release.0, customer.1)]),
                    ("stale", scope, [customer, stale]),
                ];
                let before = state(owner, scope).await;
                for (case, trusted, pair) in denied {
                    *keys.binding.lock().unwrap() = Some((trusted, pair));
                    send(&mut peer, from, BOB, &format!("{protocol}-{case}"), false).await;
                    assert_eq!(state(owner, scope).await, before, "{protocol}-{case}");
                }
                *keys.binding.lock().unwrap() = Some((scope, valid));
                send(&mut peer, from, BOB, protocol, true).await;
                // Revoke on the same connection. A cached successful lookup must not survive.
                *keys.binding.lock().unwrap() = None;
                let committed = state(owner, scope).await;
                assert_ne!(committed, before);
                send(&mut peer, from, BOB, &format!("{protocol}-revoked"), false).await;
                assert_eq!(state(owner, scope).await, committed);
                let calls = std::mem::take(&mut *keys.calls.lock().unwrap());
                assert_eq!(calls, vec![scope; denied.len() + 2], "{protocol}");
            } else {
                send(
                    &mut peer,
                    from,
                    ALICE,
                    &format!("{protocol}-unfenced"),
                    true,
                )
                .await;
                let before = state(owner, scope).await;
                send(&mut peer, from, BOB, &format!("{protocol}-missing"), false).await;
                assert_eq!(state(owner, scope).await, before, "{protocol}");
            }
            peer.send(b"QUIT\r\n").await;
            peer.reply(221, "Bye").await;
            peer.closed().await;
        }
    })
    .catch_unwind()
    .await;
    let _ = stop.send(true);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn cleanup(owner: &Client) {
    owner.batch_execute(
        "DELETE FROM greylist_whitelist WHERE entry_type='domain' AND entry_value='listener-ews.test';
         DELETE FROM greylist WHERE sender='sender@listener-ews.test'
           AND recipient IN ('alice@smtp5.test','bob@smtp5.test');
         DELETE FROM notify_intents WHERE channel IN ('tag:9501021','tag:9501022');
         DELETE FROM message_trace WHERE details->>'mailbox_id' IN ('9501021','9501022');"
    ).await.unwrap();
    owner.batch_execute(ews_fence::CLEAN_FENCES).await.unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
}

#[tokio::test]
async fn gateway_rechecks_ews_approvers_for_each_protected_data() {
    let _guard = super::SERIAL.lock().await;
    let db = Db::for_case("smtp-ews-gateway").expect("disposable smtp5 database");
    let owner = db.connect().await.unwrap();
    cleanup(&owner).await;
    let result = std::panic::AssertUnwindSafe(async {
        owner.batch_execute(SEED).await.unwrap();
        owner.batch_execute(
            "INSERT INTO greylist_whitelist(entry_type,entry_value) VALUES ('domain','listener-ews.test')"
        ).await.unwrap();
        // Leave capacity after the positive controls so revocation is the only reason to defer.
        let scope = ews_fence::protect(&owner, B, ews_fence::Proof::Valid, 32).await;
        listeners(&db, &owner, scope, None).await;
        listeners(&db, &owner, scope, Some(Arc::new(Resolver::default()))).await;
        let rows = owner.query(
            "SELECT m.subject, w.sequence, h.journal_sequence
             FROM ews_cutover_heads h JOIN ews_target_write_journal w ON w.run_id=h.run_id
                AND w.mailbox_id=h.mailbox_id AND w.holder_id=h.holder_id AND w.tenant_id=h.tenant_id
             JOIN messages m ON m.mailbox_id=w.mailbox_id AND m.id=w.message_id AND m.received_at=w.received_at
             WHERE h.run_id=$1 AND h.tenant_id=$2 AND h.mailbox_id=$3 AND h.holder_id=$4 AND w.protocol='smtp'
             ORDER BY w.sequence",
            &[&scope.run_id, &scope.tenant_id, &scope.mailbox_id, &scope.holder_id],
        ).await.unwrap();
        assert_eq!(rows.len(), 3);
        for (index, name) in ["smtp", "smtps", "submission"].into_iter().enumerate() {
            assert_eq!(rows[index].get::<_, &str>(0), name);
            assert_eq!(rows[index].get::<_, i64>(1), index as i64 + 1);
            assert_eq!(rows[index].get::<_, i64>(2), 3);
        }
    }).catch_unwind().await;
    cleanup(&owner).await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
