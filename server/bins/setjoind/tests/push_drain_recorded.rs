//! Deliver real mail, chat and digest intents to the local provider and S3 peers.
//! The Python peer independently verifies signatures, headers and encrypted bodies.
use crate::common::BoxError;
use crate::peers::{repo_root, FakeS3, PushPeer};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::push_drain::{GuestDigest, PushIntentDrain};
use std::{collections::BTreeMap, sync::Arc};
use tokio_postgres::Client;

#[path = "drain/chat_dispatch.rs"]
mod chat_dispatch;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const KEY: &str = "gofree-drain-encryption-key";
const HMAC: &str = "gofree-drain-audit-hmac-key";
const NAMES: [&str; 16] = [
    "a", "b", "c", "d", "e", "f", "g", "s", "h", "i", "j", "k", "l", "m", "n", "o",
];

struct Case {
    name: &'static str,
    seed: &'static [&'static str],
}
const CASES: &[Case] = &[
    Case {
        name: "push-mail-matrix",
        seed: &[
            // user a: every provider, plus a revoked, an empty and an undecryptable device.
            "INSERT INTO push_devices(user_id,push_provider,push_token_enc) VALUES ({a.u},'apns',pgp_sym_encrypt('ok-apns-a','{KEY}')::bytea),({a.u},'fcm',pgp_sym_encrypt('ok-fcm-a','{KEY}')::bytea),({a.u},'hms',pgp_sym_encrypt('ok-hms-a','{KEY}')::bytea),({a.u},'webpush',pgp_sym_encrypt('{WP:ok-web-a}','{KEY}')::bytea),({a.u},'apns',pgp_sym_encrypt('ok-revoked','{KEY}')::bytea),({a.u},'fcm',pgp_sym_encrypt('','{KEY}')::bytea),({a.u},'fcm',pgp_sym_encrypt('ok-undecryptable','other-key')::bytea)",
            "UPDATE push_devices SET revoked_at=now() WHERE user_id={a.u} AND push_provider='apns' AND pgp_sym_decrypt(push_token_enc,'{KEY}')='ok-revoked'",
            "INSERT INTO user_notification_prefs(user_id,push_enabled) VALUES ({b.u},false)",
            "INSERT INTO push_devices(user_id,push_provider,push_token_enc) VALUES ({b.u},'fcm',pgp_sym_encrypt('ok-fcm-b','{KEY}')::bytea)",
            "INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,from_name,thread_id,raw_ref,size_bytes,subject,received_at) VALUES ({a.m},1,'<m1@gofree-drain.test>','sender@x.test','Zoë <Ünï> & \"Co\"','t1','r1',1,'Hello <b>x</b> & more','2026-10-25 10:00:00.123456+00'),({b.m},1,'<m2@gofree-drain.test>','sender@x.test','B','t2','r2',1,'prefs-off','2026-10-25 10:00:00+00'),({c.m},1,'<m3@gofree-drain.test>','sender@x.test','C','t3','r3',1,'no-devices','2026-10-25 10:00:00+00')",
            "INSERT INTO push_intents(mailbox_id,message_id,received_at,next_attempt_at) SELECT mailbox_id,id,received_at,now()-interval '3 minutes' FROM messages WHERE mailbox_id IN ({a.m},{b.m},{c.m})",
            "INSERT INTO push_intents(mailbox_id,message_id,received_at,next_attempt_at) VALUES ({a.m},999999999,'2026-10-25 10:00:00+00',now()-interval '2 minutes')",
            // not yet due: untouched
            "INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,from_name,thread_id,raw_ref,size_bytes,subject,received_at) VALUES ({c.m},1,'<m4@gofree-drain.test>','sender@x.test','C','t4','r4',1,'not-due','2026-10-25 10:00:00+00')",
            "INSERT INTO push_intents(mailbox_id,message_id,received_at,next_attempt_at) SELECT mailbox_id,id,received_at,now()+interval '1 hour' FROM messages WHERE mailbox_id={c.m} AND subject='not-due'",
        ],
    },
    Case {
        name: "push-mail-failures",
        seed: &[
            "INSERT INTO push_devices(user_id,push_provider,push_token_enc) VALUES ({d.u},'fcm',pgp_sym_encrypt('fail-fcm-d','{KEY}')::bytea),({e.u},'apns',pgp_sym_encrypt('gone-apns-e','{KEY}')::bytea),({e.u},'webpush',pgp_sym_encrypt('{WP:gone-web-e}','{KEY}')::bytea),({f.u},'hms',pgp_sym_encrypt('fail-hms-f','{KEY}')::bytea),({g.u},'fcm',pgp_sym_encrypt('ok-fcm-g','{KEY}')::bytea),({g.u},'apns',pgp_sym_encrypt('gone-apns-g','{KEY}')::bytea),({g.u},'hms',pgp_sym_encrypt('fail-hms-g','{KEY}')::bytea)",
            "INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,from_name,thread_id,raw_ref,size_bytes,subject,received_at) VALUES ({d.m},1,'<d@gofree-drain.test>','s@x.test','S','td','rd',1,'retry-once','2026-10-25 10:00:00+00'),({e.m},1,'<e@gofree-drain.test>','s@x.test','S','te','re',1,'all-pruned','2026-10-25 10:00:00+00'),({f.m},1,'<f@gofree-drain.test>','s@x.test','S','tf','rf',1,'exhausted','2026-10-25 10:00:00+00'),({g.m},1,'<g@gofree-drain.test>','s@x.test','S','tg','rg',1,'success-prune-fail','2026-10-25 10:00:00+00')",
            "INSERT INTO push_intents(mailbox_id,message_id,received_at,next_attempt_at,attempts) SELECT mailbox_id,id,received_at,now()-interval '3 minutes',CASE WHEN subject='exhausted' THEN 4 ELSE 0 END FROM messages WHERE mailbox_id IN ({d.m},{e.m},{f.m},{g.m})",
        ],
    },
    Case {
        name: "push-chat-fanout",
        seed: &[
            "INSERT INTO chat_channels(id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES (9100001,'channel','general',{s.u}),(9100002,'dm',NULL,{s.u}),(9100003,'group_dm',NULL,{s.u})",
            "INSERT INTO chat_channel_members(channel_id,user_id) VALUES (9100001,{s.u}),(9100001,{a.u}),(9100001,{d.u}),(9100001,{e.u}),(9100002,{s.u}),(9100002,{a.u}),(9100003,{s.u}),(9100003,{a.u}),(9100003,{c.u}),(9100003,{d.u})",
            "INSERT INTO chat_messages(id,channel_id,seq,author_id,body,broadcast) OVERRIDING SYSTEM VALUE VALUES (9200001,9100001,1,{s.u},'plain-older',NULL),(9200002,9100001,2,{s.u},'mention-a',NULL),(9200003,9100001,3,{s.u},'plain-newest',NULL),(9200004,9100002,1,{s.u},'dm-1',NULL),(9200005,9100003,1,{s.u},'groupdm-1',NULL),(9200006,9100001,4,{s.u},'broadcast-here','channel'),(9200007,9100001,5,{s.u},'gone-message',NULL)",
            "INSERT INTO chat_mentions(message_id,mentioned_user_id) VALUES (9200002,{a.u})",
            "UPDATE chat_messages SET deleted_at=now() WHERE id=9200007",
            "INSERT INTO push_devices(user_id,push_provider,push_token_enc) VALUES ({a.u},'apns',pgp_sym_encrypt('ok-apns-a','{KEY}')::bytea),({a.u},'webpush',pgp_sym_encrypt('{WP:ok-web-a}','{KEY}')::bytea),({c.u},'hms',pgp_sym_encrypt('ok-hms-c','{KEY}')::bytea),({d.u},'fcm',pgp_sym_encrypt('fail-fcm-d','{KEY}')::bytea),({e.u},'apns',pgp_sym_encrypt('gone-apns-e','{KEY}')::bytea)",
            "INSERT INTO chat_push_intents(channel_id,message_id,sender_user_id,next_attempt_at) VALUES (9100001,9200001,{s.u},now()-interval '9 minutes'),(9100001,9200002,{s.u},now()-interval '8 minutes'),(9100001,9200003,{s.u},now()-interval '7 minutes'),(9100002,9200004,{s.u},now()-interval '6 minutes'),(9100003,9200005,{s.u},now()-interval '5 minutes'),(9100001,9200006,{s.u},now()-interval '4 minutes'),(9100001,9200007,{s.u},now()-interval '3 minutes')",
        ],
    },
    Case {
        name: "push-guest-digest",
        seed: &[
            "INSERT INTO system_config(key,value) VALUES ('org.name',to_jsonb('Gofree <Org> & Co'::text)) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            "INSERT INTO chat_channels(id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES (9100001,'channel','general',{s.u}),(9100002,'dm',NULL,{s.u})",
            "INSERT INTO chat_channel_members(channel_id,user_id) VALUES (9100001,{s.u}),(9100001,{h.u}),(9100001,{i.u}),(9100002,{s.u}),(9100002,{h.u})",
            "INSERT INTO chat_messages(id,channel_id,seq,author_id,body) OVERRIDING SYSTEM VALUE VALUES (9200001,9100001,1,{s.u},'Hi guest, a long message with \"quotes\", tab\tand a very long tail so that the excerpt reaches one hundred characters in total, past the end'),(9200002,9100002,1,{s.u},'Direct hello Zoë'),(9200003,9100001,2,{s.u},'deleted one')",
            "UPDATE chat_messages SET deleted_at=now() WHERE id=9200003",
            "INSERT INTO chat_mentions(message_id,mentioned_user_id) VALUES (9200001,{h.u}),(9200003,{h.u})",
            "INSERT INTO meetings(id,title,owner_user_id,scheduled_start,chat_channel_id) OVERRIDING SYSTEM VALUE VALUES (9300001,'Standup <daily>',{s.u},'2026-11-03 09:30:00+00',9100001),(9300002,'Unscheduled',{s.u},NULL,9100001)",
            "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES ({h.u},'gofree-guest-h@guest.test','host@x.test',{DOM},'active'),({i.u},'gofree-guest-i@guest.test','host@x.test',{DOM},'active'),({j.u},'gofree-guest-j@guest.test','host@x.test',{DOM},'active'),({k.u},'gofree-guest-k@guest.test','host@x.test',{DOM},'expired'),({l.u},'gofree-guest-l@guest.test','host@x.test',{DOM},'active'),({m.u},'gofree-guest-m@guest.test','host@x.test',{DOM},'active'),({n.u},'gofree-guest-n@guest.test','host@x.test',{DOM},'active')",
            "UPDATE users SET enabled=false WHERE id={j.u}",
            "INSERT INTO sessions(user_id,expires_at,last_seen_at) VALUES ({l.u},now()+interval '1 day',now()-interval '10 minutes')",
            "INSERT INTO guest_notification_intents(user_id,kind,ref,created_at,sent_at) VALUES ({m.u},'dm','9100002:9200002',now()-interval '30 minutes',now()-interval '5 minutes')",
            "INSERT INTO guest_notification_intents(user_id,kind,ref,created_at) VALUES ({h.u},'mention','9100001:9200001',now()-interval '60 minutes'),({h.u},'dm','9100002:9200002',now()-interval '59 minutes'),({h.u},'mention','9100001:9200003',now()-interval '58 minutes'),({h.u},'meeting_invite','9300001',now()-interval '57 minutes'),({h.u},'meeting_invite','9300002',now()-interval '56 minutes'),({h.u},'meeting_invite','0',now()-interval '55 minutes'),({h.u},'dm','garbage',now()-interval '54 minutes'),({i.u},'meeting_invite','9300001',now()-interval '50 minutes'),({j.u},'dm','9100002:9200002',now()-interval '40 minutes'),({k.u},'dm','9100002:9200002',now()-interval '40 minutes'),({l.u},'dm','9100002:9200002',now()-interval '40 minutes'),({m.u},'dm','9100002:9200002',now()-interval '40 minutes'),({n.u},'dm','9100002:9200099',now()-interval '40 minutes'),({o.u},'dm','9100002:9200002',now()-interval '40 minutes')",
        ],
    },
    Case {
        // The object store refuses the write: nothing is queued or stamped and
        // the batch stays pending for a later tick.
        name: "push-guest-digest-store-fails",
        seed: &[
            "INSERT INTO chat_channels(id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES (9100002,'dm',NULL,{s.u})",
            "INSERT INTO chat_channel_members(channel_id,user_id) VALUES (9100002,{s.u}),(9100002,{h.u})",
            "INSERT INTO chat_messages(id,channel_id,seq,author_id,body) OVERRIDING SYSTEM VALUE VALUES (9200002,9100002,1,{s.u},'Direct hello')",
            "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES ({h.u},'gofree-guest-h@guest.test','host@x.test',{DOM},'active')",
            "INSERT INTO guest_notification_intents(user_id,kind,ref,created_at) VALUES ({h.u},'dm','9100002:9200002',now()-interval '60 minutes')",
        ],
    },
    Case {
        name: "push-reaps",
        seed: &[
            "INSERT INTO chat_channels(id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES (9100001,'channel','general',{s.u})",
            "INSERT INTO chat_messages(id,channel_id,seq,author_id,body) OVERRIDING SYSTEM VALUE VALUES (9200001,9100001,1,{s.u},'old-done'),(9200002,9100001,2,{s.u},'old-failed'),(9200003,9100001,3,{s.u},'old-pending'),(9200004,9100001,4,{s.u},'new-done')",
            "INSERT INTO chat_push_intents(channel_id,message_id,sender_user_id,status,created_at,next_attempt_at) VALUES (9100001,9200001,{s.u},'done',now()-interval '8 days',now()+interval '1 day'),(9100001,9200002,{s.u},'failed',now()-interval '8 days',now()+interval '1 day'),(9100001,9200003,{s.u},'pending',now()-interval '8 days',now()+interval '1 day'),(9100001,9200004,{s.u},'done',now()-interval '1 day',now()+interval '1 day')",
            "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES ({h.u},'gofree-guest-h@guest.test','host@x.test',{DOM},'active')",
            "INSERT INTO guest_notification_intents(user_id,kind,ref,created_at,sent_at) VALUES ({h.u},'dm','1:1',now()-interval '9 days',now()-interval '8 days'),({h.u},'dm','2:2',now()-interval '1 day',now()-interval '1 hour')",
            "INSERT INTO guest_notification_intents(user_id,kind,ref,created_at) VALUES ({i.u},'dm','3:3',now()-interval '9 days'),({i.u},'dm','4:4',now()-interval '1 day')",
        ],
    },
];

struct Fixture {
    ids: BTreeMap<&'static str, (i64, i64)>,
    domain: i64,
    peer_url: String,
}

impl Fixture {
    fn render(&self, sql: &str) -> String {
        let mut out = sql
            .replace("{KEY}", KEY)
            .replace("{DOM}", &self.domain.to_string());
        for (name, (user, mailbox)) in &self.ids {
            out = out
                .replace(&format!("{{{name}.u}}"), &user.to_string())
                .replace(&format!("{{{name}.m}}"), &mailbox.to_string());
        }
        let all = |pick: fn(&(i64, i64)) -> i64| {
            self.ids
                .values()
                .map(|v| pick(v).to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        out = out
            .replace("{ALLU}", &all(|v| v.0))
            .replace("{ALLM}", &all(|v| v.1));
        while let Some(start) = out.find("{WP:") {
            let end = start + out[start..].find('}').expect("WP placeholder");
            let token = out[start + 4..end].to_owned();
            out.replace_range(start..=end, &self.webpush(&token));
        }
        out
    }

    /// A Web Push subscription whose endpoint is the owned peer.
    fn webpush(&self, token: &str) -> String {
        let public = std::fs::read(
            repo_root()
                .unwrap()
                .join("server/bins/mailctl/tests/fixtures/push-web-public.der"),
        )
        .unwrap();
        let public = &public[public.len() - 65..];
        json!({
            "endpoint": format!("{}/webpush/capability?d={token}", self.peer_url),
            "keys": {"p256dh": URL_SAFE_NO_PAD.encode(public), "auth": URL_SAFE_NO_PAD.encode([1u8; 16])},
        })
        .to_string()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_drain_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-drain-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    assert_eq!(CASES.len(), 6);
    let peer = PushPeer::start()?;
    let s3 = FakeS3::start().await;
    let fixture = fixture(&owner, peer.url()).await?;
    let _config = provider_config(&peer, &s3)?;
    let mut failures = Vec::new();
    let excerpt = Case {
        name: "push-guest-control-character",
        seed: CASES
            .iter()
            .find(|c| c.name == "push-guest-digest")
            .unwrap()
            .seed,
    };
    for case in CASES.iter().chain([&excerpt]) {
        let result = run_case(&db, &owner, &fixture, &peer, &s3, case).await;
        reset(&owner, &fixture).await?;
        if let Err(error) = result {
            failures.push(format!("{}: {error}", case.name));
        }
    }
    let ids = fixture.render("{ALLM}");
    let users = fixture.render("{ALLU}");
    owner
        .batch_execute(&format!(
            "DELETE FROM mailboxes WHERE id IN ({ids}); DELETE FROM users WHERE id IN ({users}); DELETE FROM domains WHERE id={}",
            fixture.domain
        ))
        .await?;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

async fn fixture(owner: &Client, peer_url: String) -> Result<Fixture, BoxError> {
    owner.batch_execute("DELETE FROM mailboxes WHERE email LIKE '%@gofree-drain.test'; DELETE FROM users WHERE username LIKE 'gofree-drain-%'; DELETE FROM domains WHERE name='gofree-drain.test'").await?;
    let domain: i64 = owner
        .query_one(
            "INSERT INTO domains(name) VALUES ('gofree-drain.test') RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let mut ids = BTreeMap::new();
    for name in NAMES {
        let username = format!("gofree-drain-{name}");
        let email = format!("{username}@gofree-drain.test");
        let user: i64 = owner
            .query_one(
                "INSERT INTO users(username,domain_id,email,display_name) VALUES ($1,$2,$3,$4) RETURNING id",
                &[&username, &domain, &email, &format!("User {} Name", name.to_uppercase())],
            )
            .await?
            .get(0);
        let mailbox: i64 = owner
            .query_one(
                "INSERT INTO mailboxes(user_id,domain_id,email,display_name,is_primary) VALUES ($1,$2,$3,$4,true) RETURNING id",
                &[&user, &domain, &email, &format!("User {}", name.to_uppercase())],
            )
            .await?
            .get(0);
        ids.insert(name, (user, mailbox));
    }
    let fixture = Fixture {
        ids,
        domain,
        peer_url,
    };
    owner
        .query_typed(
            "SELECT set_config('app.encryption_key',$1,false)",
            &[(&KEY, tokio_postgres::types::Type::TEXT)],
        )
        .await?;
    reset(owner, &fixture).await?;
    Ok(fixture)
}

/// Remove everything a case seeds, leaving the fixture users in place.
async fn reset(owner: &Client, fixture: &Fixture) -> Result<(), BoxError> {
    for sql in [
        "DELETE FROM push_intents WHERE mailbox_id IN ({ALLM})",
        "DELETE FROM chat_push_intents WHERE channel_id IN (9100001,9100002,9100003)",
        "DELETE FROM push_devices WHERE user_id IN ({ALLU})",
        "DELETE FROM user_notification_prefs WHERE user_id IN ({ALLU})",
        "DELETE FROM messages WHERE mailbox_id IN ({ALLM})",
        "DELETE FROM guest_notification_intents WHERE user_id IN ({ALLU})",
        "DELETE FROM guest_accounts WHERE user_id IN ({ALLU})",
        "DELETE FROM sessions WHERE user_id IN ({ALLU})",
        "DELETE FROM chat_mentions WHERE message_id BETWEEN 9200001 AND 9200009",
        "DELETE FROM chat_messages WHERE id BETWEEN 9200001 AND 9200009",
        "DELETE FROM chat_channel_members WHERE channel_id IN (9100001,9100002,9100003)",
        "DELETE FROM meetings WHERE id IN (9300001,9300002)",
        "DELETE FROM chat_channels WHERE id IN (9100001,9100002,9100003)",
        "DELETE FROM outbound_queue WHERE from_addr='noreply@gofree-drain.test'",
        "DELETE FROM system_config WHERE key='org.name'",
        "UPDATE users SET enabled=true WHERE id IN ({ALLU})",
    ] {
        owner.batch_execute(&fixture.render(sql)).await?;
    }
    Ok(())
}

/// Restore process-local provider settings after the test.
struct ProviderConfig(Vec<(String, Option<std::ffi::OsString>)>);

impl Drop for ProviderConfig {
    fn drop(&mut self) {
        for (key, old) in self.0.drain(..) {
            if let Some(value) = old {
                std::env::set_var(key, value);
            } else {
                std::env::remove_var(key);
            }
        }
    }
}

fn provider_config(peer: &PushPeer, s3: &FakeS3) -> Result<ProviderConfig, BoxError> {
    let root = repo_root()?;
    let fixtures = root.join("server/bins/mailctl/tests/fixtures");
    let folder = peer.dir.path();
    let sa = folder.join(format!("sa-{}.json", std::process::id()));
    std::fs::write(
        &sa,
        json!({
            "type": "service_account", "project_id": "fixture-project",
            "client_email": "synthetic@fixture.invalid", "private_key_id": "fixture-key",
            "private_key": std::fs::read_to_string(fixtures.join("smime-key.pem"))?,
            "token_uri": format!("{}/oauth/fcm", peer.url()),
        })
        .to_string(),
    )?;
    let vapid: Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures.join("push-vapid.json"))?)?;
    let proxy = peer.url();
    let host = |p: &std::path::Path| p.display().to_string();
    let mut env = Vec::new();
    let mut set = |k: &str, v: String| env.push((k.to_owned(), v));
    set(
        "VAPID_PRIVATE_KEY",
        vapid["private"].as_str().unwrap().into(),
    );
    set("APNS_CERT_PASSWORD", "synthetic".into());
    set("APNS_BUNDLE_ID", "test.fixture.app".into());
    set("HMS_APP_ID", "fixture-app".into());
    set("HMS_APP_SECRET", "synthetic-secret".into());
    set("DB_ENCRYPTION_KEY", KEY.into());
    set("MAILCTL_TEST_WEBPUSH_LOOPBACK", "1".into());
    set("MAILCTL_TEST_APNS_ADDR", format!("127.0.0.1:{}", peer.port));
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        set(name, proxy.clone());
    }
    for name in ["NO_PROXY", "no_proxy"] {
        set(name, "127.0.0.1,localhost".into());
    }
    let p12 = fixtures.join("push-apns.p12");
    let ca = fixtures.join("push-ca.pem");
    set("APNS_CERT_PATH", host(&p12));
    set("FCM_SERVICE_ACCOUNT_FILE", host(&sa));
    set("SSL_CERT_FILE", host(&ca));
    set("S3_ENDPOINT", format!("127.0.0.1:{}", s3.addr.port()));
    set("S3_BUCKET", "mailblobs".into());
    set("S3_ACCESS_KEY", "test-access".into());
    set("S3_SECRET_KEY", "test-secret".into());
    Ok(ProviderConfig(
        env.into_iter()
            .map(|(k, v)| {
                let old = std::env::var_os(&k);
                std::env::set_var(&k, v);
                (k, old)
            })
            .collect(),
    ))
}

async fn run_case(
    db: &Db,
    owner: &Client,
    fixture: &Fixture,
    peer: &PushPeer,
    s3: &FakeS3,
    case: &Case,
) -> Result<(), BoxError> {
    reset(owner, fixture).await?;
    for sql in case.seed {
        owner
            .batch_execute(&fixture.render(sql))
            .await
            .map_err(|e| format!("seed `{sql}`: {}", db_text(&e)))?;
    }
    peer.take()?;
    s3.take();
    s3.reject_puts(case.name.contains("store-fails"));
    if case.name == "push-guest-control-character" {
        owner.execute("UPDATE chat_messages SET body=body||chr(7) WHERE id=9200002 AND channel_id=9100002 AND author_id=$1",&[&fixture.ids["s"].0]).await?;
    }
    let before = rows(owner, fixture).await?;
    let (providers, _) = setjoin_push::build();
    let store = setjoin_worker_adapters::blob_store::S3Store::from_env()?;
    let worker = PushIntentDrain::new(
        WorkerPool::from_dsn(db.worker_dsn(), 2)?.with_audit_keys(KEY.into(), HMAC.into()),
        providers,
        Some(GuestDigest {
            store: Arc::new(store),
            from_addr: "noreply@gofree-drain.test".into(),
            from_name: "SetJoin".into(),
            webmail_url: "https://gofree-drain.test".into(),
        }),
    );
    worker.tick().await;
    let calls = peer.take()?;
    let puts = s3.take();
    let after = rows(owner, fixture).await?;
    check_rows(case.name, fixture, &before, &after);
    check_providers(case.name, &calls);
    check_digest(owner, case.name, &puts).await
}

fn db_text(error: &tokio_postgres::Error) -> String {
    error.as_db_error().map_or_else(
        || error.to_string(),
        |d| format!("{} ({})", d.message(), d.code().code()),
    )
}

/// Keep the complete identity and content of every fixture row separate
/// from the handful of fields that delivery may update.
struct Rows {
    devices: Vec<Value>,
    mail: Vec<Value>,
    chat: Vec<Value>,
    guests: Vec<Value>,
}
async fn rows(owner: &Client, fx: &Fixture) -> Result<Rows, BoxError> {
    async fn read(owner: &Client, sql: String) -> Result<Vec<Value>, BoxError> {
        owner
            .query(&sql, &[])
            .await?
            .iter()
            .map(|r| Ok(serde_json::from_str(r.get(0))?))
            .collect()
    }
    Ok(Rows{
        devices:read(owner,fx.render(
            "SELECT jsonb_build_object('id',id,'user',user_id,'provider',push_provider,
                'token',push_decrypt_token(push_token_enc),'revoked',revoked_at IS NOT NULL)::text
             FROM push_devices WHERE user_id IN ({ALLU}) ORDER BY id",
        )).await?,
        mail:read(owner,fx.render(
            "SELECT jsonb_build_object('id',i.id,'mailbox',i.mailbox_id,'message',i.message_id,
                'subject',m.subject,'status',i.status,'attempts',i.attempts,'error',coalesce(i.last_error,''),
                'delayed',i.next_attempt_at>now()+interval '60 seconds')::text
             FROM push_intents i LEFT JOIN messages m ON m.id=i.message_id AND m.mailbox_id=i.mailbox_id
             WHERE i.mailbox_id IN ({ALLM}) ORDER BY i.id",
        )).await?,
        chat:read(owner,fx.render(
            "SELECT jsonb_build_object('id',i.message_id,'channel',i.channel_id,'body',m.body,
               'status',i.status,'attempts',i.attempts,'error',coalesce(i.last_error,''))::text
             FROM chat_push_intents i JOIN chat_messages m ON m.id=i.message_id AND i.channel_id=m.channel_id
             WHERE i.channel_id IN (9100001,9100002,9100003) ORDER BY m.id",
        )).await?,
        guests:read(owner,fx.render(
            "SELECT jsonb_build_object('id',id,'user',user_id,'kind',kind,'ref',ref,'sent',sent_at IS NOT NULL)::text
             FROM guest_notification_intents WHERE user_id IN ({ALLU}) ORDER BY id",
        )).await?,
    })
}

fn check_rows(name: &str, fx: &Fixture, before: &Rows, after: &Rows) {
    assert_eq!(before.devices.len(), after.devices.len());
    for (seed, saved) in before.devices.iter().zip(&after.devices) {
        let mut expected = seed.clone();
        if seed["token"]
            .as_str()
            .is_some_and(|t| t.starts_with("gone-") || t.contains("?d=gone-"))
        {
            expected["revoked"] = json!(true);
        }
        assert_eq!(&expected, saved, "only unregistered devices are revoked");
    }
    assert_eq!(before.mail.len(), after.mail.len());
    for (seed, saved) in before.mail.iter().zip(&after.mail) {
        let mut expected = seed.clone();
        let (status, error, late) = match seed["subject"].as_str() {
            Some("not-due") => {
                assert_eq!(seed, saved);
                continue;
            }
            Some("retry-once") => ("pending", "fcm: HTTP 500", true),
            Some("exhausted") => ("failed", "hms rejected: 80200001", false),
            _ => ("done", "", false),
        };
        expected["status"] = json!(status);
        expected["error"] = json!(error);
        expected["attempts"] = json!(seed["attempts"].as_i64().unwrap() + 1);
        expected["delayed"] = json!(late);
        assert_eq!(&expected, saved, "mail settlement");
    }
    if name == "push-reaps" {
        assert_eq!(after.chat.len(), 2);
        assert_eq!(
            after.chat,
            before.chat[2..],
            "only expired terminal chat intents may be reaped"
        );
    } else {
        assert_eq!(before.chat.len(), after.chat.len());
        for (seed, saved) in before.chat.iter().zip(&after.chat) {
            let mut expected = seed.clone();
            expected["status"] = json!("done");
            expected["attempts"] = json!(1);
            expected["error"] = json!("");
            assert_eq!(&expected, saved, "one settlement per chat message");
        }
    }
    let eligible = before
        .guests
        .iter()
        .filter(|g| name != "push-reaps" || !matches!(g["ref"].as_str(), Some("1:1" | "3:3")))
        .collect::<Vec<_>>();
    assert_eq!(eligible.len(), after.guests.len());
    for (seed, saved) in eligible.into_iter().zip(&after.guests) {
        let mut expected = seed.clone();
        // A recently active session or a recent digest defers new items.
        if name != "push-guest-digest-store-fails"
            && seed["user"] != fx.ids["l"].0
            && seed["user"] != fx.ids["m"].0
        {
            expected["sent"] = json!(true);
        }
        assert_eq!(&expected, saved, "guest digest stamps");
    }
}

/// The peer has already checked the transport envelope and provider identity.
fn check_providers(name: &str, calls: &[Value]) {
    let mut calls = calls.iter();
    let mut expect = |call: Value| {
        assert_eq!(
            calls.next(),
            Some(&call),
            "{name}: provider request sequence"
        )
    };
    let sent = |token: &str, payload: &Value| {
        let status = if token.starts_with("gone-") {
            410
        } else if token.starts_with("fail-fcm-") {
            500
        } else {
            200
        };
        json!({"token":token,"payload":payload,"status":status})
    };
    let mail = |account: &str, id: &str, subject: &str| {
        let (sender, label) = if account == "a" {
            ("sender@x.test", "Zoë <Ünï> & \"Co\"")
        } else {
            ("s@x.test", "S")
        };
        json!({"type":"mail","actions":["archive","reply"],"mailbox":format!("gofree-drain-{account}@gofree-drain.test"),
            "messageId":format!("<{id}@gofree-drain.test>"),"subject":subject,
            "sender":{"email":sender,"name":label}})
    };
    match name {
        "push-mail-matrix" => {
            let payload = mail("a", "m1", "Hello <b>x</b> & more");
            for provider in ["apns", "fcm", "hms", "web"] {
                if matches!(provider, "hms" | "fcm") {
                    expect(json!({"oauth":provider}));
                }
                expect(sent(&format!("ok-{provider}-a"), &payload));
            }
        }
        "push-mail-failures" => {
            expect(json!({"oauth":"fcm"}));
            expect(sent("fail-fcm-d", &mail("d", "d", "retry-once")));
            for token in ["gone-apns-e", "gone-web-e"] {
                expect(sent(token, &mail("e", "e", "all-pruned")));
            }
            expect(json!({"oauth":"hms"}));
            expect(sent("fail-hms-f", &mail("f", "f", "exhausted")));
            let mixed = mail("g", "g", "success-prune-fail");
            expect(sent("ok-fcm-g", &mixed));
            expect(sent("gone-apns-g", &mixed));
            expect(json!({"oauth":"hms"}));
            expect(sent("fail-hms-g", &mixed));
        }
        "push-chat-fanout" => {
            // One notification for each mention, DM, group DM and broadcast.
            // The payload excludes the private message text. The recipient
            // sees peers' names only in group DMs.
            let mut authorized = std::collections::BTreeSet::new();
            for (channel, message, seq, recipients) in [
                (9100001, 9200002, 2, "ade"),
                (9100002, 9200004, 1, "a"),
                (9100003, 9200005, 1, "acd"),
                (9100001, 9200006, 4, "ad"),
            ] {
                for user in recipients.chars() {
                    let group = ['a', 'c', 'd', 's']
                        .into_iter()
                        .filter(|&x| x != user)
                        .map(|x| format!("User {} Name", x.to_ascii_uppercase()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let title = match channel {
                        9100001 => "general",
                        9100002 => "",
                        _ => &group,
                    };
                    let mention = message == 9200006 || (message == 9200002 && user == 'a');
                    let payload = json!({"type":"chat","channelId":channel,"channelName":title,"messageId":message,
                        "seq":seq,"mention":mention,"dedupeTag":format!("chat-{channel}"),"sender":"User S Name"});
                    let tokens: &[&str] = match user {
                        'a' => &["ok-apns-a", "ok-web-a"],
                        'c' => &["ok-hms-c"],
                        'd' => &["fail-fcm-d"],
                        'e' => &["gone-apns-e"],
                        _ => unreachable!(),
                    };
                    if matches!(user, 'c' | 'd') && authorized.insert(user) {
                        expect(json!({"oauth":if user=='c'{"hms"}else{"fcm"}}));
                    }
                    for token in tokens {
                        expect(sent(token, &payload));
                    }
                }
            }
        }
        "push-reaps"
        | "push-guest-digest"
        | "push-guest-digest-store-fails"
        | "push-guest-control-character" => {}
        _ => panic!("unknown push case {name}"),
    }
    assert!(calls.next().is_none(), "{name}: extra provider request");
}

async fn check_digest(owner: &Client, name: &str, puts: &[Value]) -> Result<(), BoxError> {
    use mailparse::MailHeaderMap;
    use sha2::{Digest, Sha256};
    let refused = name == "push-guest-digest-store-fails";
    let users: &[&str] = match name {
        "push-guest-digest" | "push-guest-control-character" => &["h", "i"],
        "push-guest-digest-store-fails" => &["h"],
        _ => &[],
    };
    assert_eq!(puts.len(), users.len(), "one object per guest digest");
    let mut queue=owner.query(
        "SELECT message_id,rcpt_addrs,status,raw_ref FROM outbound_queue WHERE from_addr='noreply@gofree-drain.test'",
        &[],
    ).await?;
    let organization = if refused {
        "your organization"
    } else {
        "Gofree <Org> & Co"
    };
    for (put, user) in puts.iter().zip(users) {
        let raw = put["body"].as_str().unwrap();
        let key = format!("digest/{:x}.eml", Sha256::digest(raw.as_bytes()));
        assert_eq!(put["path"], format!("/mailblobs/{key}"));
        assert_eq!(put["content_type"], "message/rfc822");
        let mail = mailparse::parse_mail(raw.as_bytes())?;
        let header = |key: &str| mail.headers.get_first_value(key).unwrap();
        let recipient = format!("gofree-guest-{user}@guest.test");
        assert_eq!(header("To"), format!("<{recipient}>"));
        assert_eq!(header("From"), "\"SetJoin\" <noreply@gofree-drain.test>");
        assert_eq!(header("MIME-Version"), "1.0");
        assert_eq!(header("Content-Type"), "text/plain; charset=utf-8");
        assert_eq!(header("Content-Transfer-Encoding"), "quoted-printable");
        assert_eq!(mail.headers.len(), 8);
        let id = header("Message-ID");
        let nanos = id
            .strip_prefix("<digest/")
            .and_then(|v| v.strip_suffix("@gofree-drain.test>"))
            .unwrap()
            .parse::<i64>()?;
        let date = mailparse::dateparse(&header("Date"))?;
        assert!((0..=2).contains(&(date - nanos / 1_000_000_000)));
        let mut items = vec![];
        if refused {
            items.push("New message from User S Name: \"Direct hello\"".to_owned());
        } else {
            if *user == "h" {
                let text="Hi guest, a long message with \"quotes\", tab\tand a very long tail so that the excerpt reaches one hundred characters in total, past the end";
                let short = text.chars().take(100).collect::<String>();
                items.push(format!(
                    "You were mentioned in #general by User S Name: {}",
                    json!(short)
                ));
                let control = if name == "push-guest-control-character" {
                    "\\u0007"
                } else {
                    ""
                };
                items.push(format!(
                    "New message from User S Name: \"Direct hello Zoë{control}\""
                ));
            }
            items.push("New meeting: Standup <daily> (2026-11-03 09:30 UTC)".to_owned());
            if *user == "h" {
                items.push("New meeting: Unscheduled (time not set)".to_owned());
            }
        }
        let subject = if items.len() == 1 {
            format!("New activity in {organization}")
        } else {
            format!("{} new items in {organization}", items.len())
        };
        assert_eq!(header("Subject"), subject);
        items.push(String::new());
        items.push(format!(
            "This message was sent because you have a guest account in {organization}."
        ));
        items.push("Log in to view full content: https://gofree-drain.test".into());
        let decoded = mail.get_body()?;
        assert_eq!(decoded.trim_end().lines().collect::<Vec<_>>(), items);
        if !refused {
            let idx = queue
                .iter()
                .position(|r| r.get::<_, &str>(0) == id)
                .ok_or("stored digest not queued")?;
            let row = queue.swap_remove(idx);
            assert_eq!(row.get::<_, Vec<String>>(1), [recipient]);
            assert_eq!(row.get::<_, &str>(2), "pending");
            assert_eq!(row.get::<_, &str>(3), key);
        }
    }
    assert!(queue.is_empty(), "unexpected outbound digest");
    Ok(())
}

// The durable trigger is settled before the legacy push sweep (worker-adapters,
// supervisor/legacy.rs). Mail alone cannot prove that the trigger was claimed.
use setjoin_worker_adapters::supervisor::legacy::{
    enqueue_guest_digest, LegacyJobDrainConsumer, WORK_KIND_GUEST_DIGEST,
};
use setjoin_workqueue::WorkQueue;

struct GuestTrigger<'a> {
    owner: &'a Client,
    guest: i64,
    queue: WorkQueue,
    consumer: LegacyJobDrainConsumer,
    store: &'a FakeS3,
}

impl GuestTrigger<'_> {
    async fn drain(&self) -> Result<usize, BoxError> {
        Ok(self.consumer.drain_once(&self.queue, "digest-test").await?)
    }

    async fn stamps(&self) -> Result<Vec<(i64, bool)>, BoxError> {
        Ok(self
            .owner
            .query(
                "SELECT id, sent_at IS NOT NULL FROM guest_notification_intents
                 WHERE user_id=$1 ORDER BY created_at,id",
                &[&self.guest],
            )
            .await?
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect())
    }

    async fn outbound_count(&self) -> Result<i64, BoxError> {
        Ok(self
            .owner
            .query_one(
                "SELECT count(*) FROM outbound_queue WHERE from_addr='noreply@gofree-drain.test'",
                &[],
            )
            .await?
            .get(0))
    }

    async fn pending(&self) -> Result<Option<tokio_postgres::Row>, BoxError> {
        let kind = WORK_KIND_GUEST_DIGEST;
        let dead: i64 = self
            .owner
            .query_one(
                "SELECT count(*) FROM work_dead_letters WHERE kind=$1",
                &[&kind],
            )
            .await?
            .get(0);
        assert_eq!(dead, 0, "guest trigger was dead-lettered");
        let item = self.owner.query_opt(
            "SELECT id, attempts, last_error, extract(epoch FROM (run_at-updated_at))::float8 AS delay,
                    status='pending' AND locked_by IS NULL AND lease_expires_at IS NULL AS released,
                    payload=jsonb_build_object('user_id',$2::bigint) AND max_attempts=5
                      AND idempotency_key='guest.digest:' || $2::bigint::text AS bound
               FROM work_items WHERE kind=$1",
            &[&kind, &self.guest],
        ).await?;
        if let Some(row) = &item {
            assert!(row.get::<_, bool>("released"));
            assert!(row.get::<_, bool>("bound"));
        }
        Ok(item)
    }
}

async fn with_guest_trigger(
    with_intent: bool,
    check: impl AsyncFnOnce(&GuestTrigger<'_>) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    use futures_util::FutureExt;
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("guest-digest-trigger").ok_or("missing disposable guest database")?;
    let mut owner = db.connect().await?;
    // drain_once claims by kind and its trailing sweep sees all pending push work.
    let clean: bool = owner.query_one(
        "SELECT NOT EXISTS (SELECT FROM work_items WHERE kind=$1)
            AND NOT EXISTS (SELECT FROM work_dead_letters WHERE kind=$1)
            AND NOT EXISTS (SELECT FROM guest_notification_intents)
            AND NOT EXISTS (SELECT FROM push_intents)
            AND NOT EXISTS (SELECT FROM chat_push_intents)
            AND NOT EXISTS (SELECT FROM domains WHERE name='gofree-drain.test')
            AND NOT EXISTS (SELECT FROM users WHERE username LIKE 'gofree-drain-%')
            AND NOT EXISTS (SELECT FROM mailboxes WHERE email LIKE '%@gofree-drain.test')
            AND NOT EXISTS (SELECT FROM system_config WHERE key='org.name')
            AND NOT EXISTS (SELECT FROM chat_channels WHERE id IN (9100001,9100002,9100003))
            AND NOT EXISTS (SELECT FROM chat_messages WHERE id BETWEEN 9200001 AND 9200009)
            AND NOT EXISTS (SELECT FROM meetings WHERE id IN (9300001,9300002))
            AND NOT EXISTS (SELECT FROM outbound_queue WHERE from_addr='noreply@gofree-drain.test')",
        &[&WORK_KIND_GUEST_DIGEST],
    ).await?.get(0);
    assert!(clean, "guest digest fixture requires isolated work queues");
    let peer = PushPeer::start()?;
    let store = FakeS3::start().await;
    let _config = provider_config(&peer, &store)?;
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 2)?.with_audit_keys(KEY.into(), HMAC.into());
    let push = PushIntentDrain::new(
        pool.clone(),
        setjoin_push::build().0,
        Some(GuestDigest {
            store: Arc::new(setjoin_worker_adapters::blob_store::S3Store::from_env()?),
            from_addr: "noreply@gofree-drain.test".into(),
            from_name: "SetJoin".into(),
            webmail_url: "https://gofree-drain.test".into(),
        }),
    );
    let fixture = fixture(&owner, peer.url()).await?;
    let guest = fixture.ids["h"].0;
    let result = std::panic::AssertUnwindSafe(async {
        let seed = CASES
            .iter()
            .find(|c| c.name == "push-guest-digest-store-fails")
            .unwrap()
            .seed;
        let (intent, setup) = seed.split_last().unwrap();
        assert!(intent.starts_with("INSERT INTO guest_notification_intents"));
        for sql in setup {
            owner.batch_execute(&fixture.render(sql)).await?;
        }
        if with_intent {
            owner.batch_execute(&fixture.render(intent)).await?;
        }
        let subject = GuestTrigger {
            owner: &owner,
            guest,
            queue: WorkQueue::new(pool),
            consumer: LegacyJobDrainConsumer::new(None, None, Some(Arc::new(push))),
            store: &store,
        };
        check(&subject).await?;
        assert!(
            peer.take()?.is_empty(),
            "a digest must not send a device push"
        );
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    // Run both scoped queue cleanups even when an assertion panics or a query fails.
    let scope: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&WORK_KIND_GUEST_DIGEST, &guest];
    let live = owner.execute(
        "DELETE FROM work_items WHERE kind=$1 AND payload=jsonb_build_object('user_id',$2::bigint)
         AND idempotency_key='guest.digest:' || $2::bigint::text",
        scope,
    ).await;
    let dead = owner.execute(
        "DELETE FROM work_dead_letters WHERE kind=$1 AND payload=jsonb_build_object('user_id',$2::bigint)
         AND idempotency_key='guest.digest:' || $2::bigint::text",
        scope,
    ).await;
    reset(&owner, &fixture).await?;
    // V085 checks for a primary mailbox at commit while its owner still exists.
    let cleanup = owner.transaction().await?;
    let users: Vec<i64> = fixture.ids.values().map(|(user, _)| *user).collect();
    cleanup
        .execute(
            "DELETE FROM mailboxes WHERE domain_id=$1 AND user_id=ANY($2)",
            &[&fixture.domain, &users],
        )
        .await?;
    cleanup
        .execute(
            "DELETE FROM users WHERE domain_id=$1 AND id=ANY($2)",
            &[&fixture.domain, &users],
        )
        .await?;
    cleanup
        .execute(
            "DELETE FROM domains WHERE id=$1 AND name='gofree-drain.test'",
            &[&fixture.domain],
        )
        .await?;
    cleanup.commit().await?;
    live?;
    dead?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn guest_trigger_coalesces_and_completes_empty() -> Result<(), BoxError> {
    with_guest_trigger(false, async |t| {
        assert!(t.stamps().await?.is_empty());
        let first = enqueue_guest_digest(&t.queue, t.guest).await?;
        assert!(!first.coalesced);
        let next = enqueue_guest_digest(&t.queue, t.guest).await?;
        assert!(next.coalesced);
        assert_eq!(
            next.id, first.id,
            "duplicate enqueue must reuse the live trigger"
        );
        assert_eq!(t.pending().await?.unwrap().get::<_, i64>("id"), first.id);

        assert_eq!(t.drain().await?, 1);
        assert!(t.pending().await?.is_none());
        assert_eq!(t.drain().await?, 0);
        assert!(t.store.take().is_empty());
        assert!(t.stamps().await?.is_empty());
        assert_eq!(t.outbound_count().await?, 0);
        Ok(())
    })
    .await
}

impl GuestTrigger<'_> {
    async fn assert_sent(&self, count: usize) -> Result<(), BoxError> {
        use mailparse::MailHeaderMap;
        use sha2::{Digest, Sha256};

        let puts = self.store.take();
        assert_eq!(puts.len(), 1, "one stored digest");
        let raw = puts[0]["body"].as_str().unwrap();
        let reference = format!("digest/{:x}.eml", Sha256::digest(raw.as_bytes()));
        assert_eq!(puts[0]["path"], format!("/mailblobs/{reference}"));
        assert_eq!(puts[0]["content_type"], "message/rfc822");
        let mail = mailparse::parse_mail(raw.as_bytes())?;
        let header = |name| mail.headers.get_first_value(name).unwrap();
        assert_eq!(header("To"), "<gofree-guest-h@guest.test>");
        assert_eq!(header("From"), "\"SetJoin\" <noreply@gofree-drain.test>");
        assert_eq!(header("Content-Type"), "text/plain; charset=utf-8");
        assert_eq!(header("Content-Transfer-Encoding"), "quoted-printable");
        let subject = if count == 1 {
            "New activity in your organization".to_owned()
        } else {
            format!("{count} new items in your organization")
        };
        assert_eq!(header("Subject"), subject);
        let mut lines = vec!["New message from User S Name: \"Direct hello\""; count];
        lines.extend([
            "",
            "This message was sent because you have a guest account in your organization.",
            "Log in to view full content: https://gofree-drain.test",
        ]);
        assert_eq!(
            mail.get_body()?.trim_end().lines().collect::<Vec<_>>(),
            lines
        );
        let row = self
            .owner
            .query_one(
                "SELECT message_id,rcpt_addrs,status,raw_ref FROM outbound_queue
                 WHERE from_addr='noreply@gofree-drain.test'",
                &[],
            )
            .await?;
        assert_eq!(row.get::<_, &str>(0), header("Message-ID"));
        assert_eq!(row.get::<_, Vec<String>>(1), ["gofree-guest-h@guest.test"]);
        assert_eq!(row.get::<_, &str>(2), "pending");
        assert_eq!(row.get::<_, &str>(3), reference);
        Ok(())
    }
}

#[tokio::test]
async fn guest_trigger_retries_a_refused_digest() -> Result<(), BoxError> {
    with_guest_trigger(true, async |t| {
        let original = t.stamps().await?;
        assert_eq!(original.len(), 1);
        assert!(!original[0].1);
        let receipt = enqueue_guest_digest(&t.queue, t.guest).await?;
        assert!(!receipt.coalesced);
        t.store.reject_puts(true);
        assert_eq!(t.drain().await?, 1);
        // One non-retryable PUT per attempt: the durable drain and the legacy sweep.
        let refused = t.store.take();
        assert_eq!(refused.len(), 2);
        for put in &refused {
            check_digest(
                t.owner,
                "push-guest-digest-store-fails",
                std::slice::from_ref(put),
            )
            .await?;
        }
        assert_eq!(t.stamps().await?, original);
        let item = t
            .pending()
            .await?
            .expect("refusal must preserve the trigger");
        assert_eq!(item.get::<_, i64>("id"), receipt.id);
        assert_eq!(item.get::<_, i32>("attempts"), 1);
        assert_eq!(
            item.get::<_, &str>("last_error"),
            "guest-digest: send failed"
        );
        assert!((2.5..=5.0).contains(&item.get::<_, f64>("delay")));

        t.store.reject_puts(false);
        assert!(t.queue.expedite(receipt.id).await?);
        assert_eq!(
            t.drain().await?,
            1,
            "recovery must claim the durable trigger"
        );
        assert!(
            t.pending().await?.is_none(),
            "the recovered trigger must settle"
        );
        assert_eq!(t.stamps().await?, [(original[0].0, true)]);
        t.assert_sent(1).await?;
        assert_eq!(t.drain().await?, 0);
        assert!(t.store.take().is_empty());
        assert_eq!(t.outbound_count().await?, 1);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn guest_trigger_continues_at_fifty_and_defers_while_throttled() -> Result<(), BoxError> {
    with_guest_trigger(true, async |t| {
        // Give the same synthetic DM 51 independently ordered notification intents.
        let more = t
            .owner
            .execute(
                "INSERT INTO guest_notification_intents(user_id, kind, ref, created_at)
             SELECT user_id,kind,ref,created_at + n * interval '1 second'
             FROM guest_notification_intents CROSS JOIN generate_series(1,50) AS step(n)
             WHERE user_id=$1 AND sent_at IS NULL",
                &[&t.guest],
            )
            .await?;
        assert_eq!(more, 50);
        let mut stamps = t.stamps().await?;
        assert_eq!(stamps.len(), 51);
        assert!(stamps.iter().all(|(_, sent)| !sent));

        let first = enqueue_guest_digest(&t.queue, t.guest).await?;
        assert!(!first.coalesced);
        assert_eq!(t.drain().await?, 1);
        for (_, sent) in &mut stamps[..50] {
            *sent = true;
        }
        assert_eq!(
            t.stamps().await?,
            stamps,
            "only the first fifty intents should settle"
        );
        t.assert_sent(50).await?;
        let successor = t.pending().await?.expect("missing continuation");
        let id = successor.get::<_, i64>("id");
        assert_ne!(id, first.id);
        assert_eq!(successor.get::<_, i32>("attempts"), 0);
        let duplicate = enqueue_guest_digest(&t.queue, t.guest).await?;
        assert!(duplicate.coalesced);
        assert_eq!(duplicate.id, id);

        assert_eq!(t.drain().await?, 1);
        let deferred = t
            .pending()
            .await?
            .expect("recent delivery must defer the continuation");
        assert_eq!(deferred.get::<_, i64>("id"), id);
        assert_eq!(deferred.get::<_, i32>("attempts"), 1);
        assert_eq!(deferred.get::<_, f64>("delay"), 10.0);
        assert_eq!(
            deferred.get::<_, &str>("last_error"),
            "guest digest deferred (active, throttled, or locked)"
        );
        assert_eq!(t.stamps().await?, stamps);
        assert!(t.store.take().is_empty());
        assert_eq!(t.outbound_count().await?, 1);
        Ok(())
    })
    .await
}
