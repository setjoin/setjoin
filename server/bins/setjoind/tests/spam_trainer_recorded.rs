//! Feed production collector notifications while the object service records
//! signed downloads and, for stale-save cases, races the database write.
use crate::common;
#[path = "../../../tests/conformance/spam-trainer/reference.rs"]
mod reference;
use crate::common::BoxError;
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use reference::{SparseModel, WIDTH};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::{blob_store::S3Store, spam_trainer::SpamTrainer};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};

const USER: i64 = 9451001;
const MAILBOX: i64 = 9451101;
const DOMAIN: i64 = 9451201;
const MESSAGE: i64 = 9451301;
const RAW:&str="From: sender@example.test\r\nSubject: FREE OFFER\r\n\r\nClick free prize https://shop.example.test/offer now!";
fn event(user: i64, message: i64, spam: bool) -> String {
    json!({"user_id":user,"message_id":message,"is_spam":spam}).to_string()
}
struct Peer {
    endpoint: String,
    seen: Arc<Mutex<Vec<Value>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}
impl Peer {
    async fn start(
        owner: Arc<tokio_postgres::Client>,
        mutation: &str,
        status: u16,
        modified: &'static str,
    ) -> Result<Self, BoxError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let calls = seen.clone();
        let mutation = mutation.to_string();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {_=&mut stopped=>break,v=listener.accept()=>v};
                let Ok((stream, _)) = accepted else { break };
                let calls = calls.clone();
                let owner = owner.clone();
                let mutation = mutation.clone();
                // One request per connection; production clients close their response before the next GET.
                let service = service_fn(move |request: Request<Incoming>| {
                    let calls = calls.clone();
                    let owner = owner.clone();
                    let mutation = mutation.clone();
                    async move {
                        let checked =
                            common::s3::observe(&request, &[]).expect("signed S3 request");
                        // A 206 is unsolicited even when its range spans the whole object.
                        assert!(!request.headers().contains_key("range"));
                        calls.lock().unwrap().push(json!({"method":checked["method"],"uri":checked["uri"],"body":checked["body"],"scope":checked["scope"],"signature_valid":checked["signature_valid"]}));
                        if !mutation.is_empty() {
                            owner.batch_execute(&mutation).await.unwrap();
                        }
                        let body = if status == 404 {
                            "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>"
                        } else {
                            RAW
                        };
                        let mut response = Response::builder()
                            .status(status)
                            .header("Content-Length", body.len())
                            .header("Last-Modified", modified)
                            .header("ETag", "\"oracle\"")
                            .header("Connection", "close");
                        if status == 206 {
                            response = response.header(
                                "Content-Range",
                                format!("bytes 0-{}/{}", body.len() - 1, body.len()),
                            );
                        }
                        Ok::<_, Infallible>(
                            response
                                .body(Full::new(bytes::Bytes::from_static(body.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
        Ok(Self {
            endpoint,
            seen,
            stop: Some(stop),
            task,
        })
    }
    async fn close(mut self) -> Vec<Value> {
        let _ = self.stop.take().unwrap().send(());
        self.task.await.unwrap();
        self.seen.lock().unwrap().clone()
    }
}

async fn seed(c: &tokio_postgres::Client) -> Result<fixture::Account, BoxError> {
    c.batch_execute(&format!("BEGIN; INSERT INTO domains(id,name,is_local) VALUES({DOMAIN},'mailsec3b-oracle.test',true); INSERT INTO users(id,username,domain_id,email,display_name,password_hash) VALUES({USER},'trainer@mailsec3b-oracle.test',{DOMAIN},'trainer@mailsec3b-oracle.test','trainer','x'); INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary) VALUES({MAILBOX},{USER},{DOMAIN},'trainer@mailsec3b-oracle.test','trainer','personal',true); COMMIT;")).await?;
    c.batch_execute(&format!("INSERT INTO messages(id,mailbox_id,folder_id,message_id,subject,from_addr,size_bytes,thread_id,raw_ref,received_at) VALUES({MESSAGE},{MAILBOX},(SELECT id FROM tags WHERE mailbox_id={MAILBOX} AND name='Inbox'),'<spam-trainer@oracle.test>','spam','sender@example.test',100,'spam-trainer','inbound/raw','2026-11-01');")).await?;
    Ok(fixture::Account {
        domain: DOMAIN,
        user: USER,
        mailbox: MAILBOX,
        inbox: 0,
        label: 0,
        two_labels: MESSAGE,
        inbox_only: MESSAGE,
    })
}

const CASES: &[&str] = &[
    "cold",
    "warm",
    "placeholder",
    "disabled",
    "corrupt",
    "foreign-seal",
    "negative-n",
    "nan",
    "foreign-message",
    "missing-message",
    "missing-object",
    "inline",
    "flip-cancels",
    "same-label-deduplicates",
    "malformed",
    "empty-features",
    "reset-fence",
    "disable-fence",
    "competing-save-fence",
    "cold-disable-fence",
    "cold-competing-fence",
    "batch-overflow",
    "warm-statistics",
    "partial-object",
    "invalid-object-date",
    "unexpected-object-status",
    "legacy-object-date",
];

async fn prepare(c: &tokio_postgres::Client, name: &str) -> Result<(), BoxError> {
    c.execute("DELETE FROM user_spam_model WHERE user_id=$1", &[&USER])
        .await?;
    c.execute(
        "UPDATE messages SET raw_ref='inbound/raw' WHERE id=$1 AND mailbox_id=$2",
        &[&MESSAGE, &MAILBOX],
    )
    .await?;
    if matches!(
        name,
        "warm"
            | "warm-statistics"
            | "disabled"
            | "foreign-seal"
            | "negative-n"
            | "nan"
            | "reset-fence"
            | "disable-fence"
            | "competing-save-fence"
    ) {
        let bytes = initial_model(name);
        c.execute("INSERT INTO user_spam_model(user_id,model_bytes,sample_count,trained_at,disabled) VALUES($1,$2,7,'2026-01-01',$3)", &[&USER, &bytes, &(name=="disabled")]).await?;
    } else if matches!(name, "placeholder" | "corrupt") {
        let bytes = initial_model(name);
        c.execute(
            "INSERT INTO user_spam_model(user_id,model_bytes,sample_count) VALUES($1,$2,0)",
            &[&USER, &bytes],
        )
        .await?;
    }
    if name == "warm-statistics" {
        c.execute("UPDATE user_spam_model SET fp_count=11,fn_count=13,classified_count=17 WHERE user_id=$1", &[&USER]).await?;
    }
    if matches!(name, "inline" | "empty-features") {
        let raw = if name == "inline" {
            RAW
        } else {
            "Message-Id:\nDate:\n\n"
        };
        c.execute(
            "UPDATE messages SET raw_ref=$1 WHERE id=$2 AND mailbox_id=$3",
            &[&raw, &MESSAGE, &MAILBOX],
        )
        .await?;
    }
    if name == "batch-overflow" {
        c.batch_execute(&format!("INSERT INTO messages(id,mailbox_id,folder_id,message_id,subject,from_addr,size_bytes,thread_id,raw_ref,received_at) SELECT {MESSAGE}+100+i,{MAILBOX},(SELECT id FROM tags WHERE mailbox_id={MAILBOX} AND name='Inbox'),'<spam-'||i||'@oracle.test>','spam','sender@example.test',100,'spam-trainer','inbound/raw','2026-11-01'::timestamptz FROM generate_series(1,101) i;")).await?;
    }
    Ok(())
}

fn mutation(name: &str) -> String {
    match name {
        "reset-fence" => format!("DELETE FROM user_spam_model WHERE user_id={USER}"),
        "disable-fence" => format!("UPDATE user_spam_model SET disabled=true WHERE user_id={USER}"),
        "competing-save-fence" => {
            format!("UPDATE user_spam_model SET model_bytes='\\x1234' WHERE user_id={USER}")
        }
        "cold-disable-fence" => format!(
            "INSERT INTO user_spam_model(user_id,model_bytes,disabled) VALUES({USER},'\\x',true)"
        ),
        "cold-competing-fence" => {
            format!("INSERT INTO user_spam_model(user_id,model_bytes) VALUES({USER},'\\x1234')")
        }
        _ => String::new(),
    }
}

fn payloads(name: &str) -> Vec<String> {
    let base = event(
        if name == "foreign-message" {
            USER + 1
        } else {
            USER
        },
        if name == "missing-message" {
            MESSAGE + 1
        } else {
            MESSAGE
        },
        name != "warm",
    );
    match name {
        "batch-overflow" => (1..=101)
            .map(|i| event(USER, MESSAGE + 100 + i, true))
            .collect(),
        "flip-cancels" => vec![base, event(USER, MESSAGE, false)],
        "same-label-deduplicates" => vec![base.clone(), base],
        "malformed" => vec!["{".into(), "{\"user_id\":\"bad\"}".into()],
        _ => vec![base],
    }
}

async fn advance(db: &Db, peer: &Peer, name: &str) -> Result<(), BoxError> {
    let payloads = payloads(name);
    let store = S3Store::new(&peer.endpoint, "mail", "test-access", "test-secret")?
        .with_region("us-east-1".into());
    let mut trainer = SpamTrainer::new(WorkerPool::from_dsn(db.worker_dsn(), 2)?, Some(store));
    for p in &payloads {
        trainer.on_notification(p);
    }
    trainer.tick().await;
    if name == "batch-overflow" {
        trainer.tick().await;
    }
    Ok(())
}

// The single message activates exactly these 21 features. Because each is
// present once per example and no two collide, all trained coordinates
// have the same scalar weight, cumulative gradient and sum of squares.
const FEATURES: [&str; 21] = [
    "from:sender@example.test",
    "s:free",
    "s:offer",
    "allcaps",
    "url:example.test",
    "path:offer",
    "w:click",
    "w:free",
    "w:prize",
    "w:https",
    "w:shop",
    "w:example",
    "w:test",
    "w:offer",
    "w:now",
    "susp:click",
    "susp:free",
    "susp:prize",
    "susp:offer",
    "miss:mid",
    "miss:date",
];
fn sealed(labels: &[bool]) -> Vec<u8> {
    let mut model = SparseModel::new(USER, FEATURES.map(str::as_bytes), 0.0);
    for &label in labels {
        model.learn(label);
    }
    model.seal()
}

fn initial_model(name: &str) -> Vec<u8> {
    if name == "corrupt" {
        return vec![1, 2];
    }
    if name == "placeholder" {
        return vec![];
    }
    let mut bytes = sealed(&[true]);
    match name {
        "foreign-seal" => bytes[4] ^= 1,
        "negative-n" => {
            bytes[16 + 16 * WIDTH..24 + 16 * WIDTH].copy_from_slice(&(-1_f64).to_le_bytes())
        }
        "nan" => bytes[16..24].copy_from_slice(&f64::NAN.to_le_bytes()),
        _ => {}
    }
    bytes
}

async fn check_model(
    c: &tokio_postgres::Client,
    name: &str,
    io: Vec<Value>,
) -> Result<(), BoxError> {
    let fetches = match name {
        "disabled" | "corrupt" | "foreign-seal" | "negative-n" | "nan" | "foreign-message"
        | "missing-message" | "inline" | "flip-cancels" | "malformed" | "empty-features" => 0,
        "batch-overflow" => 101,
        _ => 1,
    };
    assert_eq!(io.len(), fetches, "{name}: unexpected GET count");
    for call in io {
        assert_eq!(call["method"], "GET");
        assert_eq!(call["uri"], "/mail/inbound/raw");
        assert_eq!(
            call["scope"],
            "test-access/<date>/us-east-1/s3/aws4_request"
        );
        assert_eq!(call["signature_valid"], true);
        assert_eq!(call["body"], "");
    }
    let row=c.query_opt(
        "SELECT model_bytes,sample_count,disabled,trained_at>'2026-01-02',fp_count,fn_count,classified_count
         FROM user_spam_model WHERE user_id=$1", &[&USER]
    ).await?;
    let (expected, samples, disabled, fresh) = match name {
        "flip-cancels"
        | "foreign-message"
        | "invalid-object-date"
        | "malformed"
        | "missing-message"
        | "missing-object"
        | "partial-object"
        | "reset-fence"
        | "unexpected-object-status" => {
            assert!(row.is_none(), "{name}: unexpected model write");
            return Ok(());
        }
        "disabled" | "disable-fence" => (initial_model(name), 7, true, false),
        "nan" | "negative-n" | "foreign-seal" => (initial_model(name), 7, false, false),
        "corrupt" => (initial_model(name), 0, false, true),
        "cold-disable-fence" => (vec![], 0, true, true),
        "cold-competing-fence" => (vec![0x12, 0x34], 0, false, true),
        "competing-save-fence" => (vec![0x12, 0x34], 7, false, false),
        "warm" | "warm-statistics" => (sealed(&[true, name == "warm-statistics"]), 8, false, true),
        "empty-features" => (sealed(&[]), 1, false, true),
        "batch-overflow" => (sealed(&[true; 101]), 101, false, true),
        "cold" | "same-label-deduplicates" | "inline" | "legacy-object-date" | "placeholder" => {
            (sealed(&[true]), 1, false, true)
        }
        _ => panic!("unclassified trainer case {name}"),
    };
    let row = row.ok_or_else(|| format!("{name}: missing model"))?;
    let bytes = row.get::<_, &[u8]>(0);
    assert!(
        bytes == expected,
        "{name}: sealed model differs at byte {:?}",
        bytes.iter().zip(&expected).position(|(a, b)| a != b)
    );
    assert_eq!(
        row.get::<_, i32>(1),
        samples,
        "{name}: count messages rather than flushes"
    );
    assert_eq!(row.get::<_, bool>(2), disabled, "{name}");
    assert_eq!(row.get::<_, bool>(3), fresh, "{name}");
    let stats = if name == "warm-statistics" {
        [11_i64, 13, 17]
    } else {
        [0, 0, 0]
    };
    for (column, value) in (4..=6).zip(stats) {
        assert_eq!(
            row.get::<_, i64>(column),
            value,
            "{name}: classification counters changed"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spam_trainer_seed_plus_one_tick() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("spam-trainer") else {
        return Ok(());
    };
    let owner = Arc::new(db.connect().await?);
    let account = seed(&owner).await?;
    let result = async {
        for &name in CASES {
            prepare(&owner, name).await?;
            let status = match name {
                "missing-object" => 404,
                "partial-object" => 206,
                "unexpected-object-status" => 204,
                _ => 200,
            };
            let modified = match name {
                "invalid-object-date" => "invalid",
                "legacy-object-date" => "Mon, 2 Nov 26 0:00:00,123 GMT",
                _ => "Mon, 02 Nov 2026 00:00:00 GMT",
            };
            let peer = Peer::start(owner.clone(), &mutation(name), status, modified).await?;
            let advanced = advance(&db, &peer, name).await;
            let io = peer.close().await;
            advanced?;
            check_model(&owner, name, io).await?;
        }
        Ok::<_, BoxError>(())
    }
    .await;
    fixture::remove(&owner, &account).await?;
    result
}
