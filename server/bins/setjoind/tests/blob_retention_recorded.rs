//! Seed + real PUT + cleanup ticks: WORM producer/consumer handoff at S3/DB seams.
use crate::common;
use http_body_util::BodyExt;
use hyper::{Method, Request, Response};
use serde::Deserialize;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    blobs::{BlobCommands, BlobRoute},
    TrustedProxies,
};
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::{recovery_worker::S3Store, supervisor::worm::WormArmConsumer};
use setjoin_workqueue::WorkQueue;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

const PAYLOAD: &str = "blobs3 retry payload";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, PartialEq)]
enum Operation {
    Stage,
    Promote,
    Cleanup,
    Retain(u16),
}
use Operation::*;

#[derive(Default)]
struct Peer {
    objects: BTreeMap<String, bool>,
    operations: Vec<Operation>,
    retention_calls: usize,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Retention {
    mode: String,
    retain_until_date: String,
}

struct Env(Vec<(&'static str, Option<std::ffi::OsString>)>);
impl Env {
    fn worm() -> Self {
        let mut old = vec![];
        for (key, value) in [("WORM_MODE", "governance"), ("WORM_RETENTION_DAYS", "30")] {
            old.push((key, std::env::var_os(key)));
            std::env::set_var(key, value);
        }
        Self(old)
    }
}
impl Drop for Env {
    fn drop(&mut self) {
        for (k, v) in self.0.drain(..) {
            if let Some(v) = v {
                std::env::set_var(k, v)
            } else {
                std::env::remove_var(k)
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worm_put_retry_is_drained_by_blob_cleanup() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    let _env = Env::worm();
    let Some(db) = Db::for_case("blobs3-retention") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    // The worker scans these entire queues: isolate its seed in our disposable DB.
    owner.batch_execute("DELETE FROM orphaned_message_blobs; DELETE FROM blobs WHERE NOT public.blob_has_live_reference(sha256); DELETE FROM work_items WHERE kind IN ('blob.worm_arm','blob.promote_recover','blob.promote_verify'); DELETE FROM work_dead_letters WHERE kind IN ('blob.worm_arm','blob.promote_recover','blob.promote_verify')").await?;
    let account = fixture::account(&owner, "blobs3-retention").await?;
    let hash = format!("{:x}", Sha256::digest(PAYLOAD.as_bytes()));
    let peer = Arc::new(Mutex::new(Peer::default()));
    let state = peer.clone();
    let expected_hash = hash.clone();
    let endpoint=common::fake_upstream(move |mut request|{
        let state=state.clone();let hash=expected_hash.clone();
        async move{
            let body=request.body_mut().collect().await.unwrap().to_bytes();
            if request.uri().query()==Some("location="){return Response::new(common::full("<LocationConstraint>us-east-1</LocationConstraint>"));}
            if request.method()==Method::GET && request.uri().query().is_some_and(|q| q.contains("versions")){
                return Response::builder().status(501).header("content-type","application/xml").body(common::full("<Error><Code>NotImplemented</Code><Message>versioning disabled</Message></Error>")).unwrap();
            }
            if request.uri().path().contains(".cond-delete-probe-"){
                let status = if request.method()==Method::DELETE { 204 } else { 200 };
                return Response::builder().status(status).body(common::full("")).unwrap();
            }
            let signed=common::s3::observe(&request,&body).expect("independent SigV4 verification");
            assert_eq!(signed["signature_valid"],true);
            let key=request.uri().path().strip_prefix("/mailblobs/").unwrap();
            let mut peer=state.lock().unwrap();
            if request.method()==Method::GET&&request.uri().query()==Some("retention="){
                return Response::builder().status(404).header("content-type","application/xml").body(common::full("<Error><Code>NoSuchObjectLockConfiguration</Code><Message>not set</Message></Error>")).unwrap();
            }
            if request.method()==Method::PUT&&request.uri().query()==Some("retention="){
                assert_eq!(key,hash);assert!(peer.objects.contains_key(key));
                let retention:Retention=quick_xml::de::from_reader(body.as_ref()).unwrap();
                let until=retention.retain_until_date.parse::<jiff::Timestamp>().unwrap();
                let seconds=until.duration_since(jiff::Timestamp::now()).as_secs();
                assert!((30*86400-300..=30*86400+300).contains(&seconds));
                peer.retention_calls+=1;
                let status=if peer.retention_calls>2{200}else{403};
                assert_eq!(retention.mode,"GOVERNANCE");
                assert!(!request.headers().contains_key("x-amz-bypass-governance-retention"));
                peer.operations.push(Retain(status));
                if status==403{return Response::builder().status(403).header("content-type","application/xml").body(common::full("<Error><Code>AccessDenied</Code><Message>retention refused</Message></Error>")).unwrap();}
                return Response::new(common::full(""));
            }
            if request.method()==Method::PUT&&key.starts_with("tmp/blob-upload/"){
                assert_eq!(key.len(),48);assert!(key[16..].bytes().all(|v|v.is_ascii_hexdigit()));
                assert_eq!(signed["body"]["sha256"],hash);assert_eq!(signed["body"]["length"],PAYLOAD.len());
                assert_eq!(request.headers()["content-type"],"text/plain");
                peer.objects.insert(key.to_owned(),true);
                peer.operations.push(Stage);
                return Response::builder().header("etag","\"temp-etag\"").body(common::full("")).unwrap();
            }
            if request.method()==Method::PUT&&key==hash&&request.headers().contains_key("x-amz-copy-source"){
                assert!(signed["signed_headers"].as_str().unwrap().split(';').any(|v|v=="x-amz-copy-source"));
                let source=request.headers()["x-amz-copy-source"].to_str().unwrap().trim_start_matches('/').strip_prefix("mailblobs/").unwrap();
                assert!(peer.objects.contains_key(source));
                peer.objects.insert(key.to_owned(),true);
                peer.operations.push(Promote);
                return Response::builder().header("content-type","application/xml").body(common::full("<CopyObjectResult><LastModified>2026-10-31T00:00:00Z</LastModified><ETag>\"canonical\"</ETag></CopyObjectResult>")).unwrap();
            }
            if request.method()==Method::DELETE&&key.starts_with("tmp/blob-upload/"){
                assert!(peer.objects.remove(key).is_some());
                peer.operations.push(Cleanup);
                return Response::builder().status(204).body(common::full("")).unwrap();
            }
            panic!("unexpected fake S3 operation {} {}",request.method(),request.uri());
        }
    }).await;
    let store = Arc::new(S3Store::new(
        &format!("http://{endpoint}"),
        "mailblobs",
        "test-access",
        "test-secret",
    )?);
    let worker = WorkerPool::from_dsn(db.worker_dsn(), 4)?;
    let work_queue = WorkQueue::new(worker.clone());
    let worm_consumer = WormArmConsumer::new(store.clone());
    let result=async{
        let audit_before: i64=owner.query_one("SELECT count(*) FROM admin_audit_log WHERE user_id=$1",&[&account.user]).await?.get(0);
        let mut notify=db.listen(&format!("tag:{}",account.mailbox)).await?;

        let app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)?;
        let route = BlobRoute(Arc::new(BlobCommands {
            tx_factory: common::tx_factory_with(&app, &worker),
            exec: app,
            worker_exec: worker,
            keys: common::recovery_keys(),
            issuer: "mailserver".into(),
            store: store.clone(),
        }));
            let gateway=Gateway::new(Config{trusted_proxies:TrustedProxies::parse("")?,upstream_header_timeout:setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,edge_limit:None},RouteTable::default().with(route))?;
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let address=listener.local_addr()?;let task=tokio::spawn(gateway.serve(listener));
            let response=common::send(address,Request::put(format!("/api/blobs/{hash}")).header("host","mail.test").header("origin","http://mail.test").header("content-type","text/plain").header("authorization",format!("Bearer {}",common::recovery_token(account.user))).body(common::full(PAYLOAD))?).await;
            let status=response.status().as_u16();let body=String::from_utf8(common::body_bytes(response).await.to_vec())?;
            let metrics=common::send(address,Request::get("/_gateway/metrics").body(common::full(""))?).await;
            let metrics=String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
            task.abort();let _=task.await;
            if !setjoin_conformance::active_metrics(&metrics){return Err(format!("invalid host metrics {metrics}").into());}

        assert_eq!(status, 201);
        assert!(body.is_empty());
        assert_eq!(peer.lock().unwrap().operations, [Stage, Promote, Cleanup, Retain(403)]);
        // The inline attempt failed. The first worker pass fails once more,
        // the second succeeds, and later passes must find no duplicate work.
        for expected in [1,1,0,0] {
            let claimed = worm_consumer.drain_once(&work_queue, "worm-retry", Some(std::time::Duration::ZERO)).await?;
            assert_eq!(claimed, expected);
        }
        let ledger = owner.query_one(
            "SELECT b.content_type,b.minio_ref,b.size_bytes::bigint,c.size_bytes,u.charged_bytes,
                    b.created_at IS NOT NULL AND c.charged_at IS NOT NULL AND u.updated_at IS NOT NULL,
                    g.worm_locked_until BETWEEN now()+interval '30 days - 5 minutes' AND now()+interval '30 days 5 minutes'
             FROM blobs b JOIN blob_user_charges c ON c.blob_sha256=b.sha256
             JOIN blob_user_usage u ON u.user_id=c.user_id
             JOIN blob_gc_state g ON g.blob_sha256=b.sha256
             WHERE b.sha256=$1 AND c.user_id=$2", &[&hash,&account.user],
        ).await?;
        assert_eq!(ledger.get::<_,&str>(0),"text/plain");
        assert_eq!(ledger.get::<_,&str>(1),format!("mailblobs/{hash}"));
        for column in 2..=4 {
            assert_eq!(ledger.get::<_,i64>(column), PAYLOAD.len() as i64);
        }
        assert!(ledger.get::<_,bool>(5));
        assert!(ledger.get::<_,bool>(6), "lock horizon must match S3");
        for table in ["work_items","work_dead_letters"] {
            let sql=format!("SELECT 1 FROM {table} WHERE kind='blob.worm_arm'");
            assert!(owner.query(&sql,&[]).await?.is_empty(), "unexpected row in {table}");
        }
        let state:i64=owner.query_one("SELECT jmap_email_state FROM mailboxes WHERE id=$1 AND user_id=$2",&[&account.mailbox,&account.user]).await?.get(0);
        let audit_after:i64=owner.query_one("SELECT count(*) FROM admin_audit_log WHERE user_id=$1",&[&account.user]).await?.get(0);
        if audit_before!=audit_after{return Err("WORM PUT/ticks unexpectedly wrote audit".into());}
        let notifications=notify.drain(&owner).await?;
        let peer=peer.lock().unwrap();

        assert_eq!(state,0);
        assert!(notifications.is_empty());
        assert_eq!(peer.operations,[Stage,Promote,Cleanup,Retain(403),Retain(403),Retain(200)]);
        assert_eq!(peer.objects.len(),1);
        assert!(peer.objects.contains_key(&hash));
        Ok(())
    }.await;
    owner
        .batch_execute("DELETE FROM work_items WHERE kind='blob.worm_arm'; DELETE FROM work_dead_letters WHERE kind='blob.worm_arm'")
        .await?;
    owner
        .execute("DELETE FROM blobs WHERE sha256=$1", &[&hash])
        .await?;
    common::remove_blob_account(&owner, &account).await?;
    result
}
