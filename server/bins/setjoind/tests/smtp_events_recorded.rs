//! Frozen Go SMTP delivery events replay through the shared gateway Dispatcher.
use crate::common;
use crate::drain_oracle;
use common::webhook_receiver as hooks;
use drain_oracle::{settle, BoxError, GoTick};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smtp_received_webhooks() -> Result<(), BoxError> {
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp1-webhooks") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let oracle =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/protocols/smtp/oracle");
    let read = |name: &str| std::fs::read_to_string(oracle.join(name));
    owner.batch_execute(&read("cleanup.sql")?).await?;
    owner.batch_execute(&read("seed.sql")?).await?;
    let seen = hooks::Seen::default();
    let receiver = hooks::receiver(seen.clone()).await;
    let recording = std::env::var_os("GOFREE_RECORD_DRAIN").is_some();
    let result=async {
  hooks::clear(&owner).await?;
  for (user,path,scope,active,types) in [(9348011,"/org","organization",true,"[\"mail.received\"]"),(9348011,"/self","self",true,"[\"mail.received\"]"),(9348012,"/foreign","self",true,"[\"mail.received\"]"),(9348011,"/inactive","organization",false,"[\"mail.received\"]"),(9348011,"/other-type","organization",true,"[\"mail.sent\"]")] {
   hooks::subscribe(&owner,user,receiver,path,types,scope,active).await?;
  }
  let dispatcher=hooks::unguarded(&db.dsn)?;
  if recording {
   let docker=std::env::var("SMTP1_GO_CACHE").ok().map(|p|vec!["-v".into(),format!("{p}:/src/test-results/gofree-drainw/go-cache")]).unwrap_or_default();
   GoTick{package:"internal/smtp",overlay:"smtp_received_tick_test.go.txt",test:"TestGoFreeSMTPReceived",file:"gofree_smtp_received_test.go",env:vec![("GOFREE_DRAIN_DSN".into(),db.dsn.clone()),("GOFREE_WEBHOOK_MASTER".into(),hooks::MASTER.into()),("SMTP_ORACLE_DIR".into(),"/src/server-rust/crates/protocols/smtp/oracle".into())],docker}.run_with(&[("internal/webhook","gofree_unguarded_export.go","webhook_unguarded_export.go.txt")])?;
  }else{
   let listener=TcpListener::bind("127.0.0.1:0").await?;let addr=listener.local_addr()?;let(stop,rx)=watch::channel(false);
   let server=setjoin_smtp::Server::new().with_database(setjoin_pg::WorkerPool::from_dsn(&db.dsn, 8)?).with_delivery_events(Arc::new(setjoin_worker_adapters::smtp_events::DeliveryEvents(dispatcher.clone())));
   let task=tokio::spawn(Arc::new(server).serve(listener,rx));
   let mut socket=TcpStream::connect(addr).await?;
   let corpus:Value=serde_json::from_str(&read("delivery-go.json")?)?;
   for step in corpus[0]["steps"].as_array().unwrap(){
    socket.write_all(step["send"].as_str().unwrap().as_bytes()).await?;
    let reply=step["reply"].as_str().unwrap_or("");let mut got=vec![0;reply.len()];
    tokio::time::timeout(Duration::from_secs(15),socket.read_exact(&mut got)).await??;
    assert_eq!(got,reply.as_bytes());
   }
   drop(socket);stop.send(true)?;task.await??;
   setjoin_worker_adapters::webhook::PublicationWorker::new(dispatcher.clone()).tick().await;
  }
  dispatcher.shutdown().await;
  // #762 retired feature.webhook_publication_outbox (always ON): normalize durable outbox CloudEvent
  // metadata (`mail-received-<id>` -> `<id>`, `datacontenttype`, `null` -> `""` error_message) after
  // verifying the two durable `mail.received` publications drained to `delivered`.
  let pub_rows = owner.query("SELECT event_id,state FROM webhook_publications WHERE event_type='mail.received' ORDER BY id", &[]).await?;
  assert_eq!(pub_rows.len(), 2, "expected 2 mail.received publications");
  assert!(pub_rows.iter().all(|r| r.get::<_, String>(1) == "delivered"));
  let mut deliveries = hooks::deliveries(&owner).await?;
  if let Some(arr) = deliveries.as_array_mut() {
   for row in arr.iter_mut() {
    if let Some(cols) = row.as_array_mut() {
     let eid = cols.get(7).and_then(Value::as_str).unwrap_or("").to_owned();
     if eid.starts_with("mail-received-") {
      if let Some(body) = cols.get(2).and_then(Value::as_str) {
       let normalized = body
        .replace(&format!("\"{eid}\""), "\"<id>\"")
        .replace("\"specversion\": \"1.0\"}", "\"specversion\": \"1.0\", \"datacontenttype\": \"application/json\"}");
       cols[2] = json!(normalized);
      }
      if cols.get(6) == Some(&Value::Null) {
       cols[6] = json!("");
      }
      cols[7] = json!("<id>");
     }
    }
   }
  }
  let mut requests = hooks::requests(&seen);
  if let Some(arr) = requests.as_array_mut() {
   for req in arr.iter_mut() {
    if let Some(body) = req.get("body").and_then(Value::as_str) {
     if let Ok(parsed) = serde_json::from_str::<Value>(body) {
      if parsed["id"].as_str().is_some_and(|id| id.starts_with("mail-received-")) {
       let mut ce = setjoin_worker_adapters::webhook::CloudEvent::new(
        parsed["source"].as_str().unwrap_or(""),
        parsed["type"].as_str().unwrap_or(""),
        parsed["data"].clone(),
       );
       ce.id = "<id>".into();
       ce.time = parsed["time"].as_str().unwrap_or("<time>").into();
       req["body"] = json!(ce
        .marshal()
        .replace("\\u003cid\\u003e", "<id>")
        .replace("\\u003ctime\\u003e", "<time>"));
      }
     }
    }
   }
  }
  let observation=json!({"requests":requests,"deliveries":deliveries});
  settle("smtp-received-webhooks",observation,recording)
 }.await;
    let _ = hooks::clear(&owner).await;
    let _ = owner.execute("DELETE FROM webhook_publications WHERE event_type='mail.received'", &[]).await;
    owner.batch_execute(&read("cleanup.sql")?).await?;
    result
}
