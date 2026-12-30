//! Two accepted SMTP deliveries must produce two distinct durable publications.
use crate::common::webhook_receiver as hooks;
use crate::common::BoxError;
use crate::delivered::{self, Event};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

async fn deliver(server: setjoin_smtp::Server, session: &Value) -> Result<(), BoxError> {
    assert_eq!(session["name"], "deliver-and-repeat");
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut socket = BufReader::new(TcpStream::connect(addr).await?);
    for (index, step) in session["steps"]
        .as_array()
        .ok_or("missing SMTP steps")?
        .iter()
        .enumerate()
    {
        let command = step["send"].as_str().ok_or("missing SMTP command")?;
        socket.get_mut().write_all(command.as_bytes()).await?;
        let verb = command.split_whitespace().next();
        let reply: &[&str] = match verb {
            None if index == 0 => &["220 mailserver ESMTP"],
            None => &[],
            Some("EHLO") => &[
                "250-mailserver",
                "250-PIPELINING",
                "250-8BITMIME",
                "250-ENHANCEDSTATUSCODES",
                "250-SMTPUTF8",
                "250-DSN",
                "250-CHUNKING",
                "250-BINARYMIME",
                "250 SIZE 157286400",
            ],
            Some("MAIL" | "RCPT" | "From:") => &["250 OK"],
            Some("DATA") => &["354 Start mail input; end with <CRLF>.<CRLF>"],
            Some("QUIT") => &["221 Bye"],
            _ => return Err("unplanned SMTP command".into()),
        };
        // The shared script predates the four extra EHLO capabilities.
        let recorded_lines = match verb {
            Some("EHLO") => 5,
            _ => reply.len(),
        };
        assert_eq!(step["lines"], recorded_lines);
        for line in reply {
            let mut actual = String::new();
            tokio::time::timeout(Duration::from_secs(15), socket.read_line(&mut actual)).await??;
            assert_eq!(actual, format!("{line}\r\n"), "SMTP step {index}");
        }
        if reply.is_empty() {
            let mut extra = String::new();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), socket.read_line(&mut extra))
                    .await??,
                0
            );
        }
    }
    drop(socket);
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smtp_received_webhooks() -> Result<(), BoxError> {
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp1-webhooks") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let inputs =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/protocols/smtp/oracle");
    let read = |file: &str| std::fs::read_to_string(inputs.join(file));
    owner.batch_execute(&read("cleanup.sql")?).await?;
    owner.batch_execute(&read("seed.sql")?).await?;
    let seen = hooks::Seen::default();
    let receiver = hooks::receiver(seen.clone()).await;
    let result=async {
        hooks::clear(&owner).await?;
        for (user,path,scope,active,kind) in [
            (9348011,"/org","organization",true,"mail.received"),
            (9348011,"/self","self",true,"mail.received"),
            (9348012,"/foreign","self",true,"mail.received"),
            (9348011,"/inactive","organization",false,"mail.received"),
            (9348011,"/other-type","organization",true,"mail.sent"),
        ]{
            hooks::subscribe(&owner,user,receiver,path,&json!([kind]).to_string(),scope,active).await?;
        }
        let dispatcher=hooks::unguarded(db.worker_dsn())?;
        let server=setjoin_smtp::Server::new()
            .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(),8)?)
            .with_delivery_events(Arc::new(setjoin_worker_adapters::smtp_events::DeliveryEvents(dispatcher.clone())));
        let corpus:Value=serde_json::from_str(&read("delivery-requests.json")?)?;
        let session=corpus.as_array().and_then(|sessions|sessions.iter().find(|s|s["name"]=="deliver-and-repeat")).ok_or("missing delivery script")?;
        deliver(server,session).await?;
        let worker=setjoin_worker_adapters::webhook::PublicationWorker::new(dispatcher.clone());
        worker.tick().await;
        worker.tick().await;
        dispatcher.shutdown().await;
        let rows=owner.query(
            "SELECT m.id,p.event_id,p.source,p.audience,p.subject_user_id,p.payload::text,
               p.state='delivered' AND p.attempt_count=1 AND p.completed_at IS NOT NULL AND p.last_error IS NULL
                  AND p.lease_owner IS NULL AND p.lease_expires_at IS NULL
             FROM messages m LEFT JOIN webhook_publications p
               ON p.event_id='mail-received-' || m.id::text AND p.event_type='mail.received'
                 AND p.subject_mailbox_id=m.mailbox_id
             WHERE m.mailbox_id=9348021 ORDER BY m.id", &[]).await?;
        assert_eq!(rows.len(),2,"repeated message must commit twice");
        let mut events=Vec::new();
        for row in rows{
            let id=format!("mail-received-{}",row.get::<_,i64>(0));
            assert_eq!(row.get::<_,&str>(1),id);
            assert_eq!(row.get::<_,&str>(2),"mailserver/gateway");
            assert_eq!(row.get::<_,&str>(3),"mailbox");
            assert_eq!(row.get::<_,i64>(4),9348011);
            let data=json!({"from":"sender@remote.test","to":"alice@smtp1.test"});
            assert_eq!(serde_json::from_str::<Value>(row.get(5))?,data);
            assert!(row.get::<_,bool>(6),"publication delivered once and lease released");
            events.push(Event{id:Some(id),source:"mailserver/gateway",kind:"mail.received",data,paths:&["/org","/self"]});
        }
        delivered::check(&owner,&seen,events).await
    }.await;
    hooks::clear(&owner).await?;
    owner.execute("DELETE FROM webhook_publications WHERE event_type='mail.received' AND subject_user_id=9348011 AND subject_mailbox_id=9348021",&[]).await?;
    owner.batch_execute(&read("cleanup.sql")?).await?;
    result
}
