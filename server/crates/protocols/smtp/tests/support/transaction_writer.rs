//! Execute the same static PostgreSQL expression as all four SMTP proofs.
use super::{copies, snapshot, Db, Peer, Session, WorkerPool, ALICE, BOB, DEFER, OK};
use futures_util::FutureExt;
use setjoin_smtp::{DeliveryFeatures, Server};
use std::sync::Arc;
use tokio::{net::TcpListener, sync::watch};

#[path = "../../src/transaction_writer.rs"]
mod predicate;
use predicate::current_writer;

#[tokio::test]
async fn smtp_writer_reconstructs_full_xid_across_wrap() {
    let db = Db::for_case("smtp_writer_wrap").expect("requires test database");
    let client = db.connect().await.unwrap();
    // Feed the signed distances that age(xid) returns at each boundary.
    // PostgreSQL skips low words 0, 1 and 2 when assigning ordinary xids.
    let rows = client
        .query(
            concat!(
                "SELECT ",
                current_writer!(@full "top_xid::xid8", "distance"),
                "::text, expected FROM (VALUES
                    ('4294967294', -1, '4294967295'),
                    ('4294967295', -4, '4294967299'),
                    ('4294967299', -1, '4294967300'),
                    ('8589934591', -4, '8589934595'),
                    ('9223372036854775807', -4, '9223372036854775811'),
                    ('18446744073709551614', -1, '18446744073709551615')
                ) AS cases(top_xid,distance,expected)"
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 6);
    for row in rows {
        assert_eq!(row.get::<_, &str>(0), row.get::<_, &str>(1));
    }
}

#[tokio::test]
async fn smtp_writer_requires_a_visible_uncommitted_version() {
    let db = Db::for_case("smtp_writer_visibility").expect("requires test database");
    let mut client = db.connect().await.unwrap();
    let mut other = db.connect().await.unwrap();
    client
        .batch_execute(
            "CREATE TEMP TABLE smtp_writer (id integer);
             INSERT INTO smtp_writer VALUES (1)",
        )
        .await
        .unwrap();
    let tx = client.transaction().await.unwrap();
    tx.batch_execute(
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
         INSERT INTO smtp_writer VALUES (2);
         SAVEPOINT delivery;
         INSERT INTO smtp_writer VALUES (3);
         SAVEPOINT vacation;
         INSERT INTO smtp_writer VALUES (4);
         RELEASE SAVEPOINT vacation;
         RELEASE SAVEPOINT delivery;
         SAVEPOINT failed;
         INSERT INTO smtp_writer VALUES (5);
         ROLLBACK TO SAVEPOINT failed",
    )
    .await
    .unwrap();
    let rows = tx
        .query(
            concat!(
                "SELECT m.id, pg_catalog.age(m.xmin), ",
                current_writer!("m.xmin"),
                " FROM pg_temp.smtp_writer m ORDER BY m.id"
            ),
            &[],
        )
        .await
        .unwrap();
    let versions: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row.get::<_, i32>(0),
                row.get::<_, i32>(1).signum(),
                row.get::<_, bool>(2),
            )
        })
        .collect();
    assert_eq!(
        versions,
        [(1, 1, false), (2, 0, true), (3, -1, true), (4, -1, true)]
    );

    // A concurrent backend's temp relation has a real shared catalog row.
    // It is invisible until commit, then visible with negative age, just
    // like a released child except that its full writer xid has committed.
    let foreign = other.transaction().await.unwrap();
    foreign
        .batch_execute("CREATE TEMP TABLE smtp_foreign (id integer)")
        .await
        .unwrap();
    let oid: u32 = foreign
        .query_one("SELECT 'pg_temp.smtp_foreign'::regclass::oid", &[])
        .await
        .unwrap()
        .get(0);
    const FOREIGN: &str = concat!(
        "SELECT pg_catalog.age(c.xmin)<0, ",
        current_writer!("c.xmin"),
        " FROM pg_catalog.pg_class c WHERE c.oid=$1"
    );
    assert!(tx.query(FOREIGN, &[&oid]).await.unwrap().is_empty());
    foreign.commit().await.unwrap();
    let row = tx.query_one(FOREIGN, &[&oid]).await.unwrap();
    assert!(row.get::<_, bool>(0));
    assert!(!row.get::<_, bool>(1));
    tx.rollback().await.unwrap();
}

// Exercise inbound discard and owner Sent discard against the same protected
// mailboxes as the normal fanout. A one-microsecond skew must roll back both.
pub(super) async fn discarded_copies(session: &mut Session<'_>, pool: &WorkerPool) {
    let db = session.db;
    db.batch_execute(
        r#"INSERT INTO rules(name,enabled,run_on,is_transport_rule,conditions,actions)
             VALUES ('smtp36-discard-sent',true,'server',true,
               '[{"field":"subject","op":"contains","value":"remove-sent"}]','[{"type":"discard"}]');
           CREATE FUNCTION public.smtp36_stale_delta() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             NEW.created_at := NEW.created_at - interval '1 microsecond';
             RETURN NEW;
           END $$;
           CREATE TRIGGER smtp36_stale_delta BEFORE INSERT ON public.jmap_changes_journal
             FOR EACH ROW WHEN (NEW.mailbox_id IN (9501021,9501022)
                 AND NEW.datatype='email' AND NEW.op='destroyed')
             EXECUTE FUNCTION public.smtp36_stale_delta();"#,
    ).await.unwrap();
    let server = Server::new()
        .with_database(pool.clone())
        .with_blob_store(session.storage.clone())
        .with_ews_approver_keys(session.keys.clone())
        .with_delivery_features(DeliveryFeatures {
            rules: true,
            ..Default::default()
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let result = std::panic::AssertUnwindSafe(async {
        const DESTROYED: &str =
            "SELECT count(*) FILTER (WHERE mailbox_id=9501021),count(*) FILTER (WHERE mailbox_id=9501022)
             FROM public.jmap_changes_journal
             WHERE mailbox_id IN (9501021,9501022) AND datatype='email' AND op='destroyed'";
        let before = db.query_one(DESTROYED, &[]).await.unwrap();
        let mut peer = Peer::connect(addr).await;
        peer.reply(220, "mailserver ESMTP").await;
        peer.send(b"EHLO test\r\n").await;
        peer.ehlo(None).await;
        for expected in [DEFER, OK] {
            if expected == OK {
                db.batch_execute(
                    "DROP TRIGGER smtp36_stale_delta ON public.jmap_changes_journal;
                     DROP FUNCTION public.smtp36_stale_delta();"
                ).await.unwrap();
            }
            let prior = snapshot(db).await;
            let receipts = crate::smtp_receipts(db, "inbound").await;
            peer.send(
                b"MAIL FROM:<sender@outside.example>\r\nRCPT TO:<bob@smtp5.test>\r\nDATA\r\n",
            ).await;
            peer.reply(250, "OK").await;
            peer.reply(250, "OK").await;
            peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>").await;
            peer.send(
                b"From: sender@outside.example\r\nTo: bob@smtp5.test\r\nSubject: discard-inbound\r\n\
                  Message-ID: <discard-inbound@outside.example>\r\n\r\nbody\r\n.\r\n",
            ).await;
            peer.reply(expected.0, expected.1).await;
            let accepted = i64::from(expected == OK);
            assert_eq!(crate::smtp_receipts(db, "inbound").await, receipts + accepted);
            if expected == DEFER {
                assert_eq!(snapshot(db).await, prior);
            }
            session.submit("remove-sent", ALICE, &[BOB], expected).await;
            copies(db, "discard-inbound", &[]).await;
            copies(db, "remove-sent", &[]).await;
            let after = db.query_one(DESTROYED, &[]).await.unwrap();
            for column in 0..2 {
                assert_eq!(after.get::<_, i64>(column), before.get::<_, i64>(column) + accepted);
            }
        }
        peer.send(b"QUIT\r\n").await;
        peer.reply(221, "Bye").await;
        peer.closed().await;
    }).catch_unwind().await;
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}
