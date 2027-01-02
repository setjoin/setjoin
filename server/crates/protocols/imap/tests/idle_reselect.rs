//! The IDLE contract in DOX.md requires a fresh, selected-folder receiver
//! before each continuation. Supply the optional publisher only after APPEND
//! commits on a separate connection, then fetch the announced message.
use super::start;
use crate::common::{
    mailbox::Mailbox,
    peer::{self, Peer},
    serial, server,
};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use setjoin_imap::{MailboxChange, MailboxChanges};
use std::{net::SocketAddr, panic::AssertUnwindSafe, sync::Arc};
use tokio::{io::BufReader, net::TcpStream, sync::broadcast};

struct Feeds([(i64, broadcast::Sender<MailboxChange>); 2]);

impl MailboxChanges for Feeds {
    fn subscribe(
        &self,
        user_id: i64,
        mailbox_id: i64,
        tag_id: i64,
    ) -> Option<broadcast::Receiver<MailboxChange>> {
        assert_eq!((user_id, mailbox_id), (9345011, 9345021));
        let (_, tx) = self.0.iter().find(|(id, _)| *id == tag_id).unwrap();
        Some(tx.subscribe())
    }
}

async fn connect(addr: SocketAddr) -> Peer {
    let mut client = Peer::Plain(BufReader::new(TcpStream::connect(addr).await.unwrap()));
    client
        .expect(
            "greeting",
            &format!(
                "* OK [CAPABILITY {} IDLE] mailserver ready",
                peer::BEFORE_AUTH
            ),
        )
        .await;
    client
        .send("l LOGIN alice@imap3.test imap3-app-token-alice\r\n")
        .await;
    client
        .expect(
            "login",
            &format!(
                "l OK [CAPABILITY {} IDLE] LOGIN completed",
                peer::AFTER_AUTH
            ),
        )
        .await;
    client
}

#[tokio::test]
async fn idle_resubscribes_after_fetch_and_follows_reselection() {
    const CLEANUP: &str = include_str!("../oracle/session-cleanup.sql");
    serial().await;
    let db = Db::for_case("imap-idle-reselect").expect("disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    let mut running = None;
    let outcome = AssertUnwindSafe(async {
        for sql in [CLEANUP, include_str!("../oracle/session-seed.sql")] {
            owner.batch_execute(sql).await.unwrap();
        }
        let mut model = Mailbox::seeded(&owner, 9345021).await;
        model.actor = Some(9345011);
        let (dup, _) = broadcast::channel(4);
        let (empty, _) = broadcast::channel(4);
        let feeds = Feeds([
            (model.find("Dup").unwrap(), dup.clone()),
            (model.find("Empty").unwrap(), empty.clone()),
        ]);
        let listener = server(&db, "plain").with_mailbox_changes(Arc::new(feeds));
        let addr = running.insert(start(listener).await).addr;
        let mut reader = connect(addr).await;
        let mut writer = connect(addr).await;
        let folders = [("Dup", 7777, &dup, &empty), ("Empty", 6666, &empty, &dup)];
        for (folder, validity, selected, other) in folders {
            reader.send(format!("s SELECT {folder}\r\n")).await;
            if folder == "Empty" {
                reader.expect("reselect", peer::CLOSED).await;
            }
            reader
                .expect_all("empty folder", peer::selected("s", false, 0, validity, 1))
                .await;

            // Each folder independently allocates the same two membership UIDs.
            for (position, uid) in [(1, 2), (2, 4)] {
                reader.send("i IDLE\r\n").await;
                reader.expect("subscribed", "+ idling").await;
                assert_eq!(selected.receiver_count(), 1);
                assert_eq!(other.receiver_count(), 0);

                let literal = format!("Subject: {folder} {uid}\r\n\r\nNew mail");
                let len = literal.len();
                writer
                    .send(format!("a APPEND {folder} {{{len}}}\r\n"))
                    .await;
                writer.expect("literal", "+ Ready for literal data").await;
                writer.send(format!("{literal}\r\n")).await;
                writer
                    .expect(
                        "committed",
                        &format!("a OK [APPENDUID {validity} {uid}] APPEND completed"),
                    )
                    .await;
                assert_eq!(selected.send(MailboxChange::Exists(position)).unwrap(), 1);
                reader
                    .expect("absolute count", &format!("* {position} EXISTS"))
                    .await;
                reader
                    .send(format!(
                        "DONE\r\nf FETCH {position} (UID)\r\ng UID FETCH {uid} (BODY.PEEK[])\r\n"
                    ))
                    .await;
                reader.expect("done", "i OK IDLE completed").await;
                assert_eq!(selected.receiver_count(), 0);
                reader
                    .expect("sequence", &format!("* {position} FETCH (UID {uid})"))
                    .await;
                reader.expect("sequence", "f OK FETCH completed").await;
                reader
                    .expect(
                        "folder content",
                        &format!("* {position} FETCH (UID {uid} BODY[] {{{len}}}\r\n{literal})"),
                    )
                    .await;
                reader.expect("content", "g OK FETCH completed").await;
            }
        }

        reader.send("m SELECT Missing\r\ni IDLE\r\n").await;
        reader.expect("deselected", peer::CLOSED).await;
        reader.expect("missing", "m NO No such mailbox").await;
        reader.expect("no selection", "+ idling").await;
        assert_eq!((dup.receiver_count(), empty.receiver_count()), (0, 0));
        reader.send("DONE\r\nr SELECT Dup\r\n").await;
        reader.expect("done", "i OK IDLE completed").await;
        reader
            .expect_all("retry", peer::selected("r", false, 2, 7777, 5))
            .await;
        reader.send("v IDLE\r\n").await;
        reader.expect("resubscribed", "+ idling").await;
        assert_eq!((dup.receiver_count(), empty.receiver_count()), (1, 0));
        reader.send("DONE\r\n").await;
        reader.expect("done", "v OK IDLE completed").await;
        assert_eq!(dup.receiver_count(), 0);
    })
    .catch_unwind()
    .await;
    if let Some(running) = running {
        running.finish().await;
    }
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
}
