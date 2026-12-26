//! RFC 2177. Subscribe before the continuation so the client can rely on it
//! as the point from which selected-folder changes are delivered.
use crate::{
    conn::{Conn, LineError, READ_TIMEOUT},
    session::Session,
    MailboxChange,
};
use tokio::sync::broadcast::{error::RecvError, Receiver};

impl Session {
    pub(crate) async fn idle(&mut self, tag: &str) -> bool {
        if !self.authed {
            self.reply(tag, "NO [AUTHENTICATIONREQUIRED] Authenticate before IDLE");
            return true;
        }
        let changes = self.idle_subscription();
        self.reply("+", "idling");
        if !self.flush().await {
            return false;
        }
        match idle_until_done(
            &mut self.conn,
            changes,
            self.qresync_enabled,
            self.close_rx.clone(),
            READ_TIMEOUT,
        )
        .await
        {
            Ok(()) => {
                self.reply(tag, "OK IDLE completed");
                true
            }
            Err(LineError::TooLong) => {
                // Discard the rest of this line before accepting another tag.
                self.reply(tag, "BAD IDLE line too long");
                self.continuation().await.is_ok()
            }
            Err(LineError::Closed) => false,
        }
    }

    fn idle_subscription(&self) -> Option<Receiver<MailboxChange>> {
        let changes = self.server.mailbox_changes.as_ref()?;
        if !self.selected_mailbox() || self.read_cap()?.mailbox().get() != self.mailbox_id {
            return None;
        }
        changes.subscribe(self.user_id, self.mailbox_id, self.tag_id)
    }
}

async fn idle_until_done(
    conn: &mut Conn,
    changes: Option<Receiver<MailboxChange>>,
    qresync: bool,
    mut closed: tokio::sync::watch::Receiver<bool>,
    limit: std::time::Duration,
) -> Result<(), LineError> {
    // One absolute deadline covers both reads and writes, even on a busy feed.
    tokio::select! {
        biased;
        _ = closed.wait_for(|v| *v) => Err(LineError::Closed),
        _ = tokio::time::sleep(limit) => Err(LineError::Closed),
        result = wait(conn, changes, qresync) => result,
    }
}

async fn wait(
    conn: &mut Conn,
    mut changes: Option<Receiver<MailboxChange>>,
    qresync: bool,
) -> Result<(), LineError> {
    loop {
        // Conn keeps partial lines in its own buffer across cancelled reads.
        tokio::select! {
            biased;
            line = conn.read_line() => {
                if line?.trim_ascii().eq_ignore_ascii_case(b"DONE") {
                    return Ok(());
                }
            }
            change = next_change(&mut changes) => {
                let response = match change {
                    Ok(MailboxChange::Exists(n)) => format!("* {n} EXISTS\r\n"),
                    Ok(MailboxChange::Expunge { uid, .. }) if qresync => format!("* VANISHED {uid}\r\n"),
                    Ok(MailboxChange::Expunge { sequence, .. }) => format!("* {sequence} EXPUNGE\r\n"),
                    Err(RecvError::Closed) => {
                        changes = None;
                        continue;
                    }
                    Err(RecvError::Lagged(_)) => {
                        // A missed EXPUNGE invalidates subsequent sequence numbers.
                        let _ = conn.write_all(b"* BYE Mailbox changes lost, reconnect to resynchronize\r\n").await;
                        return Err(LineError::Closed);
                    }
                };
                conn.write_all(response.as_bytes()).await.map_err(|_| LineError::Closed)?;
            }
        }
    }
}

async fn next_change(
    changes: &mut Option<Receiver<MailboxChange>>,
) -> Result<MailboxChange, RecvError> {
    match changes {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::Io;
    use std::{num::NonZeroU32, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        sync::{broadcast, watch},
        time::timeout,
    };

    async fn pair() -> (Conn, BufReader<TcpStream>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (Conn::new(Io::Plain(server)), BufReader::new(client))
    }

    #[tokio::test]
    async fn live_push_preserves_partial_done_and_the_next_command() {
        for qresync in [false, true] {
            let (mut conn, mut client) = pair().await;
            let (tx, rx) = broadcast::channel(4);
            let peer = async {
                client.get_mut().write_all(b"DO").await.unwrap();
                tx.send(MailboxChange::Exists(4)).unwrap();
                let mut line = String::new();
                client.read_line(&mut line).await.unwrap();
                assert_eq!(line, "* 4 EXISTS\r\n");
                tx.send(MailboxChange::Expunge {
                    sequence: NonZeroU32::new(2).unwrap(),
                    uid: NonZeroU32::new(7).unwrap(),
                })
                .unwrap();
                line.clear();
                client.read_line(&mut line).await.unwrap();
                assert_eq!(
                    line,
                    if qresync {
                        "* VANISHED 7\r\n"
                    } else {
                        "* 2 EXPUNGE\r\n"
                    }
                );
                client
                    .get_mut()
                    .write_all(b"NE\r\nx NOOP\r\n")
                    .await
                    .unwrap();
            };
            timeout(Duration::from_secs(5), async {
                let (result, ()) = tokio::join!(wait(&mut conn, Some(rx), qresync), peer);
                assert!(result.is_ok());
                assert_eq!(
                    conn.read_line().await.ok().as_deref(),
                    Some(&b"x NOOP\r\n"[..])
                );
                assert_eq!(tx.receiver_count(), 0);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn lowercase_done_exits_idle_and_preserves_the_next_command() {
        let (mut conn, mut client) = pair().await;
        client
            .get_mut()
            .write_all(b"done later\r\ndone\r\nx NOOP\r\n")
            .await
            .unwrap();
        client.get_mut().shutdown().await.unwrap();
        assert!(wait(&mut conn, None, false).await.is_ok());
        assert_eq!(
            conn.read_line().await.ok().as_deref(),
            Some(&b"x NOOP\r\n"[..])
        );
    }

    #[tokio::test]
    async fn lag_ends_the_session_before_an_unreliable_update() {
        let (mut conn, mut client) = pair().await;
        let (tx, rx) = broadcast::channel(1);
        tx.send(MailboxChange::Exists(4)).unwrap();
        tx.send(MailboxChange::Exists(5)).unwrap();
        timeout(Duration::from_secs(5), async {
            assert!(matches!(
                wait(&mut conn, Some(rx), false).await,
                Err(LineError::Closed)
            ));
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("* BYE "));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn closed_feed_allows_done_and_disconnect_timeout_or_revocation_end_idle() {
        let (mut conn, mut client) = pair().await;
        let (tx, rx) = broadcast::channel(1);
        drop(tx);
        let (close, closed) = watch::channel(false);
        timeout(Duration::from_secs(5), async {
            let peer = async {
                tokio::task::yield_now().await;
                client.get_mut().write_all(b"DONE\r\n").await.unwrap();
            };
            let (result, ()) = tokio::join!(wait(&mut conn, Some(rx), false), peer);
            assert!(result.is_ok());
            let timed = idle_until_done(&mut conn, None, false, closed.clone(), Duration::ZERO);
            assert!(matches!(timed.await, Err(LineError::Closed)));
            close.send(true).unwrap();
            let revoked = idle_until_done(&mut conn, None, false, closed, READ_TIMEOUT);
            assert!(matches!(revoked.await, Err(LineError::Closed)));
            drop(client);
            assert!(matches!(
                wait(&mut conn, None, false).await,
                Err(LineError::Closed)
            ));
        })
        .await
        .unwrap();
    }
}
