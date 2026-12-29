//! RFC 2177. Subscribe before the continuation so the client can rely on it
//! as the point from which selected-folder changes are delivered.
use crate::{
    conn::{Conn, LineError, READ_TIMEOUT},
    session::Session,
    MailboxChange,
};
use tokio::sync::broadcast::{
    error::{RecvError, TryRecvError},
    Receiver,
};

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
    let result = loop {
        // Conn keeps partial lines in its own buffer across cancelled reads.
        tokio::select! {
            biased;
            line = conn.read_line() => {
                let line = match line {
                    Ok(line) => line,
                    Err(LineError::TooLong) => break Err(LineError::TooLong),
                    Err(LineError::Closed) => return Err(LineError::Closed),
                };
                if line.strip_suffix(b"\r\n").is_some_and(|text| {
                    text.trim_ascii().eq_ignore_ascii_case(b"DONE")
                }) {
                    break Ok(());
                }
            }
            change = next_change(&mut changes) => match change {
                Ok(change) => send_change(conn, change, qresync).await?,
                Err(RecvError::Closed) => changes = None,
                Err(RecvError::Lagged(_)) => return lagged(conn).await,
            }
        }
    };

    // Both DONE and a recoverable overflow can race queued removals.
    // Finish just that backlog before accepting the next FETCH.
    if let Some(mut receiver) = changes {
        for _ in 0..receiver.len() {
            match receiver.try_recv() {
                Ok(change) => send_change(conn, change, qresync).await?,
                Err(TryRecvError::Lagged(_)) => return lagged(conn).await,
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
    }
    result
}

async fn send_change(
    conn: &mut Conn,
    change: MailboxChange,
    qresync: bool,
) -> Result<(), LineError> {
    let response = match change {
        MailboxChange::Exists(n) => format!("* {n} EXISTS\r\n"),
        MailboxChange::Expunge { uid, .. } if qresync => format!("* VANISHED {uid}\r\n"),
        MailboxChange::Expunge { sequence, .. } => format!("* {sequence} EXPUNGE\r\n"),
    };
    conn.write_all(response.as_bytes())
        .await
        .map_err(|_| LineError::Closed)
}

async fn lagged(conn: &mut Conn) -> Result<(), LineError> {
    // A missed EXPUNGE invalidates subsequent sequence numbers.
    let _ = conn
        .write_all(b"* BYE Mailbox changes lost, reconnect to resynchronize\r\n")
        .await;
    Err(LineError::Closed)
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
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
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

    // Reproduce DONE and a pending notification being ready on the same
    // poll. Confirm the entire line is available without consuming it.
    async fn buffered_done(
        rx: Receiver<MailboxChange>,
        qresync: bool,
    ) -> (Result<(), LineError>, String) {
        timeout(Duration::from_secs(5), async {
            let (mut conn, mut client) = pair().await;
            client
                .get_mut()
                .write_all(b"DONE\r\nf FETCH 1 (UID)\r\n")
                .await
                .unwrap();
            let Io::Plain(socket) = &conn.io else {
                unreachable!()
            };
            socket.readable().await.unwrap();
            let mut done = [0; 6];
            while socket.peek(&mut done).await.unwrap() < done.len() {
                tokio::task::yield_now().await;
            }
            assert_eq!(&done, b"DONE\r\n");
            let result = wait(&mut conn, Some(rx), qresync).await;
            assert_eq!(
                conn.read_line().await.ok().as_deref(),
                Some(&b"f FETCH 1 (UID)\r\n"[..])
            );
            drop(conn);
            let mut replies = String::new();
            client.read_to_string(&mut replies).await.unwrap();
            (result, replies)
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn done_delivers_pending_removals_before_fetch() {
        for qresync in [false, true] {
            let (tx, rx) = broadcast::channel(4);
            tx.send(MailboxChange::Exists(4)).unwrap();
            tx.send(MailboxChange::Expunge {
                sequence: NonZeroU32::new(2).unwrap(),
                uid: NonZeroU32::new(17).unwrap(),
            })
            .unwrap();
            tx.send(MailboxChange::Exists(3)).unwrap();
            let (result, replies) = buffered_done(rx, qresync).await;
            assert!(result.is_ok());
            assert_eq!(tx.receiver_count(), 0);
            assert_eq!(
                replies,
                if qresync {
                    "* 4 EXISTS\r\n* VANISHED 17\r\n* 3 EXISTS\r\n"
                } else {
                    "* 4 EXISTS\r\n* 2 EXPUNGE\r\n* 3 EXISTS\r\n"
                }
            );
        }
    }

    #[tokio::test]
    async fn oversized_idle_line_drains_removals_or_closes_on_lag() {
        for lagged in [false, true] {
            let (mut conn, mut client) = pair().await;
            let (tx, rx) = broadcast::channel(1);
            let mut wire = vec![b'x'; crate::conn::MAX_LINE];
            wire.extend_from_slice(b"\r\nf FETCH 1 (UID)\r\n");
            // A short read at EOF leaves the entire pipeline buffered, so the
            // overflow and the notification are ready on the same poll.
            let send = async {
                client.get_mut().write_all(&wire).await.unwrap();
                client.get_mut().shutdown().await.unwrap();
            };
            let ((), read) = tokio::join!(send, conn.read_exact(wire.len() + 1));
            assert!(matches!(read, Err(LineError::Closed)));
            if lagged {
                tx.send(MailboxChange::Exists(2)).unwrap();
            }
            tx.send(MailboxChange::Expunge {
                sequence: NonZeroU32::new(1).unwrap(),
                uid: NonZeroU32::new(17).unwrap(),
            })
            .unwrap();
            let result = wait(&mut conn, Some(rx), false).await;
            if lagged {
                assert!(matches!(result, Err(LineError::Closed)));
            } else {
                assert!(matches!(result, Err(LineError::TooLong)));
                assert_eq!(conn.read_line().await.ok().as_deref(), Some(&b"\r\n"[..]));
                assert_eq!(
                    conn.read_line().await.ok().as_deref(),
                    Some(&b"f FETCH 1 (UID)\r\n"[..])
                );
            }
            drop(conn);
            let mut replies = String::new();
            client.read_to_string(&mut replies).await.unwrap();
            assert_eq!(
                replies,
                if lagged {
                    "* BYE Mailbox changes lost, reconnect to resynchronize\r\n"
                } else {
                    "* 1 EXPUNGE\r\n"
                }
            );
        }
    }

    #[tokio::test]
    async fn done_cannot_hide_lag_before_fetch() {
        let (tx, rx) = broadcast::channel(1);
        tx.send(MailboxChange::Exists(4)).unwrap();
        tx.send(MailboxChange::Exists(5)).unwrap();
        let (result, replies) = buffered_done(rx, false).await;
        assert!(matches!(result, Err(LineError::Closed)));
        assert_eq!(tx.receiver_count(), 0);
        assert_eq!(
            replies,
            "* BYE Mailbox changes lost, reconnect to resynchronize\r\n"
        );
    }

    #[tokio::test]
    async fn done_finishes_empty_feed_and_drains_closed_feed() {
        let (tx, rx) = broadcast::channel(1);
        let (result, replies) = buffered_done(rx, false).await;
        assert!(result.is_ok());
        assert!(replies.is_empty());
        assert_eq!(tx.receiver_count(), 0);

        let rx = tx.subscribe();
        tx.send(MailboxChange::Exists(1)).unwrap();
        drop(tx);
        let (result, replies) = buffered_done(rx, false).await;
        assert!(result.is_ok());
        assert_eq!(replies, "* 1 EXISTS\r\n");
    }

    #[tokio::test]
    async fn lowercase_done_exits_idle_and_preserves_the_next_command() {
        let (mut conn, mut client) = pair().await;
        client
            .get_mut()
            .write_all(b"done later\r\nDONE\ndone\r\nx NOOP\r\n")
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
