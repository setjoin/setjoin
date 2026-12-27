//! Bind iMIP egress to the request credential and the verified actor.
//! Calendar owns MIME, envelope validation, storage retry and enqueue order.
use crate::blob_store::S3Store;
use crate::booking_mail::GatewayBookingStore;
use setjoin_authz::principals::TxFactory;
use setjoin_calendar::booking_mail::{BookingMailObjectStore, BoxFuture};
use setjoin_calendar::imip::Imip;
use setjoin_calendar::imip::RequestMailQueue;
#[cfg(test)]
use setjoin_calendar::imip::{MAX_MESSAGES_PER_REQUEST, METHODS};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::command::CommandEnvelope;
use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId};
use setjoin_pg::{StatementFailure, Type};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// The sender resolves (ADR-004, any address) to the caller, or to a mailbox
/// the caller holds `send_as`/`full_access` on: the reducer's own
/// `delegatedFrom` rule (jmap_calendar.sql:113). `$1` is the session user.
const SENDER: &str = "SELECT EXISTS (SELECT 1 FROM resolve_identity($2) ri WHERE ri.user_id = $1 OR EXISTS (SELECT 1 FROM mailbox_delegates d WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = $1 AND d.permission IN ('send_as','full_access')))";

const ENQUEUE_IMIP: &str = "SELECT calendar_enqueue_imip($1,$2,$3,$4,$5,$6::text::jsonb)";

const OUTBOUND: &str = "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status) VALUES ($1, $2, $3, $4, 'pending')";

#[cfg(test)]
thread_local! {
    /// The last drop reason on this thread (the observable boundary for tests).
    pub(crate) static LAST_DROP: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// Log a dropped message or recipient by method and uid (`{:?}` escapes controls).
pub(crate) fn dropped(method: &str, uid: &str, reason: &'static str) {
    #[cfg(test)]
    LAST_DROP.with(|last| last.set(Some(reason)));
    eprintln!("setjoin-gateway: imip {method} uid={uid:?}: dropped ({reason})");
}

/// Whether the session user may send as `from`.
async fn sender_allowed(
    tx: &TxFactory,
    actor: ActorId,
    from: &str,
) -> Result<bool, StatementFailure> {
    let principal = tx
        .mint_capability_user(actor, "", "")
        .await
        .map_err(|err| StatementFailure {
            sqlstate: None,
            message: err.to_string(),
            hint: None,
        })?;
    let rows = tx
        .run_user_read_pipelined(
            &principal,
            SENDER,
            &[(&actor.get(), Type::INT8), (&from, Type::TEXT)],
        )
        .await?;
    Ok(rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true))
}

struct RequestQueue<'a> {
    tx: &'a TxFactory,
    actor: ActorId,
    queue_context: Option<&'a str>,
}

impl RequestMailQueue for RequestQueue<'_> {
    fn sender_allowed<'a>(&'a self, from: &'a str) -> BoxFuture<'a, Result<bool, &'static str>> {
        Box::pin(async move {
            sender_allowed(self.tx, self.actor, from)
                .await
                .map_err(|error| {
                    eprintln!(
                        "setjoin-gateway: imip sender check failed: sqlstate={}",
                        error.sqlstate.as_deref().unwrap_or("none")
                    );
                    "sender check failed"
                })
        })
    }

    fn enqueue<'a>(
        &'a self,
        message_id: &'a str,
        from: &'a str,
        recipients: &'a [String],
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), &'static str>> {
        Box::pin(async move {
            if let Some(context) = self.queue_context {
                let user = self
                    .tx
                    .mint_capability_user(self.actor, "", "")
                    .await
                    .map_err(|_| "actor unavailable")?;
                let mut operation = [0; 16];
                getrandom::getrandom(&mut operation).map_err(|_| "operation id unavailable")?;
                let envelope = CommandEnvelope {
                    operation: OperationId(operation),
                    authority: AuthorityKey {
                        actor: self.actor,
                        scope: ResourceScope::User(self.actor),
                        generation: Generation(1),
                    },
                    binding: setjoin_pg::accepted_contract(),
                    payload_digest: Digest(Sha256::digest(key.as_bytes()).into()),
                    command: (),
                };
                let outcome = self
                    .tx
                    .run_user_write_pipelined(
                        &user,
                        &envelope,
                        std::time::Instant::now() + Duration::from_secs(30),
                        ENQUEUE_IMIP,
                        &[
                            (&self.actor.get(), Type::INT8),
                            (&message_id, Type::TEXT),
                            (&from, Type::TEXT),
                            (&recipients, Type::TEXT_ARRAY),
                            (&key, Type::TEXT),
                            (&context, Type::TEXT),
                        ],
                        |rows| {
                            rows.first()
                                .and_then(|row| row.try_get::<_, bool>(0).ok())
                                .ok_or_else(|| StatementFailure {
                                    sqlstate: None,
                                    message: "missing enqueue result".to_owned(),
                                    hint: None,
                                })
                        },
                    )
                    .await;
                return match outcome {
                    // A duplicate revision is also a successful delivery decision.
                    setjoin_pg::CommandOutcome::Committed(_) => Ok(()),
                    setjoin_pg::CommandOutcome::RolledBack(error) => {
                        eprintln!(
                            "setjoin-gateway: imip enqueue failed: {}",
                            error.log_summary()
                        );
                        Err("enqueue failed")
                    }
                    setjoin_pg::CommandOutcome::Unknown { .. } => Err("enqueue outcome unknown"),
                };
            }
            self.tx
                .app_pool()
                .run_autocommit_statement(
                    OUTBOUND,
                    &[
                        (&message_id, Type::TEXT),
                        (&from, Type::TEXT),
                        (&recipients, Type::TEXT_ARRAY),
                        (&key, Type::TEXT),
                    ],
                )
                .await
                .map_err(|error| {
                    eprintln!(
                        "setjoin-gateway: imip enqueue failed: sqlstate={}",
                        error.sqlstate.as_deref().unwrap_or("none")
                    );
                    "enqueue failed"
                })?;
            Ok(())
        })
    }
}

async fn deliver(
    tx: &TxFactory,
    store: &dyn BookingMailObjectStore,
    actor: ActorId,
    method: &str,
    mail: &Imip,
    queue_context: Option<&str>,
) -> Result<(), &'static str> {
    let queue = RequestQueue {
        tx,
        actor,
        queue_context,
    };
    mail.deliver(store, &queue, || {
        dropped(method, &mail.message_id, "invalid recipient address");
    })
    .await
}

/// Detached and best effort, bounded like Go (5 minutes).
pub fn spawn(tx: TxFactory, store: Arc<S3Store>, actor: ActorId, method: &'static str, mail: Imip) {
    spawn_with_context(tx, store, actor, method, mail, None);
}

fn spawn_with_context(
    tx: TxFactory,
    store: Arc<S3Store>,
    actor: ActorId,
    method: &'static str,
    mail: Imip,
    queue_context: Option<String>,
) {
    tokio::spawn(async move {
        let outcome = tokio::time::timeout(
            Duration::from_secs(300),
            deliver(
                &tx,
                &GatewayBookingStore(store),
                actor,
                method,
                &mail,
                queue_context.as_deref(),
            ),
        )
        .await;
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => dropped(method, &mail.message_id, reason),
            Err(_) => dropped(method, &mail.message_id, "timed out"),
        }
    });
}

#[cfg(test)]
pub(crate) fn head(from_name: &str, from: &str) -> String {
    format!(
        "From: {from_name} <{from}>\r\nTo: B <b@y.test>\r\nSubject: Invitation: x\r\n\
         Date: Sat, 14 Nov 2026 10:00:00 +0000\r\nMessage-ID: <1@mailserver>\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b--\r\n"
    )
}

/// Runs on the server-rust lane (per-test clone, REQUIRE_DB=1).
#[cfg(test)]
mod db {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    use setjoin_conformance::harness::Db;

    use super::*;
    use setjoin_calendar::imip::MAX_MIME_BYTES;

    const METHOD: &str = "CalendarEvent/sendUpdate";

    /// An in-memory object store: every `put` is recorded.
    #[derive(Default)]
    struct Memory(Mutex<Vec<(String, Vec<u8>)>>);

    impl BookingMailObjectStore for Memory {
        fn put<'a>(
            &'a self,
            key: &'a str,
            bytes: &'a [u8],
            _content_type: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.0
                .lock()
                .expect("memory store")
                .push((key.to_owned(), bytes.to_vec()));
            Box::pin(async { Ok(()) })
        }
    }

    async fn email(owner: &tokio_postgres::Client, mailbox: i64) -> String {
        owner
            .query_one("SELECT email FROM mailboxes WHERE id = $1", &[&mailbox])
            .await
            .expect("mailbox email")
            .get(0)
    }

    async fn grant(
        owner: &tokio_postgres::Client,
        mailbox: i64,
        user: i64,
        by: i64,
        permission: &str,
    ) {
        owner
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
                 VALUES ($1, $2, $3, $4)",
                &[&mailbox, &user, &permission, &by],
            )
            .await
            .expect("grant");
    }

    async fn revoke(owner: &tokio_postgres::Client, mailbox: i64) {
        owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
                &[&mailbox],
            )
            .await
            .expect("revoke");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sender_is_the_caller_or_a_send_as_grant() {
        let Some(db) = Db::for_case("the_sender_is_the_caller_or_a_send_as_grant") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famimip").await.expect("own");
        let f = fixture::account(&owner, "famimip-foreign")
            .await
            .expect("foreign");
        let pool = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2)
            .expect("app pool");
        let tx = TxFactory::new(pool);
        let actor = ActorId::new(a.user).expect("actor");
        let own = email(&owner, a.mailbox).await;
        let foreign = email(&owner, f.mailbox).await;
        let outcome = std::panic::AssertUnwindSafe(async {
            let allowed = |from: String| {
                let tx = &tx;
                async move {
                    sender_allowed(tx, actor, &from)
                        .await
                        .expect("sender check")
                }
            };
            assert!(allowed(own.clone()).await, "the caller");
            assert!(!allowed(foreign.clone()).await, "a stranger");
            assert!(!allowed("nobody@nowhere.invalid".into()).await, "unknown");
            for (permission, expected) in [
                ("read", false),
                ("manage_calendar", false),
                ("send_on_behalf", false),
                ("send_as", true),
                ("full_access", true),
            ] {
                grant(&owner, f.mailbox, a.user, f.user, permission).await;
                assert_eq!(allowed(foreign.clone()).await, expected, "{permission}");
                revoke(&owner, f.mailbox).await;
            }
        })
        .catch_unwind()
        .await;
        let _ = owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1)",
                &[&vec![a.mailbox, f.mailbox]],
            )
            .await;
        fixture::remove(&owner, &f).await.expect("remove foreign");
        fixture::remove(&owner, &a).await.expect("remove own");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    /// F1: `deliver` itself runs the checks: an allowed send writes exactly one
    /// object and one queue row; every refused send writes neither.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn egress_enqueues_only_checked_mail() {
        let Some(db) = Db::for_case("egress_enqueues_only_checked_mail") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famimipq").await.expect("own");
        let f = fixture::account(&owner, "famimipq-foreign")
            .await
            .expect("foreign");
        let pool = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2)
            .expect("app pool");
        let tx = TxFactory::new(pool);
        let actor = ActorId::new(a.user).expect("actor");
        let own = email(&owner, a.mailbox).await;
        let foreign = email(&owner, f.mailbox).await;
        let prefix = format!("seam-imip-{}-", a.mailbox);
        let memory = Memory::default();
        let outcome = std::panic::AssertUnwindSafe(async {
            let rows = |id: String| {
                let owner = &owner;
                async move {
                    owner
                        .query(
                            "SELECT from_addr, rcpt_addrs, raw_ref FROM outbound_queue \
                             WHERE message_id = $1",
                            &[&id],
                        )
                        .await
                        .expect("queue rows")
                }
            };
            let good = Imip {
                message_id: format!("{prefix}ok"),
                from: own.clone(),
                recipients: vec!["b@y.test".into()],
                mime: head("A", &own),
            };
            let context = r#"{"method":"REQUEST","sequence":2,"eventId":"42"}"#;
            deliver(&tx, &memory, actor, METHOD, &good, Some(context))
                .await
                .expect("an allowed send");
            let key = format!("imip/{}.eml", crate::booking_mail::sha256_hex(&good.mime));
            {
                let stored = memory.0.lock().expect("memory store");
                assert_eq!(stored.len(), 1, "exactly one object");
                assert_eq!(stored[0].0, key);
                assert_eq!(stored[0].1, good.mime.as_bytes());
            }
            let dedup: String = owner
                .query_one(
                    "SELECT dedup_key FROM outbound_queue WHERE message_id = $1",
                    &[&good.message_id],
                )
                .await
                .expect("JMAP enqueue")
                .get(0);
            assert!(dedup.starts_with("imip:"));
            let queued = rows(good.message_id.clone()).await;
            assert_eq!(queued.len(), 1, "exactly one queue row");
            assert_eq!(queued[0].get::<_, String>(0), own);
            assert_eq!(
                queued[0].get::<_, Vec<String>>(1),
                vec!["b@y.test".to_owned()]
            );
            assert_eq!(queued[0].get::<_, String>(2), key);

            let spoofed = Imip {
                message_id: format!("{prefix}foreign"),
                from: foreign.clone(),
                recipients: vec!["b@y.test".into()],
                mime: head("F", &foreign),
            };
            let malformed = Imip {
                message_id: format!("{prefix}malformed"),
                from: own.clone(),
                recipients: vec!["b@y.test".into()],
                mime: head("A", &own).replacen("To: ", "Bcc: e@z.test\r\nTo: ", 1),
            };
            let oversize = Imip {
                message_id: format!("{prefix}oversize"),
                from: own.clone(),
                recipients: vec!["b@y.test".into()],
                mime: format!("{}{}", head("A", &own), "x".repeat(MAX_MIME_BYTES)),
            };
            for mail in [&spoofed, &malformed, &oversize] {
                assert!(
                    deliver(&tx, &memory, actor, METHOD, mail, None)
                        .await
                        .is_err(),
                    "{}",
                    mail.message_id
                );
            }
            let invalid_recipient = Imip {
                message_id: format!("{prefix}invalid-recipient"),
                from: own.clone(),
                recipients: vec!["b@y.test>".into()],
                mime: head("A", &own),
            };
            assert_eq!(
                deliver(&tx, &memory, actor, METHOD, &invalid_recipient, None).await,
                Err("no valid recipients")
            );
            grant(&owner, f.mailbox, a.user, f.user, "manage_calendar").await;
            let calendar_only = Imip {
                message_id: format!("{prefix}manage-calendar"),
                ..spoofed
            };
            assert_eq!(
                deliver(&tx, &memory, actor, METHOD, &calendar_only, None).await,
                Err("sender not allowed"),
                "manage_calendar does not allow sending as the mailbox"
            );
            revoke(&owner, f.mailbox).await;
            assert_eq!(
                memory.0.lock().expect("memory store").len(),
                1,
                "no new object"
            );
            for id in [
                "foreign",
                "malformed",
                "oversize",
                "invalid-recipient",
                "manage-calendar",
            ] {
                assert!(
                    rows(format!("{prefix}{id}")).await.is_empty(),
                    "{id}: no row"
                );
            }
        })
        .catch_unwind()
        .await;
        let pattern = format!("{prefix}%");
        let _ = owner
            .execute(
                "DELETE FROM outbound_queue WHERE message_id LIKE $1",
                &[&pattern],
            )
            .await;
        let _ = owner
            .execute(
                "DELETE FROM outbound_queue_hot WHERE message_id LIKE $1",
                &[&pattern],
            )
            .await;
        let _ = owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1)",
                &[&vec![a.mailbox, f.mailbox]],
            )
            .await;
        fixture::remove(&owner, &f).await.expect("remove foreign");
        fixture::remove(&owner, &a).await.expect("remove own");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn egress_drops_only_the_invalid_recipient() {
        let Some(db) = Db::for_case("egress_drops_only_the_invalid_recipient") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let pool = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2)
            .expect("app pool");
        let tx = TxFactory::new(pool);
        let account = fixture::account(&owner, "famimip-mixed")
            .await
            .expect("own");
        let actor = ActorId::new(account.user).expect("actor");
        let from = email(&owner, account.mailbox).await;
        let mail = Imip {
            message_id: format!("seam-imip-mixed-{}", account.mailbox),
            mime: head("A", &from).replacen("B <b@y.test>", "B <b@y.test>, J <josé@y.test>", 1),
            from,
            recipients: vec!["b@y.test".into(), "josé@y.test".into()],
        };
        let memory = Memory::default();
        let previous_drop = LAST_DROP.with(|last| last.replace(None));
        let outcome = deliver(&tx, &memory, actor, METHOD, &mail, None).await;
        let drop_reason = LAST_DROP.with(|last| last.replace(previous_drop));
        let queued = owner
            .query(
                "DELETE FROM outbound_queue WHERE message_id = $1 RETURNING rcpt_addrs",
                &[&mail.message_id],
            )
            .await;
        let removed_hot = owner
            .execute(
                "DELETE FROM outbound_queue_hot WHERE message_id = $1",
                &[&mail.message_id],
            )
            .await;
        let removed_account = fixture::remove(&owner, &account).await;

        removed_hot.expect("remove hot queue fixture");
        removed_account.expect("remove account fixture");
        assert_eq!(outcome, Ok(()));
        assert_eq!(drop_reason, Some("invalid recipient address"));
        let queued = queued.expect("remove queue fixture and return recipients");
        assert_eq!(queued.len(), 1);
        assert_eq!(
            queued[0].get::<_, Vec<String>>(0),
            vec!["b@y.test".to_owned()]
        );
        let stored = memory.0.lock().expect("memory store");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].1, mail.mime.as_bytes());
    }
}

pub(super) struct Calendar(pub(super) Option<Arc<S3Store>>);
impl setjoin_jmap::ports::CalendarEgress for Calendar {
    fn prepare(&self, payload: &str, counter: bool) -> Option<setjoin_jmap::ports::Invitation> {
        let Imip {
            message_id,
            from,
            recipients,
            mime,
        } = if counter {
            Imip::counter(payload)
        } else {
            Imip::invite(payload)
        }?;
        let event: serde_json::Value = serde_json::from_str(payload).ok()?;
        let method = if counter {
            "COUNTER"
        } else if event["method"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("CANCEL"))
        {
            "CANCEL"
        } else {
            "REQUEST"
        };
        let queue_context = serde_json::json!({
            "method": method,
            "eventId": event["eventId"],
            "calendarId": event["calendarId"],
            "recurrenceId": event["recurrenceId"],
            "sequence": event["sequence"],
            "sentBy": event["sentBy"],
            "organizerEmail": event["organizerEmail"],
            "proposal": counter.then(|| [&event["start"], &event["end"]]),
        })
        .to_string();
        Some(setjoin_jmap::ports::Invitation {
            queue_context,
            message_id,
            from,
            recipients,
            mime,
        })
    }
    fn send(
        &self,
        tx: TxFactory,
        actor: ActorId,
        method: &'static str,
        mail: setjoin_jmap::ports::Invitation,
    ) {
        let setjoin_jmap::ports::Invitation {
            queue_context,
            message_id,
            from,
            recipients,
            mime,
        } = mail;
        let Some(store) = self.0.clone() else {
            return dropped(method, &message_id, "no object store");
        };
        spawn_with_context(
            tx,
            store,
            actor,
            method,
            Imip {
                message_id,
                from,
                recipients,
                mime,
            },
            Some(queue_context),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmap_and_calendar_share_the_egress_bounds() {
        assert_eq!(setjoin_jmap::http::imip::METHODS, METHODS);
        assert_eq!(
            setjoin_jmap::http::imip::MAX_MESSAGES_PER_REQUEST,
            MAX_MESSAGES_PER_REQUEST
        );
    }

    #[test]
    fn unavailable_storage_does_not_hide_valid_invitations() {
        use setjoin_jmap::ports::CalendarEgress;
        let payload = r#"{
            "method":"REQUEST","uid":"valid-invite@setjoin.test","title":"Review",
            "start":"2026-11-22T10:00:00Z","end":"2026-11-22T11:00:00Z",
            "organizerEmail":"org@setjoin.test","organizerName":"Org User",
            "attendees":[{"email":"guest@setjoin.test","name":"Guest","role":"required","participationStatus":"accepted","expectReply":true}]
        }"#;
        let invitation = Calendar(None)
            .prepare(payload, false)
            .expect("valid request");
        assert_eq!(invitation.message_id, "valid-invite@setjoin.test");
        assert!(invitation.mime.contains("METHOD:REQUEST"));
        assert_eq!(invitation.recipients, ["guest@setjoin.test"]);
    }
}
