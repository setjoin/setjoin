//! Extracted JMAP family/seam/imip DB integration tests (#685).
mod imip_db {
    use setjoin_authz::principals::TxFactory;

    use std::sync::Mutex;

    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    use setjoin_conformance::harness::Db;

    use setjoin_contracts::ids::ActorId;
    use setjoin_jmap::blob::Blob;
    use setjoin_jmap::http::imip::{
        deliver, head, sender_allowed, Imip, LAST_DROP, MAX_MIME_BYTES,
    };
    use setjoin_jmap::messages::{Owned, ZipSource};
    use setjoin_jmap::ports::{
        BoxFuture, DecryptKeyPair, FamilyWorkerRead, FamilyWorkerWrite, JmapObjectStore, JmapScope,
        JmapWorkerPort, SignCandidateRow, SmimeAttachmentRow, SmimeDraftRow, SmimeSenderRow,
    };
    use setjoin_jmap::submission::{ProcessedSize, RecallSource};
    use setjoin_pg::{CommandOutcome, StatementFailure, Type};
    use sha2::{Digest as _, Sha256};
    use std::collections::HashMap;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    const METHOD: &str = "CalendarEvent/sendUpdate";

    /// An in-memory object store: every `put` is recorded.
    #[derive(Default)]
    struct Memory(Mutex<Vec<(String, Vec<u8>)>>);

    struct DbImipWorker(setjoin_pg::AppPool);
    impl JmapWorkerPort for DbImipWorker {
        fn blob_owned<'a>(
            &'a self,
            _: &'a [String],
            _: i64,
        ) -> BoxFuture<'a, Result<HashMap<String, Blob>, ()>> {
            unimplemented!()
        }
        fn owned_blob_hashes<'a>(
            &'a self,
            _: i64,
            _: &'a [String],
        ) -> BoxFuture<'a, Result<Vec<String>, StatementFailure>> {
            unimplemented!()
        }
        fn recall_source<'a>(
            &'a self,
            _: i64,
            _: i64,
        ) -> BoxFuture<'a, Result<Option<RecallSource>, ()>> {
            unimplemented!()
        }
        fn submission_create<'a>(
            &'a self,
            _: i64,
            _: i64,
            _: [u8; 16],
            _: Option<&'a str>,
            _: Option<&'a str>,
            _: Option<&'a str>,
            _: &'a [ProcessedSize],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            unimplemented!()
        }
        fn recall_submission<'a>(
            &'a self,
            _: [u8; 16],
            _: &'a str,
            _: i64,
            _: i64,
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            unimplemented!()
        }
        fn enqueue_imip_outbound<'a>(
            &'a self,
            message_id: &'a str,
            from: &'a str,
            recipients: &'a [String],
            raw_ref: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                self.0.run_autocommit_statement(
                    "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status) VALUES ($1, $2, $3, $4, 'pending')",
                    &[(&message_id, Type::TEXT), (&from, Type::TEXT), (&recipients, Type::TEXT_ARRAY), (&raw_ref, Type::TEXT)],
                ).await.map_err(|e| e.message)
            })
        }
        fn load_decrypt_keys<'a>(
            &'a self,
            _: JmapScope,
        ) -> BoxFuture<'a, Result<Vec<DecryptKeyPair>, ()>> {
            unimplemented!()
        }
        fn load_sign_candidates<'a>(
            &'a self,
            _: JmapScope,
        ) -> BoxFuture<'a, Result<Vec<SignCandidateRow>, String>> {
            unimplemented!()
        }
        fn canon_recipient_email<'a>(&'a self, _: JmapScope, _: &'a str) -> BoxFuture<'a, String> {
            unimplemented!()
        }
        fn is_cert_revoked<'a>(&'a self, _: JmapScope, _: &'a str) -> BoxFuture<'a, bool> {
            unimplemented!()
        }
        fn resolve_encrypt_cert_pems<'a>(
            &'a self,
            _: JmapScope,
            _: &'a str,
        ) -> BoxFuture<'a, Vec<String>> {
            unimplemented!()
        }
        fn load_smime_draft<'a>(
            &'a self,
            _: JmapScope,
            _: i64,
        ) -> BoxFuture<'a, Result<Option<SmimeDraftRow>, String>> {
            unimplemented!()
        }
        fn load_smime_attachments<'a>(
            &'a self,
            _: JmapScope,
            _: i64,
            _: SystemTime,
        ) -> BoxFuture<'a, Result<Vec<SmimeAttachmentRow>, String>> {
            unimplemented!()
        }
        fn load_smime_sender<'a>(
            &'a self,
            _: JmapScope,
            _: i64,
        ) -> BoxFuture<'a, Result<Option<SmimeSenderRow>, String>> {
            unimplemented!()
        }
        fn domain_journaling_required<'a>(
            &'a self,
            _: JmapScope,
            _: i64,
        ) -> BoxFuture<'a, Result<bool, ()>> {
            unimplemented!()
        }
        fn domain_journal_cert<'a>(
            &'a self,
            _: JmapScope,
            _: i64,
        ) -> BoxFuture<'a, Result<Option<String>, ()>> {
            unimplemented!()
        }
        fn reactivate_blob_gc<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), StatementFailure>> {
            unimplemented!()
        }
        fn owned_message<'a>(&'a self, _: i64, _: i64) -> BoxFuture<'a, Result<Option<Owned>, ()>> {
            unimplemented!()
        }
        fn message_zip_source<'a>(
            &'a self,
            _: i64,
            _: i64,
        ) -> BoxFuture<'a, Result<ZipSource, ()>> {
            unimplemented!()
        }
        fn message_unsubscribe_source<'a>(
            &'a self,
            _: i64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Option<(String, String)>, ()>> {
            unimplemented!()
        }
        fn download_allowed<'a>(
            &'a self,
            _: &'a TxFactory,
            _: &'a setjoin_authz::principals::UserPrincipal,
            _: Option<i64>,
            _: &'a str,
            _: &'a str,
        ) -> BoxFuture<'a, Result<bool, ()>> {
            unimplemented!()
        }
        fn family_worker_read<'a>(
            &'a self,
            _: i64,
            _: FamilyWorkerRead,
        ) -> BoxFuture<'a, Result<String, StatementFailure>> {
            unimplemented!()
        }
        fn family_worker_write<'a>(
            &'a self,
            _: i64,
            _: [u8; 16],
            _: FamilyWorkerWrite<'a>,
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            unimplemented!()
        }
        fn toggle_state<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<bool>> {
            unimplemented!()
        }
    }

    impl JmapObjectStore for Memory {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            unimplemented!()
        }
        fn get_range<'a>(
            &'a self,
            _: &'a str,
            _: u64,
            _: u64,
        ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            unimplemented!()
        }
        fn head<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
            unimplemented!()
        }
        fn stat_size<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
            unimplemented!()
        }
        fn read<'a>(&'a self, _: &'a str, _: usize) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            unimplemented!()
        }
        fn digest_object<'a>(
            &'a self,
            _: &'a str,
            _: usize,
        ) -> BoxFuture<'a, Result<(String, usize), String>> {
            unimplemented!()
        }
        fn stream_blob<'a>(
            &'a self,
            _: &'a str,
            _: u64,
            _: Option<(u64, u64)>,
        ) -> BoxFuture<'a, Result<setjoin_jmap::ports::Body, String>> {
            unimplemented!()
        }
        fn blob_object<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Box<dyn tokio::io::AsyncRead + Unpin + Send>, String>> {
            unimplemented!()
        }
        fn put<'a>(
            &'a self,
            key: &'a str,
            bytes: &'a [u8],
            _content_type: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.0
                .lock()
                .expect("memory store")
                .push((key.to_owned(), bytes.to_vec()));
            Box::pin(async { Ok(()) })
        }
        fn put_file<'a>(
            &'a self,
            _: &'a str,
            _: &'a Path,
            _: u64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            unimplemented!()
        }
        fn promote<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
            unimplemented!()
        }
        fn delete_blob_checked<'a>(
            &'a self,
            _: &'a str,
            _: Duration,
        ) -> BoxFuture<'a, Result<(), ()>> {
            Box::pin(async { Ok(()) })
        }
        fn blob_reference(&self, h: &str) -> String {
            h.to_owned()
        }
        fn staging_prefix(&self) -> &'static str {
            "tmp/blob-upload/"
        }
        fn default_http_timeout(&self) -> Duration {
            Duration::from_secs(4)
        }
        fn complete_promote_recover<'a>(
            &'a self,
            _: &'a TxFactory,
            _: &'a setjoin_authz::principals::UserPrincipal,
            _: i64,
            _: &'a str,
            _: &'a str,
            _: [u8; 16],
        ) -> BoxFuture<'a, Result<bool, ()>> {
            unimplemented!()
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
        let _worker = DbImipWorker(pool.clone());
        let tx = TxFactory::new(pool);
        let actor = ActorId::new(a.user).expect("actor");
        let own = email(&owner, a.mailbox).await;
        let foreign = email(&owner, f.mailbox).await;
        let outcome = std::panic::AssertUnwindSafe(async {
            let allowed = |from: String| {
                let tx = &tx;
                async move {
                    sender_allowed(tx, actor, a.user, &from)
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
        let worker = DbImipWorker(pool.clone());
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
            deliver(&tx, &worker, &memory, actor, a.user, METHOD, &good)
                .await
                .expect("an allowed send");
            let key = format!(
                "imip/{}.eml",
                format!("{:x}", Sha256::digest(good.mime.as_bytes()))
            );
            {
                let stored = memory.0.lock().expect("memory store");
                assert_eq!(stored.len(), 1, "exactly one object");
                assert_eq!(stored[0].0, key);
                assert_eq!(stored[0].1, good.mime.as_bytes());
            }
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
                    deliver(&tx, &worker, &memory, actor, a.user, METHOD, mail)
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
                deliver(
                    &tx,
                    &worker,
                    &memory,
                    actor,
                    a.user,
                    METHOD,
                    &invalid_recipient
                )
                .await,
                Err("no valid recipients")
            );
            grant(&owner, f.mailbox, a.user, f.user, "manage_calendar").await;
            let calendar_only = Imip {
                message_id: format!("{prefix}manage-calendar"),
                ..spoofed
            };
            assert_eq!(
                deliver(&tx, &worker, &memory, actor, a.user, METHOD, &calendar_only).await,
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
        let worker = DbImipWorker(pool.clone());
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
        let outcome = deliver(&tx, &worker, &memory, actor, account.user, METHOD, &mail).await;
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

mod account_db {
    use futures_util::FutureExt;
    use setjoin_conformance::fixture::{self, Account};
    use setjoin_conformance::harness::Db;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
    use setjoin_pg::{AppPool, MailboxAuthContext};
    use tokio_postgres::Client;

    use setjoin_jmap::http::family::seam::{current_mailbox_guc, resolve, Cx};
    use setjoin_jmap::http::family::{always, Gate, Method, MethodError, Reply};

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    const fn gate_method(name: &'static str, gate: Gate) -> Method {
        Method {
            name,
            capability: "urn:test",
            app: "",
            gate,
            account: true,
            mutator: false,
            state: false,
            ready: always,
            run: run_none,
        }
    }

    static GATES: [Method; 5] = [
        gate_method("Gate/personal", Gate::Personal),
        gate_method("Gate/read", Gate::Read),
        gate_method("Gate/mutate", Gate::Mutate),
        gate_method("Gate/submit", Gate::Submit),
        gate_method("Gate/collaborate", Gate::Collaborate),
    ];

    async fn grant(owner: &Client, mailbox: &Account, user: &Account, permission: &str) {
        owner
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) VALUES ($1, $2, $3, $4)",
                &[&mailbox.mailbox, &user.user, &permission, &mailbox.user],
            )
            .await
            .expect("grant");
    }

    async fn revoke(owner: &Client, mailbox: &Account) {
        owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
                &[&mailbox.mailbox],
            )
            .await
            .expect("revoke");
    }

    async fn set_suspended(owner: &Client, mailbox: i64, suspended: bool) {
        owner
            .execute(
                "UPDATE mailboxes SET enabled = $2 WHERE id = $1",
                &[&mailbox, &!suspended],
            )
            .await
            .expect("mailbox enabled");
        let state = if suspended { "suspended" } else { "active" };
        owner
            .execute(
                "UPDATE mailbox_lifecycle SET access_state = $2, generation = generation + 1, \
                 updated_at = statement_timestamp() \
                 WHERE mailbox_id = $1 AND binding_state IN ('bound','shared')",
                &[&mailbox, &state],
            )
            .await
            .expect("lifecycle access state");
    }

    async fn cases(db: &Db, owner: &Client, a: &Account, f: &Account, second: i64) {
        let dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let pool = AppPool::from_dsn(dsn, 2).expect("app pool");
        let tx_factory = setjoin_authz::principals::TxFactory::new(pool.clone());
        let _primary = MailboxAuthContext::from_authenticated_session(
            ActorId::new(a.user).expect("actor"),
            MailboxId::new(a.mailbox).expect("mailbox"),
            Generation(1),
        );
        let cx = |method: &'static Method| {
            Cx::new(
                None,
                None,
                ActorId::new(a.user).expect("actor"),
                a.user,
                a.mailbox,
                method,
                "{}",
            )
            .with_tx_factory(&tx_factory)
        };
        let read = &GATES[1];
        let error = MethodError::new;
        let mismatch = error(
            "accountNotFound",
            "accountId does not match authenticated user",
        );
        let foreign = f.mailbox.to_string();

        assert_eq!(
            resolve(&cx(read), "").await.err(),
            Some(error("accountNotFound", "accountId is required"))
        );
        for raw in ["0", "-1", "abc"] {
            assert_eq!(
                resolve(&cx(read), raw).await.err(),
                Some(error("accountNotFound", "invalid accountId")),
                "{raw}"
            );
        }
        for raw in [
            a.mailbox.to_string(),
            format!("+{}", a.mailbox),
            format!("0{}", a.mailbox),
        ] {
            let scope = resolve(&cx(read), &raw).await.expect("own account");
            assert_eq!((scope.id(), scope.delegated()), (a.mailbox, false), "{raw}");
        }
        for method in &GATES {
            assert_eq!(
                resolve(&cx(method), &foreign).await.err(),
                Some(mismatch.clone()),
                "{} without a grant",
                method.name
            );
        }
        assert_eq!(
            resolve(&cx(read), &second.to_string()).await.err(),
            Some(mismatch.clone()),
            "non-primary own mailbox"
        );
        // The primary changes between calls: the former primary is no longer
        // owned (no grant: mismatch) and the new one is.
        owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; UPDATE mailboxes SET is_primary = FALSE WHERE id = {}; \
                 UPDATE mailboxes SET is_primary = TRUE WHERE id = {second}; COMMIT;",
                a.mailbox
            ))
            .await
            .expect("switch primary");
        assert_eq!(
            resolve(&cx(read), &a.mailbox.to_string()).await.err(),
            Some(mismatch.clone()),
            "former primary"
        );
        let scope = resolve(&cx(read), &second.to_string())
            .await
            .expect("new primary");
        assert_eq!((scope.id(), scope.delegated()), (second, false));
        owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; UPDATE mailboxes SET is_primary = FALSE WHERE id = {second}; \
                 UPDATE mailboxes SET is_primary = TRUE WHERE id = {}; COMMIT;",
                a.mailbox
            ))
            .await
            .expect("restore primary");

        for permission in [
            "read",
            "send_as",
            "send_on_behalf",
            "full_access",
            "manage_calendar",
        ] {
            grant(owner, f, a, permission).await;
            for method in &GATES {
                let outcome = resolve(&cx(method), &foreign).await;
                if method.gate.allows(&[permission.to_owned()]) {
                    let scope =
                        outcome.unwrap_or_else(|e| panic!("{} {permission}: {e:?}", method.name));
                    assert_eq!((scope.id(), scope.delegated()), (f.mailbox, true));
                } else {
                    assert_eq!(
                        outcome.err(),
                        Some(error(
                            "forbidden",
                            "insufficient delegate permission for this method"
                        )),
                        "{} {permission}",
                        method.name
                    );
                }
            }
            revoke(owner, f).await;
        }

        grant(owner, f, a, "read").await;
        let scope = resolve(&cx(read), &foreign).await.expect("delegated scope");
        let guc = current_mailbox_guc(&cx(read), &scope)
            .await
            .expect("scope GUC");
        assert_eq!(guc, foreign);
        revoke(owner, f).await;
        assert_eq!(
            resolve(&cx(read), &foreign).await.err(),
            Some(mismatch.clone()),
            "revoked grant"
        );

        grant(owner, f, a, "full_access").await;
        set_suspended(owner, f.mailbox, true).await;
        assert_eq!(
            resolve(&cx(read), &foreign).await.err(),
            Some(error(
                "forbidden",
                "mailbox access is suspended or detached"
            ))
        );
        set_suspended(owner, f.mailbox, false).await;
        revoke(owner, f).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_matches_parse_account_id() {
        let Some(db) = Db::for_case("resolve_matches_parse_account_id") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famseam")
            .await
            .expect("own fixture");
        let f = fixture::account(&owner, "famseam-foreign")
            .await
            .expect("foreign fixture");
        let second: i64 = owner
            .query_one(
                "INSERT INTO mailboxes (user_id, domain_id, email, display_name, type, is_primary) \
                 SELECT id, domain_id, 'second-' || email, 'second', 'personal', FALSE \
                 FROM users WHERE id = $1 RETURNING id",
                &[&a.user],
            )
            .await
            .expect("second mailbox")
            .get(0);
        let outcome = std::panic::AssertUnwindSafe(cases(&db, &owner, &a, &f, second))
            .catch_unwind()
            .await;
        let _ = owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; UPDATE mailboxes SET is_primary = FALSE WHERE id = {second}; \
                 UPDATE mailboxes SET is_primary = TRUE WHERE id = {}; COMMIT;",
                a.mailbox
            ))
            .await;
        let _ = owner
            .execute(
                "UPDATE mailboxes SET enabled = true WHERE id = ANY($1)",
                &[&vec![a.mailbox, f.mailbox]],
            )
            .await;
        let _ = owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1)",
                &[&vec![a.mailbox, f.mailbox, second]],
            )
            .await;
        let _ = owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role=replica; \
                 DELETE FROM mailbox_audit_log WHERE mailbox_id={second}; COMMIT;"
            ))
            .await;
        let _ = owner
            .execute("DELETE FROM mailboxes WHERE id = $1", &[&second])
            .await;
        fixture::remove(&owner, &f).await.expect("remove foreign");
        fixture::remove(&owner, &a).await.expect("remove own");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }
}

mod account_offline {
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
    use setjoin_pg::{AppPool, MailboxAuthContext};

    use setjoin_jmap::http::family::seam::{resolve, Cx};
    use setjoin_jmap::http::family::{always, Gate, Method, MethodError, Reply};

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    static READ: Method = Method {
        name: "Gate/read",
        capability: "urn:test",
        app: "",
        gate: Gate::Read,
        account: true,
        mutator: false,
        state: false,
        ready: always,
        run: run_none,
    };

    /// The authorized mailbox alone is not ownership: an unreadable primary fails closed.
    #[tokio::test]
    async fn a_failed_primary_lookup_fails_closed() {
        let dsn = "host=127.0.0.1 port=1 user=x dbname=x";
        let pool = AppPool::from_dsn(dsn, 1).expect("lazy app pool");
        let tx_factory = setjoin_authz::principals::TxFactory::new(pool.clone());
        let _primary = MailboxAuthContext::from_authenticated_session(
            ActorId::new(1).expect("actor"),
            MailboxId::new(2).expect("mailbox"),
            Generation(1),
        );
        let cx = Cx::new(
            Some(&tx_factory),
            None,
            ActorId::new(1).expect("actor"),
            1,
            2,
            &READ,
            "{}",
        );
        assert_eq!(
            resolve(&cx, "2").await.err(),
            Some(MethodError::new(
                "accountNotFound",
                "accountId does not match authenticated user"
            ))
        );
    }
}

mod call_db {
    use futures_util::FutureExt;
    use serde_json::Value;
    use setjoin_conformance::fixture::{self, Account};
    use setjoin_conformance::harness::Db;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
    use setjoin_pg::{AppPool, MailboxAuthContext};
    use tokio_postgres::Client;

    use regex::Regex;
    use setjoin_jmap::http::family::seam::{
        literals, query, resolve, rsvp_on_behalf, Cx, ScopedQuery,
    };
    use setjoin_jmap::http::family::{always, Gate, Method, MethodError, Reply};

    /// Reducer parameters that carry the acting user's authority. A scoped
    /// statement passes `$2` there and nowhere else; a worker statement `$1`.
    const ACTOR_ARGUMENTS: &[&str] = &[
        "p_actor",
        "p_actor_id",
        "p_actor_user_id",
        "p_caller_id",
        "p_caller_user_id",
        "p_on_behalf_of",
        "p_requester_id",
        "p_user",
        "p_user_id",
        "p_viewer",
        "p_viewer_id",
    ];
    /// The names a scoped statement's `$1` (the scope mailbox) lands on, and the
    /// only names it may land on (`$1` iff one of these).
    const MAILBOX_ARGUMENTS: &[&str] = &["p_account_id", "p_mailbox_id"];
    /// Reviewed (reducer, parameter, evidence): an authority-shaped parameter
    /// that takes a family value. Exact pairs only; a bare name is never
    /// evidence (#427). New ports add a pair with evidence from the reducer.
    const REVIEWED_PAIRS: &[(&str, &str, &str)] = &[
        (
            "jmap_calendar_get_shared",
            "p_owner_email",
            "calendar_sharing.sql:20: the viewer is the seam-bound p_viewer_id; the owner is \
             resolved from the email and gated by the calendar ACLs and defaults ladder",
        ),
        (
            "jmap_calendar_event_get_shared",
            "p_owner_email",
            "calendar_sharing.sql:108: same viewer and calendar-ACL gate as get_shared",
        ),
        (
            "jmap_calendar_event_rsvp",
            "p_attendee_email",
            "calendar_itip.sql:13,54: self-RSVP passes cx.email() via write(); delegate arm passes \
             p_on_behalf_of via rsvp_on_behalf only after verifying a full_access/manage_calendar grant",
        ),
        (
            "jmap_calendar_event_set_create",
            "p_actor_email",
            "jmap_calendar.sql:55: bound caller email from cx.email() alongside $2 actor id",
        ),
        (
            "calendar_finalize_create_invites",
            "p_organizer_email",
            "calendar_finalize_create_invites.sql:50: created events scoped to p_mailbox_id ($1); \
             organizer email is caller email or validated delegate",
        ),
        (
            "calendar_import_ics",
            "p_actor_email",
            "calendar_import_ics.sql:23,85: bound caller email from cx.email() alongside $2 actor id",
        ),
        (
            "calendar_free_busy",
            "p_user_ids",
            "calendar_freebusy.sql:548: scoped to caller mailbox ($1); peer availability filtered by \
             sharing ACLs/defaults inside calendar_free_busy",
        ),
        (
            "calendar_find_free_slots",
            "p_user_ids",
            "calendar_freebusy.sql:643,686: delegates to calendar_free_busy under caller mailbox ($1)",
        ),
        (
            "jmap_calendar_event_counter",
            "p_attendee_email",
            "calendar_itip.sql:437,465: bound caller email from cx.email(); event must exist in p_mailbox_id ($1)",
        ),
        (
            "mail_work_action_enqueue",
            "p_target_id",
            "mail_work_action_enqueue.sql:38-46: chat_member_role(p_target_id, p_actor_user_id) \
             and drive_runtime_has_node_capability(p_actor_user_id, p_target_id, 'read_metadata') \
             authorize the target against the seam-bound actor",
        ),
        (
            "mail_work_set",
            "p_assignee_user_id",
            "mail_work_set.sql:83-88,40-42: another user only with full_access, and only a \
             collaboration-capable delegate of the bound mailbox (:87)",
        ),
        (
            "mail_draft_lease_action",
            "p_target_user_id",
            "mail_draft_lease_action.sql:52-55: handoff requires the bound actor as lease holder \
             (:53) and mail_work_can_collaborate(p_mailbox_id, p_target_user_id) (:54)",
        ),
        (
            "mail_comment_set",
            "p_mention_user_ids",
            "mail_comment_set.sql:99-105: each mentioned user must satisfy \
             mail_work_can_read(p_mailbox_id, v_mention) (:100); capability comes from \
             mail_work_can_collaborate (:103)",
        ),
        (
            "mail_comment_set",
            "p_handoff_user_id",
            "mail_comment_set.sql:88-90: requires full_access for the bound actor and \
             mail_work_can_collaborate(p_mailbox_id, p_handoff_user_id) (:89)",
        ),
        (
            "task_list_add_member",
            "p_member_email",
            "task_lists.sql:123: worker call; p_user_id (the verified user, $1) is the actor \
             the reducer authorizes the roster change against",
        ),
        (
            "task_list_remove_member",
            "p_member_user_id",
            "task_lists.sql:160: worker call; p_user_id (the verified user, $1) is the actor \
             the reducer authorizes the roster change against",
        ),
        (
            "task_comment_create",
            "p_mentioned_emails",
            "jmap_task_comment.sql:112-147: author is derived from the bound scope p_mailbox_id; \
             mentionedEmails are resolved via resolve_identity to record mentions and deliver \
             best-effort notifications after the task ownership check at :84-93",
        ),
    ];
    /// Reviewed neutral (reducer, parameter, why it is not authority): payload,
    /// row ids resolved under the bound actor/scope, and time bounds. Every
    /// parameter of every called reducer is an actor name on its actor
    /// placeholder, a scope mailbox on `$1`, a reviewed pair, or listed here.
    /// The `seam_probe_*` rows are the #427 test reducers.
    const REVIEWED_NEUTRAL_ARGUMENTS: &[(&str, &str, &str)] = &[
        (
            "jmap_calendar_get",
            "p_ids",
            "jmap_calendar.sql:19-20: row ids filtered under c.mailbox_id = p_mailbox_id (the bound scope)",
        ),
        (
            "jmap_calendar_changes",
            "p_since_state",
            "jmap_calendar.sql:283-288: state cursor passed to jmap_entity_changes scoped to p_mailbox_id",
        ),
        (
            "jmap_calendar_set_update",
            "p_updates",
            "jmap_calendar.sql:291-318: JSONB patch map updating only WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_calendar_share_get",
            "p_calendar_id",
            "calendar_sharing.sql:201-214: verifies calendars.mailbox_id = p_mailbox_id (the bound scope) before reading calendar_acls",
        ),
        (
            "jmap_calendar_share_set",
            "p_calendar_id",
            "calendar_sharing.sql:251-276: verifies calendar owner (mailbox_id = p_mailbox_id) or admin grant in calendar_acls for account_scope(p_mailbox_id).user_id before mutating",
        ),
        (
            "jmap_calendar_share_set",
            "p_grants",
            "calendar_sharing.sql:279-296: JSONB array of {userEmail, level} grants applied after owner/admin authorization",
        ),
        (
            "jmap_calendar_share_set",
            "p_revokes",
            "calendar_sharing.sql:299-308: JSONB array of {userEmail} revokes applied after owner/admin authorization",
        ),
        ("jmap_calendar_event_get", "p_ids", "jmap_calendar.sql:340: row ids filtered WHERE mailbox_id = p_mailbox_id"),
        ("jmap_calendar_event_query", "p_filter", "jmap_calendar.sql:459: JSON query filter under p_mailbox_id"),
        ("jmap_calendar_event_query", "p_sort", "jmap_calendar.sql:459: JSON sort spec under p_mailbox_id"),
        ("jmap_calendar_event_query", "p_position", "jmap_calendar.sql:459: pagination offset"),
        ("jmap_calendar_event_query", "p_limit", "jmap_calendar.sql:459: pagination limit"),
        ("jmap_calendar_event_changes", "p_since_state", "jmap_calendar.sql:529: state cursor under p_mailbox_id"),
        ("jmap_calendar_event_set_create", "p_creates", "jmap_calendar.sql:52: JSON creates payload"),
        ("calendar_finalize_create_bookings", "p_created_event_ids", "calendar_finalize_create_bookings.sql:28: created event ids under p_mailbox_id"),
        ("calendar_finalize_create_invites", "p_created_event_ids", "calendar_finalize_create_invites.sql:47: created event ids under p_mailbox_id"),
        ("calendar_finalize_create_invites", "p_organizer_name", "calendar_finalize_create_invites.sql:47: organizer display name"),
        ("jmap_calendar_event_set_update", "p_updates", "jmap_calendar.sql:537: JSON updates payload"),
        ("jmap_calendar_event_set_destroy", "p_ids", "jmap_calendar.sql:208: row ids filtered WHERE mailbox_id = p_mailbox_id"),
        ("calendar_import_ics", "p_calendar_id", "calendar_import_ics.sql:20: target calendar resolved under p_mailbox_id"),
        ("calendar_import_ics", "p_events", "calendar_import_ics.sql:20: parsed ICS JSONB events payload"),
        ("calendar_import_ics", "p_strategy", "calendar_import_ics.sql:20: conflict strategy enum payload"),
        ("calendar_free_busy", "p_start", "calendar_freebusy.sql:548: time bound"),
        ("calendar_free_busy", "p_end", "calendar_freebusy.sql:548: time bound"),
        ("calendar_find_free_slots", "p_start", "calendar_freebusy.sql:643: time bound"),
        ("calendar_find_free_slots", "p_end", "calendar_freebusy.sql:643: time bound"),
        ("calendar_find_free_slots", "p_duration_minutes", "calendar_freebusy.sql:643: slot duration"),
        ("calendar_find_free_slots", "p_slot_interval_min", "calendar_freebusy.sql:643: slot step interval"),
        ("calendar_find_free_slots", "p_working_start", "calendar_freebusy.sql:643: working window start time"),
        ("calendar_find_free_slots", "p_working_end", "calendar_freebusy.sql:643: working window end time"),
        ("calendar_find_free_slots", "p_max_slots", "calendar_freebusy.sql:643: result count limit"),
        (
            "jmap_task_get",
            "p_ids",
            "jmap_task.sql:28-29: optional task id filter; read is scoped by WHERE t.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_task_query",
            "p_filter",
            "jmap_task.sql:92-123: query filter JSON payload; v_where starts with mailbox_id = $1 AND list_id IS NULL",
        ),
        (
            "jmap_task_query",
            "p_sort",
            "jmap_task.sql:78-144: unused sort JSON payload",
        ),
        (
            "jmap_task_query",
            "p_position",
            "jmap_task.sql:130-133: pagination offset",
        ),
        (
            "jmap_task_query",
            "p_limit",
            "jmap_task.sql:130-133: pagination limit clamped in 1..=256",
        ),
        (
            "jmap_task_changes",
            "p_since_state",
            "jmap_task.sql:155, jmap_entity_changes.sql:13-34: state cursor token scoped to p_mailbox_id",
        ),
        (
            "jmap_task_set_create",
            "p_creates",
            "jmap_task.sql:254-365: JSON create payload; inserts only into p_mailbox_id and resolves assigneeEmail via resolve_identity",
        ),
        (
            "jmap_task_set_update",
            "p_updates",
            "jmap_task.sql:368-595: JSON update patch map; updates only WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_task_set_destroy",
            "p_ids",
            "jmap_task.sql:611-613: task id array; deletes only WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "task_activity_list",
            "p_task_id",
            "jmap_task_comment.sql:166-174: checks tasks.mailbox_id = p_mailbox_id or shared-list membership before reading activity for p_task_id",
        ),
        (
            "task_comment_create",
            "p_task_id",
            "jmap_task_comment.sql:84-93: checks tasks.mailbox_id = p_mailbox_id or shared-list membership before inserting comment",
        ),
        (
            "task_comment_create",
            "p_body",
            "jmap_task_comment.sql:95-104: comment body text payload",
        ),
        ("jmap_calendar_event_get_shared", "p_after", "time bound"),
        ("jmap_calendar_event_get_shared", "p_before", "time bound"),
        (
            "jmap_calendar_event_rsvp",
            "p_status",
            "RSVP status payload",
        ),
        (
            "jmap_calendar_event_rsvp",
            "p_on_behalf_of",
            "calendar_itip.sql:15,38: self-RSVP omits p_on_behalf_of (NULL); only rsvp_on_behalf binds it to $2",
        ),
        ("jmap_calendar_event_counter", "p_event_id", "calendar_itip.sql:437,452: event id resolved WHERE c.mailbox_id = p_mailbox_id"),
        ("jmap_calendar_event_counter", "p_start", "calendar_itip.sql:437: counter-proposal start time"),
        ("jmap_calendar_event_counter", "p_end", "calendar_itip.sql:437: counter-proposal end time"),
        ("jmap_calendar_event_counter", "p_attendee_name", "calendar_itip.sql:437: attendee display name"),
        ("jmap_calendar_event_set_occurrence", "p_master_id", "calendar_recurrence.sql:28: master event id resolved under p_mailbox_id"),
        ("jmap_calendar_event_set_occurrence", "p_recurrence_id", "calendar_recurrence.sql:28: occurrence timestamp"),
        ("jmap_calendar_event_set_occurrence", "p_scope", "calendar_recurrence.sql:28: recurrence edit scope enum"),
        ("jmap_calendar_event_set_occurrence", "p_patch", "calendar_recurrence.sql:28: JSON patch payload"),
        ("jmap_calendar_event_send_update", "p_event_id", "calendar_itip.sql:377,388: event id resolved WHERE c.mailbox_id = p_mailbox_id"),
        (
            "quick_step_apply",
            "p_id",
            "quick step row of the scope mailbox",
        ),
        (
            "quick_step_apply",
            "p_message_id",
            "message the statement looked up in the scope mailbox ($1)",
        ),
        (
            "quick_step_apply",
            "p_received_at",
            "timestamp of that message",
        ),
        (
            "task_assignee_set_status",
            "p_task_id",
            "task row resolved under the bound user",
        ),
        ("task_assignee_set_status", "p_status", "status payload"),
        ("task_list_create", "p_name", "name payload"),
        ("task_list_create", "p_color", "color payload"),
        (
            "task_list_delete",
            "p_list_id",
            "list row resolved under the bound user",
        ),
        (
            "task_list_get_roster",
            "p_list_id",
            "list row resolved under the bound user",
        ),
        (
            "jmap_calendar_event_rsvp",
            "p_event_id",
            "calendar_itip.sql locks the mailbox-scoped event and any authorizing delegate grant",
        ),
        (
            "task_list_add_member",
            "p_list_id",
            "task_lists.sql locks the list row for the bound owner",
        ),
        (
            "task_list_remove_member",
            "p_list_id",
            "task_lists.sql locks the list and verifies the bound owner's or member's authority",
        ),
        (
            "task_list_tasks",
            "p_list_id",
            "task_list_tasks.sql reads list state and tasks under one actor-scoped snapshot",
        ),
        (
            "task_list_task_set",
            "p_list_id",
            "task_list_tasks.sql scopes reads and mutations to the bound actor's list access",
        ),
        ("task_list_task_set", "p_creates", "JSON payload"),
        ("task_list_task_set", "p_updates", "JSON payload"),
        ("task_list_task_set", "p_destroys", "JSON payload"),
        (
            "task_list_update",
            "p_list_id",
            "list row resolved under the bound user",
        ),
        ("task_list_update", "p_patch", "JSON payload"),
        ("mail_work_get", "p_thread_ids", "mail_work_get.sql:28-29,35-36: every read is WHERE mailbox_id=p_mailbox_id (the bound scope); access gate at :13"),
        ("mail_work_set", "p_thread_id", "mail_work_set.sql:43-45,57-58,119-122: thread checked, locked and updated only WHERE mailbox_id=p_mailbox_id; collaboration gate for the bound actor at :37"),
        ("mail_work_set", "p_operation_id", "mail_work_set.sql:48-55: a replay returns only when mailbox and actor equal the bound ones, else BZ303; the insert at :137 stores them"),
        ("mail_work_set", "p_action", "mail_work_set.sql:25: closed set validated before any read"),
        ("mail_work_set", "p_expected_generation", "mail_work_set.sql:60,73: compared with the work row of the bound mailbox/thread"),
        ("mail_work_set", "p_status", "mail_work_set.sql:93: closed set; changing it requires the bound actor as assignee or full access (:96)"),
        ("mail_work_set", "p_due_at", "mail_work_set.sql:111-114: payload; requires the bound actor as assignee or full access"),
        ("mail_work_set", "p_reason", "mail_work_set.sql:28: length-validated audit text"),
        ("mail_work_set", "p_request_digest", "mail_work_set.sql:26,51: validated hex digest compared on replay"),
        (
            "jmap_addressbook_get",
            "p_ids",
            "jmap_contact.sql:18-19: addressbook id filter; rows scoped by ab.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_addressbook_changes",
            "p_since_state",
            "jmap_contact.sql:54: JMAP state cursor passed to jmap_entity_changes",
        ),
        (
            "jmap_addressbook_set_create",
            "p_creates",
            "jmap_contact.sql:72-88: JSON payload; inserts into p_mailbox_id only",
        ),
        (
            "jmap_addressbook_set_update",
            "p_updates",
            "jmap_contact.sql:126-140: JSON payload; updates WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_addressbook_set_destroy",
            "p_ids",
            "jmap_contact.sql:186-187: deletes WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_get",
            "p_ids",
            "jmap_contact_group.sql:54-55: group id filter; rows scoped by g.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_query",
            "p_filter",
            "jmap_contact_group.sql:113-119: JSON text filter; scoped by mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_set_create",
            "p_creates",
            "jmap_contact_group.sql:164-166: JSON payload; inserts into p_mailbox_id only",
        ),
        (
            "jmap_contact_group_set_update",
            "p_updates",
            "jmap_contact_group.sql:230-234: JSON payload; updates WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_set_destroy",
            "p_ids",
            "jmap_contact_group.sql:286: deletes WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "contact_group_members_set",
            "p_group_id",
            "jmap_contact_group.sql:327,373: group verified owned by p_mailbox_id before member writes",
        ),
        (
            "contact_group_members_set",
            "p_add",
            "jmap_contact_group.sql:333-354: JSON member list; contactId ownership-checked against p_mailbox_id",
        ),
        (
            "contact_group_members_set",
            "p_remove",
            "jmap_contact_group.sql:357-369: JSON member list; removes only from verified group",
        ),
        (
            "expand_contact_group",
            "p_group_id",
            "jmap_contact_group.sql:396: group verified owned by p_mailbox_id before expanding",
        ),
        (
            "jmap_contact_get",
            "p_ids",
            "jmap_contact.sql:235-236: contact id filter; rows scoped by ab.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_query",
            "p_filter",
            "jmap_contact.sql:284,292-303: JSON filter; query always prefixed by ab.mailbox_id = $1",
        ),
        (
            "jmap_contact_query",
            "p_sort",
            "jmap_contact.sql:276: unused sort payload",
        ),
        (
            "jmap_contact_query",
            "p_position",
            "jmap_contact.sql:312: pagination offset",
        ),
        (
            "jmap_contact_query",
            "p_limit",
            "jmap_contact.sql:312: pagination limit (clamped 1..=256)",
        ),
        (
            "jmap_contact_changes",
            "p_since_state",
            "jmap_contact.sql:336: JMAP state cursor passed to jmap_entity_changes",
        ),
        (
            "contact_merge",
            "p_keep_id",
            "jmap_contact.sql:633-636: keeper contact verified owned via addressbooks.mailbox_id = p_mailbox_id",
        ),
        (
            "contact_merge",
            "p_drop_id",
            "jmap_contact.sql:650-653,725-727: loser contact verified owned via addressbooks.mailbox_id = p_mailbox_id",
        ),
        (
            "gal_search",
            "p_text",
            "jmap_contact.sql:558-562: search text over directory_visible_users(p_mailbox_id)",
        ),
        (
            "gal_search",
            "p_limit",
            "jmap_contact.sql:564: result limit (clamped 1..=256)",
        ),
        (
            "directory_members",
            "p_department_id",
            "directory_browse.sql:183-192: department id filter over directory_visible_users(p_mailbox_id)",
        ),
        (
            "directory_members",
            "p_offset",
            "directory_browse.sql:192: pagination offset",
        ),
        (
            "directory_members",
            "p_limit",
            "directory_browse.sql:192: pagination limit (clamped 1..=256)",
        ),
        (
            "directory_search",
            "p_query",
            "directory_browse.sql:235-241: search text over directory_visible_users(p_mailbox_id)",
        ),
        (
            "directory_search",
            "p_limit",
            "directory_browse.sql:243: result limit (clamped 1..=256)",
        ),
        (
            "saved_search_set",
            "p_name",
            "saved_searches.sql:22-39: payload name validated non-empty and inserted for p_mailbox_id",
        ),
        (
            "saved_search_set",
            "p_query",
            "saved_searches.sql:26-39: payload query validated non-empty and stored verbatim for p_mailbox_id",
        ),
        (
            "saved_search_delete",
            "p_id",
            "saved_searches.sql:48: row id deleted WHERE id = p_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "quick_step_set",
            "p_id",
            "quick_steps.sql:55-68: optional row id updated WHERE id = p_id AND mailbox_id = p_mailbox_id (NULL inserts)",
        ),
        (
            "quick_step_set",
            "p_name",
            "quick_steps.sql:35-62: payload name validated non-empty for p_mailbox_id",
        ),
        (
            "quick_step_set",
            "p_icon",
            "quick_steps.sql:57,61: payload icon text for p_mailbox_id",
        ),
        (
            "quick_step_set",
            "p_actions",
            "quick_steps.sql:39-53: JSONB action array checked against quick_step_action_allowed",
        ),
        (
            "quick_step_delete",
            "p_id",
            "quick_steps.sql:75: row id deleted WHERE id = p_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "email_template_set",
            "p_name",
            "email_templates.sql:25-38: payload name validated non-empty and upserted on (mailbox_id, name)",
        ),
        (
            "email_template_set",
            "p_subject",
            "email_templates.sql:34-37: payload subject text stored for p_mailbox_id",
        ),
        (
            "email_template_set",
            "p_body_html",
            "email_templates.sql:34-37: payload HTML body stored verbatim for p_mailbox_id",
        ),
        (
            "email_template_delete",
            "p_id",
            "email_templates.sql:50: row id deleted WHERE id = p_id AND mailbox_id = p_mailbox_id",
        ),
        ("reminders_get", "p_limit", "reminders_get.sql:27,32: row limit clamped to 1..500; reads scoped WHERE r.mailbox_id = p_mailbox_id"),
        ("reminder_dismiss", "p_reminder_id", "reminders_actions.sql:55: updated only WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id"),
        ("reminder_snooze", "p_reminder_id", "reminders_actions.sql:113: updated only WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id"),
        ("reminder_snooze", "p_until", "reminders_actions.sql:104-112: future snooze timestamp payload"),
        ("continuity_context_issue", "p_boot_epoch", "continuity_context_issue.sql:33-35: server boot epoch UUID recorded in singleton upgrade_control_state"),
        ("continuity_client_witness_record", "p_token_sha256", "continuity_client_witness_record.sql:50-51,61: SHA-256 hex digest of verified witness token, scoped by mailbox_id = p_mailbox_id"),
        ("continuity_client_witness_record", "p_installation_id", "continuity_client_witness_record.sql:31: verified token installation UUID compared against singleton upgrade_control_state"),
        ("continuity_client_witness_record", "p_timeline_generation", "continuity_client_witness_record.sql:46-47,61: timeline generation counter from verified witness token"),
        ("continuity_client_witness_record", "p_state_watermark", "continuity_client_witness_record.sql:47,62: state watermark counter from verified witness token"),
        ("continuity_client_witness_record", "p_issued_at", "continuity_client_witness_record.sql:25-26,62: token issuance timestamp within bounded freshness window"),
        ("continuity_client_witness_record", "p_boot_epoch", "continuity_client_witness_record.sql:26,62: boot epoch UUID from verified witness token"),
        (
            "mail_draft_get",
            "p_ids",
            "mail_draft_get.sql:23-24,26-28: every read filters by d.mailbox_id=p_mailbox_id; access gate mail_work_can_read at :12",
        ),
        (
            "mail_draft_session_open",
            "p_operation_id",
            "mail_draft_session_open.sql:41-48: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303; inserted at :83-84",
        ),
        (
            "mail_draft_session_open",
            "p_message_id",
            "mail_draft_session_open.sql:30-31,51,55: draft message checked, read and locked WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_session_open",
            "p_received_at",
            "mail_draft_session_open.sql:31,51,55: composite message timestamp key checked WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_session_open",
            "p_final_sender_address",
            "mail_draft_session_open.sql:34-40: validated against the bound mailbox, its aliases, and the bound actor's user/aliases",
        ),
        (
            "mail_draft_session_open",
            "p_request_digest",
            "mail_draft_session_open.sql:19,44: validated hex digest compared on replay",
        ),
        (
            "mail_draft_lease_action",
            "p_operation_id",
            "mail_draft_lease_action.sql:29-35,73-74: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_draft_lease_action",
            "p_draft_session_id",
            "mail_draft_lease_action.sql:36-37: session locked WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_lease_action",
            "p_action",
            "mail_draft_lease_action.sql:19: closed set renew/release/handoff/takeover validated before any write",
        ),
        (
            "mail_draft_lease_action",
            "p_expected_epoch",
            "mail_draft_lease_action.sql:20,39: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_lease_action",
            "p_reason",
            "mail_draft_lease_action.sql:20: length-validated reason text",
        ),
        (
            "mail_draft_lease_action",
            "p_request_digest",
            "mail_draft_lease_action.sql:21,33: validated hex digest compared on replay",
        ),
        (
            "mail_draft_revision_accept",
            "p_operation_id",
            "mail_draft_revision_accept.sql:18-25,50-51: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_draft_revision_accept",
            "p_draft_session_id",
            "mail_draft_revision_accept.sql:26-28: session locked WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id with lease_holder_user_id=p_actor_user_id",
        ),
        (
            "mail_draft_revision_accept",
            "p_expected_epoch",
            "mail_draft_revision_accept.sql:13,29: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_revision_accept",
            "p_base_revision",
            "mail_draft_revision_accept.sql:13,30: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_revision_accept",
            "p_message_id",
            "mail_draft_revision_accept.sql:30,34-35: matched against locked draft row and messages WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_revision_accept",
            "p_received_at",
            "mail_draft_revision_accept.sql:31,35: matched against locked draft row and messages WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_revision_accept",
            "p_content_digest",
            "mail_draft_revision_accept.sql:14,40: validated SHA-256 hex digest payload",
        ),
        (
            "mail_draft_revision_accept",
            "p_attachment_digest",
            "mail_draft_revision_accept.sql:15,40: validated SHA-256 hex digest payload",
        ),
        (
            "mail_draft_revision_accept",
            "p_request_digest",
            "mail_draft_revision_accept.sql:15,21: validated hex digest compared on replay",
        ),
        (
            "mail_draft_replace",
            "p_operation_id",
            "mail_draft_replace.sql:21-28,83-84: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_draft_replace",
            "p_draft_session_id",
            "mail_draft_replace.sql:30-32: session locked WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id with lease_holder_user_id=p_actor_user_id",
        ),
        (
            "mail_draft_replace",
            "p_expected_epoch",
            "mail_draft_replace.sql:16,33: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_replace",
            "p_base_revision",
            "mail_draft_replace.sql:17,34: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_replace",
            "p_draft",
            "mail_draft_replace.sql:17-18,42-50,57: JSON object payload whose from[0].email is checked against final_sender_address and passed to jmap_email_set_create(p_mailbox_id, ...)",
        ),
        (
            "mail_draft_replace",
            "p_request_digest",
            "mail_draft_replace.sql:18,24: validated hex digest compared on replay",
        ),
        (
            "mail_comment_get",
            "p_thread_id",
            "mail_comment_get.sql:34,43: filtered by mailbox_id=p_mailbox_id; access gate mail_work_can_read at :19",
        ),
        (
            "mail_comment_get",
            "p_before",
            "mail_comment_get.sql:35,44: time bound cursor",
        ),
        (
            "mail_comment_get",
            "p_limit",
            "mail_comment_get.sql:15,45: bounded 1..100 page size",
        ),
        (
            "mail_comment_set",
            "p_thread_id",
            "mail_comment_set.sql:45-47,60,80,114: thread checked, locked and updated WHERE mailbox_id=p_mailbox_id; collaboration gate at :40",
        ),
        (
            "mail_comment_set",
            "p_operation_id",
            "mail_comment_set.sql:50-58,126-129: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_comment_set",
            "p_expected_generation",
            "mail_comment_set.sql:26,62,73: compared with the work row of the bound mailbox/thread",
        ),
        (
            "mail_comment_set",
            "p_body",
            "mail_comment_set.sql:28,98: length- and NUL-validated comment body payload",
        ),
        (
            "mail_comment_set",
            "p_replaces_comment_id",
            "mail_comment_set.sql:78-86: original comment locked and tombstoned WHERE id=p_replaces_comment_id AND mailbox_id=p_mailbox_id AND thread_id=p_thread_id",
        ),
        (
            "mail_comment_set",
            "p_request_digest",
            "mail_comment_set.sql:26,54: validated hex digest compared on replay",
        ),
        ("mail_work_action_enqueue", "p_thread_id", "mail_work_action_enqueue.sql:33-37: work row looked up and locked WHERE mailbox_id=p_mailbox_id AND thread_id=p_thread_id; collaboration gate at :22"),
        ("mail_work_action_enqueue", "p_operation_id", "mail_work_action_enqueue.sql:25-31,63-64: replay returns only when mailbox and actor equal the bound ones, else BZ303; insert stores them"),
        ("mail_work_action_enqueue", "p_expected_generation", "mail_work_action_enqueue.sql:35: compared with locked mail_thread_work row of the bound mailbox"),
        ("mail_work_action_enqueue", "p_action_kind", "mail_work_action_enqueue.sql:13,38-46: closed set ('task','chat','drive') gating target lookup"),
        ("mail_work_action_enqueue", "p_request_digest", "mail_work_action_enqueue.sql:15,28: validated hex digest compared on replay"),
        ("mail_work_changes", "p_since_state", "mail_work_changes.sql:14-25: monotonic state cursor validated >= 0 and checked against mailbox state"),
        ("mail_work_changes", "p_max_changes", "mail_work_changes.sql:21: page size clamped to 1..=256"),
        ("mail_work_collaborators_get", "p_query", "mail_work_collaborators_get.sql:13,23-24: length-validated filter over mailbox_delegates WHERE d.mailbox_id=p_mailbox_id"),
        ("mail_work_collaborators_get", "p_limit", "mail_work_collaborators_get.sql:13,25: page limit bounded 1..=50"),
        ("mail_work_metrics_get", "p_from", "mail_work_metrics_get.sql:14,23,30: date range lower bound over bound mailbox"),
        ("mail_work_metrics_get", "p_to", "mail_work_metrics_get.sql:14,23,30: date range upper bound over bound mailbox"),
        ("mail_work_metrics_get", "p_policy_version", "mail_work_metrics_get.sql:14,23,30: positive policy version filter over bound mailbox"),
        ("mail_work_notification_preferences_set", "p_operation_id", "mail_work_notification_preferences_set.sql:28-35,51-52: replay returns only when mailbox and actor equal the bound ones, else BZ303; insert stores them"),
        ("mail_work_notification_preferences_set", "p_category", "mail_work_notification_preferences_set.sql:19,37,46: closed category enum scoped to (p_mailbox_id, p_actor_user_id)"),
        ("mail_work_notification_preferences_set", "p_delivery", "mail_work_notification_preferences_set.sql:20: closed delivery mode ('immediate','digest','off')"),
        ("mail_work_notification_preferences_set", "p_timezone", "mail_work_notification_preferences_set.sql:21: length-validated timezone payload"),
        ("mail_work_notification_preferences_set", "p_digest_hour", "mail_work_notification_preferences_set.sql:22: hour payload bounded 0..=23"),
        ("mail_work_notification_preferences_set", "p_expected_generation", "mail_work_notification_preferences_set.sql:39,43: compared with locked preference row of (p_mailbox_id, p_actor_user_id, p_category)"),
        ("mail_work_notification_preferences_set", "p_request_digest", "mail_work_notification_preferences_set.sql:22,31: validated hex digest compared on replay"),
        ("mail_work_sla_policy_set", "p_operation_id", "mail_work_sla_policy_set.sql:39-46,72-73: replay returns only when mailbox and actor equal the bound ones, else BZ303; insert stores them"),
        ("mail_work_sla_policy_set", "p_expected_generation", "mail_work_sla_policy_set.sql:52,61: compared with locked mail_work_sla_policies row of the bound mailbox"),
        ("mail_work_sla_policy_set", "p_timezone", "mail_work_sla_policy_set.sql:22,28: length- and pg_timezone_names-validated SLA timezone"),
        ("mail_work_sla_policy_set", "p_weekday_mask", "mail_work_sla_policy_set.sql:22: bounded bitmask 1..=127"),
        ("mail_work_sla_policy_set", "p_workday_start", "mail_work_sla_policy_set.sql:23: workday start time payload"),
        ("mail_work_sla_policy_set", "p_workday_end", "mail_work_sla_policy_set.sql:23: workday end time payload"),
        ("mail_work_sla_policy_set", "p_holidays", "mail_work_sla_policy_set.sql:24,31: bounded distinct holiday date array"),
        ("mail_work_sla_policy_set", "p_sla_minutes", "mail_work_sla_policy_set.sql:24: bounded SLA minutes 1..=525600"),
        ("mail_work_sla_policy_set", "p_request_digest", "mail_work_sla_policy_set.sql:25,42: validated hex digest compared on replay"),
        ("seam_probe_expr", "p_x", "probe payload"),
        ("seam_probe_unbound", "p_x", "probe payload"),
        ("seam_probe_scope", "p_x", "probe payload"),
    ];
    /// Reviewed non-placeholder argument expressions: (reducer, expression, why).
    const REVIEWED_EXPRESSIONS: &[(&str, &str, &str)] = &[(
        "quick_step_apply",
        "r.received_at",
        "max(received_at) of the scope-mailbox message the statement just selected",
    )];
    /// Functions a family calls on purpose although no public signature exists
    /// (#370 mirrors Go bug G1, contacts.go:170). Reviewed; must stay missing.
    const KNOWN_MISSING: &[&str] = &[
        "jmap_contactcard_set_create",
        "jmap_contactcard_set_destroy",
        "jmap_contactcard_set_update",
    ];

    fn reviewed_pair(function: &str, name: &str) -> bool {
        REVIEWED_PAIRS
            .iter()
            .any(|(reducer, parameter, _)| *reducer == function && *parameter == name)
    }

    fn reviewed_neutral(function: &str, name: &str) -> bool {
        REVIEWED_NEUTRAL_ARGUMENTS
            .iter()
            .any(|(reducer, parameter, _)| *reducer == function && *parameter == name)
    }

    /// The closed vocabulary. One parameter of `function`, given placeholder
    /// `argument` (`None`: omitted or an expression), is acceptable only when it is
    /// (a) an `ACTOR_ARGUMENTS` name bound to `actor`, (b) a `MAILBOX_ARGUMENTS`
    /// name bound to `$1` of a scoped statement, (c) a reviewed pair or
    /// (d) a reviewed neutral entry. Everything else, supplied or omitted, is a
    /// finding, whatever its spelling.
    fn parameter_problem(
        function: &str,
        name: &str,
        argument: Option<usize>,
        actor: usize,
        scoped: bool,
    ) -> Option<String> {
        if name.is_empty() {
            return Some(format!("{function}: unnamed parameter"));
        }
        if ACTOR_ARGUMENTS.contains(&name) {
            if argument.is_none()
                && (reviewed_pair(function, name) || reviewed_neutral(function, name))
            {
                return None;
            }
            return (argument != Some(actor)).then(|| {
                format!("{function}: actor parameter {name} is {argument:?}, not ${actor}")
            });
        }
        if argument == Some(actor) {
            return Some(format!("{function}: the actor lands in non-actor {name}"));
        }
        if MAILBOX_ARGUMENTS.contains(&name) {
            return (!(scoped && argument == Some(1)))
                .then(|| format!("{function}: scope mailbox parameter {name} is {argument:?}"));
        }
        if scoped && argument == Some(1) {
            return Some(format!("{function} gets the scope mailbox in {name}"));
        }
        if reviewed_pair(function, name) || reviewed_neutral(function, name) {
            return None;
        }
        Some(format!(
            "{function}: unreviewed parameter {name} ({argument:?})"
        ))
    }

    /// Input-argument names of every public function called `name`; an unnamed
    /// parameter is an empty name (so it fails), never a skipped signature.
    async fn signatures(owner: &Client, name: &str) -> Vec<Vec<String>> {
        owner
            .query(
                "SELECT CASE WHEN p.proargnames IS NULL THEN \
                 ARRAY(SELECT '' FROM generate_series(1, p.pronargs))::text[] ELSE \
                 ARRAY(SELECT a.n FROM unnest(p.proargnames, COALESCE(p.proargmodes, \
                 array_fill('i'::\"char\", ARRAY[cardinality(p.proargnames)]))) AS a(n, m) \
                 WHERE a.m IN ('i', 'b', 'v'))::text[] END FROM pg_proc p \
                 WHERE p.proname = $1 AND p.pronamespace = 'public'::regnamespace",
                &[&name],
            )
            .await
            .expect("pg_proc")
            .iter()
            .map(|row| row.get::<_, Vec<String>>(0))
            .collect()
    }

    /// Every `name(` call in `sql` with its top-level arguments, parentheses
    /// balanced (nested and parenthesised arguments stay in one argument; a
    /// quoted string hides its commas and parentheses). An unbalanced call
    /// takes the rest of the text, which makes its last argument non-plain.
    fn call_sites(sql: &str, call: &Regex) -> Vec<(String, Vec<String>)> {
        let mut sites = Vec::new();
        for found in call.captures_iter(sql) {
            let start = found.get(0).expect("match").end();
            let (mut depth, mut quoted) = (0usize, false);
            let (mut current, mut arguments) = (String::new(), Vec::new());
            let mut closed = false;
            for ch in sql[start..].chars() {
                if ch == '\'' {
                    quoted = !quoted;
                } else if !quoted {
                    match ch {
                        '(' | '[' => depth += 1,
                        ')' | ']' if depth > 0 => depth -= 1,
                        ')' => {
                            closed = true;
                            break;
                        }
                        ',' if depth == 0 => {
                            arguments.push(current.trim().to_owned());
                            current.clear();
                            continue;
                        }
                        _ => {}
                    }
                }
                current.push(ch);
            }
            arguments.push(if closed {
                current.trim().to_owned()
            } else {
                format!("{}<unbalanced>", current.trim())
            });
            sites.push((found[1].to_owned(), arguments));
        }
        sites
    }

    /// Every rule a statement breaks. `actor` is the placeholder holding the
    /// verified user (2 scoped, 1 worker); `scoped` adds the `$1` mailbox rule.
    async fn violations(
        owner: &Client,
        origin: &str,
        sql: &str,
        actor: usize,
        scoped: bool,
    ) -> Vec<String> {
        let call = Regex::new(r"([a-z_][a-z0-9_]*)\(").expect("call pattern");
        let placeholder = Regex::new(r"^\$([0-9]+)").expect("placeholder pattern");
        let plain =
            Regex::new(r"^\$[1-9][0-9]*(::[a-z_][a-z0-9_]*(\[\])?)*$").expect("plain pattern");
        let mut found = Vec::new();
        for (function, raw) in call_sites(sql, &call) {
            let function = function.as_str();
            let raw: Vec<&str> = raw.iter().map(String::as_str).collect();
            let arguments: Vec<Option<usize>> = raw
                .iter()
                .map(|argument| {
                    placeholder
                        .captures(argument)
                        .and_then(|number| number[1].parse().ok())
                })
                .collect();
            // No-argument calls and non-reducers (builtins live in pg_catalog)
            // are skipped; any call to a public function is validated whatever
            // its argument shape (`task_list_tasks(($2),($1))` is not skipped).
            if raw == [""] {
                continue;
            }
            if arguments.iter().all(Option::is_none) && signatures(owner, function).await.is_empty()
            {
                continue;
            }
            for (index, argument) in raw.iter().enumerate() {
                let reviewed = REVIEWED_EXPRESSIONS
                    .iter()
                    .any(|(reducer, text, _)| *reducer == function && text == argument);
                if !plain.is_match(argument) && !reviewed {
                    found.push(format!(
                        "{origin}: {function} argument {} is not a plain placeholder: {argument}",
                        index + 1
                    ));
                }
            }
            let fitting: Vec<Vec<String>> = signatures(owner, function)
                .await
                .into_iter()
                .filter(|names| names.len() >= arguments.len())
                .collect();
            if fitting.is_empty() {
                if !KNOWN_MISSING.contains(&function) {
                    found.push(format!("{origin}: {function} has no public signature"));
                }
                continue;
            }
            for names in &fitting {
                // Supplied and omitted (defaulted) parameters alike.
                for (index, name) in names.iter().enumerate() {
                    let argument = arguments.get(index).copied().flatten();
                    if let Some(problem) =
                        parameter_problem(function, name, argument, actor, scoped)
                    {
                        found.push(format!("{origin}: {problem}"));
                    }
                }
            }
        }
        found
    }

    /// The family files (the seam excluded), by file name.
    fn family_sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/domains/jmap/src/http/family");
        let mut sources = Vec::new();
        for entry in std::fs::read_dir(&root).expect("family directory") {
            let path = entry.expect("family entry").path();
            if path.is_dir() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("?")
                .to_owned();
            sources.push((name, std::fs::read_to_string(&path).expect("family file")));
        }
        sources.sort();
        sources
    }

    async fn source_violations(owner: &Client, name: &str, text: &str) -> Vec<String> {
        let (statements, mut found) = literals::family_sql_scan(name, text);
        for sql in &statements {
            found.extend(violations(owner, name, sql, 2, true).await);
        }
        found
    }

    /// End-to-end negatives (source text through `source_violations`); each
    /// names the statement the scan must surface when it does not refuse the
    /// source outright. `$3` in `mail_work_get`'s second argument is a family
    /// param in the actor slot.
    const SOURCE_FIXTURES: &[(&str, &str, Option<&str>)] = &[
        (
            "nested block comment (Codex round 2)",
            "/* /* */ \" */\nconst S: Sql = read_sql!(\"SELECT mail_work_get($1,$3,$4)::text\");",
            Some("SELECT mail_work_get($1,$3,$4)::text WHERE $2::bigint>0"),
        ),
        (
            "comment between read_sql and !",
            "const S: Sql = read_sql/**/!(\"SELECT mail_work_get($1,$3,$4)::text\");",
            Some("SELECT mail_work_get($1,$3,$4)::text WHERE $2::bigint>0"),
        ),
        (
            "comment between set_sql and !",
            "const S: SetSql = set_sql/**/!(\"no_such_seam_probe\");",
            Some("SELECT no_such_seam_probe_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0"),
        ),
        (
            "alias import",
            "use super::seam::read_sql as q;\nconst S: Sql = q!(\"SELECT mail_work_get($1,$3,$4)::text\");",
            Some("SELECT mail_work_get($1,$3,$4)::text"),
        ),
        (
            "bare literal outside any macro",
            "const S: &str = \"SELECT mail_work_get($1,$3,$4)::text\";",
            Some("SELECT mail_work_get($1,$3,$4)::text"),
        ),
        (
            "concat!-built SQL",
            "const S: &str = concat!(\"SELECT mail_work_get($1,\", \"$3,$4)::text\");",
            None,
        ),
    ];

    #[test]
    fn the_scan_surfaces_every_fixture_statement() {
        for (name, text) in family_sources() {
            let v = literals::family_sql_violations(&name, &text);
            assert!(v.is_empty(), "{v:?}");
        }
    }

    fn worker_statements() -> Vec<(&'static str, &'static str)> {
        vec![
            ("TaskList/get", "SELECT task_list_get($1)::text"),
            ("TaskList/tasks", "SELECT task_list_tasks($1,$2)::text"),
            ("TaskListMember/set", "SELECT task_list_get_roster($1,$2)::text"),
            ("TaskAssigned/get", "SELECT tasks_assigned_to_me($1)::text"),
            ("Calendar/delegateList", "SELECT coalesce(jsonb_agg(jsonb_build_object('email',x.email,'name',x.name,'permission',x.permission) ORDER BY x.name),'[]'::jsonb)::text FROM (SELECT mb.email::text AS email, COALESCE(u.display_name, mb.email)::text AS name, d.permission FROM mailbox_delegates d JOIN mailboxes mb ON mb.id = d.mailbox_id LEFT JOIN users u ON u.id = mb.user_id WHERE d.user_id = $1 AND d.permission IN ('full_access','manage_calendar')) x"),
            ("TaskList/set", "SELECT task_list_create($1,$2,$3)::text"),
            ("TaskList/set", "SELECT task_list_update($1,$2,$3::text::jsonb)::text"),
            ("TaskList/set", "SELECT task_list_delete($1,$2)::text"),
            ("TaskListMember/set", "SELECT task_list_add_member($1,$2,$3)::text"),
            ("TaskListMember/set", "SELECT task_list_remove_member($1,$2,$3)::text"),
            ("TaskList/taskSet", "SELECT task_list_task_set($1,$2,$3::text::jsonb,$4::text::jsonb,$5::text::jsonb)::text"),
            ("TaskAssigned/setStatus", "SELECT task_assignee_set_status($1,$2,$3)::text"),
        ]
    }

    /// The closed vocabulary, without a database.
    #[test]
    fn parameters_are_a_closed_vocabulary() {
        let ok = |function, name, argument, scoped| {
            parameter_problem(function, name, argument, if scoped { 2 } else { 1 }, scoped)
        };
        assert_eq!(ok("f", "p_user_id", Some(1), false), None);
        assert_eq!(ok("f", "p_on_behalf_of", Some(2), true), None);
        assert_eq!(ok("f", "p_mailbox_id", Some(1), true), None);
        assert_eq!(
            ok("jmap_calendar_get_shared", "p_owner_email", Some(3), true),
            None
        );
        assert_eq!(ok("task_list_delete", "p_list_id", Some(2), false), None);
        assert_eq!(ok("task_list_tasks", "p_list_id", Some(2), false), None);
        // Authority-shaped or merely unknown names fail, supplied or omitted,
        // unless an exact reviewed pair exists.
        for name in [
            "p_booked_by",
            "p_attendee_email",
            "p_organizer_email",
            "p_member_email",
            "p_target_id",
            "p_created_by",
            "p_invited_by",
            "p_added_by",
            "p_admin_id",
            "p_assignee_id",
            "p_grantee",
            "p_domain_id",
            "p_mbx_id",
            "p_target",
            "p_tenant",
            "p_org_id",
            "p_principal",
            "p_delegate_id",
            "p_owner_mailbox_id",
            "p_widget_id",
            "",
        ] {
            for argument in [Some(3), None] {
                assert!(
                    ok("f", name, argument, true).is_some(),
                    "{name:?} {argument:?}"
                );
            }
        }
        // The actor and the scope mailbox land only where they belong.
        assert!(ok("f", "p_user_id", None, false).is_some(), "omitted actor");
        assert!(ok("f", "p_user_id", Some(3), false).is_some());
        assert!(
            ok("f", "p_widget_id", Some(2), true).is_some(),
            "actor in a neutral slot"
        );
        assert!(ok("f", "p_mailbox_id", Some(3), true).is_some());
        assert!(
            ok("f", "p_mailbox_id", None, true).is_some(),
            "omitted scope mailbox"
        );
        assert!(
            ok("f", "p_mailbox_id", Some(1), false).is_some(),
            "worker has no scope mailbox"
        );
        assert!(
            ok("f", "p_widget_id", Some(1), true).is_some(),
            "scope mailbox in a neutral slot"
        );
        // A pair is exact: the same name on another reducer still fails.
        assert!(ok("other", "p_owner_email", Some(3), true).is_some());
        assert!(ok("jmap_calendar_get_shared", "p_other", Some(3), true).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn actor_arguments_are_seam_bound() {
        // No database: `for_case` panics under REQUIRE_DB=1 (the lane and the
        // PR pre-check) and otherwise prints `CONFORMANCE-SKIP (reason=no-db
        // case=actor_arguments_are_seam_bound)`, which scripts/guards/check-server-rust.sh
        // counts and turns red under REQUIRE_DB=1. It cannot pass silently (#427).
        let Some(db) = Db::for_case("actor_arguments_are_seam_bound") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let mut found = Vec::new();
        for (name, text) in family_sources() {
            found.extend(source_violations(&owner, &name, &text).await);
        }
        for contract in setjoin_jmap::sql::FAMILY_CONTRACTS {
            found.extend(violations(&owner, contract.id, contract.sql, 2, true).await);
        }
        for contract in [
            &setjoin_jmap::sql::SEAM_CALENDAR_GET_SHARED,
            &setjoin_jmap::sql::SEAM_CALENDAR_EVENT_GET_SHARED,
            &setjoin_jmap::sql::SEAM_QUICK_STEP_APPLY,
            &setjoin_jmap::sql::SEAM_DELEGATE_RSVP,
        ] {
            found.extend(violations(&owner, contract.id, contract.sql, 2, true).await);
        }
        for (method, sql) in worker_statements() {
            found.extend(violations(&owner, method, sql, 1, false).await);
        }
        assert!(found.is_empty(), "{found:#?}");
        for missing in KNOWN_MISSING {
            assert!(
                signatures(&owner, missing).await.is_empty(),
                "{missing} exists now: remove it from KNOWN_MISSING"
            );
        }
        // Probe reducers (the per-test clone is discarded) so the #427 shapes
        // do not depend on which real reducers exist.
        for ddl in [
            "CREATE OR REPLACE FUNCTION public.seam_probe_unbound(p_mailbox_id bigint, \
             p_x text, p_actor_id bigint DEFAULT NULL) RETURNS text LANGUAGE sql AS \
             $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_account(p_mailbox_id bigint, \
             p_target_account_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_omit_principal(p_mailbox_id bigint, \
             p_principal bigint DEFAULT 42) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_omit_account(p_mailbox_id bigint, \
             p_target_account_id bigint DEFAULT NULL) RETURNS text LANGUAGE sql AS \
             $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_booked(p_mailbox_id bigint, \
             p_booked_by bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_attendee(p_mailbox_id bigint, \
             p_attendee_email text) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_mbx(p_mailbox_id bigint, \
             p_mbx_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_widget(p_mailbox_id bigint, \
             p_widget_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_unnamed(bigint, bigint) \
             RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_expr(p_mailbox_id bigint, \
             p_x bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_owner(p_mailbox_id bigint, \
             p_owner_mailbox_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_scope(p_x bigint, \
             p_mailbox_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
        ] {
            owner.batch_execute(ddl).await.expect("probe reducer");
        }
        for (sql, actor, scoped, why) in [
            (
                "SELECT seam_probe_unbound($1,$3)",
                2,
                true,
                "#427 item 1: the actor parameter is omitted, not supplied",
            ),
            (
                "SELECT seam_probe_booked($1,$3)",
                2,
                true,
                "#427 B1: p_booked_by is authority-shaped and unreviewed",
            ),
            (
                "SELECT seam_probe_attendee($1,$3)",
                2,
                true,
                "#427 B1: p_attendee_email is unreviewed on any other reducer",
            ),
            (
                "SELECT seam_probe_mbx($1,$3)",
                2,
                true,
                "#427 B1: p_mbx_id is a mailbox spelling no regex knows",
            ),
            (
                "SELECT seam_probe_widget($1,$3)",
                2,
                true,
                "#427 B1: an unknown neutral-looking name is not in the list",
            ),
            (
                "SELECT seam_probe_unnamed($1,$3)",
                2,
                true,
                "#427 B1: unnamed parameters fail",
            ),
            (
                "SELECT seam_probe_expr($1,0+$3)",
                2,
                true,
                "#427 S3: an expression argument",
            ),
            (
                "SELECT seam_probe_expr($1,p_x=>$3)",
                2,
                true,
                "#427 S3: named notation",
            ),
            (
                "SELECT seam_probe_expr($1,($3))",
                2,
                true,
                "#427 S3: a parenthesised argument",
            ),
            (
                "SELECT seam_probe_omit_principal($1)",
                2,
                true,
                "#427 item 1: an omitted unreviewed user-shaped parameter",
            ),
            (
                "SELECT seam_probe_omit_account($1)",
                2,
                true,
                "#427 item 1: an omitted account-shaped parameter",
            ),
            (
                "SELECT seam_probe_owner($1,$3)",
                2,
                true,
                "#427 item 2: p_owner_mailbox_id is no longer name-allowlisted",
            ),
            (
                "SELECT seam_probe_account($1,$3)",
                2,
                true,
                "#427 item 2: an unreviewed account-shaped parameter",
            ),
            (
                "SELECT seam_probe_scope($4,$3)",
                2,
                true,
                "#427 item 2: a family param in the scope mailbox parameter",
            ),
            (
                "SELECT mail_work_get($1,$3,$4)",
                2,
                true,
                "a family param in the actor slot",
            ),
            (
                "SELECT jmap_calendar_get($1,$2)",
                2,
                true,
                "the actor in a non-actor slot",
            ),
            (
                "SELECT jmap_calendar_get_shared($3,$2)",
                2,
                true,
                "the viewer from a family param",
            ),
            (
                "SELECT jmap_calendar_event_rsvp($1,$4,$5,$6,$3)",
                2,
                true,
                "the on-behalf user from a non-actor placeholder",
            ),
            (
                "SELECT no_such_reducer_seam_probe($1,$3)",
                2,
                true,
                "a missing signature",
            ),
            (
                "SELECT quick_step_action_allowed($1)",
                2,
                true,
                "the scope mailbox in a non-mailbox parameter",
            ),
            (
                "SELECT task_list_get($2)",
                1,
                false,
                "a worker user from a family param",
            ),
        ] {
            assert!(
                !violations(&owner, "fixture", sql, actor, scoped)
                    .await
                    .is_empty(),
                "{why}: {sql}"
            );
        }
        // The reviewed list argument is admitted independently of the exact SQL text.
        let scoped_list = violations(
            &owner,
            "TaskList/tasks",
            "SELECT task_list_tasks($1,$2::bigint)::text",
            1,
            false,
        )
        .await;
        assert!(
            scoped_list.is_empty(),
            "reviewed list query: {scoped_list:?}"
        );
        // The expression rule itself (p_x of seam_probe_expr is reviewed neutral).
        let control = violations(&owner, "fixture", "SELECT seam_probe_expr($1,$3)", 2, true).await;
        assert!(control.is_empty(), "plain control: {control:?}");
        for sql in [
            "SELECT seam_probe_expr($1,0+$3)",
            "SELECT seam_probe_expr($1,p_x=>$3)",
            "SELECT seam_probe_expr($1,($3))",
        ] {
            let found = violations(&owner, "fixture", sql, 2, true).await;
            assert!(
                found
                    .iter()
                    .any(|line| line.contains("not a plain placeholder")),
                "{sql}: {found:?}"
            );
        }
        let swapped = violations(
            &owner,
            "TaskList/tasks",
            "SELECT task_list_tasks(($2),($1))::text",
            1,
            false,
        )
        .await;
        assert!(
            swapped
                .iter()
                .any(|line| line.contains("not a plain placeholder")),
            "all-expression call to a known reducer: {swapped:?}"
        );
        for (sql, why) in [
            (
                "SELECT seam_probe_unbound($1,$3,$2)",
                "the actor supplied in the actor slot",
            ),
            (
                "SELECT jmap_calendar_get_shared($2,$3)",
                "a reviewed (reducer, parameter) pair",
            ),
        ] {
            let found = violations(&owner, "fixture", sql, 2, true).await;
            assert!(found.is_empty(), "{why}: {sql}: {found:?}");
        }
        assert!(
            violations(
                &owner,
                "fixture",
                "SELECT jmap_contactcard_set_create($1,$3)",
                2,
                true
            )
            .await
            .is_empty(),
            "a reviewed known-missing function"
        );
        for (why, text, _) in SOURCE_FIXTURES {
            assert!(
                !source_violations(&owner, "reminder.rs", text)
                    .await
                    .is_empty(),
                "end to end: {why}"
            );
        }
        let clean = "use super::seam::{read_sql, write_sql};\n\
            const A: Sql = read_sql!(\"SELECT mail_work_get($1,$2,$3)::text\");\n\
            const B: Sql = write_sql!(\"SELECT mail_work_set($1,$2,$4,$5::text::uuid,$6,$7::text::bigint,$8::text::bigint,$9,$10::text::timestamptz,$11,$12)::text\");";
        let found = source_violations(&owner, "mail_work.rs", clean).await;
        assert!(
            found.is_empty(),
            "legitimate family code passes: {found:#?}"
        );
    }

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    const fn probe(name: &'static str, gate: Gate, mutator: bool) -> Method {
        Method {
            name,
            capability: "urn:test",
            app: "",
            gate,
            account: true,
            mutator,
            state: false,
            ready: always,
            run: run_none,
        }
    }

    /// Read gates so a delegated scope can be resolved too.
    static SHARED_PROBE: Method = probe("Calendar/getShared", Gate::Read, false);
    static EVENT_SHARED_PROBE: Method = probe("CalendarEvent/getShared", Gate::Read, false);
    static APPLY_PROBE: Method = probe("QuickStep/apply", Gate::Personal, true);
    static RSVP_PROBE: Method = probe("CalendarEvent/rsvp", Gate::Personal, true);

    async fn email(owner: &Client, mailbox: i64) -> String {
        owner
            .query_one("SELECT email FROM mailboxes WHERE id = $1", &[&mailbox])
            .await
            .expect("mailbox email")
            .get(0)
    }

    async fn grant(owner: &Client, mailbox: &Account, user: &Account, permission: &str) {
        owner
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
                 VALUES ($1, $2, $3, $4)",
                &[&mailbox.mailbox, &user.user, &permission, &mailbox.user],
            )
            .await
            .expect("grant");
    }

    async fn revoke(owner: &Client, mailbox: &Account) {
        owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
                &[&mailbox.mailbox],
            )
            .await
            .expect("revoke");
    }

    async fn set_suspended(owner: &Client, mailbox: i64, suspended: bool) {
        owner
            .execute(
                "UPDATE mailboxes SET enabled = $2 WHERE id = $1",
                &[&mailbox, &!suspended],
            )
            .await
            .expect("mailbox enabled");
        let state = if suspended { "suspended" } else { "active" };
        owner
            .execute(
                "UPDATE mailbox_lifecycle SET access_state = $2, generation = generation + 1, \
                 updated_at = statement_timestamp() \
                 WHERE mailbox_id = $1 AND binding_state IN ('bound','shared')",
                &[&mailbox, &state],
            )
            .await
            .expect("lifecycle access state");
    }

    async fn quick_step(owner: &Client, mailbox: i64) -> i64 {
        owner
            .query_one(
                "INSERT INTO quick_steps (mailbox_id, name, actions) \
                 VALUES ($1, 'seam', '[{\"type\":\"mark_read\"}]'::jsonb) RETURNING id",
                &[&mailbox],
            )
            .await
            .expect("quick step")
            .get(0)
    }

    async fn message_row(owner: &Client, message: i64) -> String {
        owner
            .query_one(
                "SELECT row_to_json(m)::text FROM messages m WHERE id = $1",
                &[&message],
            )
            .await
            .expect("message row")
            .get(0)
    }

    async fn is_read(owner: &Client, message: i64) -> bool {
        owner
            .query_one("SELECT is_read FROM messages WHERE id = $1", &[&message])
            .await
            .expect("is_read")
            .get(0)
    }

    async fn scoped_query_cases(db: &Db, owner: &Client, a: &Account, f: &Account) {
        let dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = AppPool::from_dsn(dsn, 2).expect("app pool");
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        let _primary = MailboxAuthContext::from_authenticated_session(
            ActorId::new(a.user).expect("actor"),
            MailboxId::new(a.mailbox).expect("mailbox"),
            Generation(1),
        );
        let foreign_email = email(owner, f.mailbox).await;
        grant(owner, f, a, "read").await;
        // Both getShared statements: the viewer is the session user on the
        // primary scope and on a delegated one, never the scope's owner.
        for (method, statement) in [
            (
                &SHARED_PROBE,
                ScopedQuery::CalendarGetShared {
                    owner_email: &foreign_email,
                },
            ),
            (
                &EVENT_SHARED_PROBE,
                ScopedQuery::CalendarEventGetShared {
                    owner_email: &foreign_email,
                    after: None,
                    before: None,
                },
            ),
        ] {
            let cx = Cx::new(
                None,
                None,
                ActorId::new(a.user).expect("actor"),
                a.user,
                a.mailbox,
                method,
                "{}",
            )
            .with_tx_factory(&tx_factory);
            let own = resolve(&cx, &a.mailbox.to_string())
                .await
                .expect("own scope");
            let delegated = resolve(&cx, &f.mailbox.to_string())
                .await
                .expect("delegated scope");
            assert!(!own.delegated() && delegated.delegated());
            for scope in [&own, &delegated] {
                let raw = query(&cx, scope, statement).await.expect("getShared");
                let value: Value = serde_json::from_str(&raw).expect("getShared json");
                assert_eq!(
                    value["accountId"],
                    Value::String(a.user.to_string()),
                    "{}: {raw}",
                    method.name
                );
            }
        }
        revoke(owner, f).await;

        // QuickStep/apply: the lookup and the reducer stay in the scope mailbox.
        let cx = Cx::new(
            None,
            None,
            ActorId::new(a.user).expect("actor"),
            a.user,
            a.mailbox,
            &APPLY_PROBE,
            "{}",
        )
        .with_tx_factory(&tx_factory);
        let scope = resolve(&cx, &a.mailbox.to_string())
            .await
            .expect("own scope");
        let step = quick_step(owner, a.mailbox).await;
        let foreign_step = quick_step(owner, f.mailbox).await;
        let foreign_before = message_row(owner, f.inbox_only).await;
        assert_eq!(
            query(
                &cx,
                &scope,
                ScopedQuery::QuickStepApply {
                    id: step,
                    message: f.inbox_only
                }
            )
            .await,
            Ok("null".to_owned()),
            "a foreign message is not found"
        );
        assert_eq!(
            message_row(owner, f.inbox_only).await,
            foreign_before,
            "the foreign message is unchanged"
        );
        assert_eq!(
            query(
                &cx,
                &scope,
                ScopedQuery::QuickStepApply {
                    id: foreign_step,
                    message: a.inbox_only
                }
            )
            .await
            .map_err(|error| error.kind),
            Err("notFound".to_owned()),
            "a foreign quick step is not found"
        );
        assert!(
            !is_read(owner, a.inbox_only).await,
            "the refused apply rolled back"
        );
        assert_eq!(
            query(
                &cx,
                &scope,
                ScopedQuery::QuickStepApply {
                    id: step,
                    message: a.inbox_only
                }
            )
            .await,
            Ok(String::new()),
            "the void reducer ran"
        );
        assert!(is_read(owner, a.inbox_only).await, "mark_read committed");
    }

    async fn rsvp_cases(db: &Db, owner: &Client, a: &Account, f: &Account) {
        let dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = AppPool::from_dsn(dsn, 2).expect("app pool");
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        let _primary = MailboxAuthContext::from_authenticated_session(
            ActorId::new(a.user).expect("actor"),
            MailboxId::new(a.mailbox).expect("mailbox"),
            Generation(1),
        );
        let cx = Cx::new(
            None,
            None,
            ActorId::new(a.user).expect("actor"),
            a.user,
            a.mailbox,
            &RSVP_PROBE,
            "{}",
        )
        .with_tx_factory(&tx_factory);
        let manager = email(owner, f.mailbox).await;
        let own = email(owner, a.mailbox).await;
        let missing = MethodError::new("notFound", "manager mailbox not found");
        // No grant, an unknown address and one's own mailbox are identical.
        for address in [manager.as_str(), "nobody@nowhere.invalid", own.as_str()] {
            assert_eq!(
                rsvp_on_behalf(&cx, address, 0, "accepted").await,
                Err(missing.clone()),
                "{address}"
            );
        }
        for permission in ["read", "send_as", "send_on_behalf"] {
            grant(owner, f, a, permission).await;
            assert_eq!(
                rsvp_on_behalf(&cx, &manager, 0, "accepted").await,
                Err(missing.clone()),
                "{permission} is not a calendar-respond grant"
            );
            revoke(owner, f).await;
        }
        for permission in ["manage_calendar", "full_access"] {
            grant(owner, f, a, permission).await;
            let raw = rsvp_on_behalf(&cx, &manager, 0, "accepted")
                .await
                .unwrap_or_else(|error| panic!("{permission}: {error:?}"));
            assert!(raw.contains("Event not found in this account"), "{raw}");
            revoke(owner, f).await;
        }
        grant(owner, f, a, "manage_calendar").await;
        set_suspended(owner, f.mailbox, true).await;
        assert_eq!(
            rsvp_on_behalf(&cx, &manager, 0, "accepted").await,
            Err(MethodError::new(
                "forbidden",
                "mailbox access is suspended or detached"
            )),
            "a suspended manager mailbox is not written"
        );
        set_suspended(owner, f.mailbox, false).await;
        revoke(owner, f).await;
    }

    async fn finish(owner: &Client, a: &Account, f: &Account, outcome: std::thread::Result<()>) {
        let mailboxes = vec![a.mailbox, f.mailbox];
        let _ = owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1)",
                &[&mailboxes],
            )
            .await;
        let _ = owner
            .execute(
                "DELETE FROM quick_steps WHERE mailbox_id = ANY($1)",
                &[&mailboxes],
            )
            .await;
        let _ = owner
            .execute(
                "UPDATE mailboxes SET enabled = true WHERE id = ANY($1)",
                &[&mailboxes],
            )
            .await;
        let _ = owner
            .execute(
                "UPDATE mailbox_lifecycle SET access_state = 'active', generation = generation + 1, \
                 updated_at = statement_timestamp() \
                 WHERE mailbox_id = ANY($1) AND access_state = 'suspended'",
                &[&mailboxes],
            )
            .await;
        fixture::remove(owner, f).await.expect("remove foreign");
        fixture::remove(owner, a).await.expect("remove own");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_queries_bind_the_session_actor() {
        let Some(db) = Db::for_case("scoped_queries_bind_the_session_actor") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famseamq")
            .await
            .expect("own fixture");
        let f = fixture::account(&owner, "famseamq-foreign")
            .await
            .expect("foreign fixture");
        let outcome = std::panic::AssertUnwindSafe(scoped_query_cases(&db, &owner, &a, &f))
            .catch_unwind()
            .await;
        finish(&owner, &a, &f, outcome).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rsvp_on_behalf_requires_a_calendar_grant() {
        let Some(db) = Db::for_case("rsvp_on_behalf_requires_a_calendar_grant") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famseamr")
            .await
            .expect("own fixture");
        let f = fixture::account(&owner, "famseamr-manager")
            .await
            .expect("manager fixture");
        let outcome = std::panic::AssertUnwindSafe(rsvp_cases(&db, &owner, &a, &f))
            .catch_unwind()
            .await;
        finish(&owner, &a, &f, outcome).await;
    }
}
