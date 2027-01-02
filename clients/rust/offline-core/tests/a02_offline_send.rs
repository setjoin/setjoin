//! A02 (#973): real SQLCipher tests for draft/outbox separation, immutable
//! snapshots, revocation-wins send rights, lock-free transport calls, cold-start
//! `submitting -> unconfirmed` recovery, and fail-closed reconciliation.

use guard_core::GuardCore;
use offline_core::a01::{A01AccessState, A01OwnerRecord};
use offline_core::a02::{
    canonical_attachment_digest, A02Attachment, A02DraftInput, A02Error, A02OutboxState,
    A02Session, A02SubmitRequest, A02Transport, ReceiptLookup, SubmitOutcome, TransportError,
    MAX_ATTACHMENT_BYTES,
};
use offline_core::migrations::{apply_migrations, detect_schema_version, MAIL_MANIFEST_STEPS};
use offline_core::{cipher, OfflineCore};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const ORIGIN: &str = "https://mail.example.test";
const NOW_MS: i64 = 1_798_020_000_000;
const DAY_MS: i64 = 86_400_000;
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn open_core(dir: &tempfile::TempDir, pass: &str) -> Arc<OfflineCore> {
    open_core_at(dir.path(), pass)
}

fn unopened_core(dir: &std::path::Path, pass: &str) -> Arc<OfflineCore> {
    let vault = dir.join("guard.db").to_string_lossy().into_owned();
    let key: [u8; 32] = Sha256::digest(pass.as_bytes()).into();
    let guard = GuardCore::new_with_key(vault, key).expect("vault open");
    OfflineCore::for_shell(guard)
}

fn open_core_at(dir: &std::path::Path, pass: &str) -> Arc<OfflineCore> {
    open_named_core(dir, pass, "mail.db")
}

fn open_named_core(dir: &std::path::Path, pass: &str, database: &str) -> Arc<OfflineCore> {
    let core = unopened_core(dir, pass);
    let path = dir.join(database).to_string_lossy().into_owned();
    core.open_store("mail".into(), path, "standard".into())
        .expect("open mail store");
    core
}

fn open_raw_sqlcipher(dir: &tempfile::TempDir, pass: &str) -> Connection {
    let vault = dir.path().join("guard.db").to_string_lossy().into_owned();
    let key: [u8; 32] = Sha256::digest(pass.as_bytes()).into();
    let guard = GuardCore::new_with_key(vault, key).expect("vault open");
    let subkey = Zeroizing::new(guard.provision_store_key("mail").expect("derive key"));
    let path = dir.path().join("mail.db");
    let conn = Connection::open(path).expect("open raw mail.db");
    cipher::apply_cipher(&conn, "standard", &subkey).expect("apply cipher");
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    conn
}

fn register_owner(core: &OfflineCore, account: &str, email: &str, now: i64) -> String {
    let owner = core
        .a01_register_owner(&A01OwnerRecord::new(
            ORIGIN,
            1,
            account,
            email,
            1_700_000_000_000,
            now,
        ))
        .expect("register owner");
    core.a01_set_offline_license(&owner, account, now + 30 * DAY_MS, false, now)
        .expect("set license");
    owner
}

fn open_unlocked_session(
    core: Arc<OfflineCore>,
    owner: &str,
    account: &str,
    now: i64,
) -> A02Session {
    let mut session = A02Session::open(core, owner, account);
    assert!(!session.is_unlocked(), "cold start defaults locked");
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    assert!(session.is_unlocked());
    session
}

fn draft_input(
    draft_id: &str,
    mailbox: &str,
    to: &[&str],
    subject: &str,
    body: &str,
    attachments: Vec<A02Attachment>,
) -> A02DraftInput {
    A02DraftInput {
        draft_id: draft_id.into(),
        sender_mailbox_id: mailbox.into(),
        to_addrs: to.iter().map(|s| (*s).to_string()).collect(),
        subject: subject.into(),
        body_text: body.into(),
        attachments,
    }
}

fn abc_attachment(id: &str, filename: &str) -> A02Attachment {
    A02Attachment::new(id, filename, "text/plain", b"abc".to_vec())
}

#[derive(Default)]
struct MockState {
    calls: Vec<String>,
    verify_results: VecDeque<Result<bool, TransportError>>,
    submit_results: VecDeque<SubmitOutcome>,
    lookup_results: VecDeque<ReceiptLookup>,
    submit_requests: Vec<A02SubmitRequest>,
    lock_held_during_call: bool,
}

struct MockTransport {
    state: Mutex<MockState>,
    core_for_lock_check: Option<Arc<OfflineCore>>,
}

impl MockTransport {
    fn new(core: Option<Arc<OfflineCore>>) -> Self {
        Self {
            state: Mutex::new(MockState::default()),
            core_for_lock_check: core,
        }
    }

    fn push_verify(&self, res: Result<bool, TransportError>) {
        self.state.lock().unwrap().verify_results.push_back(res);
    }

    fn push_submit(&self, out: SubmitOutcome) {
        self.state.lock().unwrap().submit_results.push_back(out);
    }

    fn push_lookup(&self, out: ReceiptLookup) {
        self.state.lock().unwrap().lookup_results.push_back(out);
    }

    fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    fn submit_count(&self) -> usize {
        self.state.lock().unwrap().submit_requests.len()
    }

    fn lock_held(&self) -> bool {
        self.state.lock().unwrap().lock_held_during_call
    }

    fn check_lock_released(&self) {
        if let Some(core) = &self.core_for_lock_check {
            if core
                .query("mail".into(), "SELECT 1".into(), "[]".into())
                .is_err()
            {
                self.state.lock().unwrap().lock_held_during_call = true;
            }
        }
    }
}

impl A02Transport for MockTransport {
    fn verify_send_auth(
        &self,
        _owner_id: &str,
        _account_id: &str,
        _sender_mailbox_id: &str,
    ) -> Result<bool, TransportError> {
        self.check_lock_released();
        let mut st = self.state.lock().unwrap();
        st.calls.push("verify_send_auth".into());
        st.verify_results
            .pop_front()
            .expect("unexpected verify_send_auth call")
    }

    fn submit(&self, req: &A02SubmitRequest) -> SubmitOutcome {
        self.check_lock_released();
        let mut st = self.state.lock().unwrap();
        st.calls.push("submit".into());
        st.submit_requests.push(req.clone());
        st.submit_results
            .pop_front()
            .expect("unexpected submit call")
    }

    fn lookup_receipt(
        &self,
        _owner_id: &str,
        _account_id: &str,
        _sender_mailbox_id: &str,
        _operation_id: &str,
    ) -> ReceiptLookup {
        self.check_lock_released();
        let mut st = self.state.lock().unwrap();
        st.calls.push("lookup_receipt".into());
        st.lookup_results
            .pop_front()
            .expect("unexpected lookup_receipt call")
    }
}

#[test]
fn a02_01_draft_with_attachment_survives_restart_edit_remove_zero_queue_zero_sends() {
    let dir = tempfile::tempdir().unwrap();
    let owner = {
        let core = open_core(&dir, "a02-pass-1");
        let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
        let session = open_unlocked_session(core, &owner, "101", NOW_MS);
        let att = abc_attachment("att-1", "report.txt");
        assert_eq!(att.sha256, ABC_SHA256);
        let saved = session
            .save_draft(
                &draft_input(
                    "d1",
                    "mbox-1",
                    &["bob@example.test"],
                    "Draft T1",
                    "body T1",
                    vec![att],
                ),
                NOW_MS,
            )
            .unwrap();
        assert_eq!(saved.revision, 1);
        assert_eq!(saved.attachments.len(), 1);
        assert_eq!(saved.attachments[0].sha256, ABC_SHA256);
        owner
    };

    // Cold reopen: draft and attachment survive with zero outbox rows.
    let core = open_core(&dir, "a02-pass-1");
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS + 100);
    let loaded = session.get_draft("d1", NOW_MS + 100).unwrap().unwrap();
    assert_eq!(loaded.subject, "Draft T1");
    assert_eq!(loaded.attachments[0].sha256, ABC_SHA256);
    assert_eq!(loaded.attachments[0].bytes, b"abc");
    assert_eq!(session.list_drafts(NOW_MS + 100).unwrap().len(), 1);
    assert!(session.list_outbox(NOW_MS + 100).unwrap().is_empty());

    // Edit draft -> T2 and remove attachment.
    let updated = session
        .update_draft(
            "d1",
            &draft_input(
                "d1",
                "mbox-1",
                &["bob@example.test"],
                "Draft T2",
                "body T2",
                vec![],
            ),
            NOW_MS + 200,
        )
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert_eq!(updated.subject, "Draft T2");
    assert!(updated.attachments.is_empty());
    assert!(session.list_outbox(NOW_MS + 200).unwrap().is_empty());

    // Update unknown draft fails cleanly.
    assert_eq!(
        session.update_draft(
            "missing",
            &draft_input("missing", "mbox-1", &["b@e"], "s", "b", vec![]),
            NOW_MS + 200,
        ),
        Err(A02Error::NotFound)
    );

    // Delete draft -> empty drafts, empty outbox, zero sends.
    session.delete_draft("d1", NOW_MS + 300).unwrap();
    assert!(session.get_draft("d1", NOW_MS + 300).unwrap().is_none());
    assert_eq!(
        session.delete_draft("d1", NOW_MS + 300),
        Err(A02Error::NotFound)
    );
    assert!(session.list_outbox(NOW_MS + 300).unwrap().is_empty());
    let transport = MockTransport::new(Some(core));
    assert_eq!(transport.submit_count(), 0);
}

#[test]
fn a02_mismatched_edit_preserves_both_drafts_and_attachments() {
    let dir = tempfile::tempdir().unwrap();
    let (_, session) = stage_sample(open_core(&dir, "a02-edit-target"));
    let other = draft_input("other", "mbox-1", &["b@example.test"], "Other", "B", vec![]);
    session.save_draft(&other, NOW_MS).unwrap();
    let before = session.list_drafts(NOW_MS).unwrap();
    assert!(matches!(
        session.update_draft("sample", &other, NOW_MS + 1),
        Err(A02Error::InvalidInput(_))
    ));
    assert_eq!(session.list_drafts(NOW_MS + 1).unwrap(), before);
}

#[test]
fn a02_02_explicit_queue_and_offline_cancel_sends_zero_on_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-2");
    let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);

    let att = abc_attachment("att-1", "spec.txt");
    let expected_digest = canonical_attachment_digest(std::slice::from_ref(&att));
    session
        .save_draft(
            &draft_input(
                "d1",
                "mbox-1",
                &["bob@example.test"],
                "Queued Subject",
                "Queued Body",
                vec![att],
            ),
            NOW_MS,
        )
        .unwrap();

    // Input validation and missing send right fail closed.
    assert!(matches!(
        session.queue_send("", "q1", NOW_MS),
        Err(A02Error::InvalidInput(_))
    ));
    assert_eq!(
        session.queue_send("nope", "q1", NOW_MS),
        Err(A02Error::NotFound)
    );
    assert_eq!(
        session.queue_send("d1", "q1", NOW_MS),
        Err(A02Error::AuthRevoked),
        "missing a02_send_rights row must fail closed"
    );

    session
        .save_draft(
            &draft_input("d-no-rcpt", "mbox-1", &[], "S", "B", vec![]),
            NOW_MS,
        )
        .unwrap();
    session
        .save_draft(
            &draft_input("d-no-mbox", "", &["b@e"], "S", "B", vec![]),
            NOW_MS,
        )
        .unwrap();
    assert!(matches!(
        session.queue_send("d-no-rcpt", "q-bad", NOW_MS),
        Err(A02Error::InvalidInput(_))
    ));
    assert!(matches!(
        session.queue_send("d-no-mbox", "q-bad", NOW_MS),
        Err(A02Error::InvalidInput(_))
    ));

    // Grant send right and explicitly queue Q1.
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let queued = session.queue_send("d1", "q1", NOW_MS + 10).unwrap();
    assert_eq!(queued.state, A02OutboxState::Queued);
    assert_eq!(queued.source_draft_id, "d1");
    assert_eq!(queued.attachment_digest, expected_digest);
    assert_eq!(queued.attachments[0].sha256, ABC_SHA256);
    assert!(!queued.operation_id.is_empty());

    // Edit and delete draft d1 — Q1 snapshot MUST remain intact!
    session
        .update_draft(
            "d1",
            &draft_input(
                "d1",
                "mbox-1",
                &["evil@example.test"],
                "Mutated",
                "Mutated Body",
                vec![A02Attachment::new(
                    "att-2",
                    "other.bin",
                    "application/octet-stream",
                    b"xyz".to_vec(),
                )],
            ),
            NOW_MS + 20,
        )
        .unwrap();
    session.delete_draft("d1", NOW_MS + 30).unwrap();

    let snapshot = session.get_outbox("q1", NOW_MS + 40).unwrap().unwrap();
    assert_eq!(snapshot.subject, "Queued Subject");
    assert_eq!(snapshot.body_text, "Queued Body");
    assert_eq!(snapshot.recipients, vec!["bob@example.test"]);
    assert_eq!(snapshot.attachments[0].bytes, b"abc");
    assert_eq!(snapshot.attachment_digest, expected_digest);

    // Revoke send right — cancel_queued MUST STILL SUCCEED!
    core.a02_set_send_right(&owner, "101", "mbox-1", false, NOW_MS + 50)
        .unwrap();
    let cancelled = session.cancel_queued("q1", NOW_MS + 60).unwrap();
    assert_eq!(cancelled.state, A02OutboxState::Cancelled);
    assert_eq!(
        session.cancel_queued("q1", NOW_MS + 70),
        Err(A02Error::InvalidState {
            current: A02OutboxState::Cancelled
        })
    );
    assert_eq!(
        session.cancel_queued("missing", NOW_MS + 70),
        Err(A02Error::NotFound)
    );

    // Reconnect with send rights restored: cancelled item sends ZERO times.
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS + 80)
        .unwrap();
    let transport = MockTransport::new(Some(core));
    assert_eq!(
        session.attempt_send_queued("q1", &transport, NOW_MS + 90),
        Err(A02Error::InvalidState {
            current: A02OutboxState::Cancelled
        })
    );
    assert_eq!(transport.submit_count(), 0);
    assert!(transport.calls().is_empty());
}

#[test]
fn a02_03_lost_response_restart_stays_unconfirmed_verifies_auth_then_reconciles_once() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-3");
    let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);

    let att = abc_attachment("att-1", "invoice.pdf");
    let digest = canonical_attachment_digest(std::slice::from_ref(&att));
    session
        .save_draft(
            &draft_input("d1", "mbox-1", &["b@e"], "S1", "B1", vec![att]),
            NOW_MS,
        )
        .unwrap();
    let q1 = session.queue_send("d1", "q1", NOW_MS + 1).unwrap();

    // Reconciling a queued item is rejected cleanly.
    let transport = MockTransport::new(Some(core.clone()));
    assert_eq!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS + 2),
        Err(A02Error::InvalidState {
            current: A02OutboxState::Queued
        })
    );

    // Lost response transitions queued -> submitting -> unconfirmed with NO DB lock held.
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    transport.push_submit(SubmitOutcome::UnknownLostResponse);
    let lost = session
        .attempt_send_queued("q1", &transport, NOW_MS + 3)
        .unwrap();
    assert_eq!(lost.state, A02OutboxState::Unconfirmed);
    assert_eq!(lost.last_error.as_deref(), Some("lost_response"));
    assert_eq!(
        transport.calls(),
        vec!["verify_send_auth", "lookup_receipt", "submit"]
    );
    assert!(
        !transport.lock_held(),
        "DB lock must be released during transport calls"
    );
    assert_eq!(transport.submit_count(), 1);

    // Also confirm cold-start recovery moves interrupted `submitting` -> `unconfirmed`
    // WITHOUT clobbering a live `submitting` row on an already-open store.
    session
        .save_draft(
            &draft_input("d2", "mbox-1", &["b@e"], "S2", "B2", vec![]),
            NOW_MS,
        )
        .unwrap();
    session.queue_send("d2", "q2", NOW_MS + 4).unwrap();
    drop(session);
    drop(transport);
    drop(core);

    {
        let raw = open_raw_sqlcipher(&dir, "a02-pass-3");
        raw.execute(
            "UPDATE a02_outbox_items SET state = 'submitting' WHERE queue_id = 'q2'",
            [],
        )
        .unwrap();
    }

    let core = open_core(&dir, "a02-pass-3");
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS + 5);
    let recovered = session.get_outbox("q2", NOW_MS + 5).unwrap().unwrap();
    assert_eq!(recovered.state, A02OutboxState::Unconfirmed);
    assert_eq!(
        recovered.last_error.as_deref(),
        Some("interrupted_submission")
    );

    // Verify open_store short-circuit does NOT clobber a live `submitting` row.
    {
        let raw = open_raw_sqlcipher(&dir, "a02-pass-3");
        raw.execute(
            "UPDATE a02_outbox_items SET state = 'submitting' WHERE queue_id = 'q2'",
            [],
        )
        .unwrap();
    }
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    core.open_store("mail".into(), path, "standard".into())
        .unwrap();
    let still_live = session.get_outbox("q2", NOW_MS + 6).unwrap().unwrap();
    assert_eq!(still_live.state, A02OutboxState::Submitting);

    // Reconcile q1: verify_send_auth runs BEFORE lookup_receipt; never calls submit!
    let transport = MockTransport::new(Some(core.clone()));
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    let absent = session
        .reconcile_unconfirmed("q1", &transport, NOW_MS + 10)
        .unwrap();
    assert_eq!(absent.state, A02OutboxState::Unconfirmed);
    assert_eq!(absent.last_error.as_deref(), Some("receipt_absent"));
    assert_eq!(
        transport.calls(),
        vec!["verify_send_auth", "lookup_receipt"]
    );
    assert!(!transport.lock_held());

    // Unavailable stays unconfirmed.
    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Unavailable {
        reason: "gateway_503".into(),
    });
    let unavail = session
        .reconcile_unconfirmed("q1", &transport, NOW_MS + 11)
        .unwrap();
    assert_eq!(unavail.state, A02OutboxState::Unconfirmed);
    assert_eq!(unavail.last_error.as_deref(), Some("gateway_503"));

    // Transport error on verify_send_auth keeps unconfirmed.
    transport.clear_calls();
    transport.push_verify(Err(TransportError::new("offline")));
    assert_eq!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS + 12),
        Err(A02Error::Transport("offline".into()))
    );
    assert_eq!(
        session
            .get_outbox("q1", NOW_MS + 12)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Unconfirmed
    );

    // Digest mismatch / empty receipt_id keep unconfirmed and return Integrity error.
    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Committed {
        receipt_id: "rcpt-1".into(),
        attachment_digest: "0".repeat(64),
    });
    assert!(matches!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS + 13),
        Err(A02Error::Integrity(_))
    ));
    let mismatched = session.get_outbox("q1", NOW_MS + 13).unwrap().unwrap();
    assert_eq!(mismatched.state, A02OutboxState::Unconfirmed);
    assert_eq!(
        mismatched.last_error.as_deref(),
        Some("receipt_integrity_mismatch")
    );

    // AuthDenied persists revocation and keeps unconfirmed (never rejected).
    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::AuthDenied);
    assert_eq!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS + 14),
        Err(A02Error::AuthRevoked)
    );
    let after_denied = session.get_outbox("q1", NOW_MS + 14).unwrap().unwrap();
    assert_eq!(after_denied.state, A02OutboxState::Unconfirmed);
    assert_eq!(after_denied.last_error.as_deref(), Some("auth_revoked"));

    // Local can_send == 0 keeps unconfirmed with zero transport calls.
    transport.clear_calls();
    assert_eq!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS + 15),
        Err(A02Error::AuthRevoked)
    );
    assert!(transport.calls().is_empty());

    // Live verify_send_auth == Ok(false) persists revocation and keeps unconfirmed.
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS + 20)
        .unwrap();
    transport.clear_calls();
    transport.push_verify(Ok(false));
    assert_eq!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS + 21),
        Err(A02Error::AuthRevoked)
    );
    assert_eq!(transport.calls(), vec!["verify_send_auth"]);
    assert_eq!(
        session
            .get_outbox("q1", NOW_MS + 21)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Unconfirmed
    );

    // Re-grant and reconcile to Confirmed with matching digest; repeat is idempotent.
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS + 30)
        .unwrap();
    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Committed {
        receipt_id: "rcpt-ok-1".into(),
        attachment_digest: digest.clone(),
    });
    let confirmed = session
        .reconcile_unconfirmed("q1", &transport, NOW_MS + 31)
        .unwrap();
    assert_eq!(confirmed.state, A02OutboxState::Confirmed);
    assert_eq!(confirmed.receipt_id.as_deref(), Some("rcpt-ok-1"));
    assert_eq!(confirmed.operation_id, q1.operation_id);
    assert_eq!(confirmed.attachment_digest, digest);
    assert_eq!(transport.submit_count(), 0);

    transport.clear_calls();
    let repeat = session
        .reconcile_unconfirmed("q1", &transport, NOW_MS + 32)
        .unwrap();
    assert_eq!(repeat.state, A02OutboxState::Confirmed);
    assert!(
        transport.calls().is_empty(),
        "confirmed repeat is idempotent"
    );

    // Also cover attempt_send_queued Confirmed, integrity mismatch, and Rejected outcomes.
    session
        .save_draft(
            &draft_input("d3", "mbox-1", &["b@e"], "S3", "B3", vec![]),
            NOW_MS,
        )
        .unwrap();
    let d3_q = session.queue_send("d3", "q3", NOW_MS + 40).unwrap();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    transport.push_submit(SubmitOutcome::Confirmed {
        receipt_id: "".into(),
        attachment_digest: d3_q.attachment_digest.clone(),
    });
    assert!(matches!(
        session.attempt_send_queued("q3", &transport, NOW_MS + 41),
        Err(A02Error::Integrity(_))
    ));
    assert_eq!(
        session
            .get_outbox("q3", NOW_MS + 41)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Unconfirmed
    );

    session
        .save_draft(
            &draft_input("d4", "mbox-1", &["b@e"], "S4", "B4", vec![]),
            NOW_MS,
        )
        .unwrap();
    let d4_q = session.queue_send("d4", "q4", NOW_MS + 42).unwrap();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    transport.push_submit(SubmitOutcome::Confirmed {
        receipt_id: "rcpt-4".into(),
        attachment_digest: d4_q.attachment_digest.clone(),
    });
    let q4_done = session
        .attempt_send_queued("q4", &transport, NOW_MS + 43)
        .unwrap();
    assert_eq!(q4_done.state, A02OutboxState::Confirmed);
    assert_eq!(q4_done.receipt_id.as_deref(), Some("rcpt-4"));

    session
        .save_draft(
            &draft_input("d5", "mbox-1", &["b@e"], "S5", "B5", vec![]),
            NOW_MS,
        )
        .unwrap();
    session.queue_send("d5", "q5", NOW_MS + 44).unwrap();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    transport.push_submit(SubmitOutcome::Rejected {
        reason: "policy_block".into(),
    });
    let q5_rej = session
        .attempt_send_queued("q5", &transport, NOW_MS + 45)
        .unwrap();
    assert_eq!(q5_rej.state, A02OutboxState::Rejected);
    assert_eq!(q5_rej.last_error.as_deref(), Some("policy_block"));
}

#[test]
fn a02_04_revoked_send_right_and_account_switch_reject_stale_queue_zero_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-4");
    let m1 = register_owner(&core, "101", "m1@example.test", NOW_MS);
    let m2 = register_owner(&core, "202", "m2@example.test", NOW_MS);

    core.a02_set_send_right(&m1, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let mut session = open_unlocked_session(core.clone(), &m1, "101", NOW_MS);
    session
        .save_draft(
            &draft_input("d1", "mbox-1", &["x@e"], "S1", "B1", vec![]),
            NOW_MS,
        )
        .unwrap();
    session.queue_send("d1", "q1", NOW_MS + 1).unwrap();

    // Transient verify error keeps item queued.
    let transport = MockTransport::new(Some(core.clone()));
    transport.push_verify(Err(TransportError::new("timeout")));
    assert_eq!(
        session.attempt_send_queued("q1", &transport, NOW_MS + 2),
        Err(A02Error::Transport("timeout".into()))
    );
    assert_eq!(
        session.get_outbox("q1", NOW_MS + 2).unwrap().unwrap().state,
        A02OutboxState::Queued
    );

    // Live verify_send_auth == Ok(false) rejects queued item and persists revocation.
    transport.clear_calls();
    transport.push_verify(Ok(false));
    assert_eq!(
        session.attempt_send_queued("q1", &transport, NOW_MS + 3),
        Err(A02Error::AuthRevoked)
    );
    let rejected = session.get_outbox("q1", NOW_MS + 3).unwrap().unwrap();
    assert_eq!(rejected.state, A02OutboxState::Rejected);
    assert_eq!(rejected.last_error.as_deref(), Some("auth_revoked"));
    assert_eq!(transport.submit_count(), 0);

    // Tie-break monotonicity: 0 always beats 1 at equal updated_at, and stale 1 loses.
    core.a02_set_send_right(&m1, "101", "mbox-1", true, NOW_MS + 3)
        .unwrap();
    assert_eq!(
        session.queue_send("d1", "q2", NOW_MS + 4),
        Err(A02Error::AuthRevoked),
        "equal-timestamp grant must not override revocation"
    );
    core.a02_set_send_right(&m1, "101", "mbox-1", true, NOW_MS + 1)
        .unwrap();
    assert_eq!(
        session.queue_send("d1", "q2", NOW_MS + 4),
        Err(A02Error::AuthRevoked),
        "older-timestamp grant must not override revocation"
    );
    core.a02_set_send_right(&m1, "101", "mbox-1", true, NOW_MS + 10)
        .unwrap();
    session.queue_send("d1", "q2", NOW_MS + 11).unwrap();

    // Local revocation blocks attempt_send_queued with zero transport calls.
    core.a02_set_send_right(&m1, "101", "mbox-1", false, NOW_MS + 12)
        .unwrap();
    transport.clear_calls();
    assert_eq!(
        session.attempt_send_queued("q2", &transport, NOW_MS + 13),
        Err(A02Error::AuthRevoked)
    );
    assert!(transport.calls().is_empty());

    // Switch account to M2: resets lock, blocks stale M1 queue IDs non-oracularly.
    session.switch_account(&m2, "202");
    assert!(!session.is_unlocked());
    assert_eq!(
        session.unlock(NOW_MS + 20).unwrap(),
        A01AccessState::Allowed
    );
    assert!(session.get_outbox("q2", NOW_MS + 20).unwrap().is_none());
    assert!(session.get_draft("d1", NOW_MS + 20).unwrap().is_none());
    assert_eq!(
        session.attempt_send_queued("q2", &transport, NOW_MS + 20),
        Err(A02Error::NotFound)
    );
    assert_eq!(
        session.cancel_queued("q2", NOW_MS + 20),
        Err(A02Error::NotFound)
    );
    assert_eq!(
        session.reconcile_unconfirmed("q2", &transport, NOW_MS + 20),
        Err(A02Error::NotFound)
    );
    assert_eq!(
        session.return_unconfirmed_to_draft("q2", "stolen", true, NOW_MS + 20),
        Err(A02Error::NotFound)
    );
    assert_eq!(transport.submit_count(), 0);
    assert!(transport.calls().is_empty());
    assert!(core
        .a02_set_send_right(&m2, "202", "   ", true, NOW_MS)
        .is_err());
}

#[test]
fn a02_renderer_sql_cannot_bypass_native_a02_gates() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-5");
    for table in [
        "a02_drafts",
        "a02_draft_attachments",
        "a02_outbox_items",
        "a02_outbox_attachments",
        "a02_send_rights",
    ] {
        assert!(
            core.query(
                "mail".into(),
                format!("SELECT COUNT(*) FROM {table}"),
                "[]".into()
            )
            .is_err(),
            "renderer query must be blocked for {table}"
        );
        assert!(
            core.exec("mail".into(), format!("DELETE FROM {table}"), "[]".into())
                .is_err(),
            "renderer exec must be blocked for {table}"
        );
    }
}

#[test]
fn a02_partial_schema_refused_and_pre_a02_v3_upgrades_atomically() {
    // 1. v3 + (a01=false, a02=true) refused.
    let db = Connection::open_in_memory().unwrap();
    for step in MAIL_MANIFEST_STEPS {
        for sql in step.statements {
            db.execute_batch(sql).unwrap();
        }
    }
    db.execute(
        "INSERT INTO meta_mail(key,value) VALUES('schema_version','3')",
        [],
    )
    .unwrap();
    for sql in offline_core::a02::A02_SCHEMA_STATEMENTS {
        db.execute_batch(sql).unwrap();
    }
    assert!(detect_schema_version(&db).is_err());
    assert!(apply_migrations(&db, "mail", 3).is_err());

    // 2. v3 + partial a02 refused without modifying objects.
    let db_partial = Connection::open_in_memory().unwrap();
    for step in MAIL_MANIFEST_STEPS {
        for sql in step.statements {
            db_partial.execute_batch(sql).unwrap();
        }
    }
    db_partial
        .execute(
            "INSERT INTO meta_mail(key,value) VALUES('schema_version','3')",
            [],
        )
        .unwrap();
    db_partial
        .execute_batch("CREATE TABLE a02_drafts(id TEXT)")
        .unwrap();
    assert!(detect_schema_version(&db_partial).is_err());
    assert!(apply_migrations(&db_partial, "mail", 3).is_err());

    // 3. v1 + a02=true refused; v2 + a02=true refused.
    let db_v1 = Connection::open_in_memory().unwrap();
    for sql in MAIL_MANIFEST_STEPS[0].statements {
        db_v1.execute_batch(sql).unwrap();
    }
    for sql in offline_core::a02::A02_SCHEMA_STATEMENTS {
        db_v1.execute_batch(sql).unwrap();
    }
    assert!(detect_schema_version(&db_v1).is_err());

    let db_v2 = Connection::open_in_memory().unwrap();
    for step in &MAIL_MANIFEST_STEPS[..2] {
        for sql in step.statements {
            db_v2.execute_batch(sql).unwrap();
        }
    }
    for sql in offline_core::a02::A02_SCHEMA_STATEMENTS {
        db_v2.execute_batch(sql).unwrap();
    }
    assert!(detect_schema_version(&db_v2).is_err());

    // 4. Pre-A02 v3 (a01=true, a02=false) upgrades cleanly to (true, true).
    let db_pre = Connection::open_in_memory().unwrap();
    for step in MAIL_MANIFEST_STEPS {
        for sql in step.statements {
            db_pre.execute_batch(sql).unwrap();
        }
    }
    db_pre
        .execute(
            "INSERT INTO meta_mail(key,value) VALUES('schema_version','3')",
            [],
        )
        .unwrap();
    for sql in offline_core::a01::A01_SCHEMA_STATEMENTS {
        db_pre.execute_batch(sql).unwrap();
    }
    assert_eq!(detect_schema_version(&db_pre).unwrap().version, 3);
    assert_eq!(apply_migrations(&db_pre, "mail", 3).unwrap(), 3);
    let n: i64 = db_pre
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'a02_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 5);
    assert_eq!(detect_schema_version(&db_pre).unwrap().version, 3);

    // 5. a01_wipe_owner deletes owner1's a02_* rows (children before parents) without touching owner2.
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-wipe");
    let o1 = register_owner(&core, "101", "o1@example.test", NOW_MS);
    let o2 = register_owner(&core, "202", "o2@example.test", NOW_MS);
    core.a02_set_send_right(&o1, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    core.a02_set_send_right(&o2, "202", "mbox-2", true, NOW_MS)
        .unwrap();
    let s1 = open_unlocked_session(core.clone(), &o1, "101", NOW_MS);
    s1.save_draft(
        &draft_input(
            "d1",
            "mbox-1",
            &["b@e"],
            "S1",
            "B1",
            vec![abc_attachment("a1", "f.txt")],
        ),
        NOW_MS,
    )
    .unwrap();
    s1.queue_send("d1", "q1", NOW_MS + 1).unwrap();

    let s2 = open_unlocked_session(core.clone(), &o2, "202", NOW_MS);
    s2.save_draft(
        &draft_input(
            "d2",
            "mbox-2",
            &["b@e"],
            "S2",
            "B2",
            vec![abc_attachment("a2", "g.txt")],
        ),
        NOW_MS,
    )
    .unwrap();
    s2.queue_send("d2", "q2", NOW_MS + 1).unwrap();

    core.a01_wipe_owner(&o1).unwrap();

    let raw = open_raw_sqlcipher(&dir, "a02-pass-wipe");
    for table in [
        "a02_draft_attachments",
        "a02_outbox_attachments",
        "a02_drafts",
        "a02_outbox_items",
        "a02_send_rights",
    ] {
        let c1: i64 = raw
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE owner_id = ?1"),
                [&o1],
                |r| r.get(0),
            )
            .unwrap();
        let c2: i64 = raw
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE owner_id = ?1"),
                [&o2],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(c1, 0, "{table} must be wiped for owner1");
        assert_eq!(c2, 1, "{table} must remain intact for owner2");
    }
}

#[test]
fn a02_session_lock_gate_and_return_unconfirmed_to_draft_ack() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-7");
    let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
    let mut session = A02Session::open(core.clone(), &owner, "101");
    let transport = MockTransport::new(Some(core.clone()));
    let sample = draft_input(
        "d1",
        "mbox-1",
        &["b@e"],
        "S1",
        "B1",
        vec![abc_attachment("a1", "r.txt")],
    );

    // Every method fails closed when locked with zero transport calls.
    assert_eq!(
        session.save_draft(&sample, NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.get_draft("d1", NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.list_drafts(NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.update_draft("d1", &sample, NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.delete_draft("d1", NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.list_outbox(NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.get_outbox("q1", NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.queue_send("d1", "q1", NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.cancel_queued("q1", NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.attempt_send_queued("q1", &transport, NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.reconcile_unconfirmed("q1", &transport, NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert_eq!(
        session.return_unconfirmed_to_draft("q1", "d2", true, NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert!(transport.calls().is_empty());

    // Unlock, queue, and force unconfirmed via lost response.
    assert_eq!(session.unlock(NOW_MS).unwrap(), A01AccessState::Allowed);
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    session.save_draft(&sample, NOW_MS).unwrap();
    let queued = session.queue_send("d1", "q1", NOW_MS + 1).unwrap();

    // Returning a queued item fails closed.
    assert_eq!(
        session.return_unconfirmed_to_draft("q1", "d-ret", true, NOW_MS + 2),
        Err(A02Error::InvalidState {
            current: A02OutboxState::Queued
        })
    );

    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    transport.push_submit(SubmitOutcome::UnknownLostResponse);
    let unc = session
        .attempt_send_queued("q1", &transport, NOW_MS + 3)
        .unwrap();
    assert_eq!(unc.state, A02OutboxState::Unconfirmed);

    // Without acknowledgement -> fails closed!
    assert_eq!(
        session.return_unconfirmed_to_draft("q1", "d-ret", false, NOW_MS + 4),
        Err(A02Error::AcknowledgementRequired)
    );
    assert_eq!(
        session.get_outbox("q1", NOW_MS + 4).unwrap().unwrap().state,
        A02OutboxState::Unconfirmed
    );
    assert!(session.get_draft("d-ret", NOW_MS + 4).unwrap().is_none());

    // Empty / colliding draft IDs fail cleanly.
    assert!(matches!(
        session.return_unconfirmed_to_draft("q1", " ", true, NOW_MS + 5),
        Err(A02Error::InvalidInput(_))
    ));
    assert!(matches!(
        session.return_unconfirmed_to_draft("q1", "d1", true, NOW_MS + 5),
        Err(A02Error::InvalidInput(_))
    ));

    // With acknowledgement -> creates new draft linked to original operation_id,
    // original outbox row moves to `returned_to_draft` (never deleted).
    let returned_draft = session
        .return_unconfirmed_to_draft("q1", "d-ret", true, NOW_MS + 6)
        .unwrap();
    assert_eq!(returned_draft.draft_id, "d-ret");
    assert_eq!(
        returned_draft.returned_from_operation_id.as_deref(),
        Some(queued.operation_id.as_str())
    );
    assert_eq!(returned_draft.attachments[0].sha256, ABC_SHA256);

    let orig = session.get_outbox("q1", NOW_MS + 6).unwrap().unwrap();
    assert_eq!(orig.state, A02OutboxState::ReturnedToDraft);
    assert_eq!(orig.operation_id, queued.operation_id);

    // Returned-to-draft item cannot be sent again, but late server receipts
    // still reconcile cleanly without flipping back to `unconfirmed`.
    assert_eq!(
        session.attempt_send_queued("q1", &transport, NOW_MS + 7),
        Err(A02Error::InvalidState {
            current: A02OutboxState::ReturnedToDraft
        })
    );
    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    let still_returned = session
        .reconcile_unconfirmed("q1", &transport, NOW_MS + 7)
        .unwrap();
    assert_eq!(still_returned.state, A02OutboxState::ReturnedToDraft);
    assert_eq!(still_returned.last_error.as_deref(), Some("receipt_absent"));
    assert_eq!(transport.submit_count(), 1, "reconcile must never resubmit");

    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Committed {
        receipt_id: "rcpt-late-1".into(),
        attachment_digest: queued.attachment_digest.clone(),
    });
    let late_confirmed = session
        .reconcile_unconfirmed("q1", &transport, NOW_MS + 8)
        .unwrap();
    assert_eq!(late_confirmed.state, A02OutboxState::Confirmed);
    assert_eq!(late_confirmed.receipt_id.as_deref(), Some("rcpt-late-1"));
    assert_eq!(
        transport.submit_count(),
        1,
        "late reconcile must never resubmit"
    );

    // Revoking offline license fails closed on unlocked session.
    core.a01_set_offline_license(&owner, "101", NOW_MS + DAY_MS, true, NOW_MS + 10)
        .unwrap();
    assert_eq!(
        session.list_outbox(NOW_MS + 11),
        Err(A02Error::AccessDenied(A01AccessState::LicenseRevoked))
    );
    session.lock();
    assert!(!session.is_unlocked());
    assert_eq!(
        session.unlock(NOW_MS + 12).unwrap(),
        A01AccessState::LicenseRevoked
    );
}

#[test]
fn a02_canonical_attachment_digest_detects_metadata_tampering_and_duplicate_active_draft() {
    let a1 = A02Attachment::new("1", "a.txt", "text/plain", b"abc".to_vec());
    let a2 = A02Attachment::new("2", "b.pdf", "application/pdf", b"xyz".to_vec());
    let d_forward = canonical_attachment_digest(&[a1.clone(), a2.clone()]);
    let d_reverse = canonical_attachment_digest(&[a2.clone(), a1.clone()]);
    assert_eq!(d_forward, d_reverse, "digest must be order-independent");

    let diff_name = A02Attachment::new("1", "renamed.txt", "text/plain", b"abc".to_vec());
    let diff_type = A02Attachment::new("1", "a.txt", "text/csv", b"abc".to_vec());
    let diff_bytes = A02Attachment::new("1", "a.txt", "text/plain", b"abd".to_vec());
    assert_ne!(
        d_forward,
        canonical_attachment_digest(&[diff_name, a2.clone()])
    );
    assert_ne!(
        d_forward,
        canonical_attachment_digest(&[diff_type, a2.clone()])
    );
    assert_ne!(d_forward, canonical_attachment_digest(&[diff_bytes, a2]));

    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-8");
    let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);

    // Input validation on drafts & attachments.
    assert!(matches!(
        session.save_draft(
            &draft_input("", "mbox-1", &["b@e"], "S", "B", vec![]),
            NOW_MS
        ),
        Err(A02Error::InvalidInput(_))
    ));
    let bad_empty_id = A02Attachment::new("", "a.txt", "text/plain", b"abc".to_vec());
    assert!(matches!(
        session.save_draft(
            &draft_input("bad1", "mbox-1", &["b@e"], "S", "B", vec![bad_empty_id]),
            NOW_MS
        ),
        Err(A02Error::InvalidInput(_))
    ));
    let bad_empty_name = A02Attachment::new("1", " ", "text/plain", b"abc".to_vec());
    assert!(matches!(
        session.save_draft(
            &draft_input("bad2", "mbox-1", &["b@e"], "S", "B", vec![bad_empty_name]),
            NOW_MS
        ),
        Err(A02Error::InvalidInput(_))
    ));
    let mut bad_upper = a1.clone();
    bad_upper.sha256 = ABC_SHA256.to_ascii_uppercase();
    assert!(matches!(
        session.save_draft(
            &draft_input("bad3", "mbox-1", &["b@e"], "S", "B", vec![bad_upper]),
            NOW_MS
        ),
        Err(A02Error::Integrity(_))
    ));
    let mut bad_mismatch = a1.clone();
    bad_mismatch.bytes = b"abd".to_vec();
    assert!(matches!(
        session.save_draft(
            &draft_input("bad4", "mbox-1", &["b@e"], "S", "B", vec![bad_mismatch]),
            NOW_MS
        ),
        Err(A02Error::Integrity(_))
    ));
    let oversized = A02Attachment::new(
        "big",
        "big.bin",
        "application/octet-stream",
        vec![0u8; MAX_ATTACHMENT_BYTES + 1],
    );
    assert!(matches!(
        session.save_draft(
            &draft_input("bad5", "mbox-1", &["b@e"], "S", "B", vec![oversized]),
            NOW_MS
        ),
        Err(A02Error::InvalidInput(_))
    ));

    // Valid draft + duplicate active draft prevention (both app-level and DB unique index).
    session
        .save_draft(
            &draft_input("d1", "mbox-1", &["b@e"], "S", "B", vec![a1]),
            NOW_MS,
        )
        .unwrap();
    assert!(matches!(
        session.save_draft(
            &draft_input("d1", "mbox-1", &["b@e"], "S", "B", vec![]),
            NOW_MS
        ),
        Err(A02Error::InvalidInput(_))
    ));
    let q1 = session.queue_send("d1", "q1", NOW_MS + 1).unwrap();
    assert_eq!(
        session.queue_send("d1", "q2", NOW_MS + 2),
        Err(A02Error::DuplicateActiveDraft)
    );
    {
        let raw = open_raw_sqlcipher(&dir, "a02-pass-8");
        let dup_sql = raw.execute(
            "INSERT INTO a02_outbox_items
               (owner_id, account_id, queue_id, operation_id, source_draft_id,
                sender_mailbox_id, recipients_json, subject, body_text,
                attachment_digest, state, last_error, receipt_id, created_at, updated_at)
             VALUES (?1,'101','q-dup','op-dup','d1','mbox-1','[\"b@e\"]','S','B',?2,'queued',NULL,NULL,1,1)",
            rusqlite::params![owner, q1.attachment_digest],
        );
        assert!(
            dup_sql.is_err(),
            "partial unique index must block duplicate active draft"
        );
    }

    // After cancelling q1, the same draft can be re-queued with a fresh operation_id.
    session.cancel_queued("q1", NOW_MS + 3).unwrap();
    let q2 = session.queue_send("d1", "q2", NOW_MS + 4).unwrap();
    assert_ne!(q1.operation_id, q2.operation_id);

    // Tamper outbox attachment metadata directly in SQLCipher -> Integrity error blocks read & send.
    {
        let raw = open_raw_sqlcipher(&dir, "a02-pass-8");
        raw.execute(
            "UPDATE a02_outbox_attachments SET filename = 'tampered.txt' WHERE queue_id = 'q2'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        session.get_outbox("q2", NOW_MS + 5),
        Err(A02Error::Integrity(_))
    ));
    let transport = MockTransport::new(Some(core));
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Absent);
    assert!(matches!(
        session.attempt_send_queued("q2", &transport, NOW_MS + 5),
        Err(A02Error::Integrity(_))
    ));
    assert_eq!(transport.submit_count(), 0);
}

#[test]
fn a02_review_fixes_presubmit_receipt_post_submit_access_and_unconditional_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-fixes");
    let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);

    // Fix 1: attempt_send_queued checks lookup_receipt before submit().
    let att = abc_attachment("att-pre", "pre.txt");
    session
        .save_draft(
            &draft_input("d-pre", "mbox-1", &["b@e"], "Pre", "Body", vec![att]),
            NOW_MS,
        )
        .unwrap();
    let q_pre = session.queue_send("d-pre", "q-pre", NOW_MS + 1).unwrap();
    let transport = MockTransport::new(Some(core.clone()));
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Committed {
        receipt_id: "rcpt-pre-1".into(),
        attachment_digest: q_pre.attachment_digest.clone(),
    });
    let settled = session
        .attempt_send_queued("q-pre", &transport, NOW_MS + 2)
        .unwrap();
    assert_eq!(settled.state, A02OutboxState::Confirmed);
    assert_eq!(settled.receipt_id.as_deref(), Some("rcpt-pre-1"));
    assert_eq!(
        transport.calls(),
        vec!["verify_send_auth", "lookup_receipt"]
    );
    assert_eq!(transport.submit_count(), 0);

    // Pre-submit digest mismatch -> unconfirmed + Integrity error (0 submits).
    session
        .save_draft(
            &draft_input("d-bad", "mbox-1", &["b@e"], "S", "B", vec![]),
            NOW_MS,
        )
        .unwrap();
    session.queue_send("d-bad", "q-bad", NOW_MS + 3).unwrap();
    transport.clear_calls();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Committed {
        receipt_id: "rcpt-bad".into(),
        attachment_digest: "f".repeat(64),
    });
    assert!(matches!(
        session.attempt_send_queued("q-bad", &transport, NOW_MS + 4),
        Err(A02Error::Integrity(_))
    ));
    assert_eq!(
        session
            .get_outbox("q-bad", NOW_MS + 4)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Unconfirmed
    );
    assert_eq!(transport.submit_count(), 0);

    // Pre-submit Unavailable -> stays queued fail-closed (0 submits).
    session
        .save_draft(
            &draft_input("d-unav", "mbox-1", &["b@e"], "S", "B", vec![]),
            NOW_MS,
        )
        .unwrap();
    session.queue_send("d-unav", "q-unav", NOW_MS + 5).unwrap();
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::Unavailable {
        reason: "gateway_503".into(),
    });
    assert_eq!(
        session.attempt_send_queued("q-unav", &transport, NOW_MS + 6),
        Err(A02Error::Transport("gateway_503".into()))
    );
    assert_eq!(
        session
            .get_outbox("q-unav", NOW_MS + 6)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Queued
    );
    assert_eq!(transport.submit_count(), 0);

    // Pre-submit AuthDenied -> persists revocation, rejects queued item (0 submits).
    transport.push_verify(Ok(true));
    transport.push_lookup(ReceiptLookup::AuthDenied);
    assert_eq!(
        session.attempt_send_queued("q-unav", &transport, NOW_MS + 7),
        Err(A02Error::AuthRevoked)
    );
    assert_eq!(
        session
            .get_outbox("q-unav", NOW_MS + 7)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Rejected
    );
    assert_eq!(
        session.queue_send("d-unav", "q-unav-2", NOW_MS + 8),
        Err(A02Error::AuthRevoked),
        "AuthDenied must persist can_send = 0"
    );

    // Fix 4: concurrent cancel during verify_send_auth == Ok(false) preserves
    // `cancelled` state AND still persists `can_send = 0`.
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS + 10)
        .unwrap();
    session
        .save_draft(
            &draft_input("d-race", "mbox-1", &["b@e"], "S", "B", vec![]),
            NOW_MS,
        )
        .unwrap();
    session.queue_send("d-race", "q-race", NOW_MS + 11).unwrap();
    struct CancelAndDenyTransport {
        core: Arc<OfflineCore>,
        owner: String,
    }
    impl A02Transport for CancelAndDenyTransport {
        fn verify_send_auth(
            &self,
            _owner_id: &str,
            _account_id: &str,
            _sender_mailbox_id: &str,
        ) -> Result<bool, TransportError> {
            let s = open_unlocked_session(self.core.clone(), &self.owner, "101", NOW_MS + 12);
            s.cancel_queued("q-race", NOW_MS + 12).unwrap();
            Ok(false)
        }
        fn submit(&self, _req: &A02SubmitRequest) -> SubmitOutcome {
            panic!("submit must not be called")
        }
        fn lookup_receipt(
            &self,
            _owner_id: &str,
            _account_id: &str,
            _sender_mailbox_id: &str,
            _operation_id: &str,
        ) -> ReceiptLookup {
            panic!("lookup_receipt must not be called")
        }
    }
    let race_transport = CancelAndDenyTransport {
        core: core.clone(),
        owner: owner.clone(),
    };
    assert_eq!(
        session.attempt_send_queued("q-race", &race_transport, NOW_MS + 12),
        Err(A02Error::AuthRevoked)
    );
    assert_eq!(
        session
            .get_outbox("q-race", NOW_MS + 13)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Cancelled,
        "concurrently cancelled row must remain cancelled"
    );
    assert_eq!(
        session.queue_send("d-race", "q-race-2", NOW_MS + 13),
        Err(A02Error::AuthRevoked),
        "can_send = 0 must persist even when outbox row update affected 0 rows"
    );

    // Fix 3: license revoked mid-flight during transport.submit() still commits
    // the settled receipt, then returns AccessDenied with zero leaked content.
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS + 20)
        .unwrap();
    session
        .save_draft(
            &draft_input("d-mid", "mbox-1", &["b@e"], "Secret", "Body", vec![]),
            NOW_MS,
        )
        .unwrap();
    let q_mid = session.queue_send("d-mid", "q-mid", NOW_MS + 21).unwrap();
    struct RevokeLicenseOnSubmit {
        core: Arc<OfflineCore>,
        owner: String,
    }
    impl A02Transport for RevokeLicenseOnSubmit {
        fn verify_send_auth(
            &self,
            _owner_id: &str,
            _account_id: &str,
            _sender_mailbox_id: &str,
        ) -> Result<bool, TransportError> {
            Ok(true)
        }
        fn lookup_receipt(
            &self,
            _owner_id: &str,
            _account_id: &str,
            _sender_mailbox_id: &str,
            _operation_id: &str,
        ) -> ReceiptLookup {
            ReceiptLookup::Absent
        }
        fn submit(&self, req: &A02SubmitRequest) -> SubmitOutcome {
            self.core
                .a01_set_offline_license(&self.owner, "101", NOW_MS + DAY_MS, true, NOW_MS + 22)
                .unwrap();
            SubmitOutcome::Confirmed {
                receipt_id: "rcpt-mid-1".into(),
                attachment_digest: req.attachment_digest.clone(),
            }
        }
    }
    let mid_transport = RevokeLicenseOnSubmit {
        core: core.clone(),
        owner: owner.clone(),
    };
    assert_eq!(
        session.attempt_send_queued("q-mid", &mid_transport, NOW_MS + 22),
        Err(A02Error::AccessDenied(A01AccessState::LicenseRevoked))
    );
    // Restore license and confirm receipt was durably committed anyway.
    core.a01_set_offline_license(&owner, "101", NOW_MS + 30 * DAY_MS, false, NOW_MS + 25)
        .unwrap();
    let persisted = session.get_outbox("q-mid", NOW_MS + 26).unwrap().unwrap();
    assert_eq!(persisted.state, A02OutboxState::Confirmed);
    assert_eq!(persisted.receipt_id.as_deref(), Some("rcpt-mid-1"));
    assert_eq!(persisted.operation_id, q_mid.operation_id);
}

#[test]
fn a02_reconcile_mid_flight_revoke_still_commits_confirmed_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-pass-reconcile-mid");
    let owner = register_owner(&core, "101", "m1@example.test", NOW_MS);
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);

    let make_unconfirmed = |draft_id: &str, queue_id: &str, t: i64| {
        session
            .save_draft(
                &draft_input(draft_id, "mbox-1", &["b@e"], "S", "B", vec![]),
                NOW_MS,
            )
            .unwrap();
        let queued = session.queue_send(draft_id, queue_id, t).unwrap();
        let tr = MockTransport::new(Some(core.clone()));
        tr.push_verify(Ok(true));
        tr.push_lookup(ReceiptLookup::Absent);
        tr.push_submit(SubmitOutcome::UnknownLostResponse);
        let unc = session.attempt_send_queued(queue_id, &tr, t + 1).unwrap();
        assert_eq!(unc.state, A02OutboxState::Unconfirmed);
        queued
    };

    struct RevokeOnLookup {
        core: Arc<OfflineCore>,
        owner: String,
        revoke_license: bool,
        digest: String,
        receipt_id: String,
        ts: i64,
    }
    impl A02Transport for RevokeOnLookup {
        fn verify_send_auth(
            &self,
            _owner_id: &str,
            _account_id: &str,
            _sender_mailbox_id: &str,
        ) -> Result<bool, TransportError> {
            Ok(true)
        }
        fn submit(&self, _req: &A02SubmitRequest) -> SubmitOutcome {
            panic!("reconcile must never submit")
        }
        fn lookup_receipt(
            &self,
            _owner_id: &str,
            _account_id: &str,
            _sender_mailbox_id: &str,
            _operation_id: &str,
        ) -> ReceiptLookup {
            if self.revoke_license {
                self.core
                    .a01_set_offline_license(&self.owner, "101", NOW_MS + DAY_MS, true, self.ts)
                    .unwrap();
            } else {
                self.core
                    .a02_set_send_right(&self.owner, "101", "mbox-1", false, self.ts)
                    .unwrap();
            }
            ReceiptLookup::Committed {
                receipt_id: self.receipt_id.clone(),
                attachment_digest: self.digest.clone(),
            }
        }
    }

    // Case A: offline license revoked mid-flight during lookup_receipt.
    let q_lic = make_unconfirmed("d-rec-lic", "q-rec-lic", NOW_MS + 1);
    let tr_lic = RevokeOnLookup {
        core: core.clone(),
        owner: owner.clone(),
        revoke_license: true,
        digest: q_lic.attachment_digest.clone(),
        receipt_id: "rcpt-rec-mid-lic".into(),
        ts: NOW_MS + 5,
    };
    assert_eq!(
        session.reconcile_unconfirmed("q-rec-lic", &tr_lic, NOW_MS + 5),
        Err(A02Error::AccessDenied(A01AccessState::LicenseRevoked))
    );
    core.a01_set_offline_license(&owner, "101", NOW_MS + 30 * DAY_MS, false, NOW_MS + 10)
        .unwrap();
    let persisted_lic = session
        .get_outbox("q-rec-lic", NOW_MS + 11)
        .unwrap()
        .unwrap();
    assert_eq!(persisted_lic.state, A02OutboxState::Confirmed);
    assert_eq!(
        persisted_lic.receipt_id.as_deref(),
        Some("rcpt-rec-mid-lic")
    );

    // Case B: send right revoked mid-flight during lookup_receipt.
    let q_sr = make_unconfirmed("d-rec-sr", "q-rec-sr", NOW_MS + 20);
    let tr_sr = RevokeOnLookup {
        core: core.clone(),
        owner: owner.clone(),
        revoke_license: false,
        digest: q_sr.attachment_digest.clone(),
        receipt_id: "rcpt-rec-mid-sr".into(),
        ts: NOW_MS + 25,
    };
    assert_eq!(
        session.reconcile_unconfirmed("q-rec-sr", &tr_sr, NOW_MS + 25),
        Err(A02Error::AuthRevoked)
    );
    let persisted_sr = session
        .get_outbox("q-rec-sr", NOW_MS + 26)
        .unwrap()
        .unwrap();
    assert_eq!(persisted_sr.state, A02OutboxState::Confirmed);
    assert_eq!(persisted_sr.receipt_id.as_deref(), Some("rcpt-rec-mid-sr"));
}

// Append every submission, including duplicates. Receipt lookup observes only
// what reached this synthetic recipient, independently of the sender's store.
#[derive(Default)]
struct SyntheticInbox<'a> {
    deliveries: Mutex<Vec<A02SubmitRequest>>,
    during_lookup: Option<&'a dyn Fn()>,
}

impl A02Transport for SyntheticInbox<'_> {
    fn verify_send_auth(
        &self,
        _: &str,
        account: &str,
        mailbox: &str,
    ) -> Result<bool, TransportError> {
        Ok(account == "101" && mailbox == "mbox-1")
    }

    fn submit(&self, request: &A02SubmitRequest) -> SubmitOutcome {
        assert_eq!(request.recipients, ["recipient@example.test"]);
        self.deliveries.lock().unwrap().push(request.clone());
        SubmitOutcome::UnknownLostResponse
    }

    fn lookup_receipt(
        &self,
        owner: &str,
        account: &str,
        mailbox: &str,
        operation: &str,
    ) -> ReceiptLookup {
        if let Some(change) = self.during_lookup {
            change();
        }
        let inbox = self.deliveries.lock().unwrap();
        match inbox.iter().find(|mail| {
            mail.owner_id == owner
                && mail.account_id == account
                && mail.sender_mailbox_id == mailbox
                && mail.operation_id == operation
        }) {
            Some(mail) => ReceiptLookup::Committed {
                receipt_id: format!("received-{operation}"),
                attachment_digest: canonical_attachment_digest(&mail.attachments),
            },
            None => ReceiptLookup::Absent,
        }
    }
}

fn stage_sample(core: Arc<OfflineCore>) -> (String, A02Session) {
    let owner = register_owner(&core, "101", "sender@example.test", NOW_MS);
    core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS)
        .unwrap();
    let session = open_unlocked_session(core, &owner, "101", NOW_MS);
    let sample = draft_input(
        "sample",
        "mbox-1",
        &["recipient@example.test"],
        "A02",
        "body",
        vec![abc_attachment("a", "sample.txt")],
    );
    session.save_draft(&sample, NOW_MS).unwrap();
    (owner, session)
}

struct DuringSubmit<'a>(&'a dyn Fn(&A02SubmitRequest) -> SubmitOutcome);

fn marker_path(dir: &tempfile::TempDir, database: &str, operation: &str) -> std::path::PathBuf {
    let name = hex::encode(Sha256::digest(
        format!("{database}\0{operation}").as_bytes(),
    ));
    dir.path().join(format!(".a02-{name}.lock"))
}

impl A02Transport for DuringSubmit<'_> {
    fn verify_send_auth(&self, _: &str, _: &str, _: &str) -> Result<bool, TransportError> {
        Ok(true)
    }

    fn lookup_receipt(&self, _: &str, _: &str, _: &str, _: &str) -> ReceiptLookup {
        ReceiptLookup::Absent
    }

    fn submit(&self, request: &A02SubmitRequest) -> SubmitOutcome {
        (self.0)(request)
    }
}

#[test]
fn a02_reopen_recovers_only_the_crashed_process_while_another_send_is_live() {
    const CHILD_DIR: &str = "SETJOIN_A02_TEST_CLAIM_DIR";
    const CRASH: i32 = 73;
    const PASS: &str = "a02-cross-process";
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let core = open_core_at(std::path::Path::new(&dir), PASS);
        let owner = register_owner(&core, "101", "sender@example.test", NOW_MS);
        let child = open_unlocked_session(core, &owner, "101", NOW_MS);
        assert_eq!(
            child.get_outbox("live", NOW_MS).unwrap().unwrap().state,
            A02OutboxState::Submitting
        );
        let draft = draft_input(
            "child",
            "mbox-1",
            &["recipient@example.test"],
            "A02",
            "body",
            vec![],
        );
        child.save_draft(&draft, NOW_MS).unwrap();
        child.queue_send("child", "crashed", NOW_MS).unwrap();
        let crash = DuringSubmit(&|req| {
            assert_eq!(req.queue_id, "crashed");
            // Exit without running destructors after committing the claim.
            std::process::exit(CRASH)
        });
        let unexpected = child.attempt_send_queued("crashed", &crash, NOW_MS);
        panic!("child did not reach submit: {unexpected:?}");
    }

    let dir = tempfile::tempdir().unwrap();
    let (owner, sender) = stage_sample(open_core(&dir, PASS));
    let original = sender.queue_send("sample", "live", NOW_MS).unwrap();
    let submit = |req: &A02SubmitRequest| {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a02_reopen_recovers_only_the_crashed_process_while_another_send_is_live",
            ])
            .env(CHILD_DIR, dir.path())
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(CRASH), "{child:?}");

        // Race two fresh WAL connections. Both must see the same recovery
        // and neither can cancel or redispatch the still-live operation.
        let first = unopened_core(dir.path(), PASS);
        let second = unopened_core(dir.path(), PASS);
        let start = std::sync::Barrier::new(2);
        let observe = |core: Arc<OfflineCore>| {
            let path = dir.path().join("mail.db").to_string_lossy().into_owned();
            start.wait();
            core.open_store("mail".into(), path, "standard".into())
                .unwrap();
            let peer = open_unlocked_session(core, &owner, "101", NOW_MS);
            let live = peer.get_outbox("live", NOW_MS).unwrap().unwrap();
            assert_eq!(live.state, A02OutboxState::Submitting);
            assert_eq!(live.operation_id, req.operation_id);
            assert_eq!(
                peer.cancel_queued("live", NOW_MS),
                Err(A02Error::InvalidState {
                    current: A02OutboxState::Submitting
                })
            );
            let crashed = peer.get_outbox("crashed", NOW_MS).unwrap().unwrap();
            assert_eq!(crashed.state, A02OutboxState::Unconfirmed);
            assert_eq!(
                crashed.last_error.as_deref(),
                Some("interrupted_submission")
            );
            let no_send = MockTransport::new(None);
            for item in [live, crashed] {
                assert_eq!(
                    peer.attempt_send_queued(&item.queue_id, &no_send, NOW_MS),
                    Err(A02Error::InvalidState {
                        current: item.state
                    })
                );
            }
            assert!(no_send.calls().is_empty());
        };
        std::thread::scope(|scope| {
            scope.spawn(|| observe(first));
            observe(second);
        });
        SubmitOutcome::Confirmed {
            receipt_id: "live-receipt".into(),
            attachment_digest: req.attachment_digest.clone(),
        }
    };
    let settled = sender
        .attempt_send_queued("live", &DuringSubmit(&submit), NOW_MS)
        .unwrap();
    assert_eq!(settled.state, A02OutboxState::Confirmed);
    assert_eq!(settled.operation_id, original.operation_id);
    assert_eq!(settled.receipt_id.as_deref(), Some("live-receipt"));
    drop(sender);
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".a02-")
    }));
    let reopened = open_unlocked_session(open_core(&dir, PASS), &owner, "101", NOW_MS);
    assert_eq!(
        reopened.get_outbox("live", NOW_MS).unwrap().unwrap(),
        settled
    );
    assert_eq!(
        reopened
            .get_outbox("crashed", NOW_MS)
            .unwrap()
            .unwrap()
            .state,
        A02OutboxState::Unconfirmed
    );
}

#[test]
fn a02_transport_unwind_leaves_an_unlocked_marker_until_reopen() {
    const PASS: &str = "a02-unwind";
    let dir = tempfile::tempdir().unwrap();
    let (owner, sender) = stage_sample(open_core(&dir, PASS));
    let live = sender.queue_send("sample", "live", NOW_MS).unwrap();
    let other = draft_input("other", "mbox-1", &["b@example.test"], "S", "B", vec![]);
    sender.save_draft(&other, NOW_MS).unwrap();
    let interrupted = sender.queue_send("other", "interrupted", NOW_MS).unwrap();
    let marker = marker_path(&dir, "mail.db", &interrupted.operation_id);
    let submit = |req: &A02SubmitRequest| {
        let panic = DuringSubmit(&|_| panic!("synthetic transport panic"));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sender.attempt_send_queued("interrupted", &panic, NOW_MS)
        }));
        assert!(result.is_err());
        assert!(marker.is_file(), "unwinding must never unlink the marker");
        let handle = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&marker)
            .unwrap();
        handle
            .try_lock()
            .expect("the abandoned marker must be unlocked");
        drop(handle);
        let peer = open_unlocked_session(open_core(&dir, PASS), &owner, "101", NOW_MS);
        let recovered = peer.get_outbox("interrupted", NOW_MS).unwrap().unwrap();
        assert_eq!(recovered.state, A02OutboxState::Unconfirmed);
        assert_eq!(recovered.operation_id, interrupted.operation_id);
        assert!(!marker.exists());
        assert_eq!(
            peer.get_outbox("live", NOW_MS).unwrap().unwrap().state,
            A02OutboxState::Submitting
        );
        assert!(marker_path(&dir, "mail.db", &live.operation_id).is_file());
        SubmitOutcome::Confirmed {
            receipt_id: "live-after-panic".into(),
            attachment_digest: req.attachment_digest.clone(),
        }
    };
    let settled = sender
        .attempt_send_queued("live", &DuringSubmit(&submit), NOW_MS)
        .unwrap();
    assert_eq!(settled.state, A02OutboxState::Confirmed);
    assert!(!marker_path(&dir, "mail.db", &live.operation_id).exists());
}

#[test]
fn a02_settlement_preserves_a_replacement_empty_file() {
    let dir = tempfile::tempdir().unwrap();
    let (_, sender) = stage_sample(open_core(&dir, "a02-replacement"));
    let queued = sender.queue_send("sample", "q", NOW_MS).unwrap();
    let marker = marker_path(&dir, "mail.db", &queued.operation_id);
    let displaced = dir.path().join("displaced");
    let replace = |_: &A02SubmitRequest| {
        std::fs::rename(&marker, &displaced).unwrap();
        std::fs::File::create_new(&marker).unwrap();
        SubmitOutcome::UnknownLostResponse
    };
    let result = sender
        .attempt_send_queued("q", &DuringSubmit(&replace), NOW_MS)
        .unwrap();
    assert_eq!(result.state, A02OutboxState::Unconfirmed);
    assert!(displaced.is_file());
    assert_eq!(std::fs::metadata(&marker).unwrap().len(), 0);
}

#[test]
fn a02_long_database_name_and_neighbor_with_same_operation_have_independent_markers() {
    const PASS: &str = "a02-long-name";
    let dir = tempfile::tempdir().unwrap();
    // Valid for SQLite and its WAL sidecars, too long to append 74 bytes.
    let long_name = format!("{}.db", "m".repeat(186));
    let (owner, sender) = stage_sample(open_named_core(dir.path(), PASS, &long_name));
    let original = sender.queue_send("sample", "q", NOW_MS).unwrap();
    let (_, neighbor) = stage_sample(open_core(&dir, PASS));
    let adjacent = neighbor.queue_send("sample", "q", NOW_MS).unwrap();
    // Model a restored copy in the same directory without copying a live WAL.
    let raw = open_raw_sqlcipher(&dir, PASS);
    assert_eq!(
        raw.execute(
            "UPDATE a02_outbox_items SET operation_id = ?1
              WHERE owner_id = ?2 AND account_id = '101' AND queue_id = 'q'
                AND operation_id = ?3 AND state = 'queued'",
            [&original.operation_id, &owner, &adjacent.operation_id],
        )
        .unwrap(),
        1
    );
    drop(raw);
    let first = marker_path(&dir, &long_name, &original.operation_id);
    let second = marker_path(&dir, "mail.db", &original.operation_id);
    let submit_neighbor = |req: &A02SubmitRequest| {
        assert_eq!(req.operation_id, original.operation_id);
        assert!(first.is_file() && second.is_file());
        let reopened = open_named_core(dir.path(), PASS, &long_name);
        let peer = open_unlocked_session(reopened, &owner, "101", NOW_MS);
        assert_eq!(
            peer.get_outbox("q", NOW_MS).unwrap().unwrap().state,
            A02OutboxState::Submitting
        );
        SubmitOutcome::UnknownLostResponse
    };
    let submit = |req: &A02SubmitRequest| {
        let result = neighbor
            .attempt_send_queued("q", &DuringSubmit(&submit_neighbor), NOW_MS)
            .unwrap();
        assert_eq!(result.state, A02OutboxState::Unconfirmed);
        assert!(first.is_file() && !second.exists());
        SubmitOutcome::Confirmed {
            receipt_id: "long-name".into(),
            attachment_digest: req.attachment_digest.clone(),
        }
    };
    let result = sender
        .attempt_send_queued("q", &DuringSubmit(&submit), NOW_MS)
        .unwrap();
    assert_eq!(result.state, A02OutboxState::Confirmed);
    assert!(!first.exists() && !second.exists());
}

#[test]
fn a02_recovery_rolls_back_all_claims_when_a_later_probe_fails() {
    const PASS: &str = "a02-recovery-rollback";
    let dir = tempfile::tempdir().unwrap();
    let (owner, sender) = stage_sample(open_core(&dir, PASS));
    let first = sender.queue_send("sample", "q1", NOW_MS).unwrap();
    let other = draft_input("other", "mbox-1", &["b@example.test"], "S", "B", vec![]);
    sender.save_draft(&other, NOW_MS).unwrap();
    let second = sender.queue_send("other", "q2", NOW_MS).unwrap();
    // A previous build left two interrupted operations without markers.
    let raw = open_raw_sqlcipher(&dir, PASS);
    assert_eq!(
        raw.execute(
            "UPDATE a02_outbox_items SET state = 'submitting'
              WHERE owner_id = ?1 AND account_id = '101' AND state = 'queued'
                AND queue_id IN ('q1','q2')",
            [&owner],
        )
        .unwrap(),
        2
    );
    drop(raw);
    let later = first.operation_id.max(second.operation_id);
    let invalid = marker_path(&dir, "mail.db", &later);
    std::fs::write(&invalid, b"unrelated").unwrap();

    let core = unopened_core(dir.path(), PASS);
    let open = || {
        let path = dir.path().join("mail.db").to_string_lossy().into_owned();
        core.open_store("mail".into(), path, "standard".into())
    };
    assert!(matches!(
        open(),
        Err(offline_core::OfflineError::Integrity(_))
    ));
    assert!(!core.is_open("mail".into()));
    let pending = sender.list_outbox(NOW_MS).unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending
        .iter()
        .all(|item| item.state == A02OutboxState::Submitting && item.last_error.is_none()));
    assert_eq!(std::fs::read(&invalid).unwrap(), b"unrelated");
    std::fs::remove_file(invalid).unwrap();
    open().unwrap();
    let recovered = sender.list_outbox(NOW_MS).unwrap();
    assert_eq!(recovered.len(), 2);
    assert!(recovered
        .iter()
        .all(|item| item.state == A02OutboxState::Unconfirmed
            && item.last_error.as_deref() == Some("interrupted_submission")));
}

#[test]
fn a02_invalid_lock_file_keeps_submission_queued_and_cannot_be_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let (_, sender) = stage_sample(open_core(&dir, "a02-invalid-lock"));
    let original = sender.queue_send("sample", "q", NOW_MS).unwrap();
    let lock = marker_path(&dir, "mail.db", &original.operation_id);
    std::fs::write(&lock, b"unrelated").unwrap();
    let inbox = SyntheticInbox::default();
    assert!(matches!(
        sender.attempt_send_queued("q", &inbox, NOW_MS),
        Err(A02Error::Integrity(_))
    ));
    assert!(inbox.deliveries.lock().unwrap().is_empty());
    assert_eq!(sender.get_outbox("q", NOW_MS).unwrap().unwrap(), original);
    assert_eq!(std::fs::read(&lock).unwrap(), b"unrelated");
    std::fs::remove_file(lock).unwrap();
    let sent = sender.attempt_send_queued("q", &inbox, NOW_MS).unwrap();
    assert_eq!(sent.state, A02OutboxState::Unconfirmed);
    assert_eq!(inbox.deliveries.lock().unwrap().len(), 1);
}

#[test]
fn a02_late_submit_receipt_cannot_settle_a_reused_queue_after_another_core_wipes_owner() {
    let dir = tempfile::tempdir().unwrap();
    let (owner, sender) = stage_sample(open_core(&dir, "a02-late-submit"));
    let original = sender.queue_send("sample", "q", NOW_MS).unwrap();
    let replace = |req: &A02SubmitRequest| {
        let peer = open_core(&dir, "a02-late-submit");
        peer.a01_wipe_owner(&owner).unwrap();
        let (_, editor) = stage_sample(peer);
        let next = editor.queue_send("sample", "q", NOW_MS).unwrap();
        assert_ne!(next.operation_id, req.operation_id);
        assert_eq!(next.attachment_digest, req.attachment_digest);
        SubmitOutcome::Confirmed {
            receipt_id: "stale-receipt".into(),
            attachment_digest: req.attachment_digest.clone(),
        }
    };
    assert_eq!(
        sender.attempt_send_queued("q", &DuringSubmit(&replace), NOW_MS),
        Err(A02Error::NotFound)
    );
    let peer = open_unlocked_session(open_core(&dir, "a02-late-submit"), &owner, "101", NOW_MS);
    let next = peer.get_outbox("q", NOW_MS).unwrap().unwrap();
    assert_ne!(next.operation_id, original.operation_id);
    assert_eq!(next.state, A02OutboxState::Queued);
    assert!(next.receipt_id.is_none());
}

#[test]
fn a02_synthetic_inbox_counts_only_explicit_send_after_cold_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = SyntheticInbox::default();
    let (owner, session) = stage_sample(open_core(&dir, "a02-inbox"));
    assert!(session.list_outbox(NOW_MS).unwrap().is_empty());
    session.queue_send("sample", "cancel", NOW_MS).unwrap();
    session.cancel_queued("cancel", NOW_MS).unwrap();
    let queued = session.queue_send("sample", "send", NOW_MS).unwrap();
    drop(session);

    let session = open_unlocked_session(open_core(&dir, "a02-inbox"), &owner, "101", NOW_MS + 1);
    assert_eq!(
        session.attempt_send_queued("cancel", &inbox, NOW_MS + 1),
        Err(A02Error::InvalidState {
            current: A02OutboxState::Cancelled
        })
    );
    assert!(inbox.deliveries.lock().unwrap().is_empty());
    let lost = session
        .attempt_send_queued("send", &inbox, NOW_MS + 2)
        .unwrap();
    assert_eq!(lost.state, A02OutboxState::Unconfirmed);
    drop(session);

    let session = open_unlocked_session(open_core(&dir, "a02-inbox"), &owner, "101", NOW_MS + 3);
    for now in [NOW_MS + 3, NOW_MS + 4] {
        assert!(matches!(
            session.attempt_send_queued("send", &inbox, now),
            Err(A02Error::InvalidState { .. })
        ));
        let settled = session.reconcile_unconfirmed("send", &inbox, now).unwrap();
        assert_eq!(settled.state, A02OutboxState::Confirmed);
        assert_eq!(
            settled.receipt_id,
            Some(format!("received-{}", queued.operation_id))
        );
    }
    let received = inbox.deliveries.lock().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].operation_id, queued.operation_id);
    assert_eq!(received[0].attachments, queued.attachments);
    assert_eq!(
        hex::encode(Sha256::digest(&received[0].attachments[0].bytes)),
        ABC_SHA256
    );
}

#[test]
fn a02_revoked_during_receipt_lookup_never_reaches_synthetic_inbox() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-revoke");
    let (owner, session) = stage_sample(core.clone());
    session.queue_send("sample", "q", NOW_MS).unwrap();
    let revoke = || {
        core.a02_set_send_right(&owner, "101", "mbox-1", false, NOW_MS + 1)
            .unwrap();
    };
    let inbox = SyntheticInbox {
        during_lookup: Some(&revoke),
        ..Default::default()
    };
    assert_eq!(
        session.attempt_send_queued("q", &inbox, NOW_MS),
        Err(A02Error::AuthRevoked)
    );
    assert!(inbox.deliveries.lock().unwrap().is_empty());
}

#[test]
fn a02_account_round_trip_during_lookup_retires_all_old_editors() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-switch");
    let (owner, session) = stage_sample(core.clone());
    let other = register_owner(&core, "202", "other@example.test", NOW_MS);
    let editor = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);
    editor.queue_send("sample", "q", NOW_MS).unwrap();
    let switch = || {
        open_unlocked_session(core.clone(), &other, "202", NOW_MS);
        open_unlocked_session(core.clone(), &owner, "101", NOW_MS);
    };
    let inbox = SyntheticInbox {
        during_lookup: Some(&switch),
        ..Default::default()
    };
    assert_eq!(
        session.attempt_send_queued("q", &inbox, NOW_MS),
        Err(A02Error::AccessDenied(A01AccessState::Locked))
    );
    assert!(!editor.is_unlocked());
    assert!(inbox.deliveries.lock().unwrap().is_empty());
}

#[test]
fn a02_reused_queue_id_requires_fresh_lookup_after_another_core_wipes_owner() {
    let dir = tempfile::tempdir().unwrap();
    let (owner, session) = stage_sample(open_core(&dir, "a02-reuse"));
    let old = session.queue_send("sample", "q", NOW_MS).unwrap();
    let replace = || {
        let second = open_core(&dir, "a02-reuse");
        second.a01_wipe_owner(&owner).unwrap();
        let (_, editor) = stage_sample(second);
        let new = editor.queue_send("sample", "q", NOW_MS).unwrap();
        assert_ne!(new.operation_id, old.operation_id);
    };
    let inbox = SyntheticInbox {
        during_lookup: Some(&replace),
        ..Default::default()
    };
    assert_eq!(
        session.attempt_send_queued("q", &inbox, NOW_MS),
        Err(A02Error::NotFound)
    );
    assert!(inbox.deliveries.lock().unwrap().is_empty());
    assert_eq!(
        session.get_outbox("q", NOW_MS).unwrap().unwrap().state,
        A02OutboxState::Queued
    );
}

struct ChangeDuringAuth<'a>(&'a dyn Fn());

impl A02Transport for ChangeDuringAuth<'_> {
    fn verify_send_auth(&self, _: &str, _: &str, _: &str) -> Result<bool, TransportError> {
        (self.0)();
        Ok(true)
    }

    fn lookup_receipt(&self, _: &str, _: &str, _: &str, _: &str) -> ReceiptLookup {
        panic!("stale authorization reached receipt lookup")
    }

    fn submit(&self, _: &A02SubmitRequest) -> SubmitOutcome {
        panic!("stale authorization reached submission")
    }
}

#[test]
fn a02_send_and_reconcile_recheck_local_authority_before_lookup() {
    for reconcile in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let core = open_core(&dir, "a02-auth");
        let (owner, session) = stage_sample(core.clone());
        session.queue_send("sample", "q", NOW_MS).unwrap();
        if reconcile {
            session
                .attempt_send_queued("q", &SyntheticInbox::default(), NOW_MS)
                .unwrap();
        }
        let attempt = |change: &dyn Fn(), now| {
            let transport = ChangeDuringAuth(change);
            if reconcile {
                session.reconcile_unconfirmed("q", &transport, now)
            } else {
                session.attempt_send_queued("q", &transport, now)
            }
        };
        let revoke = || {
            core.a02_set_send_right(&owner, "101", "mbox-1", false, NOW_MS + 1)
                .unwrap();
        };
        assert_eq!(attempt(&revoke, NOW_MS + 1), Err(A02Error::AuthRevoked));

        core.a02_set_send_right(&owner, "101", "mbox-1", true, NOW_MS + 2)
            .unwrap();
        let revoke_license = || {
            core.a01_set_offline_license(&owner, "101", NOW_MS + DAY_MS, true, NOW_MS + 3)
                .unwrap();
        };
        assert_eq!(
            attempt(&revoke_license, NOW_MS + 3),
            Err(A02Error::AccessDenied(A01AccessState::LicenseRevoked))
        );
    }
}

#[test]
fn a02_replaced_operation_during_auth_never_reaches_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let (owner, session) = stage_sample(open_core(&dir, "a02-auth-reuse"));
    let original = session.queue_send("sample", "q", NOW_MS).unwrap();
    let replace = || {
        let second = open_core(&dir, "a02-auth-reuse");
        second.a01_wipe_owner(&owner).unwrap();
        let (_, editor) = stage_sample(second);
        let new = editor.queue_send("sample", "q", NOW_MS).unwrap();
        assert_ne!(new.operation_id, original.operation_id);
    };
    assert_eq!(
        session.attempt_send_queued("q", &ChangeDuringAuth(&replace), NOW_MS),
        Err(A02Error::NotFound)
    );
}

struct RetiringTransport<'a> {
    retire: &'a dyn Fn(),
    deny_verify: bool,
    retire_on_lookup: Option<ReceiptLookup>,
}

impl A02Transport for RetiringTransport<'_> {
    fn verify_send_auth(&self, _: &str, _: &str, _: &str) -> Result<bool, TransportError> {
        if self.deny_verify {
            (self.retire)();
        }
        Ok(!self.deny_verify)
    }

    fn lookup_receipt(&self, _: &str, _: &str, _: &str, _: &str) -> ReceiptLookup {
        if let Some(result) = &self.retire_on_lookup {
            (self.retire)();
            result.clone()
        } else {
            ReceiptLookup::Absent
        }
    }

    fn submit(&self, _: &A02SubmitRequest) -> SubmitOutcome {
        assert!(!self.deny_verify && self.retire_on_lookup.is_none());
        (self.retire)();
        SubmitOutcome::UnknownLostResponse
    }
}

#[test]
fn a02_presubmit_lookup_settles_an_overlapping_send_only_for_the_same_receipt() {
    for (state, conflict) in [
        (A02OutboxState::Unconfirmed, false),
        (A02OutboxState::ReturnedToDraft, false),
        (A02OutboxState::Confirmed, false),
        (A02OutboxState::Confirmed, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (_, session) = stage_sample(open_core(&dir, "a02-overlap-send"));
        let inbox = SyntheticInbox::default();
        let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
        let receipt = format!("received-{}", queued.operation_id);
        let send = || {
            let lost = session
                .attempt_send_queued("q", &inbox, NOW_MS + 2)
                .unwrap();
            assert_eq!(lost.state, A02OutboxState::Unconfirmed);
            if state == A02OutboxState::ReturnedToDraft {
                session
                    .return_unconfirmed_to_draft("q", "copy", true, NOW_MS + 3)
                    .unwrap();
            } else if state == A02OutboxState::Confirmed {
                session
                    .reconcile_unconfirmed("q", &inbox, NOW_MS + 3)
                    .unwrap();
            }
        };
        let slower = RetiringTransport {
            retire: &send,
            deny_verify: false,
            retire_on_lookup: Some(ReceiptLookup::Committed {
                receipt_id: if conflict {
                    "other".into()
                } else {
                    receipt.clone()
                },
                attachment_digest: queued.attachment_digest,
            }),
        };
        let result = session.attempt_send_queued("q", &slower, NOW_MS + 1);
        let stored = session.get_outbox("q", NOW_MS + 4).unwrap().unwrap();
        assert_eq!(stored.operation_id, queued.operation_id);
        assert_eq!(stored.state, A02OutboxState::Confirmed);
        assert_eq!(stored.receipt_id.as_ref(), Some(&receipt));
        let latest = if state == A02OutboxState::Unconfirmed {
            NOW_MS + 2
        } else {
            NOW_MS + 3
        };
        assert_eq!(stored.updated_at, latest);
        assert_eq!(inbox.deliveries.lock().unwrap().len(), 1);
        if conflict {
            assert!(matches!(result, Err(A02Error::Integrity(_))));
        } else {
            assert_eq!(result, Ok(stored));
        }
    }
}

#[test]
fn a02_receipt_during_live_submit_survives_the_submit_response() {
    use std::sync::mpsc;
    use std::time::Duration;

    for response in [None, Some("receipt"), Some("conflict"), Some("rejected")] {
        let dir = tempfile::tempdir().unwrap();
        let (_, session) = stage_sample(open_core(&dir, "a02-live-lookup"));
        let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
        let marker = marker_path(&dir, "mail.db", &queued.operation_id);
        let result = std::thread::scope(|scope| {
            let (looking, ready) = mpsc::channel();
            let (delivered, wait) = mpsc::channel();
            let (settled, done) = mpsc::channel();
            let peer = &session;
            let digest = queued.attachment_digest.clone();
            scope.spawn(move || {
                let lookup = || {
                    looking.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(10)).unwrap();
                };
                let transport = RetiringTransport {
                    retire: &lookup,
                    deny_verify: false,
                    retire_on_lookup: Some(ReceiptLookup::Committed {
                        receipt_id: "receipt".into(),
                        attachment_digest: digest,
                    }),
                };
                let result = peer.attempt_send_queued("q", &transport, NOW_MS + 1);
                settled.send(result).unwrap();
            });
            ready.recv().unwrap();
            let submit = |req: &A02SubmitRequest| {
                assert_eq!(req.operation_id, queued.operation_id);
                delivered.send(()).unwrap();
                let item = done.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
                assert_eq!(item.state, A02OutboxState::Confirmed);
                assert!(marker.exists());
                match response {
                    None => SubmitOutcome::UnknownLostResponse,
                    Some("rejected") => SubmitOutcome::Rejected {
                        reason: "rejected".into(),
                    },
                    Some(id) => SubmitOutcome::Confirmed {
                        receipt_id: id.into(),
                        attachment_digest: req.attachment_digest.clone(),
                    },
                }
            };
            session.attempt_send_queued("q", &DuringSubmit(&submit), NOW_MS + 2)
        });
        assert!(!marker.exists());
        let stored = session.get_outbox("q", NOW_MS + 3).unwrap().unwrap();
        assert_eq!(stored.operation_id, queued.operation_id);
        assert_eq!(stored.receipt_id.as_deref(), Some("receipt"));
        assert_eq!(stored.updated_at, NOW_MS + 2);
        if matches!(response, Some("conflict" | "rejected")) {
            assert!(matches!(result, Err(A02Error::Integrity(_))));
        } else {
            assert_eq!(result, Ok(stored));
        }
    }
}

#[test]
fn a02_overlapping_reconciliation_accepts_only_the_same_receipt() {
    for matching in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let core = open_core(&dir, "a02-overlap");
        let (owner, session) = stage_sample(core.clone());
        let inbox = SyntheticInbox::default();
        let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
        let lost = session
            .attempt_send_queued("q", &inbox, NOW_MS + 1)
            .unwrap();
        assert_eq!(lost.state, A02OutboxState::Unconfirmed);
        let receipt = format!("received-{}", queued.operation_id);
        let settle = || {
            let first = session
                .reconcile_unconfirmed("q", &inbox, NOW_MS + 3)
                .unwrap();
            assert_eq!(first.state, A02OutboxState::Confirmed);
        };
        let slower = RetiringTransport {
            retire: &settle,
            deny_verify: false,
            retire_on_lookup: Some(ReceiptLookup::Committed {
                receipt_id: if matching {
                    receipt.clone()
                } else {
                    "other".into()
                },
                attachment_digest: queued.attachment_digest,
            }),
        };
        let result = session.reconcile_unconfirmed("q", &slower, NOW_MS + 2);
        let stored = session.get_outbox("q", NOW_MS + 4).unwrap().unwrap();
        assert_eq!(stored.receipt_id.as_ref(), Some(&receipt));
        assert_eq!(stored.updated_at, NOW_MS + 3);
        assert_eq!(stored.operation_id, queued.operation_id);
        if matching {
            assert_eq!(result, Ok(stored));
        } else {
            assert!(matches!(result, Err(A02Error::Integrity(_))));
        }
        assert_eq!(inbox.deliveries.lock().unwrap().len(), 1);
        core.a02_set_send_right(&owner, "101", "mbox-1", false, NOW_MS + 5)
            .unwrap();
        assert_eq!(
            session.reconcile_unconfirmed("q", &slower, NOW_MS + 5),
            Err(A02Error::AuthRevoked)
        );
    }
}

#[test]
fn a02_revocation_after_concurrent_confirmation_denies_a_late_absent_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-revoke-after-confirm");
    let (owner, session) = stage_sample(core.clone());
    let inbox = SyntheticInbox::default();
    let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
    session
        .attempt_send_queued("q", &inbox, NOW_MS + 1)
        .unwrap();
    let settle_then_revoke = || {
        let settled = session
            .reconcile_unconfirmed("q", &inbox, NOW_MS + 3)
            .unwrap();
        assert_eq!(settled.state, A02OutboxState::Confirmed);
        core.a02_set_send_right(&owner, "101", "mbox-1", false, NOW_MS + 4)
            .unwrap();
    };
    let slow = SyntheticInbox {
        during_lookup: Some(&settle_then_revoke),
        ..Default::default()
    };
    assert_eq!(
        session.reconcile_unconfirmed("q", &slow, NOW_MS + 2),
        Err(A02Error::AuthRevoked)
    );
    let stored = session.get_outbox("q", NOW_MS + 5).unwrap().unwrap();
    assert_eq!(stored.operation_id, queued.operation_id);
    assert_eq!(stored.state, A02OutboxState::Confirmed);
    assert_eq!(stored.updated_at, NOW_MS + 3);
    assert!(stored.last_error.is_none());
    assert_eq!(inbox.deliveries.lock().unwrap().len(), 1);
    assert!(slow.deliveries.lock().unwrap().is_empty());
}

#[test]
fn a02_slow_inconclusive_lookup_preserves_newer_evidence() {
    for (confirmed, started_at) in [(false, NOW_MS + 2), (false, NOW_MS + 3), (true, NOW_MS + 2)] {
        let dir = tempfile::tempdir().unwrap();
        let (_, session) = stage_sample(open_core(&dir, "a02-late-lookup"));
        let inbox = SyntheticInbox::default();
        let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
        session
            .attempt_send_queued("q", &inbox, NOW_MS + 1)
            .unwrap();
        let newer = || {
            if confirmed {
                session
                    .reconcile_unconfirmed("q", &inbox, NOW_MS + 3)
                    .unwrap();
            } else {
                let mismatch = MockTransport::new(None);
                mismatch.push_verify(Ok(true));
                mismatch.push_lookup(ReceiptLookup::Committed {
                    receipt_id: "receipt".into(),
                    attachment_digest: "0".repeat(64),
                });
                assert!(matches!(
                    session.reconcile_unconfirmed("q", &mismatch, NOW_MS + 3),
                    Err(A02Error::Integrity(_))
                ));
            }
        };
        let slow = RetiringTransport {
            retire: &newer,
            deny_verify: false,
            retire_on_lookup: Some(if confirmed {
                ReceiptLookup::Unavailable {
                    reason: "offline".into(),
                }
            } else {
                ReceiptLookup::Absent
            }),
        };
        let result = session
            .reconcile_unconfirmed("q", &slow, started_at)
            .unwrap();
        let stored = session.get_outbox("q", NOW_MS + 4).unwrap().unwrap();
        assert_eq!(result, stored);
        assert_eq!(stored.operation_id, queued.operation_id);
        assert_eq!(stored.updated_at, NOW_MS + 3);
        if confirmed {
            assert_eq!(stored.state, A02OutboxState::Confirmed);
            assert!(stored.last_error.is_none());
        } else {
            assert_eq!(stored.state, A02OutboxState::Unconfirmed);
            assert_eq!(
                stored.last_error.as_deref(),
                Some("receipt_integrity_mismatch")
            );
        }
        assert_eq!(inbox.deliveries.lock().unwrap().len(), 1);
    }
}

#[test]
fn a02_clock_rollback_cannot_erase_receipt_mismatch_before_queue_time() {
    for pre_submit in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (_, session) = stage_sample(open_core(&dir, "a02-clock-rollback"));
        let queued = session.queue_send("sample", "q", NOW_MS + 4).unwrap();
        let transport = MockTransport::new(None);
        transport.push_verify(Ok(true));
        if pre_submit {
            transport.push_lookup(ReceiptLookup::Committed {
                receipt_id: "receipt".into(),
                attachment_digest: "0".repeat(64),
            });
        } else {
            transport.push_lookup(ReceiptLookup::Absent);
            transport.push_submit(SubmitOutcome::Confirmed {
                receipt_id: "receipt".into(),
                attachment_digest: "0".repeat(64),
            });
        }
        assert!(matches!(
            session.attempt_send_queued("q", &transport, NOW_MS + 1),
            Err(A02Error::Integrity(_))
        ));
        transport.push_verify(Ok(true));
        transport.push_lookup(ReceiptLookup::Absent);
        let item = session
            .reconcile_unconfirmed("q", &transport, NOW_MS + 2)
            .unwrap();
        assert_eq!(item.operation_id, queued.operation_id);
        assert_eq!(item.state, A02OutboxState::Unconfirmed);
        assert_eq!(item.updated_at, queued.created_at);
        assert_eq!(
            item.last_error.as_deref(),
            Some("receipt_integrity_mismatch")
        );
        assert_eq!(transport.submit_count(), usize::from(!pre_submit));
    }
}

#[test]
fn a02_delayed_return_keeps_newer_receipt_evidence_against_stale_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let (_, session) = stage_sample(open_core(&dir, "a02-delayed-return"));
    let inbox = SyntheticInbox::default();
    let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
    session
        .attempt_send_queued("q", &inbox, NOW_MS + 1)
        .unwrap();
    let mismatch = MockTransport::new(None);
    mismatch.push_verify(Ok(true));
    mismatch.push_lookup(ReceiptLookup::Committed {
        receipt_id: "receipt".into(),
        attachment_digest: "0".repeat(64),
    });
    assert!(matches!(
        session.reconcile_unconfirmed("q", &mismatch, NOW_MS + 4),
        Err(A02Error::Integrity(_))
    ));
    session
        .return_unconfirmed_to_draft("q", "copy", true, NOW_MS + 2)
        .unwrap();
    let absent = SyntheticInbox::default();
    let item = session
        .reconcile_unconfirmed("q", &absent, NOW_MS + 3)
        .unwrap();
    assert_eq!(item.operation_id, queued.operation_id);
    assert_eq!(item.state, A02OutboxState::ReturnedToDraft);
    assert_eq!(item.updated_at, NOW_MS + 4);
    assert_eq!(
        item.last_error.as_deref(),
        Some("receipt_integrity_mismatch")
    );
    assert!(absent.deliveries.lock().unwrap().is_empty());
}

#[test]
fn a02_late_receipt_after_return_preserves_the_newer_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let (_, session) = stage_sample(open_core(&dir, "a02-late-return"));
    let queued = session.queue_send("sample", "q", NOW_MS).unwrap();
    let restore = || {
        session
            .return_unconfirmed_to_draft("q", "copy", true, NOW_MS + 3)
            .unwrap();
    };
    let mut inbox = SyntheticInbox::default();
    session
        .attempt_send_queued("q", &inbox, NOW_MS + 1)
        .unwrap();
    inbox.during_lookup = Some(&restore);
    let settled = session
        .reconcile_unconfirmed("q", &inbox, NOW_MS + 2)
        .unwrap();
    assert_eq!(settled.operation_id, queued.operation_id);
    assert_eq!(settled.state, A02OutboxState::Confirmed);
    assert_eq!(settled.updated_at, NOW_MS + 3);
    assert_eq!(inbox.deliveries.lock().unwrap().len(), 1);
}

#[test]
fn a02_send_right_revocation_withholds_mail_but_preserves_settlement() {
    for during_lookup in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let core = open_core(&dir, "a02-settlement");
        let (owner, session) = stage_sample(core.clone());
        let original = session.queue_send("sample", "q", NOW_MS).unwrap();
        let revoke = || {
            core.a02_set_send_right(&owner, "101", "mbox-1", false, NOW_MS + 1)
                .unwrap();
        };
        let transport = RetiringTransport {
            retire: &revoke,
            deny_verify: false,
            retire_on_lookup: during_lookup.then_some(ReceiptLookup::Committed {
                receipt_id: "received".into(),
                attachment_digest: original.attachment_digest,
            }),
        };
        assert_eq!(
            session.attempt_send_queued("q", &transport, NOW_MS + 1),
            Err(A02Error::AuthRevoked)
        );
        let item = session.get_outbox("q", NOW_MS + 2).unwrap().unwrap();
        assert_eq!(item.operation_id, original.operation_id);
        if during_lookup {
            assert_eq!(item.state, A02OutboxState::Confirmed);
            assert_eq!(item.receipt_id.as_deref(), Some("received"));
        } else {
            assert_eq!(item.state, A02OutboxState::Unconfirmed);
            assert_eq!(item.last_error.as_deref(), Some("lost_response"));
        }
    }
}

#[test]
fn a02_denial_survives_editor_retirement_during_verify_or_lookup() {
    for (reconcile, deny_verify) in [(false, true), (false, false), (true, true), (true, false)] {
        let dir = tempfile::tempdir().unwrap();
        let core = open_core(&dir, "a02-retire");
        let (owner, session) = stage_sample(core.clone());
        session.queue_send("sample", "q", NOW_MS).unwrap();
        if reconcile {
            session
                .attempt_send_queued("q", &SyntheticInbox::default(), NOW_MS)
                .unwrap();
        }
        let editor = Mutex::new(open_unlocked_session(core.clone(), &owner, "101", NOW_MS));
        let retire = || {
            let mut editor = editor.lock().unwrap();
            if deny_verify {
                editor.lock();
            } else {
                editor.switch_account("other", "202");
            }
        };
        let transport = RetiringTransport {
            retire: &retire,
            deny_verify,
            retire_on_lookup: (!deny_verify).then_some(ReceiptLookup::AuthDenied),
        };
        let result = if reconcile {
            session.reconcile_unconfirmed("q", &transport, NOW_MS + 1)
        } else {
            session.attempt_send_queued("q", &transport, NOW_MS + 1)
        };
        assert_eq!(result, Err(A02Error::AuthRevoked));
        assert!(!session.is_unlocked());

        let fresh = open_unlocked_session(core, &owner, "101", NOW_MS + 2);
        let item = fresh.get_outbox("q", NOW_MS + 2).unwrap().unwrap();
        assert_eq!(item.last_error.as_deref(), Some("auth_revoked"));
        assert_eq!(
            item.state,
            if reconcile {
                A02OutboxState::Unconfirmed
            } else {
                A02OutboxState::Rejected
            }
        );
        assert_eq!(
            fresh.queue_send("sample", "again", NOW_MS + 2),
            Err(A02Error::AuthRevoked)
        );
    }
}

#[test]
fn a02_committed_lookup_survives_retirement_without_returning_mail() {
    for reconcile in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let core = open_core(&dir, "a02-late-receipt");
        let (owner, session) = stage_sample(core.clone());
        let original = session.queue_send("sample", "q", NOW_MS).unwrap();
        if reconcile {
            session
                .attempt_send_queued("q", &SyntheticInbox::default(), NOW_MS)
                .unwrap();
        }
        let editor = Mutex::new(open_unlocked_session(core.clone(), &owner, "101", NOW_MS));
        let transport = RetiringTransport {
            retire: &|| editor.lock().unwrap().lock(),
            deny_verify: false,
            retire_on_lookup: Some(ReceiptLookup::Committed {
                receipt_id: "received".into(),
                attachment_digest: original.attachment_digest,
            }),
        };
        let result = if reconcile {
            session.reconcile_unconfirmed("q", &transport, NOW_MS + 1)
        } else {
            session.attempt_send_queued("q", &transport, NOW_MS + 1)
        };
        assert_eq!(result, Err(A02Error::AccessDenied(A01AccessState::Locked)));
        let fresh = open_unlocked_session(core, &owner, "101", NOW_MS + 2);
        let item = fresh.get_outbox("q", NOW_MS + 2).unwrap().unwrap();
        assert_eq!(item.operation_id, original.operation_id);
        assert_eq!(item.state, A02OutboxState::Confirmed);
        assert_eq!(item.receipt_id.as_deref(), Some("received"));
    }
}

#[test]
fn a02_lock_before_claim_blocks_submit_and_lock_after_claim_allows_only_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir, "a02-claim");
    let (owner, session) = stage_sample(core.clone());
    session.queue_send("sample", "q", NOW_MS).unwrap();
    let editor = Mutex::new(open_unlocked_session(core.clone(), &owner, "101", NOW_MS));
    let lock = || editor.lock().unwrap().lock();
    let inbox = SyntheticInbox {
        during_lookup: Some(&lock),
        ..Default::default()
    };
    let locked = Err(A02Error::AccessDenied(A01AccessState::Locked));
    assert_eq!(session.attempt_send_queued("q", &inbox, NOW_MS), locked);
    assert!(inbox.deliveries.lock().unwrap().is_empty());

    let session = open_unlocked_session(core.clone(), &owner, "101", NOW_MS);
    editor.lock().unwrap().unlock(NOW_MS).unwrap();
    let after_claim = || {
        let mut other = editor.lock().unwrap();
        assert_eq!(
            other.get_outbox("q", NOW_MS).unwrap().unwrap().state,
            A02OutboxState::Submitting
        );
        other.lock();
    };
    let transport = RetiringTransport {
        retire: &after_claim,
        deny_verify: false,
        retire_on_lookup: None,
    };
    assert_eq!(session.attempt_send_queued("q", &transport, NOW_MS), locked);
    let fresh = open_unlocked_session(core, &owner, "101", NOW_MS);
    assert_eq!(
        fresh.get_outbox("q", NOW_MS).unwrap().unwrap().state,
        A02OutboxState::Unconfirmed
    );
}

#[test]
fn a02_settlement_never_returns_a_replacement_operation() {
    for (reconcile, committed) in [(false, true), (false, false), (true, true), (true, false)] {
        let dir = tempfile::tempdir().unwrap();
        let (_, session) = stage_sample(open_core(&dir, "a02-replaced"));
        let original = session.queue_send("sample", "q", NOW_MS).unwrap();
        if reconcile {
            session
                .attempt_send_queued("q", &SyntheticInbox::default(), NOW_MS)
                .unwrap();
        }
        // Force replacement between the settlement UPDATE and protected read
        // without depending on another writer winning a scheduling race.
        let raw = open_raw_sqlcipher(&dir, "a02-replaced");
        raw.execute_batch(
            "CREATE TRIGGER replace_operation AFTER UPDATE OF updated_at ON a02_outbox_items
             WHEN NEW.state <> 'submitting'
             BEGIN
               UPDATE a02_outbox_items SET operation_id = 'replacement', subject = 'private'
                WHERE owner_id = NEW.owner_id AND account_id = NEW.account_id
                  AND queue_id = NEW.queue_id AND operation_id = NEW.operation_id;
             END;",
        )
        .unwrap();
        let transport = MockTransport::new(None);
        transport.push_verify(Ok(true));
        if committed {
            transport.push_lookup(ReceiptLookup::Committed {
                receipt_id: "receipt".into(),
                attachment_digest: original.attachment_digest,
            });
        } else {
            transport.push_lookup(ReceiptLookup::Absent);
            if !reconcile {
                transport.push_submit(SubmitOutcome::UnknownLostResponse);
            }
        }
        let result = if reconcile {
            session.reconcile_unconfirmed("q", &transport, NOW_MS + 1)
        } else {
            session.attempt_send_queued("q", &transport, NOW_MS + 1)
        };
        assert_eq!(result, Err(A02Error::NotFound));
        assert_eq!(
            session
                .get_outbox("q", NOW_MS + 1)
                .unwrap()
                .unwrap()
                .operation_id,
            "replacement"
        );
    }
}
