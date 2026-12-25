//! A01 (#972): real SQLCipher cold-start read, coverage honesty, search parity
//! and account/lock/license visibility isolation.
use guard_core::GuardCore;
use offline_core::a01::{
    A01AccessState, A01BodyRecord, A01BodyState, A01CacheState, A01MailboxRecord, A01MessageRecord,
    A01OwnerRecord, A01SearchState, A01Session, A01SyncStatusRecord,
};
use offline_core::{cipher, schema, OfflineCore};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zeroize::Zeroizing;

const ORIGIN: &str = "https://mail.example.test";
/// 2026-12-23T09:00:00Z — the A01 synthetic fixture's last successful sync.
const SYNC_AT: i64 = 1_798_016_400_000;
const DAY_MS: i64 = 86_400_000;

fn open_core(dir: &tempfile::TempDir, pass: &str) -> Arc<OfflineCore> {
    let vault = dir.path().join("guard.db").to_string_lossy().into_owned();
    let key: [u8; 32] = Sha256::digest(pass.as_bytes()).into();
    let guard = GuardCore::new_with_key(vault, key).expect("vault open");
    let core = OfflineCore::for_shell(guard);
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    core.open_store("mail".into(), path, "standard".into())
        .expect("open mail store");
    core
}

fn owner_with_inbox(
    core: &OfflineCore,
    account: &str,
    email: &str,
    sync_at: i64,
    now: i64,
) -> (String, String) {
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
        .expect("valid offline license");
    let mailbox_id = format!("inbox-{account}");
    core.a01_put_mailbox(&A01MailboxRecord::new(
        owner.as_str(),
        account,
        mailbox_id.as_str(),
        "inbox",
    ))
    .expect("mailbox snapshot");
    let mut status = A01SyncStatusRecord::new(
        owner.as_str(),
        account,
        mailbox_id.as_str(),
        "inbox",
        Some(sync_at),
    );
    status.last_complete_at = Some(sync_at + 1_000);
    status.window_days = 30;
    status.updated_at = sync_at;
    core.a01_set_sync_status(&status).expect("sync status");
    (owner, mailbox_id)
}

#[allow(clippy::too_many_arguments)]
fn upsert_message(
    core: &OfflineCore,
    owner: &str,
    account: &str,
    mailbox_id: &str,
    id: &str,
    subject: &str,
    from: &str,
    preview: &str,
    received_at: i64,
    cache_state: A01CacheState,
) {
    let mut msg = A01MessageRecord::new(owner, account, id, subject, cache_state, received_at);
    msg.from = from.into();
    msg.preview = preview.into();
    msg.tag_ids = vec![mailbox_id.into()];
    msg.synced_at = SYNC_AT;
    core.a01_upsert_message(&msg).expect("upsert message");
}

fn cache_body(core: &OfflineCore, owner: &str, account: &str, id: &str, text: &str) {
    let mut body = A01BodyRecord::new(owner, account, id, text);
    body.downloaded_at = SYNC_AT + 10;
    core.a01_store_body(&body).expect("store body");
}

#[allow(clippy::too_many_arguments)]
fn cached_inbox_message(
    core: &OfflineCore,
    owner: &str,
    account: &str,
    mailbox_id: &str,
    id: &str,
    subject: &str,
    from: &str,
    preview: &str,
    body: &str,
    received_at: i64,
) {
    upsert_message(
        core,
        owner,
        account,
        mailbox_id,
        id,
        subject,
        from,
        preview,
        received_at,
        A01CacheState::MetadataOnly,
    );
    cache_body(core, owner, account, id, body);
}

#[test]
fn cold_start_coverage_search_and_uncached_notice_cover_w01() {
    let dir = tempfile::tempdir().unwrap();
    let now = SYNC_AT + 5_000;
    let (owner, inbox) = {
        let core = open_core(&dir, "a01-pass-1");
        let (owner, inbox) = owner_with_inbox(&core, "7", "alice@example.test", SYNC_AT, now);
        // Other folder metadata must not leak into the personal inbox summary.
        let mut archive =
            A01SyncStatusRecord::new(&owner, "7", &inbox, "archive", Some(SYNC_AT - 999_000));
        archive.updated_at = SYNC_AT - 999_000;
        core.a01_set_sync_status(&archive).unwrap();

        cached_inbox_message(
            &core,
            &owner,
            "7",
            &inbox,
            "c1",
            "A01预算",
            "alice@example.test",
            "季度预算简报",
            "A01预算 季度预算 正文一",
            3_000,
        );
        cached_inbox_message(
            &core,
            &owner,
            "7",
            &inbox,
            "c2",
            "预算计划",
            "bob@example.test",
            "第二封摘要",
            "第二封正文 内容二",
            2_000,
        );
        upsert_message(
            &core,
            &owner,
            "7",
            &inbox,
            "u1",
            "A01预算 未下载",
            "carol@example.test",
            "未下载摘要",
            1_000,
            A01CacheState::MetadataOnly,
        );
        upsert_message(
            &core,
            &owner,
            "7",
            &inbox,
            "s1",
            "仅服务器",
            "dave@example.test",
            "server only preview",
            500,
            A01CacheState::NotDownloaded,
        );

        // Invariant: a body_cached row may never exist without a cached body.
        let mut invalid = A01MessageRecord::new(
            &owner,
            "7",
            "bad",
            "no body",
            A01CacheState::BodyCached,
            100,
        );
        invalid.tag_ids = vec![inbox.clone()];
        assert!(core.a01_upsert_message(&invalid).is_err());
        (owner, inbox)
    }; // drop core: close the SQLCipher connection (cold restart)

    let reopened = open_core(&dir, "a01-pass-1");
    // Renderer SQL cannot bypass the native A01 owner/lock/license gates.
    assert!(reopened
        .query(
            "mail".into(),
            "SELECT subject FROM a01_messages".into(),
            "[]".into()
        )
        .is_err());
    assert!(reopened
        .query(
            "mail".into(),
            "SELECT owner_id FROM mail_owners".into(),
            "[]".into()
        )
        .is_err());

    let mut session = A01Session::open(reopened.clone(), owner.as_str(), "7");
    assert!(!session.is_unlocked(), "cold start defaults locked");

    // Locked visibility: no titles, snippets, bodies, counts or sync time.
    let locked_cov = session.coverage(now).unwrap();
    assert_eq!(locked_cov.access, A01AccessState::Locked);
    assert_eq!(locked_cov.messages, 0);
    assert_eq!(locked_cov.body_cached, 0);
    assert_eq!(locked_cov.metadata_only, 0);
    assert_eq!(locked_cov.not_downloaded, 0);
    assert_eq!(locked_cov.last_sync_at, None);
    assert_eq!(locked_cov.mailbox_id, None);
    let locked_search = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(locked_search.access, A01AccessState::Locked);
    assert_eq!(locked_search.state, A01SearchState::Denied);
    assert!(locked_search.hits.is_empty());
    assert_eq!(locked_search.total, 0);
    let locked_json = serde_json::to_string(&locked_search).unwrap();
    for secret in ["A01预算", "季度预算", "alice@example.test", "未下载摘要"] {
        assert!(!locked_json.contains(secret), "locked leak: {secret}");
    }
    let locked_rows = session.list(50, 0, now).unwrap();
    assert!(locked_rows.rows.is_empty());
    let locked_body = session.get_body("c1", now).unwrap();
    assert_eq!(locked_body.state, A01BodyState::Denied);
    assert!(locked_body.subject.is_none());
    assert!(locked_body.snippet.is_none());
    assert!(locked_body.body.is_none());
    let locked_body_json = serde_json::to_string(&locked_body).unwrap();
    assert!(!locked_body_json.contains("A01预算"));
    assert!(!locked_body_json.contains("季度预算"));

    // User-gesture unlock re-validates the persisted owner + license.
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    assert!(session.is_unlocked());

    let cov = session.coverage(now).unwrap();
    assert_eq!(cov.access, A01AccessState::Allowed);
    assert_eq!(cov.scope, "personal-inbox");
    assert_eq!(cov.folder, "inbox");
    assert_eq!(cov.mailbox_id.as_deref(), Some(inbox.as_str()));
    assert_eq!(cov.last_sync_at, Some(SYNC_AT));
    assert_eq!(cov.last_complete_at, Some(SYNC_AT + 1_000));
    assert_eq!(cov.window_days, Some(30));
    assert!(!cov.incomplete);
    assert_eq!(cov.messages, 4);
    assert_eq!(cov.body_cached, 2);
    assert_eq!(cov.metadata_only, 1);
    assert_eq!(cov.not_downloaded, 1);

    let search = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(search.access, A01AccessState::Allowed);
    assert_eq!(search.state, A01SearchState::Hits);
    let ids: Vec<&str> = search.hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids, vec!["c1", "c2"]);
    assert!(search
        .hits
        .iter()
        .all(|h| h.cache_state == A01CacheState::BodyCached));
    assert_eq!(search.total, 2);
    assert!(!search.truncated);
    assert_eq!(search.unknown, 1, "only metadata_only U1 is uncertain");
    assert_eq!(search.coverage, cov);
    let notice = search.uncached_notice.as_deref().unwrap_or("");
    assert!(notice.contains("metadata-only"), "{notice}");
    assert!(notice.contains("not included in text hits"), "{notice}");
    let search_json = serde_json::to_string(&search).unwrap();
    for forbidden in [
        "A01预算 未下载",
        "未下载摘要",
        "仅服务器",
        "server only preview",
    ] {
        assert!(
            !search_json.contains(forbidden),
            "uncached hit leaked: {forbidden}"
        );
    }

    // A text term only present in uncached content is not "no results".
    let uncached_word = session.search("只在未缓存正文", 50, 0, now).unwrap();
    assert!(uncached_word.hits.is_empty());
    assert_eq!(uncached_word.total, 0);
    assert_eq!(
        uncached_word.state,
        A01SearchState::NoLocalMatchWithUncached
    );
    assert_ne!(uncached_word.state, A01SearchState::NoLocalMatch);
    assert_eq!(uncached_word.unknown, 1);
    let notice = uncached_word.uncached_notice.as_deref().unwrap_or("");
    assert!(notice.contains("cannot confirm"), "{notice}");
    let uncached_json = serde_json::to_string(&uncached_word).unwrap();
    assert!(!uncached_json.contains("A01预算 未下载"));
    assert!(!uncached_json.contains("未下载摘要"));

    // Structured sender filter applies to cached bodies and to `unknown`.
    let from_bob = session.search("from:bob 预算", 50, 0, now).unwrap();
    assert_eq!(from_bob.hits.len(), 1);
    assert_eq!(from_bob.hits[0].id, "c2");
    assert_eq!(from_bob.unknown, 0);

    let body = session.get_body("c1", now).unwrap();
    assert_eq!(body.state, A01BodyState::BodyCached);
    assert_eq!(body.subject.as_deref(), Some("A01预算"));
    assert_eq!(body.snippet.as_deref(), Some("季度预算简报"));
    assert!(body.body.as_ref().unwrap().text_body.contains("季度预算"));

    let undownloaded = session.get_body("u1", now).unwrap();
    assert_eq!(undownloaded.state, A01BodyState::MetadataOnly);
    assert_eq!(undownloaded.subject.as_deref(), Some("A01预算 未下载"));
    assert!(undownloaded.body.is_none());

    let not_downloaded = session.get_body("s1", now).unwrap();
    assert_eq!(not_downloaded.state, A01BodyState::NotDownloaded);
    assert!(not_downloaded.body.is_none());

    let missing = session.get_body("never-cached", now).unwrap();
    assert_eq!(missing.state, A01BodyState::NotDownloaded);
    assert!(missing.subject.is_none());
    assert!(missing.body.is_none());

    let list = session.list(50, 0, now).unwrap();
    assert_eq!(list.access, A01AccessState::Allowed);
    assert_eq!(list.total, 4);
    let states: Vec<(&str, A01CacheState)> = list
        .rows
        .iter()
        .map(|r| (r.id.as_str(), r.cache_state))
        .collect();
    assert_eq!(
        states,
        vec![
            ("c1", A01CacheState::BodyCached),
            ("c2", A01CacheState::BodyCached),
            ("u1", A01CacheState::MetadataOnly),
            ("s1", A01CacheState::NotDownloaded),
        ]
    );

    // Manual lock returns to fail-closed visibility.
    session.lock();
    assert!(!session.is_unlocked());
    let after_lock = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(after_lock.access, A01AccessState::Locked);
    assert_eq!(after_lock.state, A01SearchState::Denied);
    assert!(after_lock.hits.is_empty());
    let after_lock_json = serde_json::to_string(&after_lock).unwrap();
    assert!(!after_lock_json.contains("A01预算"));
    assert!(!after_lock_json.contains("季度预算"));
    assert_eq!(
        session.get_body("c1", now).unwrap().state,
        A01BodyState::Denied
    );
}

#[test]
fn account_switch_lock_license_and_owner_wipe_fail_closed_cover_w02() {
    let dir = tempfile::tempdir().unwrap();
    let now = SYNC_AT + 10_000;
    let (owner_a, owner_b, owner_c) = {
        let core = open_core(&dir, "a01-pass-2");
        let (owner_a, inbox_a) = owner_with_inbox(&core, "7", "a@example.test", SYNC_AT, now);
        let (owner_b, inbox_b) =
            owner_with_inbox(&core, "8", "b@example.test", SYNC_AT + 3_600_000, now);
        let owner_c = core
            .a01_register_owner(&A01OwnerRecord::new(
                ORIGIN,
                1,
                "9",
                "c@example.test",
                1_700_000_000_000,
                now,
            ))
            .unwrap();

        // Account A: two shared-id/shared-subject cached bodies, one metadata-only,
        // one server-only, plus an A-only cached hit proving B sees zero A hits.
        cached_inbox_message(
            &core,
            &owner_a,
            "7",
            &inbox_a,
            "c1",
            "A01预算",
            "a-sender@example.test",
            "A预览一",
            "A专属正文一",
            5_000,
        );
        cached_inbox_message(
            &core,
            &owner_a,
            "7",
            &inbox_a,
            "c2",
            "A01预算",
            "a-sender@example.test",
            "A预览二",
            "A专属正文二",
            4_000,
        );
        cached_inbox_message(
            &core,
            &owner_a,
            "7",
            &inbox_a,
            "a-uniq-1",
            "唯一A预算",
            "a-only@example.test",
            "A唯一摘要",
            "A-only正文",
            3_000,
        );
        upsert_message(
            &core,
            &owner_a,
            "7",
            &inbox_a,
            "u1",
            "A01预算 未下载",
            "a-sender@example.test",
            "A未下载摘要",
            2_000,
            A01CacheState::MetadataOnly,
        );
        upsert_message(
            &core,
            &owner_a,
            "7",
            &inbox_a,
            "s1",
            "仅服务器A",
            "a-sender@example.test",
            "A服务器摘要",
            1_000,
            A01CacheState::NotDownloaded,
        );

        // Account B has the same message ids and the same subject but distinct
        // bodies/senders; A's rows must never cross the owner/account boundary.
        cached_inbox_message(
            &core,
            &owner_b,
            "8",
            &inbox_b,
            "c1",
            "A01预算",
            "b-sender@example.test",
            "B预览一",
            "B专属正文一",
            5_000,
        );
        cached_inbox_message(
            &core,
            &owner_b,
            "8",
            &inbox_b,
            "c2",
            "A01预算",
            "b-sender@example.test",
            "B预览二",
            "B专属正文二",
            4_000,
        );
        upsert_message(
            &core,
            &owner_b,
            "8",
            &inbox_b,
            "u1",
            "A01预算 未下载",
            "b-sender@example.test",
            "B未下载摘要",
            2_000,
            A01CacheState::MetadataOnly,
        );
        upsert_message(
            &core,
            &owner_b,
            "8",
            &inbox_b,
            "s1",
            "仅服务器B",
            "b-sender@example.test",
            "B服务器摘要",
            1_000,
            A01CacheState::NotDownloaded,
        );
        (owner_a, owner_b, owner_c)
    }; // cold restart

    let reopened = open_core(&dir, "a01-pass-2");
    let mut session = A01Session::open(reopened.clone(), owner_a.as_str(), "7");
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    let cov_a = session.coverage(now).unwrap();
    assert_eq!(cov_a.last_sync_at, Some(SYNC_AT));
    assert_eq!(cov_a.messages, 5);
    assert_eq!(cov_a.body_cached, 3);
    assert_eq!(cov_a.metadata_only, 1);
    assert_eq!(cov_a.not_downloaded, 1);
    let search_a = session.search("预算", 50, 0, now).unwrap();
    let ids_a: Vec<&str> = search_a.hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids_a, vec!["c1", "c2", "a-uniq-1"]);
    assert!(session
        .get_body("a-uniq-1", now)
        .unwrap()
        .body
        .unwrap()
        .text_body
        .contains("A-only正文"));

    // Account switch: the new account starts locked and then sees only B rows.
    session.switch_account(&owner_b, "8");
    assert!(!session.is_unlocked());
    assert_eq!(
        session.search("预算", 50, 0, now).unwrap().access,
        A01AccessState::Locked
    );
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    let cov_b = session.coverage(now).unwrap();
    assert_eq!(cov_b.last_sync_at, Some(SYNC_AT + 3_600_000));
    assert_eq!(cov_b.messages, 4);
    assert_eq!(cov_b.body_cached, 2);
    assert_eq!(cov_b.metadata_only, 1);
    assert_eq!(cov_b.not_downloaded, 1);
    assert_eq!(cov_b.mailbox_id.as_deref(), Some("inbox-8"));

    let search_b = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(search_b.state, A01SearchState::Hits);
    let ids_b: Vec<&str> = search_b.hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids_b, vec!["c1", "c2"]);
    assert_eq!(search_b.total, 2, "A's third hit must not appear in B");
    assert!(search_b
        .hits
        .iter()
        .all(|h| h.from == "b-sender@example.test"));
    let search_b_json = serde_json::to_string(&search_b).unwrap();
    for forbidden in [
        "a-uniq-1",
        "唯一A预算",
        "A专属正文",
        "a-sender@example.test",
        "A预览一",
        "A未下载摘要",
        "仅服务器A",
    ] {
        assert!(
            !search_b_json.contains(forbidden),
            "account A content leaked into B search: {forbidden}"
        );
    }
    let body_b = session.get_body("c1", now).unwrap();
    assert_eq!(body_b.state, A01BodyState::BodyCached);
    assert!(body_b
        .body
        .as_ref()
        .unwrap()
        .text_body
        .contains("B专属正文一"));
    assert!(!body_b.body.as_ref().unwrap().text_body.contains("A专属"));
    let a_only_under_b = session.get_body("a-uniq-1", now).unwrap();
    assert_eq!(a_only_under_b.state, A01BodyState::NotDownloaded);
    assert!(a_only_under_b.subject.is_none());
    assert!(a_only_under_b.snippet.is_none());
    assert!(a_only_under_b.body.is_none());
    let list_b = session.list(50, 0, now).unwrap();
    assert_eq!(list_b.total, 4);
    assert!(list_b
        .rows
        .iter()
        .all(|r| r.from == "b-sender@example.test"));
    let list_b_json = serde_json::to_string(&list_b).unwrap();
    assert!(!list_b_json.contains("唯一A预算"));
    assert!(!list_b_json.contains("A专属正文"));

    // Manual lock hides all content even for the currently admitted owner.
    session.lock();
    let locked = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(locked.access, A01AccessState::Locked);
    assert_eq!(locked.state, A01SearchState::Denied);
    assert!(locked.hits.is_empty());
    let locked_json = serde_json::to_string(&locked).unwrap();
    for forbidden in ["A01预算", "B专属正文", "B预览一", "b-sender@example.test"] {
        assert!(!locked_json.contains(forbidden), "lock leak: {forbidden}");
    }
    assert_eq!(
        session.get_body("c1", now).unwrap().state,
        A01BodyState::Denied
    );
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);

    // Revoked offline license fails closed even on an unlocked session.
    reopened
        .a01_set_offline_license(&owner_b, "8", now + 30 * DAY_MS, true, now + 1)
        .unwrap();
    assert!(session.is_unlocked());
    let revoked = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(revoked.access, A01AccessState::LicenseRevoked);
    assert_eq!(revoked.state, A01SearchState::Denied);
    assert!(revoked.hits.is_empty());
    assert_eq!(revoked.coverage.body_cached, 0);
    assert_eq!(revoked.coverage.last_sync_at, None);
    let revoked_json = serde_json::to_string(&revoked).unwrap();
    assert!(!revoked_json.contains("A01预算"));
    assert!(!revoked_json.contains("B专属正文"));
    let revoked_body = session.get_body("c1", now).unwrap();
    assert_eq!(revoked_body.access, A01AccessState::LicenseRevoked);
    assert_eq!(revoked_body.state, A01BodyState::Denied);
    assert!(revoked_body.body.is_none());
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::LicenseRevoked);
    assert!(!session.is_unlocked());

    // Expired offline license (time advances past persisted expiry) fails closed.
    reopened
        .a01_set_offline_license(&owner_b, "8", now + 1_000, false, now + 2)
        .unwrap();
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    let expired = session.search("预算", 50, 0, now + 2_000).unwrap();
    assert_eq!(expired.access, A01AccessState::LicenseExpired);
    assert_eq!(expired.state, A01SearchState::Denied);
    assert!(expired.hits.is_empty());
    assert_eq!(expired.coverage.body_cached, 0);
    assert!(session.get_body("c1", now + 2_000).unwrap().body.is_none());

    // Restore B's license for the wipe-isolation and identity checks.
    reopened
        .a01_set_offline_license(&owner_b, "8", now + 30 * DAY_MS, false, now + 3)
        .unwrap();
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    let before_wipe = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(before_wipe.hits.len(), 2);

    // Wiping owner A removes A's rows/admission but leaves B readable.
    reopened.a01_wipe_owner(&owner_a).unwrap();
    let mut session_a = A01Session::open(reopened.clone(), owner_a.as_str(), "7");
    assert_eq!(session_a.unlock(now).unwrap(), A01AccessState::NotAdmitted);
    let after_wipe = session_a.search("预算", 50, 0, now).unwrap();
    assert_eq!(after_wipe.access, A01AccessState::NotAdmitted);
    assert!(after_wipe.hits.is_empty());
    let b_still = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(b_still.hits.len(), 2);
    assert_eq!(b_still.coverage.messages, 4);

    // Wrong account for an owner id fails closed; missing license fails closed.
    let mut mismatch = A01Session::open(reopened.clone(), owner_b.as_str(), "7");
    assert_eq!(
        mismatch.unlock(now).unwrap(),
        A01AccessState::IdentityMismatch
    );
    assert!(mismatch.search("预算", 50, 0, now).unwrap().hits.is_empty());
    let mut missing = A01Session::open(reopened.clone(), owner_c.as_str(), "9");
    assert_eq!(missing.unlock(now).unwrap(), A01AccessState::LicenseMissing);
    assert!(missing.search("预算", 50, 0, now).unwrap().hits.is_empty());
}

#[test]
fn coverage_gaps_never_report_bare_no_local_match_without_notice() {
    let dir = tempfile::tempdir().unwrap();
    let now = SYNC_AT + 20_000;
    let core = open_core(&dir, "a01-pass-gap");
    let (owner, inbox) = owner_with_inbox(&core, "7", "gap@example.test", SYNC_AT, now);
    cached_inbox_message(
        &core,
        &owner,
        "7",
        &inbox,
        "c1",
        "本地预算",
        "sender@example.test",
        "本地摘要",
        "唯一本地预算正文",
        1_000,
    );
    let mut session = A01Session::open(core.clone(), owner.as_str(), "7");
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);

    let set_status = |last_sync: Option<i64>,
                      incomplete: bool,
                      window_days: i64,
                      window_start_at: Option<i64>,
                      updated_at: i64| {
        let mut status = A01SyncStatusRecord::new(&owner, "7", &inbox, "inbox", last_sync);
        status.last_complete_at = last_sync.map(|at| at + 1_000);
        status.window_days = window_days;
        status.window_start_at = window_start_at;
        status.incomplete = incomplete;
        status.updated_at = updated_at;
        core.a01_set_sync_status(&status).unwrap();
    };

    let cases = [
        ("never synced", None, false, 0i64, None, "never completed"),
        (
            "incomplete sync",
            Some(SYNC_AT),
            true,
            0,
            None,
            "incomplete",
        ),
        (
            "bounded window_days",
            Some(SYNC_AT),
            false,
            30,
            None,
            "synced window",
        ),
        (
            "bounded window_start_at",
            Some(SYNC_AT),
            false,
            0,
            Some(SYNC_AT - 30 * DAY_MS),
            "synced window",
        ),
    ];
    for (idx, (label, last_sync, incomplete, window_days, window_start_at, reason)) in
        cases.into_iter().enumerate()
    {
        // Use strictly increasing updated_at past owner_with_inbox's initial SYNC_AT
        // so incomplete=true from an earlier case does not stick on equal timestamps.
        set_status(
            last_sync,
            incomplete,
            window_days,
            window_start_at,
            SYNC_AT + idx as i64 + 1,
        );
        let cov = session.coverage(now).unwrap();
        assert_eq!(cov.access, A01AccessState::Allowed, "{label}");
        assert_eq!(cov.incomplete, incomplete, "{label}");
        assert_eq!(cov.metadata_only, 0, "{label}");
        assert_eq!(cov.not_downloaded, 0, "{label}");
        assert_eq!(cov.body_cached, 1, "{label}");

        let miss = session.search("不存在的词条", 50, 0, now).unwrap();
        assert!(miss.hits.is_empty(), "{label}");
        assert_eq!(miss.total, 0, "{label}");
        assert_eq!(
            miss.state,
            A01SearchState::NoLocalMatchWithUncached,
            "{label}"
        );
        assert_ne!(miss.state, A01SearchState::NoLocalMatch, "{label}");
        assert!(miss.incomplete, "{label}");
        let notice = miss.uncached_notice.as_deref().unwrap_or("");
        assert!(!notice.is_empty(), "{label}");
        assert!(notice.contains("coverage"), "{label}: {notice}");
        assert!(notice.contains(reason), "{label}: {notice}");
        assert!(notice.contains("cannot confirm"), "{label}: {notice}");

        let hit = session.search("预算", 50, 0, now).unwrap();
        assert_eq!(hit.state, A01SearchState::Hits, "{label}");
        assert_eq!(hit.hits.len(), 1, "{label}");
        assert!(hit.incomplete, "{label}");
        let notice = hit.uncached_notice.as_deref().unwrap_or("");
        assert!(!notice.is_empty(), "{label}");
        assert!(notice.contains("coverage"), "{label}: {notice}");
        assert!(notice.contains(reason), "{label}: {notice}");
    }
}

#[test]
fn non_positive_clock_fails_closed_even_with_future_license() {
    let dir = tempfile::tempdir().unwrap();
    let now = SYNC_AT + 30_000;
    let core = open_core(&dir, "a01-pass-clock");
    let (owner, inbox) = owner_with_inbox(&core, "7", "clock@example.test", SYNC_AT, now);
    cached_inbox_message(
        &core,
        &owner,
        "7",
        &inbox,
        "c1",
        "时钟正文",
        "sender@example.test",
        "时钟摘要",
        "时钟预算正文",
        1_000,
    );
    let mut session = A01Session::open(core.clone(), owner.as_str(), "7");

    // Sanity: the persisted license is valid into the future.
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    assert!(session.is_unlocked());

    for bad_now in [0i64, -1, i64::MIN] {
        // Re-unlocking with a failed/default clock must deny and lock down.
        let mut fresh = A01Session::open(core.clone(), owner.as_str(), "7");
        assert_eq!(
            fresh.unlock(bad_now).unwrap(),
            A01AccessState::LicenseExpired,
            "unlock now_ms={bad_now}"
        );
        assert!(!fresh.is_unlocked(), "unlock now_ms={bad_now}");
        let denied = fresh.search("预算", 50, 0, bad_now).unwrap();
        assert_eq!(denied.access, A01AccessState::LicenseExpired);
        assert_eq!(denied.state, A01SearchState::Denied);
        assert!(denied.hits.is_empty());
        assert!(fresh.get_body("c1", bad_now).unwrap().body.is_none());

        // An already-unlocked session also fails closed on the bad clock.
        let search = session.search("预算", 50, 0, bad_now).unwrap();
        assert_eq!(
            search.access,
            A01AccessState::LicenseExpired,
            "search now_ms={bad_now}"
        );
        assert_eq!(search.state, A01SearchState::Denied);
        assert!(search.hits.is_empty());
        assert_eq!(search.coverage.access, A01AccessState::LicenseExpired);
        assert_eq!(search.coverage.messages, 0);
        let list = session.list(50, 0, bad_now).unwrap();
        assert_eq!(list.access, A01AccessState::LicenseExpired);
        assert!(list.rows.is_empty());
        let body = session.get_body("c1", bad_now).unwrap();
        assert_eq!(body.access, A01AccessState::LicenseExpired);
        assert_eq!(body.state, A01BodyState::Denied);
        assert!(body.subject.is_none());
        assert!(body.body.is_none());
    }
}

#[test]
fn license_upserts_fence_on_updated_at_and_fail_closed_on_ties() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_500i64;
    let core = open_core(&dir, "a01-pass-license-fence");
    let owner = core
        .a01_register_owner(&A01OwnerRecord::new(
            ORIGIN,
            1,
            "7",
            "fence@example.test",
            1_000,
            now,
        ))
        .unwrap();
    let inbox = "inbox-7";
    core.a01_put_mailbox(&A01MailboxRecord::new(owner.as_str(), "7", inbox, "inbox"))
        .unwrap();
    let mut status = A01SyncStatusRecord::new(owner.as_str(), "7", inbox, "inbox", Some(now));
    status.last_complete_at = Some(now);
    status.window_days = 30;
    status.updated_at = now;
    core.a01_set_sync_status(&status).unwrap();
    cached_inbox_message(
        &core,
        &owner,
        "7",
        inbox,
        "m1",
        "离线预算",
        "sender@example.test",
        "摘要",
        "离线预算正文",
        1_000,
    );

    let expires_at = now + 100_000;
    // Persist a revocation at updated_at=2000.
    core.a01_set_offline_license(&owner, "7", expires_at, true, 2_000)
        .unwrap();
    let mut session = A01Session::open(core.clone(), owner.as_str(), "7");
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::LicenseRevoked);
    assert!(!session.is_unlocked());
    let denied = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(denied.access, A01AccessState::LicenseRevoked);
    assert_eq!(denied.state, A01SearchState::Denied);
    assert!(denied.hits.is_empty());

    // A delayed older grant (updated_at=1000) is ignored completely.
    core.a01_set_offline_license(&owner, "7", expires_at, false, 1_000)
        .unwrap();
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::LicenseRevoked);
    assert!(!session.is_unlocked());
    let denied_older = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(denied_older.access, A01AccessState::LicenseRevoked);
    assert_eq!(denied_older.state, A01SearchState::Denied);
    assert!(denied_older.hits.is_empty());

    // A same-timestamp grant (updated_at=2000) must fail closed and keep revoked=1.
    core.a01_set_offline_license(&owner, "7", expires_at, false, 2_000)
        .unwrap();
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::LicenseRevoked);
    assert!(!session.is_unlocked());
    let denied_tie = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(denied_tie.access, A01AccessState::LicenseRevoked);
    assert_eq!(denied_tie.state, A01SearchState::Denied);
    assert!(denied_tie.hits.is_empty());

    // A strictly newer grant (updated_at=3000) updates and restores access.
    core.a01_set_offline_license(&owner, "7", expires_at, false, 3_000)
        .unwrap();
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::Allowed);
    assert!(session.is_unlocked());
    let restored = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(restored.access, A01AccessState::Allowed);
    assert_eq!(restored.state, A01SearchState::Hits);
    assert_eq!(restored.hits.len(), 1);

    // Reverse equal-timestamp tie (updated_at=3000): grant followed by revocation fails closed.
    core.a01_set_offline_license(&owner, "7", expires_at, true, 3_000)
        .unwrap();
    assert_eq!(session.unlock(now).unwrap(), A01AccessState::LicenseRevoked);
    assert!(!session.is_unlocked());
    let revoked_tie = session.search("预算", 50, 0, now).unwrap();
    assert_eq!(revoked_tie.access, A01AccessState::LicenseRevoked);
    assert_eq!(revoked_tie.state, A01SearchState::Denied);
    assert!(revoked_tie.hits.is_empty());
}

#[test]
fn equal_timestamp_license_ties_keep_earlier_expiry_in_both_insertion_orders() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_500i64;
    let core = open_core(&dir, "a01-pass-license-min-expiry");
    let owner = core
        .a01_register_owner(&A01OwnerRecord::new(
            ORIGIN,
            1,
            "7",
            "min-expiry@example.test",
            1_000,
            now,
        ))
        .unwrap();
    let short_expiry = now + 10_000;
    let long_expiry = now + 100_000;
    let between = now + 50_000;
    let updated_at = 2_000i64;

    // Shorter expiry inserted first, then a same-timestamp longer grant.
    core.a01_set_offline_license(&owner, "7", short_expiry, false, updated_at)
        .unwrap();
    core.a01_set_offline_license(&owner, "7", long_expiry, false, updated_at)
        .unwrap();
    let mut session = A01Session::open(core.clone(), owner.as_str(), "7");
    assert_eq!(
        session.unlock(between).unwrap(),
        A01AccessState::LicenseExpired
    );
    assert!(!session.is_unlocked());

    // A strictly newer update can extend the expiry.
    core.a01_set_offline_license(&owner, "7", long_expiry, false, updated_at + 1)
        .unwrap();
    assert_eq!(session.unlock(between).unwrap(), A01AccessState::Allowed);
    assert!(session.is_unlocked());

    // An older update is ignored and cannot shorten the newer expiry.
    core.a01_set_offline_license(&owner, "7", short_expiry, false, updated_at)
        .unwrap();
    assert_eq!(session.unlock(between).unwrap(), A01AccessState::Allowed);
    assert!(session.is_unlocked());

    // Longer expiry inserted first, then a same-timestamp shorter grant.
    let dir_reverse = tempfile::tempdir().unwrap();
    let core_reverse = open_core(&dir_reverse, "a01-pass-license-min-expiry-reverse");
    let owner_reverse = core_reverse
        .a01_register_owner(&A01OwnerRecord::new(
            ORIGIN,
            1,
            "7",
            "min-expiry-reverse@example.test",
            1_000,
            now,
        ))
        .unwrap();
    core_reverse
        .a01_set_offline_license(&owner_reverse, "7", long_expiry, false, updated_at)
        .unwrap();
    core_reverse
        .a01_set_offline_license(&owner_reverse, "7", short_expiry, false, updated_at)
        .unwrap();
    let mut reverse_session = A01Session::open(core_reverse.clone(), owner_reverse.as_str(), "7");
    assert_eq!(
        reverse_session.unlock(between).unwrap(),
        A01AccessState::LicenseExpired
    );
    assert!(!reverse_session.is_unlocked());
    assert_eq!(
        reverse_session.unlock(short_expiry - 1).unwrap(),
        A01AccessState::Allowed
    );
    assert!(reverse_session.is_unlocked());
}

fn legacy_v3_tables(db: &Connection) {
    for step in offline_core::migrations::MAIL_MANIFEST_STEPS {
        for statement in step.statements {
            db.execute_batch(statement).unwrap();
        }
    }
    db.execute_batch(
        "INSERT INTO messages(id,subject,preview,cache_state) VALUES('legacy-m','legacy subject','legacy preview','full');
         INSERT INTO bodies(id,text_body) VALUES('legacy-m','legacy body');
         INSERT INTO messages_fts(id,subject,body) VALUES('legacy-m','legacy subject','legacy body');
         INSERT INTO action_queue(type,payload) VALUES('draft','unsent');
         INSERT INTO meta_mail(key,value) VALUES('other','keep'),('schema_version','3');",
    )
    .unwrap();
}

#[test]
fn legacy_v3_upgrade_adds_a01_schema_without_losing_old_rows_and_refuses_partial_a01() {
    // Real keyed SQLCipher v3 store -> native open upgrades in place.
    let dir = tempfile::tempdir().unwrap();
    let guard = GuardCore::new_with_key(
        dir.path().join("guard.db").to_string_lossy().into_owned(),
        Sha256::digest(b"a01-upgrade-vault").into(),
    )
    .unwrap();
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    {
        let db = Connection::open(&path).unwrap();
        let key = Zeroizing::new(guard.provision_store_key("mail").unwrap());
        cipher::apply_cipher(&db, "standard", &key).unwrap();
        schema::apply_generic(&db).unwrap();
        db.execute(
            "INSERT INTO oc_meta(key,value) VALUES('cryptoProfile','standard')",
            [],
        )
        .unwrap();
        legacy_v3_tables(&db);
    }

    let assert_legacy_rows = |shell: &OfflineCore| {
        let legacy = shell
            .query(
                "mail".into(),
                "SELECT subject FROM messages WHERE id='legacy-m'".into(),
                "[]".into(),
            )
            .expect("legacy message readable");
        assert!(legacy.contains("legacy subject"), "{legacy}");
        let body = shell
            .query(
                "mail".into(),
                "SELECT text_body FROM bodies WHERE id='legacy-m'".into(),
                "[]".into(),
            )
            .expect("legacy body readable");
        assert!(body.contains("legacy body"), "{body}");
        let fts = shell
            .query(
                "mail".into(),
                "SELECT id FROM messages_fts WHERE messages_fts MATCH 'legacy'".into(),
                "[]".into(),
            )
            .expect("legacy fts readable");
        assert!(fts.contains("legacy-m"), "{fts}");
        let queue = shell
            .query(
                "mail".into(),
                "SELECT payload FROM action_queue WHERE type='draft'".into(),
                "[]".into(),
            )
            .expect("legacy queue readable");
        assert!(queue.contains("unsent"), "{queue}");
        let meta = shell
            .query(
                "mail".into(),
                "SELECT value FROM meta_mail WHERE key='other'".into(),
                "[]".into(),
            )
            .expect("legacy meta readable");
        assert!(meta.contains("keep"), "{meta}");
        let marker = shell
            .query(
                "mail".into(),
                "SELECT value FROM meta_mail WHERE key='schema_version'".into(),
                "[]".into(),
            )
            .expect("legacy marker readable");
        assert!(marker.contains("\"value\":\"3\""), "{marker}");
        let a01_tables = shell
            .query(
                "mail".into(),
                "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN \
                 ('mail_owners','a01_offline_licenses','a01_mailboxes','a01_messages',\
                  'a01_message_tags','a01_bodies','a01_sync_status')"
                    .into(),
                "[]".into(),
            )
            .expect("a01 tables catalog");
        assert!(a01_tables.contains("\"n\":7"), "{a01_tables}");
        // Renderer SQL cannot read the A01 tables directly.
        assert!(shell
            .query(
                "mail".into(),
                "SELECT COUNT(*) FROM a01_messages".into(),
                "[]".into(),
            )
            .is_err());
    };

    {
        let shell = OfflineCore::for_shell(guard.clone());
        shell
            .open_store("mail".into(), path.clone(), "standard".into())
            .expect("pre-A01 v3 store opens and upgrades");
        assert_legacy_rows(&shell);
        assert_eq!(shell.migrate_store("mail".into(), 3).unwrap(), 3);
    }

    // Reopen: detector accepts the v3+A01 shape and old rows remain.
    {
        let shell = OfflineCore::for_shell(guard.clone());
        shell
            .open_store("mail".into(), path.clone(), "standard".into())
            .expect("v3+A01 store reopens");
        assert_legacy_rows(&shell);
        assert_eq!(shell.migrate_store("mail".into(), 3).unwrap(), 3);

        // The additive A01 API is usable immediately after upgrade.
        let owner = shell
            .a01_register_owner(&A01OwnerRecord::new(
                ORIGIN,
                1,
                "7",
                "legacy@example.test",
                1_700_000_000_000,
                SYNC_AT,
            ))
            .unwrap();
        shell
            .a01_set_offline_license(&owner, "7", SYNC_AT + DAY_MS, false, SYNC_AT)
            .unwrap();
        shell
            .a01_put_mailbox(&A01MailboxRecord::new(
                owner.as_str(),
                "7",
                "inbox-7",
                "inbox",
            ))
            .unwrap();
        let mut status =
            A01SyncStatusRecord::new(owner.as_str(), "7", "inbox-7", "inbox", Some(SYNC_AT));
        status.window_days = 30;
        shell.a01_set_sync_status(&status).unwrap();
        cached_inbox_message(
            &shell,
            &owner,
            "7",
            "inbox-7",
            "n1",
            "升级后预算",
            "new@example.test",
            "升级后摘要",
            "升级后正文预算",
            10,
        );
        let mut session = A01Session::open(shell.clone(), owner.as_str(), "7");
        assert_eq!(session.unlock(SYNC_AT).unwrap(), A01AccessState::Allowed);
        let found = session.search("预算", 50, 0, SYNC_AT).unwrap();
        assert_eq!(found.hits.len(), 1);
        assert_eq!(found.coverage.body_cached, 1);
        assert_eq!(found.coverage.last_sync_at, Some(SYNC_AT));
    }

    // A partial/wrong A01 shape is refused before any transaction effects.
    let db = Connection::open_in_memory().unwrap();
    legacy_v3_tables(&db);
    db.execute_batch("CREATE TABLE a01_messages(id TEXT)")
        .unwrap();
    let before_objects: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','index')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let err = offline_core::migrations::apply_migrations(&db, "mail", 3).unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown or incomplete mail schema"),
        "{err}"
    );
    let after_objects: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','index')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before_objects, after_objects);
    let wrong: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='a01_messages' \
             AND sql LIKE '%id TEXT%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(wrong, 1, "refused upgrade must not modify A01 objects");
    let owners: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='mail_owners'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(owners, 0, "refused upgrade must not create A01 schema");
    let legacy: String = db
        .query_row(
            "SELECT subject FROM messages WHERE id='legacy-m'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(legacy, "legacy subject");
}
