#![forbid(unsafe_code)]

use capability_session::{normalize_profile, CapabilitySession, SessionError};
use guard_core::{GuardCore, GuardError};
use offline_core::a01::{
    A01AccessState as Access, A01CacheState, A01MailboxRecord, A01MessageRecord, A01OwnerRecord,
    A01Session,
};
use offline_core::migrations::MAIL_SCHEMA_VERSION;
use offline_core::{OfflineCore, OfflineError};
use std::sync::Arc;
use tempfile::TempDir;

const ACCOUNT: &str = "42";

fn path(dir: &TempDir, name: &str) -> String {
    dir.path().join(name).to_string_lossy().into_owned()
}

#[test]
fn wiped_vault_refuses_reopen_and_never_publishes_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let vault = path(&dir, "guard.db");
    let guard = GuardCore::new_with_key(vault.clone(), [1; 32]).unwrap();
    guard.mark_wiped().unwrap();
    drop(guard);

    // The durable wipe latch is checked before any platform keystore access.
    let mut session = CapabilitySession::default();
    for _ in 0..2 {
        assert!(matches!(
            session.open(vault.clone(), "reopen"),
            Err(SessionError::Guard(GuardError::Wiped))
        ));
        assert!(!session.is_unlocked());
        assert!(session.guard_core_if_unlocked().is_none());
        assert!(matches!(session.offline_core(), Err(SessionError::Locked)));
        assert!(matches!(
            session.open_store("mail".into(), path(&dir, "mail.db"), None),
            Err(SessionError::Locked)
        ));
        assert!(!dir.path().join("mail.db").exists());
    }
}

// Use the shell's real store engine with an isolated vault. Successful
// CapabilitySession::open would require the user's platform keyring.
fn shell(dir: &TempDir) -> Arc<OfflineCore> {
    let guard = GuardCore::new_with_key(path(dir, "guard.db"), [2; 32]).unwrap();
    OfflineCore::for_shell(guard)
}

#[test]
fn malformed_profile_cannot_fall_back_to_standard_or_publish_a_store() {
    let dir = tempfile::tempdir().unwrap();
    let core = shell(&dir);
    let mail = path(&dir, "mail.db");
    for profile in [" ", "standard\0smx", "SMx ", "standard,smx"] {
        assert!(matches!(
            core.open_store(
                "mail".into(),
                mail.clone(),
                normalize_profile(Some(profile))
            ),
            Err(OfflineError::Crypto(_))
        ));
        assert!(!core.is_open("mail".into()));
    }
    core.open_store("mail".into(), mail, normalize_profile(None))
        .unwrap();
    assert!(core.is_open("mail".into()));
}

fn inbox(dir: &TempDir) -> (Arc<OfflineCore>, String) {
    let core = shell(dir);
    core.open_store("mail".into(), path(dir, "mail.db"), normalize_profile(None))
        .unwrap();
    let owner = core
        .a01_register_owner(&A01OwnerRecord::new(
            "https://mail.example.com",
            1,
            ACCOUNT,
            "user@example.com",
            1,
            1,
        ))
        .unwrap();
    core.a01_set_offline_license(&owner, ACCOUNT, 100, false, 1)
        .unwrap();
    core.a01_put_mailbox(&A01MailboxRecord::new(
        owner.as_str(),
        ACCOUNT,
        "in",
        "inbox",
    ))
    .unwrap();
    let mut message = A01MessageRecord::new(
        owner.as_str(),
        ACCOUNT,
        "m1",
        "private",
        A01CacheState::MetadataOnly,
        2,
    );
    message.tag_ids.push("in".into());
    core.a01_upsert_message(&message).unwrap();
    (core, owner)
}

fn unlocked(core: &Arc<OfflineCore>, owner: &str) -> A01Session {
    let mut session = A01Session::open(core.clone(), owner, ACCOUNT);
    assert_eq!(session.unlock(10).unwrap(), Access::Allowed);
    let page = session.list(1, 0, 10).unwrap();
    assert_eq!(page.rows[0].subject, "private");
    assert_eq!(page.coverage.offline_lease_expires_at, Some(100));
    session
}

fn assert_denied(session: &A01Session, now: i64, reason: Access) {
    let page = session.list(1, 0, now).unwrap();
    assert_eq!(page.access, reason);
    assert_eq!(page.coverage.access, reason);
    assert_eq!(page.coverage.offline_lease_expires_at, None);
    assert_eq!(page.total, 0);
    assert!(page.rows.is_empty());
    assert!(!session.is_unlocked());
}

#[test]
fn malformed_server_origins_cannot_inherit_an_existing_lease() {
    let dir = tempfile::tempdir().unwrap();
    let (core, owner) = inbox(&dir);
    let current = unlocked(&core, &owner);
    for origin in [
        "http://mail.example.com",
        "https://mail.example.com:65536",
        "https://mail.example.com/path",
    ] {
        let record = A01OwnerRecord::new(origin, 1, ACCOUNT, "user@example.com", 1, 1);
        assert!(matches!(
            core.a01_register_owner(&record),
            Err(OfflineError::Database(_))
        ));
        let mut candidate =
            A01Session::open(core.clone(), format!("v1|{origin}|1|{ACCOUNT}"), ACCOUNT);
        assert_eq!(candidate.unlock(11).unwrap(), Access::IdentityMismatch);
        assert_denied(&candidate, 11, Access::IdentityMismatch);
        assert_denied(&current, 11, Access::Locked);
    }
}

#[test]
fn managed_mail_refuses_profile_change_and_schema_downgrade_without_reset() {
    let dir = tempfile::tempdir().unwrap();
    let (core, owner) = inbox(&dir);
    let session = unlocked(&core, &owner);
    assert!(matches!(
        core.open_store(
            "mail".into(),
            path(&dir, "mail.db"),
            normalize_profile(Some("SMx"))
        ),
        Err(OfflineError::Integrity(_))
    ));
    assert!(matches!(
        core.migrate_store("mail".into(), MAIL_SCHEMA_VERSION - 1),
        Err(OfflineError::Database(reason)) if reason == "migration refused: downgrade"
    ));
    assert_eq!(session.list(1, 0, 11).unwrap().rows[0].subject, "private");
}

#[test]
fn expiry_at_deadline_latches_even_after_clock_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let (core, owner) = inbox(&dir);
    let session = unlocked(&core, &owner);
    assert_eq!(session.list(1, 0, 99).unwrap().total, 1);
    assert_denied(&session, 100, Access::LicenseExpired);
    assert_denied(&session, 99, Access::LicenseExpired);
}

#[test]
fn revoked_lease_resists_stale_and_equal_timestamp_grants() {
    let dir = tempfile::tempdir().unwrap();
    let (core, owner) = inbox(&dir);
    let mut session = unlocked(&core, &owner);
    core.a01_set_offline_license(&owner, ACCOUNT, 100, true, 20)
        .unwrap();
    assert_denied(&session, 20, Access::LicenseRevoked);
    for updated in [19, 20] {
        core.a01_set_offline_license(&owner, ACCOUNT, 200, false, updated)
            .unwrap();
        assert_eq!(session.unlock(21).unwrap(), Access::LicenseRevoked);
        assert_denied(&session, 21, Access::LicenseRevoked);
    }
}

#[test]
fn same_owner_sessions_cannot_share_or_recover_another_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let (core, owner) = inbox(&dir);
    let first = unlocked(&core, &owner);
    let mut second = A01Session::open(core.clone(), owner, ACCOUNT);
    assert_denied(&second, 11, Access::Locked);
    assert_eq!(first.list(1, 0, 11).unwrap().total, 1);
    assert_eq!(second.unlock(12).unwrap(), Access::Allowed);
    assert_denied(&first, 13, Access::Locked);
    assert_eq!(second.list(1, 0, 13).unwrap().total, 1);
    second.lock();
    assert_denied(&first, 14, Access::Locked);
    assert_denied(&second, 14, Access::Locked);
}
