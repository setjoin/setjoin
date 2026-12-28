//! The host owns rollout policy. At the native boundary an absent grant keeps
//! sync off even when the registry recognizes a destination and its item link.

use native_shared::suite_app_registry::{
    lookup_by_name, validate_deep_link, ADDITIONAL_DESTINATIONS, SUITE_APPS,
};
use native_shared::sync_fence::{
    Access, Account, Decision, Evidence, Grant, Refusal, Scope, Session, SyncFence, Write,
};

#[test]
fn scheme_b_names_and_link_authorities_are_exact_and_exhaustive() {
    assert_eq!(
        SUITE_APPS.map(|app| (
            app.destination.id,
            app.destination.name,
            app.formal_zh,
            app.short_zh,
        )),
        [
            ("mail", "MailSet", "合集邮件", "邮件"),
            ("word", "WordSet", "合集文档", "文档"),
            ("grid", "GridSet", "合集表格", "表格"),
            ("slide", "SlideSet", "合集演示", "演示"),
            ("pdf", "PdfSet", "合集 PDF", "PDF"),
            ("note", "NoteSet", "合集笔记", "笔记"),
            ("drive", "DriveSet", "合集云盘", "云盘"),
            ("meet", "MeetSet", "合集会议", "会议"),
            ("migrate", "MigrateSet", "合集迁移", "迁移"),
            ("flow", "FlowSet", "合集流程", "流程"),
        ]
    );
    assert_eq!(
        ADDITIONAL_DESTINATIONS.map(|dest| (dest.id, dest.name)),
        [
            ("calendar", "Calendar"),
            ("chat", "Chat"),
            ("approvals", "Approvals"),
        ]
    );

    for dest in SUITE_APPS
        .into_iter()
        .map(|app| app.destination)
        .chain(ADDITIONAL_DESTINATIONS)
    {
        assert_eq!(lookup_by_name(dest.name), Some(dest));
        let raw = format!("setjoin://{}/Item_7-a", dest.id);
        let link = validate_deep_link(&raw).expect(dest.name);
        assert_eq!(link.destination, dest);
        assert_eq!(link.item_id, "Item_7-a");
    }
}

#[test]
fn unratified_aliases_cannot_resolve_by_name_or_link() {
    for dest in ADDITIONAL_DESTINATIONS {
        let alias = format!("{}Set", dest.name);
        assert_eq!(lookup_by_name(&alias), None);
        let raw = format!("setjoin://{}set/42", dest.id);
        assert!(validate_deep_link(&raw).is_none());
    }
    for app in SUITE_APPS {
        let dest = app.destination;
        for alias in [dest.id, app.formal_zh, app.short_zh] {
            assert_eq!(lookup_by_name(alias), None);
        }
        assert_eq!(lookup_by_name(&dest.name.to_ascii_lowercase()), None);
        assert!(validate_deep_link(&format!("setjoin://{}/42", dest.name)).is_none());
    }
}

const INITIAL: Scope = Scope {
    account: Account {
        origin_id: 1,
        tenant_id: 2,
        domain_id: 3,
        account_id: 4,
        owner_id: 5,
        space_id: 6,
        device_id: 7,
        root_id: 8,
    },
    generation: 1,
    acl_epoch: 0,
};

fn drive_write(scope: Scope) -> Write {
    let link = validate_deep_link("setjoin://drive/42").expect("valid DriveSet link");
    assert_eq!(Some(link.destination), lookup_by_name("DriveSet"));
    Write {
        scope,
        // This fixture uses a decimal node ID as its opaque item key.
        node_id: link.item_id.parse().expect("numeric fixture"),
        operation_id: [1; 16],
        payload: [2; 32],
        base_version: Some(1),
    }
}

fn grant(scope: Scope, node_id: Option<i64>) -> Grant {
    Grant {
        scope,
        node_id,
        access: Access::ReadWrite,
    }
}

fn attach(fence: &mut SyncFence, scope: Scope) -> Session {
    let session = fence.start_attach(scope).expect("valid scope");
    fence
        .admit(session, Some(grant(scope, None)))
        .expect("root grant");
    session
}

#[test]
fn drive_link_is_default_off_until_root_and_item_access_are_granted() {
    let write = drive_write(INITIAL);
    let file = Some(grant(INITIAL, Some(write.node_id)));
    let mut fence = SyncFence::default();
    let pending = fence.start_attach(INITIAL).expect("valid scope");
    assert_eq!(fence.admit(pending, None), Err(Refusal::Denied));
    assert_eq!(
        fence.cache_key(pending, write.node_id, file),
        Err(Refusal::StaleSession)
    );

    let root_only = attach(&mut fence, INITIAL);
    assert_eq!(fence.prepare(root_only, write, None), Err(Refusal::Denied));
    assert_eq!(
        fence.prepare(root_only, write, file),
        Err(Refusal::StaleSession)
    );

    let active = attach(&mut fence, INITIAL);
    assert!(fence.cache_key(active, write.node_id, file).is_ok());
    assert!(matches!(
        fence.prepare(active, write, file),
        Ok(Decision::Dispatch(_))
    ));
}

#[test]
fn acl_epoch_advance_retires_linked_cache_write_and_late_receipt() {
    let write = drive_write(INITIAL);
    let file = Some(grant(INITIAL, Some(write.node_id)));
    let mut fence = SyncFence::default();
    let first = attach(&mut fence, INITIAL);
    let old_key = fence
        .cache_key(first, write.node_id, file)
        .expect("initial key");
    let Ok(Decision::Dispatch(attempt)) = fence.prepare(first, write, file) else {
        panic!("initial write should dispatch");
    };

    let next = Scope {
        acl_epoch: 1,
        ..INITIAL
    };
    let current = attach(&mut fence, next);
    let live = Some(grant(next, Some(write.node_id)));
    assert_eq!(
        fence.resolve(attempt, file, Evidence::Committed(attempt)),
        Err(Refusal::StaleSession)
    );
    assert_eq!(fence.prepare(current, write, live), Err(Refusal::Denied));
    let new_key = fence
        .cache_key(current, write.node_id, live)
        .expect("new key");
    assert_ne!(new_key, old_key);
    assert_eq!(
        fence.cache_key(current, write.node_id, file),
        Err(Refusal::Denied)
    );
}

#[test]
fn advancing_one_counter_cannot_authorize_rollback_of_the_other() {
    let latest = Scope {
        generation: 2,
        acl_epoch: 1,
        ..INITIAL
    };
    let write = drive_write(latest);
    let mut fence = SyncFence::default();
    attach(&mut fence, latest);
    fence.stop();

    for (generation, acl_epoch) in [(3, 0), (1, 2)] {
        let rollback = Scope {
            generation,
            acl_epoch,
            ..latest
        };
        let session = fence.start_attach(rollback).expect("well-formed scope");
        assert_eq!(
            fence.admit(session, Some(grant(rollback, None))),
            Err(Refusal::Denied),
            "generation {generation}, ACL epoch {acl_epoch}"
        );
        let file = Some(grant(rollback, Some(write.node_id)));
        assert_eq!(
            fence.cache_key(session, write.node_id, file),
            Err(Refusal::StaleSession)
        );
    }

    // Rejected candidates must not advance either admission floor.
    let session = attach(&mut fence, latest);
    let file = Some(grant(latest, Some(write.node_id)));
    assert!(matches!(
        fence.prepare(session, write, file),
        Ok(Decision::Dispatch(_))
    ));
}
