use crate::suite_app_registry::{
    lookup_by_name, validate_deep_link, ADDITIONAL_DESTINATIONS, SUITE_APPS,
};
use crate::sync_fence::{
    Access, Account, Decision, Grant, Refusal, Scope, Session, SyncFence, Write,
};

#[test]
fn scheme_b_has_only_ratified_products_and_separate_native_destinations() {
    assert_eq!(
        SUITE_APPS.map(|app| app.destination.name),
        [
            "MailSet",
            "WordSet",
            "GridSet",
            "SlideSet",
            "PdfSet",
            "NoteSet",
            "DriveSet",
            "MeetSet",
            "MigrateSet",
            "FlowSet",
        ]
    );
    assert_eq!(
        ADDITIONAL_DESTINATIONS.map(|dest| dest.name),
        ["Calendar", "Chat", "Approvals"]
    );

    for dest in SUITE_APPS
        .map(|app| app.destination)
        .into_iter()
        .chain(ADDITIONAL_DESTINATIONS)
    {
        let stem = dest.name.strip_suffix("Set").unwrap_or(dest.name);
        assert_eq!(dest.id, stem.to_ascii_lowercase());
        assert_eq!(lookup_by_name(dest.name), Some(dest));
        let raw = format!("setjoin://{}/A_9-z", dest.id);
        let link = validate_deep_link(&raw).expect("registered authority");
        assert_eq!(link.destination, dest);
        assert_eq!(link.item_id, "A_9-z");
    }
}

#[test]
fn labels_and_unratified_aliases_never_resolve_as_bindings() {
    for app in SUITE_APPS {
        let stem = app.destination.name.strip_suffix("Set").unwrap();
        for alias in [stem, app.formal_zh, app.short_zh] {
            assert_eq!(lookup_by_name(alias), None, "{alias}");
        }
        let alias = app.destination.name.to_ascii_lowercase();
        assert_eq!(lookup_by_name(&alias), None);
        assert!(validate_deep_link(&format!("setjoin://{alias}/item")).is_none());
    }
    for dest in ADDITIONAL_DESTINATIONS {
        let alias = format!("{}Set", dest.name);
        assert_eq!(lookup_by_name(&alias), None);
        let raw = format!("setjoin://{}set/item", dest.id);
        assert!(validate_deep_link(&raw).is_none());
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

const EDIT: Write = Write {
    scope: INITIAL,
    node_id: 23,
    operation_id: [1; 16],
    payload: [2; 32],
    base_version: Some(1),
};

fn grant(scope: Scope, node_id: Option<i64>) -> Grant {
    Grant {
        scope,
        node_id,
        access: Access::ReadWrite,
    }
}

fn attach(fence: &mut SyncFence, scope: Scope) -> Session {
    let session = fence.start_attach(scope).unwrap();
    fence.admit(session, Some(grant(scope, None))).unwrap();
    session
}

#[test]
fn drive_access_defaults_off_until_both_root_and_file_are_authorized() {
    // This fixture uses the node number as its opaque item key.
    let link = validate_deep_link("setjoin://drive/23").unwrap();
    assert_eq!(Some(link.destination), lookup_by_name("DriveSet"));
    let node_id = link.item_id.parse::<i64>().unwrap();
    assert_eq!(node_id, EDIT.node_id);

    let mut fence = SyncFence::default();
    let file = Some(grant(INITIAL, Some(node_id)));
    let pending = fence.start_attach(INITIAL).unwrap();
    assert_eq!(
        fence.cache_key(pending, node_id, file),
        Err(Refusal::Denied)
    );
    assert_eq!(
        fence.prepare(pending, EDIT, file),
        Err(Refusal::StaleSession)
    );

    let pending = fence.start_attach(INITIAL).unwrap();
    assert_eq!(fence.admit(pending, None), Err(Refusal::Denied));
    let admitted = attach(&mut fence, INITIAL);
    assert_eq!(
        fence.cache_key(admitted, node_id, None),
        Err(Refusal::Denied)
    );
    let admitted = attach(&mut fence, INITIAL);
    assert_eq!(fence.prepare(admitted, EDIT, None), Err(Refusal::Denied));

    let authorized = attach(&mut fence, INITIAL);
    assert!(fence.cache_key(authorized, node_id, file).is_ok());
    assert!(matches!(
        fence.prepare(authorized, EDIT, file),
        Ok(Decision::Dispatch(_))
    ));
}

#[test]
fn advancing_either_counter_cannot_mask_rollback_of_the_other() {
    let mut fence = SyncFence::default();
    let current = Scope {
        generation: 2,
        acl_epoch: 1,
        ..INITIAL
    };
    attach(&mut fence, current);
    for (generation, acl_epoch) in [(3, 0), (1, 2)] {
        let rollback = Scope {
            generation,
            acl_epoch,
            ..current
        };
        let session = fence.start_attach(rollback).unwrap();
        let root = Some(grant(rollback, None));
        assert_eq!(fence.admit(session, root), Err(Refusal::Denied));
        assert_eq!(fence.admit(session, root), Err(Refusal::StaleSession));

        // A refused attach must not raise the other counter's floor.
        attach(&mut fence, current);
    }
}

#[test]
fn acl_epoch_change_alone_rejects_offline_edits_without_reserving_the_operation() {
    let mut fence = SyncFence::default();
    let old = attach(&mut fence, INITIAL);
    let renewed = Scope {
        acl_epoch: 1,
        ..INITIAL
    };
    let session = attach(&mut fence, renewed);
    let file = Some(grant(renewed, Some(EDIT.node_id)));
    assert_eq!(fence.prepare(old, EDIT, file), Err(Refusal::StaleSession));
    assert_eq!(fence.prepare(session, EDIT, file), Err(Refusal::Denied));

    let fresh = Write {
        scope: renewed,
        ..EDIT
    };
    assert!(matches!(
        fence.prepare(session, fresh, file),
        Ok(Decision::Dispatch(_))
    ));
}
