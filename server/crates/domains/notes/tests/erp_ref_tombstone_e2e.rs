//! Exercise the same stored reference from the page and the record on each retry.

use setjoin_notes::erp_ref_tombstone_bridge::{
    Access, ErpKey, Grant, LinkError, NoteKey, Permission, RecordKind, Reference, Scope, Source,
    View,
};
use setjoin_notes::recovery::PageId;

const SCOPE: Scope = Scope {
    actor_id: 11,
    tenant_id: 23,
    mailbox_id: 37,
    company_id: 41,
};
const NOTE: NoteKey = NoteKey {
    tenant_id: SCOPE.tenant_id,
    mailbox_id: SCOPE.mailbox_id,
    page: PageId::PrivateOriginal([7; 16]),
};
const TASK: ErpKey = ErpKey {
    tenant_id: SCOPE.tenant_id,
    company_id: SCOPE.company_id,
    kind: RecordKind::ProjectTask,
    record_id: 53,
};
const TASK_VIEWS: [View; 2] = [
    View::Erp {
        kind: RecordKind::ProjectTask,
        record_id: 53,
    },
    View::Note(NOTE.page),
];

fn grant<K>(actor_id: i64, key: K, permission: Permission) -> Grant<K> {
    Grant {
        actor_id,
        key,
        permission,
    }
}

fn editor(scope: Scope, note: NoteKey, erp: ErpKey) -> Access {
    Access {
        scope,
        note: Some(grant(scope.actor_id, note, Permission::Link)),
        erp: Some(grant(scope.actor_id, erp, Permission::Link)),
    }
}

fn views(access: &Access, note: NoteKey, erp: ErpKey, link: Option<&Reference>) -> [View; 2] {
    [
        access.resolve(Source::Note(note), link),
        access.resolve(Source::Erp(erp), link),
    ]
}

fn assert_denied(access: &Access, note: NoteKey, erp: ErpKey, link: &Reference) {
    assert_eq!(
        access.plan_link(note, erp).err(),
        Some(LinkError::Unavailable)
    );
    assert_eq!(views(access, note, erp, Some(link)), [View::Tombstone; 2]);
}

#[test]
fn read_only_grants_preserve_navigation_but_prevent_relinking() -> Result<(), LinkError> {
    let author = editor(SCOPE, NOTE, TASK);
    let link = author.plan_link(NOTE, TASK)?;
    assert_eq!(views(&author, NOTE, TASK, Some(&link)), TASK_VIEWS);

    let note = Some(grant(SCOPE.actor_id, NOTE, Permission::Read));
    let erp = Some(grant(SCOPE.actor_id, TASK, Permission::Read));
    for reader in [
        Access { note, ..author },
        Access { erp, ..author },
        Access {
            note,
            erp,
            ..author
        },
    ] {
        assert_eq!(
            reader.plan_link(NOTE, TASK).err(),
            Some(LinkError::Unavailable)
        );
        assert_eq!(views(&reader, NOTE, TASK, Some(&link)), TASK_VIEWS);
    }
    Ok(())
}

#[test]
fn fresh_grants_restore_reader_access_only_while_the_link_is_active() -> Result<(), LinkError> {
    let author = editor(SCOPE, NOTE, TASK);
    let link = author.plan_link(NOTE, TASK)?;
    let viewer = editor(
        Scope {
            actor_id: 67,
            ..SCOPE
        },
        NOTE,
        TASK,
    );
    assert_eq!(views(&viewer, NOTE, TASK, Some(&link)), TASK_VIEWS);

    // The caller supplies None when a decision has expired.
    let actor = viewer.scope.actor_id;
    for retry in [
        Access {
            note: None,
            ..viewer
        },
        Access {
            erp: None,
            ..viewer
        },
        Access {
            note: Some(grant(actor, NOTE, Permission::Revoked)),
            ..viewer
        },
        Access {
            erp: Some(grant(actor, TASK, Permission::Revoked)),
            ..viewer
        },
    ] {
        assert_denied(&retry, NOTE, TASK, &link);
        assert_eq!(views(&author, NOTE, TASK, Some(&link)), TASK_VIEWS);
    }

    let renewed = editor(viewer.scope, NOTE, TASK);
    assert_eq!(views(&renewed, NOTE, TASK, Some(&link)), TASK_VIEWS);
    for current in [Some(&Reference::Revoked), None] {
        for access in [&author, &renewed] {
            assert_eq!(views(access, NOTE, TASK, current), [View::Tombstone; 2]);
        }
    }
    Ok(())
}

#[test]
fn switching_scope_rejects_replayed_links_and_grants() -> Result<(), LinkError> {
    let author = editor(SCOPE, NOTE, TASK);
    let link = author.plan_link(NOTE, TASK)?;
    let offset = 1_i64 << 32;
    for scope in [
        Scope {
            tenant_id: SCOPE.tenant_id + offset,
            ..SCOPE
        },
        Scope {
            mailbox_id: SCOPE.mailbox_id + offset,
            ..SCOPE
        },
        Scope {
            company_id: SCOPE.company_id + offset,
            ..SCOPE
        },
    ] {
        assert_denied(&editor(scope, NOTE, TASK), NOTE, TASK, &link);
    }

    let scope = Scope {
        actor_id: SCOPE.actor_id + offset,
        ..SCOPE
    };
    let Access { note, erp, .. } = editor(scope, NOTE, TASK);
    for mixed in [
        Access { scope, ..author },
        Access { note, ..author },
        Access { erp, ..author },
    ] {
        assert_denied(&mixed, NOTE, TASK, &link);
    }
    Ok(())
}

#[test]
fn a_second_tenant_cannot_supply_either_half_of_a_local_link() {
    let foreign_note = NoteKey {
        tenant_id: 89,
        ..NOTE
    };
    let foreign_task = ErpKey {
        tenant_id: 89,
        ..TASK
    };
    for (note, erp) in [(foreign_note, TASK), (NOTE, foreign_task)] {
        let access = editor(SCOPE, note, erp);
        assert_denied(&access, note, erp, &Reference::Active { note, erp });
    }
}

#[test]
fn replacing_a_link_does_not_alias_page_or_record_namespaces() -> Result<(), LinkError> {
    let copy = NoteKey {
        page: PageId::SharedCopy([7; 16]),
        ..NOTE
    };
    let original = editor(SCOPE, NOTE, TASK);
    let old = original.plan_link(NOTE, TASK)?;
    for kind in [
        RecordKind::Project,
        RecordKind::Party,
        RecordKind::JournalEntry,
    ] {
        let record = ErpKey { kind, ..TASK };
        let access = editor(SCOPE, copy, record);
        let replacement = access.plan_link(copy, record)?;
        let expected = [
            View::Erp {
                kind,
                record_id: TASK.record_id,
            },
            View::Note(copy.page),
        ];
        assert_eq!(views(&access, copy, record, Some(&replacement)), expected);
        assert_eq!(
            views(&access, NOTE, TASK, Some(&replacement)),
            [View::Tombstone; 2]
        );
        assert_eq!(
            views(&original, copy, record, Some(&old)),
            [View::Tombstone; 2]
        );
        assert_denied(&original, copy, record, &replacement);
        assert_denied(&access, NOTE, TASK, &old);
    }
    Ok(())
}

#[test]
fn repeated_plans_preserve_every_page_byte_and_the_full_record_id() -> Result<(), LinkError> {
    let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 255];
    let note = NoteKey {
        page: PageId::SharedCopy(bytes),
        ..NOTE
    };
    let mut neighbor = bytes;
    neighbor[15] = 254;
    let other_note = NoteKey {
        page: PageId::SharedCopy(neighbor),
        ..note
    };
    for record_id in [1, (1_i64 << 32) + 1, (1_i64 << 53) + 1, i64::MAX] {
        let erp = ErpKey { record_id, ..TASK };
        let access = editor(SCOPE, note, erp);
        let first = access.plan_link(note, erp)?;
        let replay = access.plan_link(note, erp)?;
        let expected = [
            View::Erp {
                kind: TASK.kind,
                record_id,
            },
            View::Note(note.page),
        ];
        let other_erp = ErpKey {
            record_id: record_id ^ (1_i64 << 32),
            ..erp
        };
        for link in [&first, &replay] {
            assert_eq!(views(&access, note, erp, Some(link)), expected);
            assert_eq!(
                views(&access, other_note, other_erp, Some(link)),
                [View::Tombstone; 2]
            );
            assert_denied(&editor(SCOPE, other_note, erp), note, erp, link);
            assert_denied(&editor(SCOPE, note, other_erp), note, erp, link);
        }
    }
    Ok(())
}

#[test]
fn invalid_identifiers_are_rejected_even_when_stored_and_granted() {
    for record_id in [0, -1, i64::MIN, i64::MIN + 1] {
        let erp = ErpKey { record_id, ..TASK };
        let stored = Reference::Active { note: NOTE, erp };
        assert_denied(&editor(SCOPE, NOTE, erp), NOTE, erp, &stored);
    }
    for page in [
        PageId::PrivateOriginal([0; 16]),
        PageId::SharedCopy([0; 16]),
    ] {
        let note = NoteKey { page, ..NOTE };
        let stored = Reference::Active { note, erp: TASK };
        assert_denied(&editor(SCOPE, note, TASK), note, TASK, &stored);
    }
}
