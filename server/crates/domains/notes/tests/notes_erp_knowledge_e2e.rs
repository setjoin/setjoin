//! In-memory NoteSet knowledge links. Recheck the page against live grants
//! on each request, independently of the ERP decision and stored reference.

use setjoin_notes::canonical::empty_document;
use setjoin_notes::erp_ref_tombstone_bridge::{
    Access, ErpKey, Grant, LinkError, NoteKey, Permission, RecordKind, Reference, Scope, Source,
    View,
};
use setjoin_notes::notes_workspace_facade::NotesWorkspace;
use setjoin_notes::recovery::{
    Grants, LiveAccess, PageId, PageKey, Policy, Protection, RecoveryError, Revision, Role,
};
use Permission::{Link, Read, Revoked};

const OWNER: i64 = 11;
const READER: i64 = 12;
const COMPANY: i64 = 21;
const OTHER_COMPANY: i64 = 22;
const NOTE: NoteKey = NoteKey {
    tenant_id: 31,
    mailbox_id: 41,
    page: PageId::SharedCopy([5; 16]),
};
const PROJECT: ErpKey = ErpKey {
    tenant_id: NOTE.tenant_id,
    company_id: COMPANY,
    kind: RecordKind::Project,
    record_id: 61,
};
const TASK: ErpKey = ErpKey {
    kind: RecordKind::ProjectTask,
    ..PROJECT
};

struct KnowledgePage {
    workspace: NotesWorkspace,
    live: LiveAccess,
}

impl KnowledgePage {
    fn new() -> Self {
        let live = LiveAccess {
            key: PageKey {
                owner: OWNER,
                section: [7; 16],
                page: NOTE.page,
            },
            actor: OWNER,
            protection: Protection::Open,
            grants: Grants::from([(READER, Role::Reader)]),
            policy: Policy::Clear,
            readable_mail: Default::default(),
        };
        let revisions =
            [(1, "Initial plan"), (2, "Launch checklist")].map(|(number, title)| Revision {
                number,
                deleted: false,
                grants: live.grants.clone(),
                policy: Policy::Clear,
                title: title.into(),
                body: empty_document(),
                attachments: vec![],
                mail_refs: vec![],
            });
        let workspace = NotesWorkspace::load(live.key, &revisions).expect("valid page history");
        Self { workspace, live }
    }

    fn access(
        &self,
        company_id: i64,
        record: ErpKey,
        note_permission: Permission,
        erp_permission: Permission,
    ) -> Access {
        let actor_id = self.live.actor;
        let scope = Scope {
            actor_id,
            tenant_id: NOTE.tenant_id,
            mailbox_id: NOTE.mailbox_id,
            company_id,
        };
        let note = self
            .workspace
            .checkpoint(&self.live)
            .ok()
            .map(|head| Grant {
                actor_id,
                key: NoteKey {
                    page: head.key.page,
                    ..NOTE
                },
                permission: note_permission,
            });
        Access {
            scope,
            note,
            erp: Some(Grant {
                actor_id,
                key: record,
                permission: erp_permission,
            }),
        }
    }
}

fn views(access: Access, record: ErpKey, current: Option<&Reference>) -> [View; 2] {
    [
        access.resolve(Source::Note(NOTE), current),
        access.resolve(Source::Erp(record), current),
    ]
}

fn visible(record: ErpKey) -> [View; 2] {
    [
        View::Erp {
            kind: record.kind,
            record_id: record.record_id,
        },
        View::Note(NOTE.page),
    ]
}

#[test]
fn shared_page_revocation_hides_both_directions_only_for_the_reader() -> Result<(), LinkError> {
    let mut page = KnowledgePage::new();
    let link = page
        .access(COMPANY, TASK, Link, Link)
        .plan_link(NOTE, TASK)?;
    page.live.actor = READER;
    let reader = page.access(COMPANY, TASK, Read, Read);
    assert_eq!(views(reader, TASK, Some(&link)), visible(TASK));
    assert_eq!(
        reader.plan_link(NOTE, TASK).err(),
        Some(LinkError::Unavailable)
    );

    page.live.grants.clear();
    assert_eq!(
        page.workspace.checkpoint(&page.live),
        Err(RecoveryError::Unavailable)
    );
    let revoked = page.access(COMPANY, TASK, Read, Read);
    assert_eq!(views(revoked, TASK, Some(&link)), [View::Tombstone; 2]);

    page.live.actor = OWNER;
    let owner = page.access(COMPANY, TASK, Link, Link);
    assert_eq!(views(owner, TASK, Some(&link)), visible(TASK));
    Ok(())
}

#[test]
fn restoring_page_content_does_not_restore_revoked_erp_links() -> Result<(), LinkError> {
    let mut page = KnowledgePage::new();
    let project = page.access(COMPANY, PROJECT, Link, Link);
    let project_link = project.plan_link(NOTE, PROJECT)?;
    let task_link = page
        .access(COMPANY, TASK, Link, Link)
        .plan_link(NOTE, TASK)?;
    assert_eq!(
        views(project, PROJECT, Some(&project_link)),
        visible(PROJECT)
    );

    // Both records have the same numeric ID. Only the project grant is lost.
    let denied = page.access(COMPANY, PROJECT, Link, Revoked);
    assert_eq!(
        denied.plan_link(NOTE, PROJECT).err(),
        Some(LinkError::Unavailable)
    );
    assert_eq!(
        views(denied, PROJECT, Some(&project_link)),
        [View::Tombstone; 2]
    );
    let task = page.access(COMPANY, TASK, Link, Link);
    assert_eq!(views(task, TASK, Some(&task_link)), visible(TASK));

    // Restoring the record grant still permits navigation until the link is revoked.
    let renewed = page.access(COMPANY, PROJECT, Link, Link);
    assert_eq!(
        views(renewed, PROJECT, Some(&project_link)),
        visible(PROJECT)
    );
    let project_link = Reference::Revoked;
    assert_eq!(
        views(renewed, PROJECT, Some(&project_link)),
        [View::Tombstone; 2]
    );
    let restored = page
        .workspace
        .restore(&page.live, 2, 1)
        .expect("owner restore");
    assert_eq!(restored.restored_from, Some(1));
    assert_eq!(
        page.workspace
            .shared_index(&page.live)
            .expect("restored index")
            .tokens(),
        ["initial", "plan"]
    );
    let renewed = page.access(COMPANY, PROJECT, Link, Link);
    for current in [Some(&project_link), None] {
        assert_eq!(views(renewed, PROJECT, current), [View::Tombstone; 2]);
    }
    let task = page.access(COMPANY, TASK, Link, Link);
    assert_eq!(views(task, TASK, Some(&task_link)), visible(TASK));
    Ok(())
}

#[test]
fn matching_project_ids_cannot_share_links_or_grants_across_companies() -> Result<(), LinkError> {
    let page = KnowledgePage::new();
    let other = ErpKey {
        company_id: OTHER_COMPANY,
        ..PROJECT
    };
    let first = page.access(COMPANY, PROJECT, Link, Link);
    let second = page.access(OTHER_COMPANY, other, Link, Link);
    let first_link = first.plan_link(NOTE, PROJECT)?;
    let second_link = second.plan_link(NOTE, other)?;

    for (local, record, link, foreign, foreign_link) in [
        (first, PROJECT, &first_link, other, &second_link),
        (second, other, &second_link, PROJECT, &first_link),
    ] {
        assert_eq!(views(local, record, Some(link)), visible(record));
        assert_eq!(
            views(local, record, Some(foreign_link)),
            [View::Tombstone; 2]
        );
        assert_eq!(
            local.resolve(Source::Erp(foreign), Some(link)),
            View::Tombstone
        );

        // A matching foreign grant cannot override the active company.
        let mixed = page.access(local.scope.company_id, foreign, Link, Link);
        assert_eq!(views(mixed, record, Some(link)), [View::Tombstone; 2]);
        assert_eq!(
            mixed.plan_link(NOTE, foreign).err(),
            Some(LinkError::Unavailable)
        );
        assert_eq!(
            views(mixed, foreign, Some(foreign_link)),
            [View::Tombstone; 2]
        );
    }
    Ok(())
}
