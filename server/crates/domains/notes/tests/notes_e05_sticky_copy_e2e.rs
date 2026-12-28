//! E05 (#1109). Exercise the public copy ACL and live notebook checks in memory.
//! The outer planner requires a sealed principal minted by the database-backed factory.

use setjoin_contracts::json::parse_json;
use setjoin_notes::{
    canonical::{search_text, NotesError},
    hierarchy_cycle_guard::{validate_hierarchy, HierarchyError, Node, NodeKind, OwnerScope},
    ink::SearchTarget,
    note_share_copy::{StickyNote, Target},
    notebook_share_cap::Scope,
    notes_workspace_facade::{CaptureDraft, NotesWorkspace},
    page_tag_acl_index::PageTags,
    quick_capture_parser::{MailRef, QuickCapture, Visibility},
    recovery::{Grants, LiveAccess, PageId, PageKey, Policy, Protection, Role},
    shared_copy_acl_guard::{self as acl, plan_shared_copy},
    shared_notebook_guard::{
        Change, LivePage, MemberPlan, Notebook, Request, Rights, SearchHit, User,
    },
};

const OWNER: User = User { tenant: 11, id: 21 };
const EDITOR: User = User { tenant: 11, id: 22 };
const OTHER_TENANT: i64 = 12;
const STICKY: StickyNote<'static> = StickyNote {
    tenant_id: OWNER.tenant,
    source: acl::Source {
        notebook: [1; 16],
        page: PageTags {
            key: PageKey {
                owner: OWNER.id,
                section: [2; 16],
                page: PageId::PrivateOriginal([3; 16]),
            },
            revision: 7,
            page_tags: &["Launch/Agenda", "Review"],
            personal_tags: &["Diary"],
            mail_refs: &[[4; 16]],
        },
        protection: Protection::Open,
        max_role: acl::Role::Owner,
    },
    deleted: false,
    title: "Launch",
    content_json: concat!(
        r#"{"type":"doc","content":[{"type":"paragraph","#,
        r#""content":[{"type":"text","text":"Review dates"}]}]}"#
    )
    .as_bytes(),
    local_draft: None,
};
const TARGET: Target = Target {
    tenant_id: OWNER.tenant,
    destination: acl::Destination {
        notebook: [5; 16],
        section: [6; 16],
        owner: OWNER.id,
        shared: true,
        acl_version: 4,
        protection: Protection::Open,
    },
    new_page_id: [7; 16],
};
const CONFIRMED: acl::CopyRequest = acl::CopyRequest {
    confirmed: true,
    source_page: [3; 16],
    source_revision: 7,
    target_section: [6; 16],
    expected_acl_version: 4,
    max_role: acl::Role::Read,
};

// This fixture is a single plain-text paragraph, so the Quick Notes capture
// round trip must preserve the entire canonical document.
fn shared_capture(plan: &acl::CopyPlan) -> Result<CaptureDraft, NotesError> {
    let saved = parse_json(STICKY.content_json).map_err(|_| NotesError::InvalidDocument)?;
    let body = search_text(&saved)?;
    let link = MailRef {
        owner_user_id: OWNER.id,
        message_id: 85,
    };
    let private = NotesWorkspace::capture(
        OWNER.id,
        Visibility::Private,
        QuickCapture {
            title: STICKY.title,
            body: &body,
            tags: &[],
            mail_ref: Some(link),
        },
    )?;
    let shared = NotesWorkspace::capture(
        OWNER.id,
        Visibility::Shared,
        QuickCapture {
            title: &private.capture.title,
            body: &private.capture.body,
            tags: &plan.tags,
            mail_ref: private.capture.mail_ref(),
        },
    )?;
    assert_eq!(shared.content, saved);
    assert_eq!(private.capture.mail_ref(), Some(link));
    Ok(shared)
}

#[test]
fn copy_excludes_personal_tags_and_private_mail() -> Result<(), NotesError> {
    let project = |source: &acl::Source<'_>| {
        plan_shared_copy(OWNER.id, source, &TARGET.destination, &CONFIRMED)
    };
    let plan = project(&STICKY.source)?;
    let mut without_private_fields = STICKY.source;
    without_private_fields.page.personal_tags = &[];
    without_private_fields.page.mail_refs = &[];
    assert_eq!(project(&without_private_fields)?, plan);

    let shared = shared_capture(&plan)?;
    assert_eq!(shared.capture.visibility(), Visibility::Shared);
    assert_eq!(shared.capture.title, "Launch");
    assert_eq!(shared.capture.body, "Review dates");
    assert_eq!(shared.capture.tags, ["Launch/Agenda", "Review"]);
    assert_eq!(shared.capture.mail_ref(), None);
    Ok(())
}

#[test]
fn confirmation_expires_on_either_revision_change_and_cannot_be_redirected() {
    let check = |request: acl::CopyRequest| {
        plan_shared_copy(OWNER.id, &STICKY.source, &TARGET.destination, &request)
    };
    assert_eq!(
        check(CONFIRMED).map(|plan| plan.max_role),
        Ok(acl::Role::Read)
    );
    for request in [
        acl::CopyRequest {
            confirmed: false,
            ..CONFIRMED
        },
        acl::CopyRequest {
            source_revision: 6,
            ..CONFIRMED
        },
        acl::CopyRequest {
            expected_acl_version: 3,
            ..CONFIRMED
        },
    ] {
        assert_eq!(check(request), Err(NotesError::PreconditionFailed));
    }
    for request in [
        acl::CopyRequest {
            source_page: [8; 16],
            ..CONFIRMED
        },
        acl::CopyRequest {
            target_section: [9; 16],
            ..CONFIRMED
        },
    ] {
        assert_eq!(check(request), Err(NotesError::NotFound));
    }
    assert_eq!(
        plan_shared_copy(EDITOR.id, &STICKY.source, &TARGET.destination, &CONFIRMED),
        Err(NotesError::NotFound)
    );
}

#[test]
fn matching_owner_ids_do_not_join_notebooks_across_tenants() {
    let owner = OwnerScope {
        tenant: OWNER.tenant,
        owner: OWNER.id,
    };
    let foreign = OwnerScope {
        tenant: OTHER_TENANT,
        ..owner
    };
    let source = Node {
        id: STICKY.source.notebook,
        scope: OwnerScope {
            tenant: STICKY.tenant_id,
            owner: STICKY.source.page.key.owner,
        },
        kind: NodeKind::Notebook { shared: false },
        parent: None,
        name: "Quick Notes",
        personal_tag_owner: None,
    };
    let target = Node {
        id: TARGET.destination.notebook,
        scope: OwnerScope {
            tenant: TARGET.tenant_id,
            owner: TARGET.destination.owner,
        },
        kind: NodeKind::Notebook {
            shared: TARGET.destination.shared,
        },
        name: "Team",
        ..source
    };
    assert_eq!(validate_hierarchy(owner, &[source, target]), Ok(()));
    let other_source = Node {
        scope: foreign,
        ..source
    };
    let other_target = Node {
        scope: foreign,
        ..target
    };
    assert_eq!(
        validate_hierarchy(foreign, &[other_source, other_target]),
        Ok(())
    );
    for roots in [
        [other_source, target],
        [source, other_target],
        [other_source, other_target],
    ] {
        assert_eq!(
            validate_hierarchy(owner, &roots),
            Err(HierarchyError::Unavailable)
        );
    }
}

fn add_editor(owner: User, editor: User) -> Result<MemberPlan, NotesError> {
    let book = Notebook {
        scope: Scope {
            owner: OwnerScope {
                tenant: TARGET.tenant_id,
                owner: TARGET.destination.owner,
            },
            notebook_id: TARGET.destination.notebook,
        },
        shared: TARGET.destination.shared,
        acl_version: 3,
    };
    book.plan_member(
        owner,
        book.acl_version,
        editor,
        None,
        Change::Set {
            rights: Rights {
                role: Role::Editor,
                download: false,
            },
            active_and_visible: true,
        },
    )
}

#[test]
fn read_only_copy_rechecks_tenant_membership_and_search_origin() -> Result<(), NotesError> {
    let foreign_owner = User {
        tenant: OTHER_TENANT,
        ..OWNER
    };
    let foreign_editor = User {
        tenant: OTHER_TENANT,
        ..EDITOR
    };
    assert_eq!(add_editor(foreign_owner, EDITOR), Err(NotesError::NotFound));
    assert_eq!(add_editor(OWNER, foreign_editor), Err(NotesError::NotFound));
    let state = add_editor(OWNER, EDITOR)?;
    let scope = state.notebook.scope;
    let plan = plan_shared_copy(OWNER.id, &STICKY.source, &TARGET.destination, &CONFIRMED)?;
    let shared = shared_capture(&plan)?;
    let text = search_text(&shared.content)?;
    let copy = acl::SharedCopy {
        notebook: TARGET.destination.notebook,
        key: PageKey {
            owner: OWNER.id,
            section: TARGET.destination.section,
            page: PageId::SharedCopy(TARGET.new_page_id),
        },
        acl_version: TARGET.destination.acl_version,
        max_role: plan.max_role,
    };
    let access = LiveAccess {
        key: copy.key,
        actor: EDITOR.id,
        grants: Grants::from([(EDITOR.id, Role::Editor)]),
        protection: Protection::Open,
        policy: Policy::Clear,
        readable_mail: Default::default(),
    };
    let page = LivePage {
        notebook: state.notebook,
        member: state.member,
        copy,
        access: &access,
        author: Some(OWNER),
    };
    let request = Request {
        actor: EDITOR,
        scope,
        page: copy.key,
    };
    let hit = SearchHit {
        scope,
        source: SearchTarget::SharedCopy(TARGET.new_page_id),
        text: &text,
    };
    assert_eq!(page.snippet(request, hit)?, "Review dates");
    assert_eq!(page.edit(request), Err(NotesError::NotFound));

    let writable = acl::CopyRequest {
        max_role: acl::Role::Write,
        ..CONFIRMED
    };
    let approved = plan_shared_copy(OWNER.id, &STICKY.source, &TARGET.destination, &writable)?;
    let editable = LivePage {
        copy: acl::SharedCopy {
            max_role: approved.max_role,
            ..copy
        },
        ..page
    };
    assert_eq!(editable.edit(request)?.author, EDITOR.id);

    let foreign_scope = Scope {
        owner: OwnerScope {
            tenant: OTHER_TENANT,
            ..scope.owner
        },
        ..scope
    };
    for denied in [
        Request {
            actor: foreign_editor,
            ..request
        },
        Request {
            scope: foreign_scope,
            ..request
        },
        Request {
            page: STICKY.source.page.key,
            ..request
        },
    ] {
        assert_eq!(page.snippet(denied, hit), Err(NotesError::NotFound));
    }
    for denied in [
        SearchHit {
            scope: foreign_scope,
            ..hit
        },
        SearchHit {
            source: SearchTarget::PrivateOriginal(TARGET.new_page_id),
            ..hit
        },
        SearchHit {
            source: SearchTarget::EmailReference(TARGET.new_page_id),
            ..hit
        },
    ] {
        assert_eq!(page.snippet(request, denied), Err(NotesError::NotFound));
    }
    Ok(())
}
