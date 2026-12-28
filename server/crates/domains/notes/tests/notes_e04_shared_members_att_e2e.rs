//! E04 (#1037). Exercise shared page and attachment decisions in memory.
//! V018 owns publication and assigns the live attachment IDs.

use setjoin_notes::{
    attach_quota_guard::{self as quota, Limits, Usage},
    canonical::{empty_document, NotesError},
    hierarchy_cycle_guard::OwnerScope,
    ink::SearchTarget,
    notebook_share_cap::{Scope, Section},
    recovery::{Grants, LiveAccess, PageId, PageKey, Policy, Protection, Role},
    shared_copy_acl_guard::{Role as CopyRole, SharedCopy},
    shared_notebook_guard::{
        plan_create_attached, Attachment, Change, CreatePlan, EditPlan, LivePage, Member, Notebook,
        Request, Rights, SearchHit, User,
    },
    sharing::{Upload, UploadTarget},
    uuid_text,
};
use NotesError::{BlobUnavailable, DocumentTooLarge, InvalidRequest, NotFound, PreconditionFailed};

const OWNER: User = User { tenant: 7, id: 11 };
const EDITOR: User = User { tenant: 7, id: 12 };
const READER: User = User { tenant: 7, id: 13 };
const BOOK: Notebook = Notebook {
    scope: Scope {
        owner: OwnerScope {
            tenant: OWNER.tenant,
            owner: OWNER.id,
        },
        notebook_id: [1; 16],
    },
    shared: true,
    acl_version: 0,
};
const SECTION: Section = Section {
    scope: BOOK.scope,
    id: [2; 16],
    password_protected: false,
    protection: Protection::Open,
};
const USAGE: Usage = Usage {
    scope: quota::Scope {
        owner: BOOK.scope.owner,
        notebook_id: BOOK.scope.notebook_id,
        page_id: [3; 16],
    },
    page_files: 0,
    page_bytes: 0,
    notebook_bytes: 32,
};
const LIMITS: Limits = Limits {
    page_bytes: 8,
    notebook_bytes: 40,
};
const CREATE: Request = Request {
    actor: OWNER,
    scope: BOOK.scope,
    page: PageKey {
        owner: OWNER.id,
        section: SECTION.id,
        page: PageId::SharedCopy(USAGE.scope.page_id),
    },
};
const FIRST: quota::Attachment<'static> = quota::Attachment {
    scope: USAGE.scope,
    filename: "agenda.txt",
    content_type: "text/plain",
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    bytes: b"abc",
};
const SECOND: quota::Attachment<'static> = quota::Attachment {
    filename: "minutes.txt",
    sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    bytes: b"hello",
    ..FIRST
};
const FILE: Attachment = Attachment {
    scope: BOOK.scope,
    page: CREATE.page,
    id: [4; 16],
};

fn grant(role: Role, download: bool) -> Change {
    Change::Set {
        rights: Rights { role, download },
        active_and_visible: true,
    }
}

fn access(actor: User, grants: Grants) -> LiveAccess {
    LiveAccess {
        key: CREATE.page,
        actor: actor.id,
        protection: Protection::Open,
        grants,
        policy: Policy::Clear,
        readable_mail: Default::default(),
    }
}

fn page(book: Notebook, member: Option<Member>, access: &LiveAccess) -> LivePage<'_> {
    LivePage {
        notebook: book,
        member,
        copy: SharedCopy {
            notebook: book.scope.notebook_id,
            key: CREATE.page,
            acl_version: book.acl_version,
            max_role: CopyRole::Write,
        },
        access,
        author: Some(OWNER),
    }
}

fn plan_batch(second_size: Option<u64>) -> Result<CreatePlan, NotesError> {
    let mut stored = [(FIRST.sha256, Some(3)), (SECOND.sha256, second_size)].into_iter();
    let result = plan_create_attached(
        BOOK,
        SECTION,
        CREATE,
        USAGE,
        LIMITS,
        &[FIRST, SECOND],
        |target, digest| {
            assert_eq!(target, CREATE);
            let (expected, size) = stored.next().expect("unexpected blob lookup");
            assert_eq!(digest, expected);
            size
        },
    );
    assert_eq!(stored.next(), None);
    result
}

#[test]
fn verified_uploads_have_separate_download_entries() -> Result<(), NotesError> {
    let plan = plan_batch(Some(5))?;
    assert_eq!(plan.target, CREATE);
    assert_eq!(
        plan.attachments.after,
        Usage {
            page_files: 2,
            page_bytes: 8,
            notebook_bytes: 40,
            ..USAGE
        }
    );
    let files = &plan.attachments.files;
    assert_eq!(files.len(), 2);
    for (facts, input) in files.iter().zip([FIRST, SECOND]) {
        assert_eq!(facts.filename, input.filename);
        assert_eq!(facts.sha256, input.sha256);
        assert_eq!(facts.size_bytes, input.bytes.len() as u64);
        assert_eq!(facts.content_type, "application/octet-stream");
    }
    let target = UploadTarget::Section {
        title: "Minutes".into(),
        content: empty_document(),
    };
    Upload::new(&uuid_text(plan.target.page.section), target, files)?;

    let state = BOOK.plan_member(OWNER, 0, READER, None, grant(Role::Reader, true))?;
    let live = access(READER, Grants::from([(READER.id, Role::Reader)]));
    let view = page(state.notebook, state.member, &live);
    let request = Request {
        actor: READER,
        ..plan.target
    };
    let second = Attachment {
        id: [5; 16],
        ..FILE
    };
    let entry = view.entry(request, FILE)?;
    view.download(request, FILE, &entry)?;
    view.download(request, second, &view.entry(request, second)?)?;
    assert_eq!(view.download(request, second, &entry), Err(NotFound));
    let private = Attachment {
        page: PageKey {
            page: PageId::PrivateOriginal(USAGE.scope.page_id),
            ..FILE.page
        },
        ..FILE
    };
    assert_eq!(view.entry(request, private).err(), Some(NotFound));
    assert_eq!(view.download(request, private, &entry), Err(NotFound));
    assert_eq!(view.add_attachment(request), Err(NotFound));
    assert_eq!(view.edit(request), Err(NotFound));
    Ok(())
}

#[test]
fn invalid_batches_never_reach_storage_or_return_partial_plans() {
    let foreign = quota::Attachment {
        scope: quota::Scope {
            page_id: [9; 16],
            ..USAGE.scope
        },
        ..SECOND
    };
    let corrupt = quota::Attachment {
        bytes: b"Hello",
        ..SECOND
    };
    let over = Limits {
        notebook_bytes: 39,
        ..LIMITS
    };
    let protected = Section {
        password_protected: true,
        ..SECTION
    };
    let editor = Request {
        actor: EDITOR,
        ..CREATE
    };
    for (request, section, limits, last, error) in [
        (editor, SECTION, LIMITS, SECOND, NotFound),
        (CREATE, protected, LIMITS, SECOND, NotFound),
        (CREATE, SECTION, LIMITS, foreign, NotFound),
        (CREATE, SECTION, LIMITS, corrupt, InvalidRequest),
        (CREATE, SECTION, over, SECOND, DocumentTooLarge),
    ] {
        let result = plan_create_attached(
            BOOK,
            section,
            request,
            USAGE,
            limits,
            &[FIRST, last],
            |_, _| panic!("storage queried before batch validation"),
        );
        assert_eq!(result.err(), Some(error));
    }
    assert_eq!(plan_batch(None).err(), Some(BlobUnavailable));
    assert_eq!(plan_batch(Some(4)).err(), Some(BlobUnavailable));
}

#[test]
fn membership_changes_require_owner_visibility_and_current_acl() -> Result<(), NotesError> {
    let set = || grant(Role::Editor, true);
    let state = BOOK.plan_member(OWNER, 0, EDITOR, None, set())?;
    let book = state.notebook;
    assert_eq!(book.acl_version, 1);
    assert_eq!(
        book.plan_member(OWNER, 1, EDITOR, state.member, set())?,
        state
    );
    assert_eq!(
        book.plan_member(OWNER, 0, EDITOR, state.member, Change::Revoke),
        Err(PreconditionFailed)
    );
    let foreign = User {
        tenant: 8,
        ..READER
    };
    for (actor, recipient) in [(EDITOR, READER), (OWNER, OWNER), (OWNER, foreign)] {
        assert_eq!(
            book.plan_member(actor, 1, recipient, None, set()),
            Err(NotFound)
        );
    }
    let hidden = Change::Set {
        rights: Rights {
            role: Role::Reader,
            download: true,
        },
        active_and_visible: false,
    };
    assert_eq!(
        book.plan_member(OWNER, 1, READER, None, hidden),
        Err(NotFound)
    );
    Ok(())
}

#[test]
fn file_rights_change_only_for_the_affected_member() -> Result<(), NotesError> {
    let first = BOOK.plan_member(OWNER, 0, READER, None, grant(Role::Reader, true))?;
    let reader = Request {
        actor: READER,
        ..CREATE
    };
    let editor = Request {
        actor: EDITOR,
        ..CREATE
    };
    let mut grants = Grants::from([(READER.id, Role::Reader)]);
    let before = access(READER, grants.clone());
    let saved = page(first.notebook, first.member, &before).entry(reader, FILE)?;

    let added = first
        .notebook
        .plan_member(OWNER, 1, EDITOR, None, grant(Role::Editor, true))?;
    grants.insert(EDITOR.id, Role::Editor);
    let live = access(EDITOR, grants.clone());
    let view = page(added.notebook, added.member, &live);
    view.add_attachment(editor)?;
    let entry = view.entry(editor, FILE)?;
    view.download(editor, FILE, &entry)?;
    assert_eq!(view.download(editor, FILE, &saved), Err(NotFound));

    let reduced =
        added
            .notebook
            .plan_member(OWNER, 2, EDITOR, added.member, grant(Role::Editor, false))?;
    let view = page(reduced.notebook, reduced.member, &live);
    assert_eq!(
        view.edit(editor)?,
        EditPlan {
            owner: OWNER.id,
            author: EDITOR.id
        }
    );
    assert_eq!(view.add_attachment(editor), Err(NotFound));
    assert_eq!(view.entry(editor, FILE).err(), Some(NotFound));
    assert_eq!(view.download(editor, FILE, &entry), Err(NotFound));

    let restored = reduced.notebook.plan_member(
        OWNER,
        3,
        EDITOR,
        reduced.member,
        grant(Role::Editor, true),
    )?;
    let view = page(restored.notebook, restored.member, &live);
    assert_eq!(view.download(editor, FILE, &entry), Err(NotFound));
    view.download(editor, FILE, &view.entry(editor, FILE)?)?;
    let current = access(READER, grants);
    page(restored.notebook, first.member, &current).download(reader, FILE, &saved)
}

#[test]
fn revocation_blocks_reads_search_and_delivery_despite_stale_grants() -> Result<(), NotesError> {
    let state = BOOK.plan_member(OWNER, 0, EDITOR, None, grant(Role::Editor, true))?;
    let live = access(EDITOR, Grants::from([(EDITOR.id, Role::Editor)]));
    let view = page(state.notebook, state.member, &live);
    let request = Request {
        actor: EDITOR,
        ..CREATE
    };
    let hit = SearchHit {
        scope: BOOK.scope,
        source: SearchTarget::SharedCopy(USAGE.scope.page_id),
        text: "Meeting notes",
    };
    assert_eq!(
        view.read(request, |actor, author| {
            assert_eq!((actor, author), (EDITOR, OWNER));
            Some("Chair")
        })?,
        Some("Chair")
    );
    assert_eq!(view.read(request, |_, _| None)?, None);
    assert_eq!(view.snippet(request, hit)?, hit.text);
    let old = view.entry(request, FILE)?;
    let revoked = state
        .notebook
        .plan_member(OWNER, 1, EDITOR, state.member, Change::Revoke)?;
    assert_eq!(revoked.member, None);
    let removed = access(EDITOR, Grants::new());
    for denied in [
        page(revoked.notebook, revoked.member, &live),
        page(revoked.notebook, state.member, &removed),
        page(revoked.notebook, revoked.member, &removed),
    ] {
        assert_eq!(
            denied.read(request, |_, _| panic!("looked up a hidden author")),
            Err(NotFound)
        );
        assert_eq!(denied.snippet(request, hit), Err(NotFound));
        assert_eq!(denied.edit(request), Err(NotFound));
        assert_eq!(denied.add_attachment(request), Err(NotFound));
        assert_eq!(denied.download(request, FILE, &old), Err(NotFound));
    }
    let restored =
        revoked
            .notebook
            .plan_member(OWNER, 2, EDITOR, None, grant(Role::Editor, true))?;
    let view = page(restored.notebook, restored.member, &live);
    assert_eq!(view.download(request, FILE, &old), Err(NotFound));
    view.download(request, FILE, &view.entry(request, FILE)?)
}
