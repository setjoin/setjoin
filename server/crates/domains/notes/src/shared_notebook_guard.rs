//! E04 in-memory checks for direct, internal users after Notes admission.
//! Supply trusted current rows for each operation, including cache hits and
//! delivery. A missing or deleted page has no live row. Neither a plan nor a
//! download entry authorizes a later operation. V018 owns writes and grant IDs.
#![forbid(unsafe_code)]

use crate::attach_quota_guard::{self as quota, AttachmentPlan, Limits, Usage};
use crate::canonical::{NotesError, SEARCH_SNIPPET_MAX, SEARCH_TEXT_BYTES_MAX};
use crate::hierarchy_cycle_guard::Id;
use crate::ink::SearchTarget;
use crate::notebook_share_cap::{Scope, Section};
use crate::recovery::{LiveAccess, PageId, PageKey, Protection, Role};
use crate::shared_copy_acl_guard::{authorize, AccessPath, Role as Required, SharedCopy};
use NotesError::{BlobUnavailable, InvalidRequest, NotFound, PreconditionFailed};

const MAX_AUTHOR_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct User {
    pub tenant: i64,
    pub id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rights {
    pub role: Role,
    pub download: bool,
}

/// Current effective membership for one user. The version is the member's
/// ACL revision at the last effective change, not the notebook's latest one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    pub scope: Scope,
    pub user: User,
    pub rights: Rights,
    pub version: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notebook {
    pub scope: Scope,
    pub shared: bool,
    pub acl_version: i64,
}

pub enum Change {
    Set {
        rights: Rights,
        /// Fresh directory decision for this owner and recipient.
        active_and_visible: bool,
    },
    Revoke,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberPlan {
    pub notebook: Notebook,
    pub member: Option<Member>,
}

impl Notebook {
    fn check(self, actor: User) -> Result<(), NotesError> {
        if !self.shared
            || self.acl_version < 0
            || self.scope.notebook_id == [0; 16]
            || self.scope.owner.owner <= 0
            || actor.tenant <= 0
            || actor.tenant != self.scope.owner.tenant
            || actor.id <= 0
        {
            return Err(NotFound);
        }
        Ok(())
    }

    fn check_member(self, user: User, member: Member) -> Result<(), NotesError> {
        if member.scope != self.scope
            || member.user != user
            || user.id == self.scope.owner.owner
            || !(1..=self.acl_version).contains(&member.version)
        {
            return Err(NotFound);
        }
        Ok(())
    }

    /// Supply the exact current row or confirmed absence. Losing directory
    /// visibility must never prevent the owner from revoking an existing row.
    pub fn plan_member(
        self,
        actor: User,
        expected_acl: i64,
        recipient: User,
        current: Option<Member>,
        change: Change,
    ) -> Result<MemberPlan, NotesError> {
        self.check(actor)?;
        self.check(recipient)?;
        if actor.id != self.scope.owner.owner || actor == recipient {
            return Err(NotFound);
        }
        if let Some(member) = current {
            self.check_member(recipient, member)?;
        }
        let rights = match change {
            Change::Set {
                rights,
                active_and_visible: true,
            } => Some(rights),
            Change::Revoke if current.is_some() => None,
            _ => return Err(NotFound),
        };
        if expected_acl != self.acl_version {
            return Err(PreconditionFailed);
        }
        if current.map(|m| m.rights) == rights {
            return Ok(MemberPlan {
                notebook: self,
                member: current,
            });
        }
        let version = self.acl_version.checked_add(1).ok_or(PreconditionFailed)?;
        Ok(MemberPlan {
            notebook: Self {
                acl_version: version,
                ..self
            },
            member: rights.map(|rights| Member {
                scope: self.scope,
                user: recipient,
                rights,
                version,
            }),
        })
    }
}

/// Actor comes from authentication. The remaining fields only select a page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub actor: User,
    pub scope: Scope,
    pub page: PageKey,
}

/// Independently resolve the page and the actor's current membership together.
/// Only the owner uses None on a successful read.
pub struct LivePage<'a> {
    pub notebook: Notebook,
    pub member: Option<Member>,
    pub copy: SharedCopy,
    pub access: &'a LiveAccess,
    /// Persisted page author, absent after account deletion.
    pub author: Option<User>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct EditPlan {
    pub owner: i64,
    pub author: i64,
}

/// Canonical text and provenance of a candidate search result.
#[derive(Clone, Copy)]
pub struct SearchHit<'a> {
    pub scope: Scope,
    pub source: SearchTarget,
    pub text: &'a str,
}

/// Live attachment row, scoped independently of any old download entry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attachment {
    pub scope: Scope,
    pub page: PageKey,
    pub id: Id,
}

#[derive(Eq, PartialEq)]
pub struct DownloadEntry {
    request: Request,
    attachment: Id,
    member_version: Option<i64>,
}

impl LivePage<'_> {
    fn require(&self, request: Request, required: Required) -> Result<(), NotesError> {
        let Request { actor, scope, page } = request;
        self.notebook.check(actor)?;
        if scope != self.notebook.scope
            || scope.notebook_id != self.copy.notebook
            || scope.owner.owner != page.owner
            || page != self.copy.key
            || self.copy.acl_version != self.notebook.acl_version
            || self.access.actor != actor.id
        {
            return Err(NotFound);
        }
        authorize(self.copy, self.access, AccessPath::Direct, required)?;
        if let Some(member) = self.member {
            self.notebook.check_member(actor, member)?;
            if self.access.grants.get(&actor.id) != Some(&member.rights.role) {
                return Err(NotFound);
            }
        } else if actor.id != page.owner {
            return Err(NotFound);
        }
        Ok(())
    }

    /// Resolve a label only for the actual author visible to this actor.
    /// Hidden and deleted authors have no label or fallback identifier.
    pub fn read<'a>(
        &self,
        request: Request,
        visible_name: impl FnOnce(User, User) -> Option<&'a str>,
    ) -> Result<Option<&'a str>, NotesError> {
        self.require(request, Required::Read)?;
        let Some(author) = self.author else {
            return Ok(None);
        };
        self.notebook.check(author)?;
        Ok(visible_name(request.actor, author).filter(|name| {
            name.len() <= MAX_AUTHOR_BYTES
                && !name.trim().is_empty()
                && !name.chars().any(char::is_control)
        }))
    }

    /// Supply canonical text from this live page only. A private original
    /// or mail reference cannot contribute even when its UUID coincides.
    pub fn snippet(&self, request: Request, hit: SearchHit<'_>) -> Result<String, NotesError> {
        self.require(request, Required::Read)?;
        let PageId::SharedCopy(id) = request.page.page else {
            return Err(NotFound);
        };
        if hit.scope != request.scope || hit.source != SearchTarget::SharedCopy(id) {
            return Err(NotFound);
        }
        if hit.text.len() > SEARCH_TEXT_BYTES_MAX {
            return Err(InvalidRequest);
        }
        Ok(hit.text.chars().take(SEARCH_SNIPPET_MAX).collect())
    }

    pub fn edit(&self, request: Request) -> Result<EditPlan, NotesError> {
        self.require(request, Required::Write)?;
        Ok(EditPlan {
            owner: request.page.owner,
            author: request.actor.id,
        })
    }

    fn require_files(&self, request: Request, required: Required) -> Result<(), NotesError> {
        self.require(request, required)?;
        if self.member.is_some_and(|m| !m.rights.download) {
            return Err(NotFound);
        }
        Ok(())
    }

    pub fn add_attachment(&self, request: Request) -> Result<(), NotesError> {
        self.require_files(request, Required::Write)
    }

    pub fn entry(&self, request: Request, file: Attachment) -> Result<DownloadEntry, NotesError> {
        self.require_files(request, Required::Read)?;
        if file.scope != request.scope || file.page != request.page || file.id == [0; 16] {
            return Err(NotFound);
        }
        Ok(DownloadEntry {
            request,
            attachment: file.id,
            member_version: self.member.map(|m| m.version),
        })
    }

    /// Resolve again before delivery. Re-granting identical rights cannot
    /// restore a previous entry, even when the attachment is unchanged.
    pub fn download(
        &self,
        request: Request,
        file: Attachment,
        entry: &DownloadEntry,
    ) -> Result<(), NotesError> {
        if &self.entry(request, file)? != entry {
            return Err(NotFound);
        }
        Ok(())
    }
}

#[must_use]
pub struct CreatePlan {
    pub target: Request,
    pub attachments: AttachmentPlan,
}

/// For a fresh page in an eligible non-default section, verify the whole
/// batch before returning a single publication plan. Look up the live size
/// only for promoted, GC-safe objects uploaded by this actor in this scope.
/// The reducer must repeat these checks under lock before creating the page.
pub fn plan_create_attached(
    notebook: Notebook,
    section: Section,
    request: Request,
    usage: Usage,
    limits: Limits,
    files: &[quota::Attachment<'_>],
    mut stored_size: impl FnMut(Request, &str) -> Option<u64>,
) -> Result<CreatePlan, NotesError> {
    notebook.check(request.actor)?;
    if request.scope != notebook.scope
        || request.actor.id != notebook.scope.owner.owner
        || request.page.owner != request.actor.id
        || section.scope != notebook.scope
        || request.page.section == [0; 16]
        || section.id != request.page.section
        || section.protection != Protection::Open
        || section.password_protected
        || request.page.page != PageId::SharedCopy(usage.scope.page_id)
        || usage.scope.owner != notebook.scope.owner
        || usage.scope.notebook_id != notebook.scope.notebook_id
        || usage.page_files != 0
        || usage.page_bytes != 0
    {
        return Err(NotFound);
    }
    let plan = quota::plan_attachments(notebook.scope.owner, usage, limits, files)?;
    for file in &plan.files {
        if stored_size(request, &file.sha256) != Some(file.size_bytes) {
            return Err(BlobUnavailable);
        }
    }
    Ok(CreatePlan {
        target: request,
        attachments: plan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::FILES_MAX;
    use crate::hierarchy_cycle_guard::OwnerScope;
    use crate::recovery::{Grants, Policy};

    const OWNER: User = User { tenant: 1, id: 2 };
    const PEER: User = User { tenant: 1, id: 3 };
    const SCOPE: Scope = Scope {
        owner: OwnerScope {
            tenant: OWNER.tenant,
            owner: OWNER.id,
        },
        notebook_id: [4; 16],
    };
    const OTHER: Scope = Scope {
        notebook_id: [9; 16],
        ..SCOPE
    };
    const BOOK: Notebook = Notebook {
        scope: SCOPE,
        shared: true,
        acl_version: 0,
    };
    const KEY: PageKey = PageKey {
        owner: OWNER.id,
        section: [5; 16],
        page: PageId::SharedCopy([6; 16]),
    };
    const REQUEST: Request = Request {
        actor: PEER,
        scope: SCOPE,
        page: KEY,
    };
    const DIRECT: Request = Request {
        actor: OWNER,
        ..REQUEST
    };
    const FILE: Attachment = Attachment {
        scope: SCOPE,
        page: KEY,
        id: [7; 16],
    };
    const HIT: SearchHit<'static> = SearchHit {
        scope: SCOPE,
        source: SearchTarget::SharedCopy([6; 16]),
        text: "shared text",
    };
    const EDITOR: Rights = Rights {
        role: Role::Editor,
        download: true,
    };

    fn set(rights: Rights) -> Change {
        Change::Set {
            rights,
            active_and_visible: true,
        }
    }

    fn access(actor: User, role: Option<Role>) -> LiveAccess {
        LiveAccess {
            key: KEY,
            actor: actor.id,
            protection: Protection::Open,
            grants: role
                .map(|r| Grants::from([(PEER.id, r)]))
                .unwrap_or_default(),
            policy: Policy::Clear,
            readable_mail: Default::default(),
        }
    }

    fn page(state: MemberPlan, access: &LiveAccess) -> LivePage<'_> {
        LivePage {
            notebook: state.notebook,
            member: state.member,
            copy: SharedCopy {
                notebook: SCOPE.notebook_id,
                key: KEY,
                acl_version: state.notebook.acl_version,
                max_role: Required::Write,
            },
            access,
            author: Some(OWNER),
        }
    }

    #[test]
    fn only_owner_can_set_an_eligible_internal_member_at_the_current_acl() {
        for (actor, recipient) in [
            (PEER, OWNER),
            (OWNER, OWNER),
            (User { tenant: 2, ..OWNER }, PEER),
            (OWNER, User { tenant: 2, ..PEER }),
            (OWNER, User { id: 0, ..PEER }),
        ] {
            assert_eq!(
                BOOK.plan_member(actor, 0, recipient, None, set(EDITOR)),
                Err(NotFound)
            );
        }
        let hidden = Change::Set {
            rights: EDITOR,
            active_and_visible: false,
        };
        assert_eq!(
            BOOK.plan_member(OWNER, 0, PEER, None, hidden),
            Err(NotFound)
        );
        assert_eq!(
            BOOK.plan_member(OWNER, 0, PEER, None, Change::Revoke),
            Err(NotFound)
        );
        let private = Notebook {
            shared: false,
            ..BOOK
        };
        assert_eq!(
            private.plan_member(OWNER, 0, PEER, None, set(EDITOR)),
            Err(NotFound)
        );
        assert_eq!(
            BOOK.plan_member(OWNER, 1, PEER, None, set(EDITOR)),
            Err(PreconditionFailed)
        );
        let full = Notebook {
            acl_version: i64::MAX,
            ..BOOK
        };
        assert_eq!(
            full.plan_member(OWNER, i64::MAX, PEER, None, set(EDITOR)),
            Err(PreconditionFailed)
        );
    }

    #[test]
    fn file_rights_are_independent_of_editing_and_author_visibility() -> Result<(), NotesError> {
        for role in [Role::Reader, Role::Editor] {
            for download in [false, true] {
                let rights = Rights { role, download };
                let granted = BOOK.plan_member(OWNER, 0, PEER, None, set(rights))?;
                let live = access(PEER, Some(role));
                let mut view = page(granted, &live);
                assert_eq!(
                    view.read(REQUEST, |actor, author| {
                        assert_eq!((actor, author), (PEER, OWNER));
                        Some("Author A")
                    })?,
                    Some("Author A")
                );
                assert_eq!(view.read(REQUEST, |_, _| None)?, None);
                view.author = None;
                assert_eq!(view.read(REQUEST, |_, _| Some("unrelated"))?, None);
                assert_eq!(view.snippet(REQUEST, HIT)?, HIT.text);
                if role == Role::Reader {
                    assert_eq!(view.edit(REQUEST), Err(NotFound));
                } else {
                    assert_eq!(
                        view.edit(REQUEST)?,
                        EditPlan {
                            owner: OWNER.id,
                            author: PEER.id
                        }
                    );
                }
                assert_eq!(view.entry(REQUEST, FILE).is_ok(), download);
                assert_eq!(
                    view.add_attachment(REQUEST).is_ok(),
                    download && role == Role::Editor
                );
            }
        }
        Ok(())
    }

    #[test]
    fn revocation_closes_all_surfaces_and_invalidates_old_entries() -> Result<(), NotesError> {
        let grant = BOOK.plan_member(OWNER, 0, PEER, None, set(EDITOR))?;
        let live = access(PEER, Some(Role::Editor));
        let view = page(grant, &live);
        let old = view.entry(REQUEST, FILE)?;
        view.download(REQUEST, FILE, &old)?;
        let same = grant
            .notebook
            .plan_member(OWNER, 1, PEER, grant.member, set(EDITOR))?;
        assert_eq!(same, grant);
        let revoked = grant
            .notebook
            .plan_member(OWNER, 1, PEER, grant.member, Change::Revoke)?;
        assert_eq!(revoked.notebook.acl_version, 2);
        assert_eq!(revoked.member, None);
        let removed = access(PEER, None);
        // Either side may still have a stale row while projections catch up.
        for denied in [
            page(revoked, &removed),
            page(revoked, &live),
            page(grant, &removed),
        ] {
            assert_eq!(denied.read(REQUEST, |_, _| Some("hidden")), Err(NotFound));
            assert_eq!(denied.snippet(REQUEST, HIT), Err(NotFound));
            assert_eq!(denied.edit(REQUEST), Err(NotFound));
            assert_eq!(denied.download(REQUEST, FILE, &old), Err(NotFound));
        }
        let restored = revoked
            .notebook
            .plan_member(OWNER, 2, PEER, None, set(EDITOR))?;
        let now = page(restored, &live);
        assert_eq!(now.download(REQUEST, FILE, &old), Err(NotFound));
        now.download(REQUEST, FILE, &now.entry(REQUEST, FILE)?)
    }

    #[test]
    fn removing_file_access_preserves_editing_but_rotates_the_entry() -> Result<(), NotesError> {
        let grant = BOOK.plan_member(OWNER, 0, PEER, None, set(EDITOR))?;
        let live = access(PEER, Some(Role::Editor));
        let old = page(grant, &live).entry(REQUEST, FILE)?;
        let edit_only = Rights {
            download: false,
            ..EDITOR
        };
        let reduced = grant
            .notebook
            .plan_member(OWNER, 1, PEER, grant.member, set(edit_only))?;
        let view = page(reduced, &live);
        view.edit(REQUEST)?;
        assert_eq!(view.download(REQUEST, FILE, &old), Err(NotFound));
        let restored = reduced
            .notebook
            .plan_member(OWNER, 2, PEER, reduced.member, set(EDITOR))?;
        assert_eq!(
            page(restored, &live).download(REQUEST, FILE, &old),
            Err(NotFound)
        );
        Ok(())
    }

    #[test]
    fn role_downgrade_requires_a_new_entry_even_with_download_rights() -> Result<(), NotesError> {
        let grant = BOOK.plan_member(OWNER, 0, PEER, None, set(EDITOR))?;
        let editor = access(PEER, Some(Role::Editor));
        let old = page(grant, &editor).entry(REQUEST, FILE)?;
        let reader = Rights {
            role: Role::Reader,
            download: true,
        };
        let reduced = grant
            .notebook
            .plan_member(OWNER, 1, PEER, grant.member, set(reader))?;
        let live = access(PEER, Some(Role::Reader));
        let view = page(reduced, &live);
        assert_eq!(view.edit(REQUEST), Err(NotFound));
        assert_eq!(view.download(REQUEST, FILE, &old), Err(NotFound));
        view.download(REQUEST, FILE, &view.entry(REQUEST, FILE)?)
    }

    #[test]
    fn labels_and_snippets_respect_byte_and_character_limits() -> Result<(), NotesError> {
        let grant = BOOK.plan_member(OWNER, 0, PEER, None, set(EDITOR))?;
        let live = access(PEER, Some(Role::Editor));
        let view = page(grant, &live);
        let oversized = "a".repeat(MAX_AUTHOR_BYTES + 1);
        for name in [" ", "a\nb", oversized.as_str()] {
            assert_eq!(view.read(REQUEST, |_, _| Some(name))?, None);
        }
        let text = "页".repeat(SEARCH_SNIPPET_MAX + 1);
        let snippet = view.snippet(REQUEST, SearchHit { text: &text, ..HIT })?;
        assert_eq!(snippet, "页".repeat(SEARCH_SNIPPET_MAX));
        let text = "x".repeat(SEARCH_TEXT_BYTES_MAX + 1);
        assert_eq!(
            view.snippet(REQUEST, SearchHit { text: &text, ..HIT }),
            Err(InvalidRequest)
        );
        Ok(())
    }

    #[test]
    fn page_ceiling_lock_and_live_grant_must_all_agree() -> Result<(), NotesError> {
        let grant = BOOK.plan_member(OWNER, 0, PEER, None, set(EDITOR))?;
        let mut live = access(PEER, Some(Role::Editor));
        let mut view = page(grant, &live);
        view.copy.max_role = Required::Read;
        assert_eq!(view.edit(REQUEST), Err(NotFound));
        view.copy.acl_version = 0;
        assert_eq!(view.snippet(REQUEST, HIT), Err(NotFound));
        live.protection = Protection::Locked;
        assert_eq!(page(grant, &live).snippet(REQUEST, HIT), Err(NotFound));
        let reader = access(PEER, Some(Role::Reader));
        assert!(page(grant, &reader).entry(REQUEST, FILE).is_err());
        Ok(())
    }

    #[test]
    fn entries_and_previews_cannot_cross_actor_page_notebook_or_source() -> Result<(), NotesError> {
        let grant = BOOK.plan_member(OWNER, 0, PEER, None, set(EDITOR))?;
        let live = access(PEER, Some(Role::Editor));
        let view = page(grant, &live);
        let old = view.entry(REQUEST, FILE)?;
        let other_page = PageKey {
            page: PageId::SharedCopy([8; 16]),
            ..KEY
        };
        for request in [
            DIRECT,
            Request {
                actor: User { tenant: 2, ..PEER },
                ..REQUEST
            },
            Request {
                scope: OTHER,
                ..REQUEST
            },
            Request {
                page: other_page,
                ..REQUEST
            },
        ] {
            assert_eq!(view.snippet(request, HIT), Err(NotFound));
            assert_eq!(view.download(request, FILE, &old), Err(NotFound));
        }
        for file in [
            Attachment {
                id: [8; 16],
                ..FILE
            },
            Attachment {
                page: other_page,
                ..FILE
            },
            Attachment {
                scope: OTHER,
                ..FILE
            },
        ] {
            assert_eq!(view.download(REQUEST, file, &old), Err(NotFound));
        }
        for source in [
            SearchTarget::PrivateOriginal([6; 16]),
            SearchTarget::EmailReference([6; 16]),
            SearchTarget::SharedCopy([8; 16]),
        ] {
            assert_eq!(
                view.snippet(REQUEST, SearchHit { source, ..HIT }),
                Err(NotFound)
            );
        }
        assert_eq!(
            view.snippet(
                REQUEST,
                SearchHit {
                    scope: OTHER,
                    ..HIT
                }
            ),
            Err(NotFound)
        );
        let owner = access(OWNER, None);
        let direct = page(
            MemberPlan {
                notebook: grant.notebook,
                member: None,
            },
            &owner,
        );
        assert_eq!(direct.download(DIRECT, FILE, &old), Err(NotFound));
        direct.download(DIRECT, FILE, &direct.entry(DIRECT, FILE)?)
    }

    #[test]
    fn attached_creation_returns_only_a_complete_owner_batch() -> Result<(), NotesError> {
        let section = Section {
            scope: SCOPE,
            id: KEY.section,
            protection: Protection::Open,
            password_protected: false,
        };
        let usage = Usage {
            scope: quota::Scope {
                owner: SCOPE.owner,
                notebook_id: SCOPE.notebook_id,
                page_id: [6; 16],
            },
            page_files: 0,
            page_bytes: 0,
            notebook_bytes: 12,
        };
        let limits = Limits {
            page_bytes: 6,
            notebook_bytes: 18,
        };
        let file = quota::Attachment {
            scope: usage.scope,
            filename: "a.txt",
            content_type: "text/plain",
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            bytes: b"abc",
        };
        let batch = [
            file,
            quota::Attachment {
                filename: "b.txt",
                ..file
            },
        ];
        for last in [None, Some(2)] {
            let mut sizes = [Some(3), last].into_iter();
            let result =
                plan_create_attached(BOOK, section, DIRECT, usage, limits, &batch, |_, _| {
                    sizes.next().flatten()
                });
            assert_eq!(result.err(), Some(BlobUnavailable));
            assert_eq!(sizes.next(), None);
        }
        let plan = plan_create_attached(
            BOOK,
            section,
            DIRECT,
            usage,
            limits,
            &batch,
            |target, digest| {
                assert_eq!(target, DIRECT);
                assert_eq!(digest, file.sha256);
                Some(3)
            },
        )?;
        assert_eq!(plan.target, DIRECT);
        assert_eq!(plan.attachments.files.len(), 2);
        assert_eq!(plan.attachments.after.notebook_bytes, 18);
        let failure = |request, files: &[quota::Attachment<'_>]| {
            plan_create_attached(BOOK, section, request, usage, limits, files, |_, _| Some(3)).err()
        };
        assert_eq!(failure(DIRECT, &[]), Some(InvalidRequest));
        assert_eq!(
            failure(DIRECT, &[file; FILES_MAX + 1]),
            Some(NotesError::DocumentTooLarge)
        );
        assert_eq!(failure(REQUEST, &batch), Some(NotFound));
        let wrong_section = PageKey {
            section: [8; 16],
            ..KEY
        };
        assert_eq!(
            failure(
                Request {
                    page: wrong_section,
                    ..DIRECT
                },
                &batch
            ),
            Some(NotFound)
        );
        Ok(())
    }
}
