//! E05 Stage A. Plan one insert from a committed private Quick Note. Load fresh
//! snapshots after Notes admission. The eventual writer must recheck access,
//! revisions and ID uniqueness atomically and keep provenance owner-only.
#![forbid(unsafe_code)]

use crate::canonical::{self, NotesError, CONTENT_BYTES_MAX, TITLE_MAX};
use crate::hierarchy_cycle_guard::{Id, OwnerScope};
use crate::recovery::{PageId, PageKey};
use crate::section_move_acl_guard::WriteGrant;
use crate::section_move_guard::NotebookVersion;
use crate::shared_copy_acl_guard as acl;
use serde_json::Value;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::json::parse_json;

/// Supply a live structural grant for this request only. Missing, read-only,
/// revoked or policy-blocked access must resolve to None.
pub struct Access {
    actor: OwnerScope,
    write: Option<WriteGrant>,
}

impl Access {
    pub fn from_principal(
        user: &UserPrincipal,
        write: Option<WriteGrant>,
    ) -> Result<Self, NotesError> {
        if user.is_guest() || user.impersonator().is_some() || user.agent_grant_id().is_some() {
            return Err(NotesError::NotFound);
        }
        Ok(Self {
            actor: OwnerScope {
                tenant: user.domain_id().ok_or(NotesError::NotFound)?,
                owner: user.user().get(),
            },
            write,
        })
    }
}

/// Trusted head. Put local tags in `source.page.personal_tags`. Only explicitly
/// publishable categories belong in `page_tags`. Never overlay a draft on the head.
pub struct StickyNote<'a> {
    pub tenant_id: i64,
    pub source: acl::Source<'a>,
    pub deleted: bool,
    pub title: &'a str,
    pub content_json: &'a [u8],
    pub local_draft: Option<&'a [u8]>,
}

pub struct Target {
    pub tenant_id: i64,
    pub destination: acl::Destination,
    /// Fresh ID supplied by the writer. Never update an existing page.
    pub new_page_id: Id,
}

/// Only the confirmed selection comes from the caller.
pub struct CopyRequest {
    pub source_notebook: Id,
    pub target_notebook: Id,
    pub copy: acl::CopyRequest,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Provenance {
    pub tenant_id: i64,
    pub notebook_id: Id,
    pub source: PageKey,
    pub revision: i64,
}

/// The complete destination projection. No backlink, draft or mail reference.
#[derive(Eq, PartialEq)]
pub struct SharedPage {
    pub tenant_id: i64,
    pub target: acl::SharedCopy,
    pub title: String,
    pub content: Value,
    pub tags: Vec<String>,
}

/// Keep the two snapshots bound together and expose only shared borrows.
#[must_use]
#[derive(Eq, PartialEq)]
pub struct CopyPlan {
    provenance: Provenance,
    page: SharedPage,
}

impl CopyPlan {
    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }

    pub fn page(&self) -> &SharedPage {
        &self.page
    }
}

pub fn plan_note_share_copy(
    access: &Access,
    note: &StickyNote<'_>,
    target: &Target,
    request: &CopyRequest,
) -> Result<CopyPlan, NotesError> {
    let actor = access.actor;
    let source = &note.source;
    let dest = &target.destination;
    let PageId::PrivateOriginal(id) = source.page.key.page else {
        return Err(NotesError::NotFound);
    };
    let required = WriteGrant {
        actor,
        notebook: NotebookVersion {
            id: dest.notebook,
            acl_version: dest.acl_version,
        },
    };
    if actor.tenant <= 0
        || note.tenant_id != actor.tenant
        || target.tenant_id != actor.tenant
        || access.write != Some(required)
        || note.deleted
        || request.source_notebook != source.notebook
        || request.target_notebook != dest.notebook
        || target.new_page_id == [0; 16]
        || target.new_page_id == id
    {
        return Err(NotesError::NotFound);
    }
    // Check both owners, section locks, confirmation and live revisions before
    // decoding any private content. The recipient ceiling cannot grant a write.
    let metadata = acl::plan_shared_copy(actor.owner, source, dest, &request.copy)?;
    if note.title.len() > TITLE_MAX * 4 || note.content_json.len() > CONTENT_BYTES_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    let title = canonical::normalize_title(note.title)?;
    if title != note.title {
        return Err(NotesError::InvalidTitle);
    }
    let content = parse_json(note.content_json).map_err(|_| NotesError::InvalidDocument)?;
    canonical::validate_content(&content)?;
    canonical::search_text(&content)?;

    Ok(CopyPlan {
        provenance: Provenance {
            tenant_id: note.tenant_id,
            notebook_id: source.notebook,
            source: source.page.key,
            revision: source.page.revision,
        },
        page: SharedPage {
            tenant_id: target.tenant_id,
            target: acl::SharedCopy {
                notebook: dest.notebook,
                key: PageKey {
                    owner: dest.owner,
                    section: dest.section,
                    page: PageId::SharedCopy(target.new_page_id),
                },
                acl_version: dest.acl_version,
                max_role: metadata.max_role,
            },
            title,
            content,
            tags: metadata.tags,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_tag_acl_index::PageTags;
    use crate::recovery::Protection;
    use crate::stage_b_guard::{authorize_copy, Resource, TransferGrants};
    use acl::Role;

    const OWNER: OwnerScope = OwnerScope {
        tenant: 7,
        owner: 11,
    };
    const NOTE: StickyNote<'static> = StickyNote {
        tenant_id: OWNER.tenant,
        source: acl::Source {
            notebook: [1; 16],
            page: PageTags {
                key: PageKey {
                    owner: OWNER.owner,
                    section: [2; 16],
                    page: PageId::PrivateOriginal([3; 16]),
                },
                revision: 9,
                page_tags: &["Team"],
                personal_tags: &["Private"],
                mail_refs: &[[4; 16]],
            },
            protection: Protection::Open,
            max_role: Role::Owner,
        },
        deleted: false,
        title: "Agenda",
        content_json: concat!(
            r#"{"type":"doc","content":[{"type":"paragraph","#,
            r#""content":[{"type":"text","text":"Saved"}]}]}"#
        )
        .as_bytes(),
        local_draft: Some(b"Unpublished"),
    };
    const TARGET: Target = Target {
        tenant_id: OWNER.tenant,
        destination: acl::Destination {
            notebook: [5; 16],
            section: [6; 16],
            owner: OWNER.owner,
            shared: true,
            acl_version: 2,
            protection: Protection::Open,
        },
        new_page_id: [7; 16],
    };
    const WRITE: WriteGrant = WriteGrant {
        actor: OWNER,
        notebook: NotebookVersion {
            id: TARGET.destination.notebook,
            acl_version: TARGET.destination.acl_version,
        },
    };
    const ACCESS: Access = Access {
        actor: OWNER,
        write: Some(WRITE),
    };
    const REQUEST: CopyRequest = CopyRequest {
        source_notebook: NOTE.source.notebook,
        target_notebook: TARGET.destination.notebook,
        copy: acl::CopyRequest {
            confirmed: true,
            source_page: [3; 16],
            source_revision: NOTE.source.page.revision,
            target_section: TARGET.destination.section,
            expected_acl_version: TARGET.destination.acl_version,
            max_role: Role::Write,
        },
    };

    #[test]
    fn stage_b_requires_live_space_and_explicit_confirmation_even_without_files() {
        let check = |access: &Access, target: Option<&Target>, request: &CopyRequest| {
            authorize_copy(access, &NOTE, target, request, &[], None).err()
        };
        assert_eq!(check(&ACCESS, None, &REQUEST), Some(NotesError::NotFound));
        let revoked = Access {
            write: None,
            ..ACCESS
        };
        assert_eq!(
            check(&revoked, Some(&TARGET), &REQUEST),
            Some(NotesError::NotFound)
        );
        let mut unconfirmed = REQUEST;
        unconfirmed.copy.confirmed = false;
        let mut stale = REQUEST;
        stale.copy.expected_acl_version -= 1;
        for request in [unconfirmed, stale] {
            assert_eq!(
                check(&ACCESS, Some(&TARGET), &request),
                Some(NotesError::PreconditionFailed)
            );
        }
    }

    #[test]
    fn stage_b_transfers_only_selected_resources_under_the_exact_grant() -> Result<(), NotesError> {
        let publish = |selected: &[Resource], grants: Option<&TransferGrants<'_>>| {
            authorize_copy(&ACCESS, &NOTE, Some(&TARGET), &REQUEST, selected, grants)
        };
        let plain = publish(&[], None)?;
        assert!(plain.transfers().is_empty());
        let file = Resource::Attachment([8; 16]);
        let hidden = Resource::HiddenReference([8; 16]);
        let mut grants = TransferGrants {
            source: Provenance {
                tenant_id: OWNER.tenant,
                notebook_id: NOTE.source.notebook,
                source: NOTE.source.page.key,
                revision: NOTE.source.page.revision,
            },
            source_digest: plain.source_digest(),
            target: plain.copy().page().target,
            allowed: &[file],
        };
        for selection in [&[file][..], &[hidden], &[file, hidden]] {
            assert_eq!(publish(selection, None).err(), Some(NotesError::NotFound));
        }
        for selection in [[file, hidden], [file, file]] {
            assert_eq!(
                publish(&selection, Some(&grants)).err(),
                Some(NotesError::NotFound)
            );
        }
        let allowed = [file, hidden];
        grants.allowed = &allowed;
        assert_eq!(publish(&allowed, Some(&grants))?.transfers().len(), 2);
        let plan = publish(&[hidden], Some(&grants))?;
        assert_eq!(
            plan.transfers().iter().copied().collect::<Vec<_>>(),
            [hidden]
        );
        assert_eq!(plan.source_digest(), plain.source_digest());
        assert_eq!(plan.copy().provenance(), &grants.source);
        assert!(publish(&[], Some(&grants))?.transfers().is_empty());
        grants.target.acl_version += 1;
        assert_eq!(
            publish(&[file], Some(&grants)).err(),
            Some(NotesError::NotFound)
        );
        grants.target = plain.copy().page().target;
        grants.source_digest[0] ^= 1;
        assert_eq!(
            publish(&[file], Some(&grants)).err(),
            Some(NotesError::NotFound)
        );
        Ok(())
    }

    #[test]
    fn stage_b_hashes_saved_fields_and_excludes_local_state() -> Result<(), NotesError> {
        let hash = |note: &StickyNote<'_>| {
            authorize_copy(&ACCESS, note, Some(&TARGET), &REQUEST, &[], None)
                .map(|plan| plan.source_digest())
        };
        assert_eq!(
            hash(&NOTE)?,
            [
                0x74, 0x61, 0xe0, 0xcb, 0x1b, 0xab, 0xf3, 0x6f, 0x82, 0xa7, 0xee, 0xd5, 0x57, 0xf1,
                0x63, 0x45, 0x8b, 0x75, 0xa9, 0x4f, 0x50, 0x0b, 0xc5, 0x87, 0x88, 0x00, 0x1d, 0x6d,
                0x81, 0xbe, 0xd9, 0x58
            ]
        );
        let mut note = NOTE;
        note.local_draft = None;
        note.source.page.personal_tags = &[];
        note.source.page.mail_refs = &[];
        assert_eq!(hash(&note)?, hash(&NOTE)?);
        note.content_json = br#"{"type":"doc","content":[]}"#;
        assert_ne!(hash(&note)?, hash(&NOTE)?);
        Ok(())
    }

    #[test]
    fn plan_leaves_the_original_intact_and_owns_the_copy() -> Result<(), NotesError> {
        let mut saved = NOTE.content_json.to_vec();
        let note = StickyNote {
            content_json: &saved,
            ..NOTE
        };
        let plan = plan_note_share_copy(&ACCESS, &note, &TARGET, &REQUEST)?;
        assert_eq!(note.content_json, NOTE.content_json);
        assert_eq!(note.title, NOTE.title);
        assert_eq!(note.source.page.revision, 9);
        assert_eq!(note.local_draft, NOTE.local_draft);
        assert_eq!(note.source.page.personal_tags, &["Private"]);
        assert!(!note.deleted);

        saved.clear();
        assert_eq!(
            plan.provenance(),
            &Provenance {
                tenant_id: OWNER.tenant,
                notebook_id: NOTE.source.notebook,
                source: NOTE.source.page.key,
                revision: 9,
            }
        );
        let page = plan.page();
        assert_eq!(page.tenant_id, OWNER.tenant);
        assert_eq!(page.target.notebook, TARGET.destination.notebook);
        assert_eq!(page.target.key.owner, OWNER.owner);
        assert_eq!(page.target.key.section, TARGET.destination.section);
        assert_eq!(page.target.key.page, PageId::SharedCopy(TARGET.new_page_id));
        assert_eq!(page.target.acl_version, 2);
        assert_eq!(page.target.max_role, Role::Write);
        assert_eq!(page.title, "Agenda");
        assert_eq!(canonical::search_text(&page.content)?, "Saved");
        assert_eq!(page.tags, ["Team"]);
        Ok(())
    }

    #[test]
    fn local_state_cannot_influence_content_or_provenance() -> Result<(), NotesError> {
        let plan = plan_note_share_copy(&ACCESS, &NOTE, &TARGET, &REQUEST)?;
        let mut note = NOTE;
        note.source.page.personal_tags = &["\0"; canonical::CATEGORY_MAX + 1];
        note.source.page.mail_refs = &[[0; 16]];
        note.local_draft = Some(b"\xff");
        assert!(plan == plan_note_share_copy(&ACCESS, &note, &TARGET, &REQUEST)?);
        note.source.page.revision += 1;
        let mut request = REQUEST;
        request.copy.source_revision += 1;
        let later = plan_note_share_copy(&ACCESS, &note, &TARGET, &request)?;
        assert!(plan.page() == later.page());
        assert_ne!(plan.provenance(), later.provenance());
        Ok(())
    }

    #[test]
    fn read_only_or_misbound_grants_fail_before_private_content_is_decoded() {
        let mut note = NOTE;
        note.content_json = b"invalid";
        let mut foreign = WRITE;
        foreign.actor.tenant += 1;
        let mut other_user = WRITE;
        other_user.actor.owner += 1;
        let mut other_book = WRITE;
        other_book.notebook.id = [8; 16];
        let mut stale = WRITE;
        stale.notebook.acl_version -= 1;
        for write in [
            None,
            Some(foreign),
            Some(other_user),
            Some(other_book),
            Some(stale),
        ] {
            let access = Access { write, ..ACCESS };
            assert_eq!(
                plan_note_share_copy(&access, &note, &TARGET, &REQUEST).err(),
                Some(NotesError::NotFound)
            );
        }
    }

    #[test]
    fn both_snapshots_must_belong_to_the_verified_tenant_and_owner() {
        for tenant_id in [0, 8] {
            let note = StickyNote { tenant_id, ..NOTE };
            let target = Target {
                tenant_id,
                ..TARGET
            };
            for (source, dest) in [(&note, &TARGET), (&NOTE, &target), (&note, &target)] {
                assert_eq!(
                    plan_note_share_copy(&ACCESS, source, dest, &REQUEST).err(),
                    Some(NotesError::NotFound)
                );
            }
        }
        let mut note = NOTE;
        note.source.page.key.owner += 1;
        let mut target = TARGET;
        target.destination.owner += 1;
        for (source, dest) in [(&note, &TARGET), (&NOTE, &target), (&note, &target)] {
            assert_eq!(
                plan_note_share_copy(&ACCESS, source, dest, &REQUEST).err(),
                Some(NotesError::NotFound)
            );
        }
    }

    #[test]
    fn only_a_live_private_original_can_create_a_distinct_shared_page() {
        let denied = |note: &StickyNote<'_>, target: &Target| {
            assert_eq!(
                plan_note_share_copy(&ACCESS, note, target, &REQUEST).err(),
                Some(NotesError::NotFound)
            );
        };
        let mut note = NOTE;
        note.source.page.key.page = PageId::SharedCopy(REQUEST.copy.source_page);
        note.source.max_role = Role::Write;
        denied(&note, &TARGET);
        denied(
            &StickyNote {
                deleted: true,
                ..NOTE
            },
            &TARGET,
        );
        let mut locked = NOTE;
        locked.source.protection = Protection::UnlockedFor(12);
        denied(&locked, &TARGET);
        let mut private = TARGET;
        private.destination.shared = false;
        denied(&NOTE, &private);
        let mut locked = TARGET;
        locked.destination.protection = Protection::Locked;
        denied(&NOTE, &locked);
        for new_page_id in [[0; 16], REQUEST.copy.source_page] {
            denied(
                &NOTE,
                &Target {
                    new_page_id,
                    ..TARGET
                },
            );
        }
    }

    #[test]
    fn confirmation_is_bound_to_both_notebooks_page_section_and_versions() {
        let check =
            |request: &CopyRequest| plan_note_share_copy(&ACCESS, &NOTE, &TARGET, request).err();
        let mut source = REQUEST;
        source.source_notebook = [8; 16];
        let mut target = REQUEST;
        target.target_notebook = [8; 16];
        let mut page = REQUEST;
        page.copy.source_page = [8; 16];
        let mut section = REQUEST;
        section.copy.target_section = [8; 16];
        for request in [source, target, page, section] {
            assert_eq!(check(&request), Some(NotesError::NotFound));
        }
        let mut unconfirmed = REQUEST;
        unconfirmed.copy.confirmed = false;
        let mut stale = REQUEST;
        stale.copy.source_revision -= 1;
        let mut changed = REQUEST;
        changed.copy.expected_acl_version -= 1;
        for request in [unconfirmed, stale, changed] {
            assert_eq!(check(&request), Some(NotesError::PreconditionFailed));
        }
    }

    #[test]
    fn reject_noncanonical_or_oversize_committed_fields() {
        let check =
            |note: &StickyNote<'_>| plan_note_share_copy(&ACCESS, note, &TARGET, &REQUEST).err();
        let mut note = NOTE;
        note.title = " Agenda ";
        assert_eq!(check(&note), Some(NotesError::InvalidTitle));
        note.title = NOTE.title;
        note.content_json = br#"{"type":"doc","content":[],"draft":"hidden"}"#;
        assert_eq!(check(&note), Some(NotesError::InvalidDocument));
        note.content_json = br#"{"type":"doc","content":[],"content":[]}"#;
        assert_eq!(check(&note), Some(NotesError::InvalidDocument));
        let oversized = vec![b' '; CONTENT_BYTES_MAX + 1];
        let note = StickyNote {
            content_json: &oversized,
            ..NOTE
        };
        assert_eq!(check(&note), Some(NotesError::DocumentTooLarge));
    }
}
