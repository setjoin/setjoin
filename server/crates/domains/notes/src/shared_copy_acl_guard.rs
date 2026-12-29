//! Request-scoped metadata and permission checks for shared copies. Load live
//! snapshots under the verified principal and tenant after Notes admission.
//! Recheck at commit and on every access. Never cache a decision. Page content
//! and explicitly selected attachments have separate validation and grants.
#![forbid(unsafe_code)]

use crate::canonical::{normalize_categories, NotesError};
use crate::notes_workspace_facade::MAX_GRANTS;
use crate::page_tag_acl_index::{Id, PageTags, TagIndex, MAX_TAGS};
use crate::recovery::{LiveAccess, PageId, PageKey, Policy, Protection, Role as MemberRole};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

/// Maximum lifetime from issuance, in seconds (30 days).
pub const MAX_SHARE_LINK_TTL_SECS: i64 = 30 * 86_400;

/// Only direct access by the verified notebook owner can satisfy Owner.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    Read,
    Write,
    Owner,
}

/// A live source. Only explicitly publishable categories belong in page_tags.
/// Personal annotations and mail roots stay separate even for the owner.
pub struct Source<'a> {
    pub notebook: Id,
    pub page: PageTags<'a>,
    pub protection: Protection,
    /// Trusted redistribution limit. For a shared source use its persisted
    /// ceiling, even when the owner makes the new copy.
    pub max_role: Role,
}

pub struct Destination {
    pub notebook: Id,
    pub section: Id,
    pub owner: i64,
    pub shared: bool,
    pub acl_version: i64,
    pub protection: Protection,
}

pub struct CopyRequest {
    pub confirmed: bool,
    pub source_page: Id,
    pub source_revision: i64,
    pub target_section: Id,
    pub expected_acl_version: i64,
    pub max_role: Role,
}

/// The entire transferable metadata projection. No source pointer, membership
/// list, section key, unlock state, mail reference or link travels with it.
#[derive(Debug, Eq, PartialEq)]
pub struct CopyPlan {
    pub tags: Vec<String>,
    pub max_role: Role,
}

fn unlocked(protection: Protection, actor: i64) -> bool {
    protection == Protection::Open || protection == Protection::UnlockedFor(actor)
}

/// Supply the directly authenticated owner of both notebooks. A share link
/// cannot authorize publishing a new copy.
/// The ceiling restricts future recipients and never grants membership.
pub fn plan_shared_copy(
    actor: i64,
    source: &Source<'_>,
    target: &Destination,
    request: &CopyRequest,
) -> Result<CopyPlan, NotesError> {
    let page = source.page;
    let id = match page.key.page {
        PageId::SharedCopy(_) if source.max_role == Role::Owner => {
            return Err(NotesError::NotFound)
        }
        PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
    };
    if actor <= 0
        || actor != page.key.owner
        || actor != target.owner
        || !target.shared
        || source.notebook == [0; 16]
        || target.notebook == [0; 16]
        || source.notebook == target.notebook
        || page.key.section == [0; 16]
        || target.section == [0; 16]
        || page.key.section == target.section
        || id == [0; 16]
        || id != request.source_page
        || target.section != request.target_section
        || !unlocked(source.protection, actor)
        || !unlocked(target.protection, actor)
    {
        return Err(NotesError::NotFound);
    }
    if !request.confirmed
        || page.revision <= 0
        || request.source_revision != page.revision
        || target.acl_version < 0
        || request.expected_acl_version != target.acl_version
    {
        return Err(NotesError::PreconditionFailed);
    }

    // Never inspect or even count personal tags or mail references. A hidden
    // field must not influence validation, truncation or the projected result.
    if page.page_tags.len() > MAX_TAGS {
        return Err(NotesError::InvalidCategory);
    }
    // Lookup validates the same bounded paths as indexing. An empty index
    // needs no private data and preserves the original display spelling.
    let index = TagIndex::default();
    let mut paths = BTreeSet::new();
    let mut tags = Vec::with_capacity(page.page_tags.len());
    for &tag in page.page_tags {
        index
            .pages_for_tag(tag)
            .map_err(|_| NotesError::InvalidCategory)?;
        // TagIndex compares each level separately. Preserve display spelling,
        // but reject aliases even when spaces around a slash differ.
        let path: Vec<String> = tag
            .split('/')
            .map(|level| {
                level
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .nfc()
                    .flat_map(char::to_lowercase)
                    .nfc()
                    .collect()
            })
            .collect();
        if !paths.insert(path) {
            return Err(NotesError::InvalidCategory);
        }
        tags.push(tag.to_owned());
    }
    if normalize_categories(&tags)? != tags {
        return Err(NotesError::InvalidCategory);
    }
    Ok(CopyPlan {
        tags,
        max_role: request.max_role.min(source.max_role).min(Role::Write),
    })
}

/// Current destination identity and persisted ceiling, loaded independently
/// of the link. Rotate the ACL version on changes, including re-grants.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SharedCopy {
    pub notebook: Id,
    pub key: PageKey,
    pub acl_version: i64,
    pub max_role: Role,
}

/// Trusted result of verifying the presented token against the live link
/// record. Never construct from client claims. All times are Unix seconds.
#[derive(Clone, Copy)]
pub struct ShareLink {
    pub copy: SharedCopy,
    pub actor: i64,
    pub role: Role,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

pub enum AccessPath {
    Direct,
    /// A missing token, failed verification or failed lookup is always None
    /// on this path. Never retry such a request as direct access.
    Link {
        verified: Option<ShareLink>,
        now: i64,
    },
}

/// Return the effective role only if it satisfies the operation. Links can
/// narrow live membership, never replace it or confer ownership. Failures
/// deliberately do not reveal whether a page, member or token exists.
pub fn authorize(
    copy: SharedCopy,
    access: &LiveAccess,
    path: AccessPath,
    required: Role,
) -> Result<Role, NotesError> {
    let key = copy.key;
    if copy.notebook == [0; 16]
        || copy.acl_version < 0
        || (copy.acl_version == 0 && !access.grants.is_empty())
        || copy.max_role == Role::Owner
        || key != access.key
        || key.owner <= 0
        || key.section == [0; 16]
        || !matches!(key.page, PageId::SharedCopy(id) if id != [0; 16])
        || access.actor <= 0
        || !unlocked(access.protection, access.actor)
        || access.grants.len() > MAX_GRANTS
        || access.grants.keys().any(|&id| id <= 0 || id == key.owner)
    {
        return Err(NotesError::NotFound);
    }
    let mut role = if access.actor == key.owner {
        Role::Owner
    } else {
        let member = match access.grants.get(&access.actor) {
            Some(MemberRole::Reader) => Role::Read,
            Some(MemberRole::Editor) => Role::Write,
            None => return Err(NotesError::NotFound),
        };
        member.min(copy.max_role)
    };
    if let AccessPath::Link { verified, now } = path {
        let link = verified.ok_or(NotesError::NotFound)?;
        if link.revoked
            || link.actor != access.actor
            || link.copy != copy
            || link.role == Role::Owner
            || link.issued_at <= 0
            || now < link.issued_at
            || now >= link.expires_at
            || link
                .expires_at
                .checked_sub(link.issued_at)
                .is_none_or(|ttl| ttl > MAX_SHARE_LINK_TTL_SECS)
        {
            return Err(NotesError::NotFound);
        }
        role = role.min(copy.max_role).min(link.role);
    }
    // A read must never return a reusable write or owner grant under a hold.
    if access.policy != Policy::Clear {
        role = Role::Read;
    }
    if role < required {
        return Err(NotesError::NotFound);
    }
    Ok(role)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::CATEGORY_LEN_MAX;
    use crate::page_tag_acl_index::{MAX_TAG_BYTES, MAX_TAG_DEPTH};

    const OWNER: i64 = 7;
    const MEMBER: i64 = 9;
    const SOURCE: Source<'static> = Source {
        notebook: [1; 16],
        page: PageTags {
            key: PageKey {
                owner: OWNER,
                section: [2; 16],
                page: PageId::PrivateOriginal([3; 16]),
            },
            revision: 3,
            page_tags: &["Work/Plans", "Review"],
            personal_tags: &["Private/Diary"],
            mail_refs: &[[4; 16]],
        },
        protection: Protection::UnlockedFor(OWNER),
        max_role: Role::Owner,
    };
    const TARGET: Destination = Destination {
        notebook: [5; 16],
        section: [6; 16],
        owner: OWNER,
        shared: true,
        acl_version: 4,
        protection: Protection::Open,
    };
    const REQUEST: CopyRequest = CopyRequest {
        confirmed: true,
        source_page: [3; 16],
        source_revision: 3,
        target_section: TARGET.section,
        expected_acl_version: TARGET.acl_version,
        max_role: Role::Owner,
    };
    const COPY: SharedCopy = SharedCopy {
        notebook: TARGET.notebook,
        key: PageKey {
            owner: OWNER,
            section: TARGET.section,
            page: PageId::SharedCopy([8; 16]),
        },
        acl_version: TARGET.acl_version,
        max_role: Role::Write,
    };
    const LINK: ShareLink = ShareLink {
        copy: COPY,
        actor: MEMBER,
        role: Role::Write,
        issued_at: 100,
        expires_at: 200,
        revoked: false,
    };

    fn live(actor: i64) -> LiveAccess {
        LiveAccess {
            key: COPY.key,
            actor,
            protection: Protection::Open,
            grants: [(MEMBER, MemberRole::Editor)].into(),
            policy: Policy::Clear,
            readable_mail: [[4; 16]].into(),
        }
    }

    fn via(link: ShareLink, now: i64) -> AccessPath {
        AccessPath::Link {
            verified: Some(link),
            now,
        }
    }

    #[test]
    fn projection_is_independent_of_owner_secrets_and_cannot_transfer_ownership() {
        let expected = CopyPlan {
            tags: vec!["Work/Plans".into(), "Review".into()],
            max_role: Role::Write,
        };
        let project = |source: &Source<'_>| plan_shared_copy(OWNER, source, &TARGET, &REQUEST);
        let mut source = SOURCE;
        assert_eq!(project(&source).as_ref(), Ok(&expected));
        source.page.personal_tags = &["\0"; MAX_TAGS + 1];
        source.page.mail_refs = &[[0; 16]];
        source.protection = Protection::Open;
        assert_eq!(project(&source).as_ref(), Ok(&expected));
        let read_only = CopyRequest {
            max_role: Role::Read,
            ..REQUEST
        };
        assert_eq!(
            plan_shared_copy(OWNER, &SOURCE, &TARGET, &read_only),
            Ok(CopyPlan {
                max_role: Role::Read,
                ..expected
            })
        );
    }

    #[test]
    fn copying_a_shared_page_cannot_reset_its_ceiling() {
        let mut source = SOURCE;
        source.page.key.page = PageId::SharedCopy(REQUEST.source_page);
        for ceiling in [Role::Read, Role::Write] {
            source.max_role = ceiling;
            let plan = plan_shared_copy(OWNER, &source, &TARGET, &REQUEST);
            assert_eq!(plan.map(|p| p.max_role), Ok(ceiling));
        }
        source.max_role = Role::Owner;
        assert_eq!(
            plan_shared_copy(OWNER, &source, &TARGET, &REQUEST),
            Err(NotesError::NotFound)
        );
    }

    #[test]
    fn copy_requires_both_owners_live_unlocks_and_exact_confirmation() {
        assert_eq!(
            plan_shared_copy(MEMBER, &SOURCE, &TARGET, &REQUEST),
            Err(NotesError::NotFound)
        );
        for target in [
            Destination {
                shared: false,
                ..TARGET
            },
            Destination {
                owner: MEMBER,
                ..TARGET
            },
            Destination {
                notebook: SOURCE.notebook,
                ..TARGET
            },
            Destination {
                protection: Protection::Locked,
                ..TARGET
            },
            Destination {
                protection: Protection::UnlockedFor(MEMBER),
                ..TARGET
            },
        ] {
            assert_eq!(
                plan_shared_copy(OWNER, &SOURCE, &target, &REQUEST),
                Err(NotesError::NotFound)
            );
        }
        for protection in [Protection::Locked, Protection::UnlockedFor(MEMBER)] {
            let source = Source {
                protection,
                ..SOURCE
            };
            assert_eq!(
                plan_shared_copy(OWNER, &source, &TARGET, &REQUEST),
                Err(NotesError::NotFound)
            );
        }
        for request in [
            CopyRequest {
                confirmed: false,
                ..REQUEST
            },
            CopyRequest {
                source_revision: 2,
                ..REQUEST
            },
            CopyRequest {
                expected_acl_version: 5,
                ..REQUEST
            },
        ] {
            assert_eq!(
                plan_shared_copy(OWNER, &SOURCE, &TARGET, &request),
                Err(NotesError::PreconditionFailed)
            );
        }
        for request in [
            CopyRequest {
                source_page: [9; 16],
                ..REQUEST
            },
            CopyRequest {
                target_section: [9; 16],
                ..REQUEST
            },
        ] {
            assert_eq!(
                plan_shared_copy(OWNER, &SOURCE, &TARGET, &request),
                Err(NotesError::NotFound)
            );
        }
    }

    fn project_tags(tags: &[&str]) -> Result<CopyPlan, NotesError> {
        let mut source = SOURCE;
        source.page.page_tags = tags;
        plan_shared_copy(OWNER, &source, &TARGET, &REQUEST)
    }

    #[test]
    fn public_categories_are_bounded_and_canonical_before_copy() {
        let exact = "a".repeat(CATEGORY_LEN_MAX);
        let long = "a".repeat(MAX_TAG_BYTES + 1);
        assert!(project_tags(&[&exact]).is_ok());
        let invalid: [&[&str]; 4] = [&[&long], &["x"; MAX_TAGS + 1], &["Plan", "plan"], &[" "]];
        for tags in invalid {
            assert_eq!(project_tags(tags), Err(NotesError::InvalidCategory));
        }
        let deep = format!("{}b", "a/".repeat(MAX_TAG_DEPTH));
        for tag in [
            "a\u{1f}b",
            "a\u{9f}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\\b",
            "/a",
            "a/",
            "a//b",
            "a/ /b",
            "a/./b",
            "a/../b",
            &deep,
        ] {
            assert_eq!(
                project_tags(&["Work", tag]),
                Err(NotesError::InvalidCategory)
            );
        }
    }

    #[test]
    fn tag_aliases_are_rejected_without_rewriting_display_names() {
        for alias in [
            "Work /Plans",
            "work/ Plans",
            "WORK / plans",
            "Work\u{a0}/Plans",
        ] {
            assert_eq!(
                project_tags(&["Work/Plans", alias]),
                Err(NotesError::InvalidCategory)
            );
        }
        let tags = ["Work / Plans", "Work/Other"];
        assert_eq!(project_tags(&tags).unwrap().tags, tags);
    }

    #[test]
    fn holds_limit_direct_and_link_access_to_read_only() {
        for policy in [Policy::Retention, Policy::LegalHold] {
            for actor in [MEMBER, OWNER] {
                let mut access = live(actor);
                access.policy = policy;
                for (required, expected) in [
                    (Role::Read, Ok(Role::Read)),
                    (Role::Write, Err(NotesError::NotFound)),
                    (Role::Owner, Err(NotesError::NotFound)),
                ] {
                    let link = ShareLink { actor, ..LINK };
                    for path in [AccessPath::Direct, via(link, 150)] {
                        assert_eq!(authorize(COPY, &access, path, required), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn direct_role_matrix_and_copy_ceiling() {
        use MemberRole::{Editor, Reader};
        use Role::{Owner, Read, Write};
        for (actor, member, ceiling, effective, allowed) in [
            (OWNER, Reader, Read, Owner, [true, true, true]),
            (MEMBER, Editor, Write, Write, [true, true, false]),
            (MEMBER, Editor, Read, Read, [true, false, false]),
            (MEMBER, Reader, Write, Read, [true, false, false]),
        ] {
            let mut access = live(actor);
            access.grants.insert(MEMBER, member);
            let copy = SharedCopy {
                max_role: ceiling,
                ..COPY
            };
            for (required, permitted) in [Read, Write, Owner].into_iter().zip(allowed) {
                assert_eq!(
                    authorize(copy, &access, AccessPath::Direct, required),
                    if permitted {
                        Ok(effective)
                    } else {
                        Err(NotesError::NotFound)
                    }
                );
            }
        }
    }

    #[test]
    fn link_validity_is_half_open_and_has_no_direct_fallback() {
        let access = live(MEMBER);
        for now in [100, 199] {
            assert_eq!(
                authorize(COPY, &access, via(LINK, now), Role::Write),
                Ok(Role::Write)
            );
        }
        for path in [
            AccessPath::Link {
                verified: None,
                now: 150,
            },
            via(LINK, 99),
            via(LINK, 200),
            via(LINK, i64::MAX),
            via(
                ShareLink {
                    issued_at: -1,
                    ..LINK
                },
                100,
            ),
            via(
                ShareLink {
                    expires_at: 100,
                    ..LINK
                },
                100,
            ),
            via(
                ShareLink {
                    revoked: true,
                    ..LINK
                },
                100,
            ),
            via(
                ShareLink {
                    actor: OWNER,
                    ..LINK
                },
                100,
            ),
            via(
                ShareLink {
                    role: Role::Owner,
                    ..LINK
                },
                100,
            ),
        ] {
            assert_eq!(
                authorize(COPY, &access, path, Role::Read),
                Err(NotesError::NotFound)
            );
        }
    }

    #[test]
    fn links_require_positive_issuance_and_bounded_original_lifetime() {
        let access = live(MEMBER);
        let check = |issued_at, expires_at| {
            let link = ShareLink {
                issued_at,
                expires_at,
                ..LINK
            };
            authorize(COPY, &access, via(link, expires_at - 1), Role::Read)
        };
        assert_eq!(check(0, 100), Err(NotesError::NotFound));
        let limit = LINK.issued_at + MAX_SHARE_LINK_TTL_SECS;
        assert_eq!(check(LINK.issued_at, limit), Ok(Role::Write));
        assert_eq!(check(LINK.issued_at, limit + 1), Err(NotesError::NotFound));
        assert_eq!(check(LINK.issued_at, i64::MAX), Err(NotesError::NotFound));
    }

    #[test]
    fn valid_links_cannot_override_membership_downgrade_revocation_or_owner_ceiling() {
        let mut access = live(MEMBER);
        let read = ShareLink {
            role: Role::Read,
            ..LINK
        };
        assert_eq!(
            authorize(COPY, &access, via(read, 150), Role::Write),
            Err(NotesError::NotFound)
        );
        access.grants.insert(MEMBER, MemberRole::Reader);
        assert_eq!(
            authorize(COPY, &access, via(LINK, 150), Role::Read),
            Ok(Role::Read)
        );
        access.grants.clear();
        assert_eq!(
            authorize(COPY, &access, via(LINK, 150), Role::Read),
            Err(NotesError::NotFound)
        );

        let copy = SharedCopy {
            max_role: Role::Read,
            ..COPY
        };
        let link = ShareLink {
            copy,
            actor: OWNER,
            ..LINK
        };
        assert_eq!(
            authorize(copy, &live(OWNER), via(link, 150), Role::Read),
            Ok(Role::Read)
        );
        assert_eq!(
            authorize(copy, &live(OWNER), via(link, 150), Role::Owner),
            Err(NotesError::NotFound)
        );
    }

    #[test]
    fn initial_acl_cannot_authorize_members_directly_or_by_link() {
        let copy = SharedCopy {
            acl_version: 0,
            ..COPY
        };
        let link = ShareLink { copy, ..LINK };
        for path in [AccessPath::Direct, via(link, 150)] {
            assert_eq!(
                authorize(copy, &live(MEMBER), path, Role::Read),
                Err(NotesError::NotFound)
            );
        }
        let mut owner = live(OWNER);
        owner.grants.clear();
        assert_eq!(
            authorize(copy, &owner, AccessPath::Direct, Role::Owner),
            Ok(Role::Owner)
        );
    }

    #[test]
    fn link_is_bound_to_current_copy_and_acl_generation() {
        for copy in [
            SharedCopy {
                acl_version: 5,
                ..COPY
            },
            SharedCopy {
                notebook: [9; 16],
                ..COPY
            },
            SharedCopy {
                key: PageKey {
                    page: PageId::SharedCopy([9; 16]),
                    ..COPY.key
                },
                ..COPY
            },
        ] {
            let mut access = live(MEMBER);
            access.key = copy.key;
            assert_eq!(
                authorize(copy, &access, via(LINK, 150), Role::Read),
                Err(NotesError::NotFound)
            );
        }
    }

    #[test]
    fn malformed_private_or_locked_snapshots_fail_even_for_owner() {
        let mut access = live(OWNER);
        let denied = |access: &LiveAccess| {
            assert_eq!(
                authorize(COPY, access, AccessPath::Direct, Role::Read),
                Err(NotesError::NotFound)
            );
        };
        access.key = SOURCE.page.key;
        denied(&access);
        let private = SharedCopy {
            key: access.key,
            ..COPY
        };
        assert_eq!(
            authorize(private, &access, AccessPath::Direct, Role::Read),
            Err(NotesError::NotFound)
        );
        access.key = COPY.key;
        access.protection = Protection::Locked;
        denied(&access);
        access.protection = Protection::UnlockedFor(MEMBER);
        denied(&access);
        access.protection = Protection::UnlockedFor(OWNER);
        access.grants.insert(OWNER, MemberRole::Editor);
        denied(&access);
        access.grants = (10_i64..)
            .take(MAX_GRANTS + 1)
            .map(|id| (id, MemberRole::Reader))
            .collect();
        denied(&access);
    }
}
