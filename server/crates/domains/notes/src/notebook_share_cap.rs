//! Owner-only preflight for adding notebook members. After Notes admission,
//! load a complete, current snapshot and resolve recipient identities from
//! the directory. Recheck atomically at publication and enforce live grants,
//! expiry and section protection on every read. A plan reserves no capacity.
#![forbid(unsafe_code)]

use crate::hierarchy_cycle_guard::{Id, OwnerScope};
use crate::notes_workspace_facade::MAX_GRANTS;
use crate::recovery::Protection;
use crate::section_export_plan::MAX_SECTIONS;
use crate::shared_copy_acl_guard::MAX_SHARE_LINK_TTL_SECS;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub owner: OwnerScope,
    pub notebook_id: Id,
}

/// Inclusive tenant limits. Zero external recipients disables external sharing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_active_grants: usize,
    pub max_external_recipients: usize,
    pub max_external_ttl_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    pub scope: Scope,
    /// Canonical user ID and home tenant, never a client-supplied classification.
    pub recipient_id: i64,
    pub recipient_tenant: i64,
    /// Exclusive Unix second. Only internal grants may omit this.
    pub expires_at: Option<i64>,
}

impl Grant {
    fn external(self) -> bool {
        self.recipient_tenant != self.scope.owner.tenant
    }
}

#[derive(Clone, Copy)]
pub struct ExistingGrant {
    pub grant: Grant,
    pub issued_at: i64,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Section {
    pub scope: Scope,
    pub id: Id,
    /// Persisted credential state, independent of any session unlock.
    pub password_protected: bool,
    pub protection: Protection,
}

pub struct Notebook<'a> {
    pub scope: Scope,
    pub shared: bool,
    pub grants: &'a [ExistingGrant],
    pub sections: &'a [Section],
}

#[derive(Debug, Eq, PartialEq)]
pub struct SharePlan<'a> {
    pub additions: &'a [Grant],
    pub issued_at: i64,
    /// The complete allowlist for these additions, in snapshot order.
    pub section_ids: Vec<Id>,
    pub active_grants: usize,
    pub external_recipients: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShareError {
    Unavailable,
    InvalidPolicy,
    InvalidGrant,
    InvalidExpiry,
    DuplicateRecipient,
    GrantLimit,
    ExternalLimit,
    InvalidSection,
    NoOpenSections,
    Capacity,
}

impl ExistingGrant {
    fn active_at(self, now: i64, policy: Policy) -> Result<bool, ShareError> {
        let grant = self.grant;
        let owner = grant.scope.owner;
        if grant.recipient_id <= 0
            || grant.recipient_id == owner.owner
            || grant.recipient_tenant <= 0
            || self.issued_at <= 0
            || self.issued_at > now
        {
            return Err(ShareError::InvalidGrant);
        }
        if self.revoked {
            return Ok(false);
        }
        let Some(end) = grant.expires_at else {
            return if grant.external() {
                Err(ShareError::InvalidExpiry)
            } else {
                Ok(true)
            };
        };
        let ttl = end
            .checked_sub(self.issued_at)
            .filter(|&secs| secs > 0)
            .ok_or(ShareError::InvalidExpiry)?;
        // An expired record consumes no capacity under a tightened policy.
        if end <= now {
            return Ok(false);
        }
        if grant.external() && ttl > policy.max_external_ttl_secs {
            return Err(ShareError::InvalidExpiry);
        }
        Ok(true)
    }
}

fn open_sections(sections: &[Section]) -> Result<Vec<Id>, ShareError> {
    let mut seen = HashSet::new();
    seen.try_reserve(sections.len())
        .map_err(|_| ShareError::Capacity)?;
    let mut ids = Vec::new();
    ids.try_reserve(sections.len())
        .map_err(|_| ShareError::Capacity)?;
    for section in sections {
        // Check even excluded rows so an open duplicate cannot bypass a lock.
        if section.id == [0; 16] || !seen.insert(section.id) {
            return Err(ShareError::InvalidSection);
        }
        if !section.password_protected && section.protection == Protection::Open {
            ids.push(section.id);
        }
    }
    if ids.is_empty() {
        return Err(ShareError::NoOpenSections);
    }
    Ok(ids)
}

/// Supply the authenticated tenant and actor, trusted policy and current Unix
/// second. Additions take effect together now. An existing active membership
/// must be revoked before adding the same user again.
pub fn plan_notebook_share<'a>(
    actor: OwnerScope,
    notebook: &Notebook<'_>,
    policy: Policy,
    now: i64,
    additions: &'a [Grant],
) -> Result<SharePlan<'a>, ShareError> {
    let scope = notebook.scope;
    if actor.tenant <= 0
        || actor.owner <= 0
        || actor != scope.owner
        || scope.notebook_id == [0; 16]
        || !notebook.shared
    {
        return Err(ShareError::Unavailable);
    }
    if !(1..=MAX_GRANTS).contains(&policy.max_active_grants)
        || policy.max_external_recipients > policy.max_active_grants
        || !(1..=MAX_SHARE_LINK_TTL_SECS).contains(&policy.max_external_ttl_secs)
    {
        return Err(ShareError::InvalidPolicy);
    }
    if notebook.grants.len() > MAX_GRANTS
        || additions.len() > MAX_GRANTS
        || notebook.sections.len() > MAX_SECTIONS
    {
        return Err(ShareError::Capacity);
    }
    if notebook.grants.iter().any(|row| row.grant.scope != scope)
        || additions.iter().any(|grant| grant.scope != scope)
        || notebook
            .sections
            .iter()
            .any(|section| section.scope != scope)
    {
        return Err(ShareError::Unavailable);
    }
    if now <= 0 || additions.is_empty() {
        return Err(ShareError::InvalidGrant);
    }

    let mut recipients = HashSet::new();
    recipients
        .try_reserve(policy.max_active_grants)
        .map_err(|_| ShareError::Capacity)?;
    let mut external_recipients = 0usize;
    let proposed = additions.iter().map(|&grant| ExistingGrant {
        grant,
        issued_at: now,
        revoked: false,
    });
    for row in notebook.grants.iter().copied().chain(proposed) {
        if !row.active_at(now, policy)? {
            continue;
        }
        if recipients.contains(&row.grant.recipient_id) {
            return Err(ShareError::DuplicateRecipient);
        }
        if recipients.len() >= policy.max_active_grants {
            return Err(ShareError::GrantLimit);
        }
        recipients.insert(row.grant.recipient_id);
        if row.grant.external() {
            external_recipients = external_recipients
                .checked_add(1)
                .filter(|&count| count <= policy.max_external_recipients)
                .ok_or(ShareError::ExternalLimit)?;
        }
    }
    Ok(SharePlan {
        additions,
        issued_at: now,
        section_ids: open_sections(notebook.sections)?,
        active_grants: recipients.len(),
        external_recipients,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 100;
    const OWNER: OwnerScope = OwnerScope {
        tenant: 1,
        owner: 7,
    };
    const SCOPE: Scope = Scope {
        owner: OWNER,
        notebook_id: [1; 16],
    };
    const POLICY: Policy = Policy {
        max_active_grants: 3,
        max_external_recipients: 1,
        max_external_ttl_secs: 60,
    };
    const OPEN: Section = Section {
        scope: SCOPE,
        id: [2; 16],
        password_protected: false,
        protection: Protection::Open,
    };
    const INTERNAL: Grant = Grant {
        scope: SCOPE,
        recipient_id: 8,
        recipient_tenant: OWNER.tenant,
        expires_at: None,
    };
    const EXTERNAL: Grant = Grant {
        recipient_id: 9,
        recipient_tenant: 2,
        expires_at: Some(NOW + 60),
        ..INTERNAL
    };
    const LIVE: ExistingGrant = ExistingGrant {
        grant: INTERNAL,
        issued_at: NOW - 1,
        revoked: false,
    };
    const BOOK: Notebook<'static> = Notebook {
        scope: SCOPE,
        shared: true,
        grants: &[],
        sections: &[OPEN],
    };

    fn plan<'a>(book: &Notebook<'_>, additions: &'a [Grant]) -> Result<SharePlan<'a>, ShareError> {
        plan_notebook_share(OWNER, book, POLICY, NOW, additions)
    }

    #[test]
    fn charges_the_whole_batch_against_live_memberships() {
        let book = Notebook {
            grants: &[LIVE],
            ..BOOK
        };
        let another = Grant {
            recipient_id: 10,
            ..INTERNAL
        };
        let batch = [EXTERNAL, another];
        for duplicate in [INTERNAL, EXTERNAL, another] {
            assert_eq!(
                plan(&book, &[EXTERNAL, another, duplicate]),
                Err(ShareError::DuplicateRecipient)
            );
        }
        assert_eq!(
            plan(&book, &batch),
            Ok(SharePlan {
                additions: &batch,
                issued_at: NOW,
                section_ids: vec![OPEN.id],
                active_grants: 3,
                external_recipients: 1,
            })
        );
        let extra = Grant {
            recipient_id: 11,
            ..INTERNAL
        };
        assert_eq!(
            plan(&book, &[EXTERNAL, another, extra]),
            Err(ShareError::GrantLimit)
        );
    }

    #[test]
    fn external_limit_applies_across_existing_and_new_recipients() {
        let other = Grant {
            recipient_id: 10,
            ..EXTERNAL
        };
        let live = ExistingGrant {
            grant: EXTERNAL,
            issued_at: NOW,
            revoked: false,
        };
        let book = Notebook {
            grants: &[live],
            ..BOOK
        };
        assert_eq!(plan(&book, &[other]), Err(ShareError::ExternalLimit));
        assert_eq!(
            plan(&BOOK, &[EXTERNAL, other]),
            Err(ShareError::ExternalLimit)
        );
        let local_only = Policy {
            max_external_recipients: 0,
            ..POLICY
        };
        assert_eq!(
            plan_notebook_share(OWNER, &BOOK, local_only, NOW, &[EXTERNAL]),
            Err(ShareError::ExternalLimit)
        );
        assert!(plan_notebook_share(OWNER, &BOOK, local_only, NOW, &[INTERNAL]).is_ok());
    }

    #[test]
    fn expired_and_revoked_memberships_release_capacity_at_the_deadline() {
        let expired = ExistingGrant {
            grant: Grant {
                expires_at: Some(NOW),
                ..EXTERNAL
            },
            issued_at: 1,
            revoked: false,
        };
        let revoked = ExistingGrant {
            revoked: true,
            ..LIVE
        };
        let book = Notebook {
            grants: &[expired, revoked],
            ..BOOK
        };
        let result = plan(&book, &[EXTERNAL, INTERNAL]).unwrap();
        assert_eq!((result.active_grants, result.external_recipients), (2, 1));
    }

    #[test]
    fn expiry_is_mandatory_and_measured_from_issuance() {
        for expires_at in [
            None,
            Some(i64::MIN),
            Some(NOW - 1),
            Some(NOW),
            Some(NOW + 61),
            Some(i64::MAX),
        ] {
            let grant = Grant {
                expires_at,
                ..EXTERNAL
            };
            assert_eq!(plan(&BOOK, &[grant]), Err(ShareError::InvalidExpiry));
        }
        let expired = Grant {
            expires_at: Some(NOW),
            ..INTERNAL
        };
        assert_eq!(plan(&BOOK, &[expired]), Err(ShareError::InvalidExpiry));
        for expires_at in [None, Some(NOW + 1)] {
            let live = ExistingGrant {
                grant: Grant {
                    expires_at,
                    ..EXTERNAL
                },
                issued_at: 1,
                revoked: false,
            };
            let book = Notebook {
                grants: &[live],
                ..BOOK
            };
            assert_eq!(plan(&book, &[INTERNAL]), Err(ShareError::InvalidExpiry));
        }
        let last = Grant {
            expires_at: Some(i64::MAX),
            ..EXTERNAL
        };
        assert!(plan_notebook_share(OWNER, &BOOK, POLICY, i64::MAX - 1, &[last]).is_ok());
    }

    #[test]
    fn no_session_unlock_or_persisted_password_enters_the_allowlist() {
        let protected = [
            Section {
                protection: Protection::Locked,
                id: [3; 16],
                ..OPEN
            },
            Section {
                protection: Protection::UnlockedFor(OWNER.owner),
                id: [4; 16],
                ..OPEN
            },
            Section {
                protection: Protection::UnlockedFor(INTERNAL.recipient_id),
                id: [5; 16],
                ..OPEN
            },
            Section {
                password_protected: true,
                id: [6; 16],
                ..OPEN
            },
        ];
        for sections in [&protected[..], &[]] {
            let book = Notebook { sections, ..BOOK };
            assert_eq!(plan(&book, &[INTERNAL]), Err(ShareError::NoOpenSections));
        }
        let first = Section {
            id: [7; 16],
            ..OPEN
        };
        let mut sections = vec![first];
        sections.extend(protected);
        sections.push(OPEN);
        let book = Notebook {
            sections: &sections,
            ..BOOK
        };
        for grant in [INTERNAL, EXTERNAL] {
            assert_eq!(
                plan(&book, &[grant]).unwrap().section_ids,
                [first.id, OPEN.id]
            );
        }
    }

    #[test]
    fn invalid_or_conflicting_locked_rows_deny_the_entire_plan() {
        for id in [[0; 16], OPEN.id] {
            let locked = Section {
                id,
                protection: Protection::Locked,
                ..OPEN
            };
            for sections in [[OPEN, locked], [locked, OPEN]] {
                let book = Notebook {
                    sections: &sections,
                    ..BOOK
                };
                assert_eq!(plan(&book, &[EXTERNAL]), Err(ShareError::InvalidSection));
            }
        }
    }

    #[test]
    fn only_the_verified_owner_of_a_shared_notebook_can_plan() {
        for actor in [
            OwnerScope { owner: 8, ..OWNER },
            OwnerScope { tenant: 2, ..OWNER },
            OwnerScope { tenant: 0, ..OWNER },
            OwnerScope { owner: -1, ..OWNER },
        ] {
            assert_eq!(
                plan_notebook_share(actor, &BOOK, POLICY, NOW, &[]),
                Err(ShareError::Unavailable)
            );
        }
        let private = Notebook {
            shared: false,
            ..BOOK
        };
        let nil = Notebook {
            scope: Scope {
                notebook_id: [0; 16],
                ..SCOPE
            },
            ..BOOK
        };
        for book in [private, nil] {
            assert_eq!(plan(&book, &[INTERNAL]), Err(ShareError::Unavailable));
        }
    }

    #[test]
    fn scope_checks_include_inactive_grants_and_protected_sections() {
        for scope in [
            Scope {
                owner: OwnerScope { tenant: 2, ..OWNER },
                ..SCOPE
            },
            Scope {
                owner: OwnerScope { owner: 10, ..OWNER },
                ..SCOPE
            },
            Scope {
                notebook_id: [3; 16],
                ..SCOPE
            },
        ] {
            let foreign = Grant { scope, ..INTERNAL };
            let revoked = ExistingGrant {
                grant: foreign,
                revoked: true,
                ..LIVE
            };
            let locked = Section {
                scope,
                protection: Protection::Locked,
                ..OPEN
            };
            let grants = Notebook {
                grants: &[revoked],
                ..BOOK
            };
            let sections = Notebook {
                sections: &[OPEN, locked],
                ..BOOK
            };
            assert_eq!(plan(&BOOK, &[foreign]), Err(ShareError::Unavailable));
            assert_eq!(plan(&grants, &[EXTERNAL]), Err(ShareError::Unavailable));
            assert_eq!(plan(&sections, &[EXTERNAL]), Err(ShareError::Unavailable));
        }
    }

    #[test]
    fn rejects_missing_invalid_and_duplicate_principals_and_invalid_clocks() {
        assert_eq!(plan(&BOOK, &[]), Err(ShareError::InvalidGrant));
        for grant in [
            Grant {
                recipient_id: 0,
                ..INTERNAL
            },
            Grant {
                recipient_id: OWNER.owner,
                ..INTERNAL
            },
            Grant {
                recipient_tenant: -1,
                ..EXTERNAL
            },
        ] {
            assert_eq!(plan(&BOOK, &[grant]), Err(ShareError::InvalidGrant));
        }
        let book = Notebook {
            grants: &[LIVE],
            ..BOOK
        };
        assert_eq!(
            plan(&book, &[INTERNAL]),
            Err(ShareError::DuplicateRecipient)
        );
        assert_eq!(
            plan(&BOOK, &[EXTERNAL, EXTERNAL]),
            Err(ShareError::DuplicateRecipient)
        );
        for issued_at in [0, NOW + 1] {
            let book = Notebook {
                grants: &[ExistingGrant { issued_at, ..LIVE }],
                ..BOOK
            };
            assert_eq!(plan(&book, &[EXTERNAL]), Err(ShareError::InvalidGrant));
        }
        assert_eq!(
            plan_notebook_share(OWNER, &BOOK, POLICY, 0, &[INTERNAL]),
            Err(ShareError::InvalidGrant)
        );
    }

    #[test]
    fn policy_is_checked_even_without_external_grants_or_additions() {
        for policy in [
            Policy {
                max_active_grants: 0,
                max_external_recipients: 0,
                ..POLICY
            },
            Policy {
                max_active_grants: MAX_GRANTS + 1,
                ..POLICY
            },
            Policy {
                max_external_recipients: 4,
                ..POLICY
            },
            Policy {
                max_external_ttl_secs: 0,
                ..POLICY
            },
            Policy {
                max_external_ttl_secs: MAX_SHARE_LINK_TTL_SECS + 1,
                ..POLICY
            },
        ] {
            for additions in [&[INTERNAL][..], &[]] {
                assert_eq!(
                    plan_notebook_share(OWNER, &BOOK, policy, NOW, additions),
                    Err(ShareError::InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn bounds_all_inputs_before_filtering() {
        let revoked = ExistingGrant {
            revoked: true,
            ..LIVE
        };
        let grants = vec![revoked; MAX_GRANTS + 1];
        let sections = vec![OPEN; MAX_SECTIONS + 1];
        let too_many_grants = Notebook {
            grants: &grants,
            ..BOOK
        };
        let too_many_sections = Notebook {
            sections: &sections,
            ..BOOK
        };
        for book in [too_many_grants, too_many_sections] {
            assert_eq!(plan(&book, &[INTERNAL]), Err(ShareError::Capacity));
        }
        assert_eq!(
            plan(&BOOK, &vec![INTERNAL; MAX_GRANTS + 1]),
            Err(ShareError::Capacity)
        );
    }
}
