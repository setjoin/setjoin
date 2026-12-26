//! Admission for one Drive SHA-256 receive-pack deletion. Resolve the grant,
//! direct ref, HEAD and policy in the same live repository snapshot. The writer
//! must recheck them and compare the old OID atomically with deletion and audit.
//! This check cannot override the reflog's create-only rule for signed tags.
#![forbid(unsafe_code)]

use crate::git_pack_delta_guard::RepoScope;
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use crate::git_tag_policy::{Change, TagError, TagPolicy};
use crate::git_version_graph::Oid;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Digest, Generation},
};

/// Repository ACL, independent of LFS and ordinary push permissions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Writer,
    Maintainer,
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
    pub role: Role,
}

pub struct DeleteAccess {
    repo: RepoScope,
    domain_id: Option<i64>,
    request: AuthorityKey,
    guest: bool,
    impersonated: bool,
    agent: bool,
    current: Option<Grant>,
}

impl DeleteAccess {
    /// Use the verified user and routed repository. Supply None for missing,
    /// expired or revoked grants. Never take a role from the push.
    pub fn for_user(user: &UserPrincipal, repo: RepoScope, current: Option<Grant>) -> Self {
        Self {
            repo,
            domain_id: user.domain_id(),
            request: AuthorityKey {
                actor: user.user(),
                scope: ResourceScope::Drive(repo.space_id),
                generation: user.generation(),
            },
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            current,
        }
    }

    fn require_direct_user(&self) -> Result<(), Denial> {
        if self.guest || self.impersonated || self.agent {
            return Err(Denial::Denied);
        }
        Ok(())
    }

    fn authorize(&self, repo: RepoScope) -> Result<(), Denial> {
        self.require_direct_user()?;
        let grant = self.current.ok_or(Denial::Denied)?;
        if repo.tenant_id <= 0
            || self.repo != repo
            || self.domain_id != Some(repo.tenant_id)
            || grant.tenant_id != repo.tenant_id
            || grant.role != Role::Maintainer
            || self.request.scope != ResourceScope::Drive(repo.space_id)
            || self.request.generation == Generation(0)
            || self.request.check_current(grant.authority).is_err()
        {
            return Err(Denial::Denied);
        }
        Ok(())
    }
}

/// Exact live ref observation. A release can be pinned individually or by
/// any of the repository's protected tag patterns. Neither admits sign-off.
pub enum Target<'a> {
    Branch {
        name: &'a str,
        current: Option<Oid>,
        protected: bool,
    },
    Tag {
        policy: TagPolicy<'a>,
        immutable_release: bool,
    },
}

pub struct RefDeleteAclGuard<'a> {
    pub repo: RepoScope,
    /// Both must be canonical full branch refs, even when they coincide.
    pub default_branch: &'a str,
    pub head_target: &'a str,
    pub target: Target<'a>,
}

/// Fixed reasons only. No identities, ref names, rules or object IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Denied,
    InvalidPolicy,
    InvalidRef,
    NotDeletion,
    ProtectedRef,
    ImmutableRelease,
    InvalidOid,
    StaleTip,
}

impl RefDeleteAclGuard<'_> {
    pub fn evaluate(&self, access: DeleteAccess, update: &RefUpdate<'_>) -> Result<(), Denial> {
        access.authorize(self.repo)?;
        for branch in [self.default_branch, self.head_target] {
            check_ref(branch, "refs/heads/").map_err(|_| Denial::InvalidPolicy)?;
        }
        let (Some(old), None) = (update.old, update.new) else {
            return Err(Denial::NotDeletion);
        };
        match &self.target {
            Target::Branch {
                name,
                current,
                protected,
            } => {
                check_ref(update.name, "refs/heads/")?;
                if update.name != *name {
                    return Err(Denial::InvalidPolicy);
                }
                if *protected
                    || update.name == self.default_branch
                    || update.name == self.head_target
                {
                    return Err(Denial::ProtectedRef);
                }
                let old = Digest::from_hex(old).map_err(|_| Denial::InvalidOid)?;
                if old.0 == [0; 32] {
                    return Err(Denial::InvalidOid);
                }
                if *current != Some(Oid(old.0)) {
                    return Err(Denial::StaleTip);
                }
            }
            Target::Tag {
                policy,
                immutable_release,
            } => {
                if policy.authority != access.request {
                    return Err(Denial::Denied);
                }
                check_ref(update.name, "refs/tags/")?;
                // TagPolicy bounds and validates every rule and checks the
                // tag object's own OID, including for annotated tags.
                match policy.evaluate(update, None, None, |_| false) {
                    Ok(Change::Delete) => {}
                    Err(TagError::Denied) => return Err(Denial::Denied),
                    Err(TagError::InvalidOid) => return Err(Denial::InvalidOid),
                    Err(TagError::StaleTip) => return Err(Denial::StaleTip),
                    Err(TagError::ProtectedDeletion) => return Err(Denial::ImmutableRelease),
                    _ => return Err(Denial::InvalidPolicy),
                }
                if policy
                    .protected_patterns
                    .iter()
                    .any(|p| p.chars().any(unsafe_char))
                {
                    return Err(Denial::InvalidPolicy);
                }
                if *immutable_release {
                    return Err(Denial::ImmutableRelease);
                }
            }
        }
        Ok(())
    }
}

fn check_ref(name: &str, prefix: &str) -> Result<(), Denial> {
    validate_ref_name(name).map_err(|_| Denial::InvalidRef)?;
    let short = name.strip_prefix(prefix).ok_or(Denial::InvalidRef)?;
    if matches!(short, "HEAD" | "@") || short.starts_with("refs/") || short.chars().any(unsafe_char)
    {
        return Err(Denial::InvalidRef);
    }
    Ok(())
}

fn unsafe_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_lfs_lock_table::Access;
    use crate::git_tag_policy::MAX_PATTERNS;
    use setjoin_contracts::ids::{ActorId, SpaceId};
    use Denial::*;

    const TOPIC: &str = "refs/heads/topic/work";
    const TAG: &str = "refs/tags/build/test";
    const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TIP: Oid = Oid([0xaa; 32]);

    fn repo() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(12).unwrap(),
        }
    }

    fn grant() -> Grant {
        Grant {
            tenant_id: repo().tenant_id,
            authority: AuthorityKey {
                actor: ActorId::new(3).unwrap(),
                scope: ResourceScope::Drive(repo().space_id),
                generation: Generation(4),
            },
            role: Role::Maintainer,
        }
    }

    fn access() -> DeleteAccess {
        DeleteAccess {
            repo: repo(),
            domain_id: Some(repo().tenant_id),
            request: grant().authority,
            guest: false,
            impersonated: false,
            agent: false,
            current: Some(grant()),
        }
    }

    fn delete(name: &str) -> RefUpdate<'_> {
        RefUpdate {
            name,
            old: Some(OLD),
            new: None,
        }
    }

    fn branch(name: &str) -> RefDeleteAclGuard<'_> {
        RefDeleteAclGuard {
            repo: repo(),
            default_branch: "refs/heads/trunk",
            head_target: "refs/heads/next",
            target: Target::Branch {
                name,
                current: Some(TIP),
                protected: false,
            },
        }
    }

    fn tag<'a>(
        name: &'a str,
        patterns: &'a [&'a str],
        immutable_release: bool,
    ) -> RefDeleteAclGuard<'a> {
        RefDeleteAclGuard {
            target: Target::Tag {
                policy: TagPolicy {
                    authority: grant().authority,
                    access: Access::Admin,
                    name,
                    current: Some(TIP),
                    protected_patterns: patterns,
                },
                immutable_release,
            },
            ..branch(TOPIC)
        }
    }

    #[test]
    fn only_a_direct_live_maintainer_can_delete() {
        let guard = branch(TOPIC);
        assert_eq!(guard.evaluate(access(), &delete(TOPIC)), Ok(()));
        let writer = Grant {
            role: Role::Writer,
            ..grant()
        };
        for caller in [
            DeleteAccess {
                current: None,
                ..access()
            },
            DeleteAccess {
                current: Some(writer),
                ..access()
            },
            DeleteAccess {
                guest: true,
                ..access()
            },
            DeleteAccess {
                agent: true,
                ..access()
            },
            DeleteAccess {
                impersonated: true,
                ..access()
            },
            DeleteAccess {
                domain_id: None,
                ..access()
            },
            DeleteAccess {
                domain_id: Some(8),
                ..access()
            },
        ] {
            assert_eq!(guard.evaluate(caller, &delete(TOPIC)), Err(Denied));
        }
        let caller = DeleteAccess {
            current: Some(writer),
            ..access()
        };
        assert_eq!(
            tag(TAG, &[], false).evaluate(caller, &delete(TAG)),
            Err(Denied)
        );
    }

    #[test]
    fn bind_grant_actor_generation_tenant_and_repository_before_ref_checks() {
        let other = ResourceScope::Drive(SpaceId::new(13).unwrap());
        for current in [
            Grant {
                tenant_id: 8,
                ..grant()
            },
            Grant {
                authority: AuthorityKey {
                    scope: other,
                    ..grant().authority
                },
                ..grant()
            },
            Grant {
                authority: AuthorityKey {
                    actor: ActorId::new(5).unwrap(),
                    ..grant().authority
                },
                ..grant()
            },
            Grant {
                authority: AuthorityKey {
                    generation: Generation(5),
                    ..grant().authority
                },
                ..grant()
            },
        ] {
            let caller = DeleteAccess {
                current: Some(current),
                ..access()
            };
            assert_eq!(branch(TOPIC).evaluate(caller, &delete(TOPIC)), Err(Denied));
        }
        for foreign in [
            RepoScope {
                tenant_id: 8,
                ..repo()
            },
            RepoScope {
                space_id: SpaceId::new(13).unwrap(),
                ..repo()
            },
        ] {
            let caller = DeleteAccess {
                repo: foreign,
                ..access()
            };
            assert_eq!(branch(TOPIC).evaluate(caller, &delete(TOPIC)), Err(Denied));
            let guard = RefDeleteAclGuard {
                repo: foreign,
                ..branch(TOPIC)
            };
            assert_eq!(guard.evaluate(access(), &delete("HEAD")), Err(Denied));
        }
        let mut caller = access();
        caller.request.generation = Generation(0);
        caller.current = Some(Grant {
            authority: caller.request,
            ..grant()
        });
        assert_eq!(branch(TOPIC).evaluate(caller, &delete(TOPIC)), Err(Denied));
        for tenant_id in [-1, 0] {
            let caller = DeleteAccess {
                repo: RepoScope {
                    tenant_id,
                    ..repo()
                },
                domain_id: Some(tenant_id),
                current: Some(Grant {
                    tenant_id,
                    ..grant()
                }),
                ..access()
            };
            let mut guard = branch(TOPIC);
            guard.repo.tenant_id = tenant_id;
            assert_eq!(guard.evaluate(caller, &delete(TOPIC)), Err(Denied));
        }
    }

    #[test]
    fn default_head_target_and_protected_branches_have_no_override() {
        for name in ["refs/heads/trunk", "refs/heads/next"] {
            assert_eq!(
                branch(name).evaluate(access(), &delete(name)),
                Err(ProtectedRef)
            );
        }
        let mut guard = branch(TOPIC);
        guard.target = Target::Branch {
            name: TOPIC,
            current: Some(TIP),
            protected: true,
        };
        assert_eq!(guard.evaluate(access(), &delete(TOPIC)), Err(ProtectedRef));
        assert_eq!(
            branch(TOPIC).evaluate(access(), &delete("refs/heads/other")),
            Err(InvalidPolicy)
        );
        for invalid in ["", "main", TAG, "refs/heads/HEAD", "refs/heads/a\u{200b}"] {
            let guard = RefDeleteAclGuard {
                default_branch: invalid,
                ..tag(TAG, &[], false)
            };
            assert_eq!(guard.evaluate(access(), &delete(TAG)), Err(InvalidPolicy));
            let guard = RefDeleteAclGuard {
                head_target: invalid,
                ..branch(TOPIC)
            };
            assert_eq!(guard.evaluate(access(), &delete(TOPIC)), Err(InvalidPolicy));
        }
    }

    #[test]
    fn tag_admin_cannot_override_release_pins_or_patterns() {
        let rules = &["refs/tags/release/*", "refs/tags/stable"];
        for name in ["refs/tags/release/v1", "refs/tags/stable"] {
            assert_eq!(
                tag(name, rules, false).evaluate(access(), &delete(name)),
                Err(ImmutableRelease)
            );
        }
        assert_eq!(
            tag(TAG, rules, true).evaluate(access(), &delete(TAG)),
            Err(ImmutableRelease)
        );
        assert_eq!(
            tag(TAG, rules, false).evaluate(access(), &delete(TAG)),
            Ok(())
        );
        for rules in [
            &["refs/tags/other", "refs/tags/x\u{034f}*"][..],
            &["refs/tags/../x"],
            &["refs/tags/other"; MAX_PATTERNS + 1],
        ] {
            assert_eq!(
                tag(TAG, rules, false).evaluate(access(), &delete(TAG)),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn tag_policy_must_cover_the_same_ref_and_live_authority() {
        let mut guard = tag(TAG, &[], false);
        let check = |guard: &RefDeleteAclGuard<'_>| guard.evaluate(access(), &delete(TAG));
        assert_eq!(
            guard.evaluate(access(), &delete("refs/tags/other")),
            Err(InvalidPolicy)
        );
        if let Target::Tag { policy, .. } = &mut guard.target {
            policy.access = Access::Revoked;
        }
        assert_eq!(check(&guard), Err(Denied));
        if let Target::Tag { policy, .. } = &mut guard.target {
            policy.access = Access::Writer;
            policy.authority.generation = Generation(9);
        }
        assert_eq!(check(&guard), Err(Denied));
    }

    #[test]
    fn require_a_delete_with_exact_nonzero_sha256_tip() {
        for (guard, name) in [(branch(TOPIC), TOPIC), (tag(TAG, &[], false), TAG)] {
            for (old, new) in [(None, None), (None, Some(OLD)), (Some(OLD), Some(OLD))] {
                assert_eq!(
                    guard.evaluate(access(), &RefUpdate { name, old, new }),
                    Err(NotDeletion)
                );
            }
            for invalid in [
                "",
                &"a".repeat(40),
                &"a".repeat(65),
                &"0".repeat(64),
                &"A".repeat(64),
                &"x".repeat(64),
            ] {
                let update = RefUpdate {
                    old: Some(invalid),
                    ..delete(name)
                };
                assert_eq!(guard.evaluate(access(), &update), Err(InvalidOid));
            }
            let stale = "b".repeat(64);
            let update = RefUpdate {
                old: Some(&stale),
                ..delete(name)
            };
            assert_eq!(guard.evaluate(access(), &update), Err(StaleTip));
        }
        let mut missing = branch(TOPIC);
        missing.target = Target::Branch {
            name: TOPIC,
            current: None,
            protected: false,
        };
        assert_eq!(missing.evaluate(access(), &delete(TOPIC)), Err(StaleTip));
    }

    #[test]
    fn only_canonical_bounded_full_refs_and_fixed_denials() {
        for name in [
            "HEAD",
            "refs/HEAD",
            "refs/heads/HEAD",
            "refs/heads/@",
            "refs/heads/refs/heads/a",
            "topic",
            "refs/remotes/a",
            "refs/heads/",
            "refs/heads/a//b",
            "refs/heads/a/../b",
            "refs/heads/a..b",
            "refs/heads/.hidden",
            "refs/heads/a.lock/b",
            "refs/heads/a@{b",
            "refs/heads/a\\b",
            "refs/heads/a:b",
            "refs/heads/a\tb",
            "refs/heads/a\nb",
        ] {
            assert_eq!(
                branch(name).evaluate(access(), &delete(name)),
                Err(InvalidRef)
            );
        }
        for name in ["HEAD", "refs/tags/HEAD", "refs/tags/@", TOPIC] {
            assert_eq!(
                tag(name, &[], false).evaluate(access(), &delete(name)),
                Err(InvalidRef)
            );
        }
        for ch in [
            '\0',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let name = format!("refs/tags/private@example.invalid{ch}");
            let result = tag(&name, &[], false).evaluate(access(), &delete(&name));
            assert_eq!(format!("{result:?}"), "Err(InvalidRef)");
        }
        let mut name = format!("refs/heads/{}", "a".repeat(4096 - "refs/heads/".len()));
        assert_eq!(branch(&name).evaluate(access(), &delete(&name)), Ok(()));
        name.push('a');
        assert_eq!(
            branch(&name).evaluate(access(), &delete(&name)),
            Err(InvalidRef)
        );
    }
}
