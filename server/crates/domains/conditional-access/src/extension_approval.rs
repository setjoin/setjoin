//! Self-hosted extension approval (#1050, I06 Stage A). Offline policy only.
//! The host resolves the package, target objects, ACLs and principals independently
//! of the extension. Serialize lifecycle events and checks with dispatch. A check
//! covers one action only and cannot substitute for the host's own authorization.
#![forbid(unsafe_code)]

use crate::POLICY_WRITE;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId};
use std::collections::BTreeSet;
use std::num::NonZeroU64;

pub const MAX_PERMISSIONS: usize = 64;
pub const MAX_LABEL_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidManifest,
    InvalidPermissions,
    InvalidScope,
    Forbidden,
    SignedOut,
    OrganizationDenied,
    UserDenied,
    Pending,
    Rejected,
    Revoked,
    NeedsReview,
    NotGranted,
}

/// Document IDs are resolved within the target account. SendContent applies
/// only to sending from that account and conveys no document access.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Permission {
    ReadDocument(NodeId),
    ModifyDocument(NodeId),
    SendContent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Permissions(BTreeSet<Permission>);

impl Permissions {
    pub fn new(items: &[Permission]) -> Result<Self, Denial> {
        if !(1..=MAX_PERMISSIONS).contains(&items.len()) {
            return Err(Denial::InvalidPermissions);
        }
        let set: BTreeSet<_> = items.iter().copied().collect();
        if set.len() != items.len() {
            return Err(Denial::InvalidPermissions);
        }
        Ok(Self(set))
    }

    pub fn items(&self) -> impl Iterator<Item = Permission> + '_ {
        self.0.iter().copied()
    }
}

/// Exact review metadata. Source is a canonical local registry key, never a
/// URL to fetch. The host verifies the digest against the installed package.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest<'a> {
    pub extension_id: &'a str,
    pub source: &'a str,
    pub version: &'a str,
    pub host_app: &'a str,
    pub package_digest: Digest,
    pub requested: Permissions,
}

fn valid_label(value: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&value.len())
        && value.split('.').all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphanumeric())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub account_id: MailboxId,
}

fn direct_tenant(user: &UserPrincipal) -> Result<i64, Denial> {
    if user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    user.domain_id()
        .filter(|id| *id > 0)
        .ok_or(Denial::InvalidScope)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Session {
    scope: Scope,
    generation: Generation,
    login_id: NonZeroU64,
}

impl Session {
    /// Supply a fresh, server-assigned login ID after every sign-in.
    pub fn new(
        user: &UserPrincipal,
        account: &MailboxPrincipal,
        login_id: NonZeroU64,
    ) -> Result<Self, Denial> {
        if account.actor() != user.user()
            || account.generation() != user.generation()
            || account.impersonator().is_some()
            || account.agent_grant_id().is_some()
            || !account.authority().is_owner()
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            scope: Scope {
                tenant_id: direct_tenant(user)?,
                user_id: user.user(),
                account_id: account.mailbox(),
            },
            generation: user.generation(),
            login_id,
        })
    }
}

/// Resolve again for each decision. Keep the reviewer in the target tenant
/// even when their policy permission is global.
pub struct Reviewer {
    tenant_id: i64,
    actor: ActorId,
}

impl Reviewer {
    pub fn new(user: &UserPrincipal, admin: &AdminPrincipal) -> Result<Self, Denial> {
        if admin.actor() != user.user()
            || admin.generation() != user.generation()
            || admin.require_global_permission(&POLICY_WRITE).is_err()
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id: direct_tenant(user)?,
            actor: admin.actor(),
        })
    }
}

/// Trusted snapshot for the resolved target and the running host app.
/// Project organization and user rights onto this manifest. None denies.
/// Advance revision on every policy, package or grant change, even rollback.
#[derive(Clone, Eq, PartialEq)]
pub struct Live<'a> {
    pub target: Scope,
    pub session: Option<Session>,
    pub revision: Generation,
    pub manifest: Manifest<'a>,
    pub organization: Option<Permissions>,
    pub user: Option<Permissions>,
}

impl Live<'_> {
    fn validate(&self) -> Result<(), Denial> {
        let session = self.session.ok_or(Denial::SignedOut)?;
        if self.target.tenant_id <= 0
            || self.target != session.scope
            || self.revision == Generation(0)
        {
            return Err(Denial::InvalidScope);
        }
        let m = &self.manifest;
        if ![m.extension_id, m.source, m.version, m.host_app]
            .into_iter()
            .all(valid_label)
            || m.package_digest == Digest([0; 32])
        {
            return Err(Denial::InvalidManifest);
        }
        self.organization
            .as_ref()
            .ok_or(Denial::OrganizationDenied)?;
        self.user.as_ref().ok_or(Denial::UserDenied)?;
        Ok(())
    }

    fn allows(&self, selected: &Permissions) -> Result<(), Denial> {
        if !selected.0.is_subset(&self.manifest.requested.0) {
            return Err(Denial::NotGranted);
        }
        if !self
            .organization
            .as_ref()
            .is_some_and(|org| selected.0.is_subset(&org.0))
        {
            return Err(Denial::OrganizationDenied);
        }
        if !self
            .user
            .as_ref()
            .is_some_and(|user| selected.0.is_subset(&user.0))
        {
            return Err(Denial::UserDenied);
        }
        Ok(())
    }
}

pub enum Decision {
    Approve(Permissions),
    Reject,
    Revoke,
}

enum State {
    Pending,
    Approved(Permissions),
    Closed(Denial),
}

/// One review per immutable snapshot. Terminal decisions and observed changes
/// cannot be undone. Start a new pending review to request different grants.
pub struct ExtensionApproval<'a> {
    reviewed: &'a Live<'a>,
    state: State,
}

impl<'a> ExtensionApproval<'a> {
    pub fn new(reviewed: &'a Live<'a>) -> Result<Self, Denial> {
        reviewed.validate()?;
        Ok(Self {
            reviewed,
            state: State::Pending,
        })
    }

    pub fn details(&self) -> (Scope, &Manifest<'_>) {
        (self.reviewed.target, &self.reviewed.manifest)
    }

    /// Return the deciding actor for the host's audit record. A replacement
    /// closes the old grant before a fresh review, including on narrowing.
    pub fn decide(
        &mut self,
        reviewer: Reviewer,
        live: &Live<'_>,
        decision: Decision,
    ) -> Result<ActorId, Denial> {
        if reviewer.tenant_id != self.reviewed.target.tenant_id {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        match decision {
            Decision::Reject => self.state = State::Closed(Denial::Rejected),
            Decision::Revoke => self.state = State::Closed(Denial::Revoked),
            Decision::Approve(selected) => {
                if matches!(&self.state, State::Approved(previous) if previous != &selected) {
                    self.state = State::Closed(Denial::NeedsReview);
                    return Err(Denial::NeedsReview);
                }
                live.allows(&selected)?;
                self.state = State::Approved(selected);
            }
        }
        Ok(reviewer.actor)
    }

    /// Observe even between operations, including sign-out and policy loss.
    /// A later rollback must never reactivate this review.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if let State::Closed(reason) = self.state {
            return Err(reason);
        }
        let reason = match live.validate() {
            Err(reason) => reason,
            Ok(()) if live == self.reviewed => return Ok(()),
            Ok(()) => Denial::NeedsReview,
        };
        self.state = State::Closed(reason);
        Err(reason)
    }

    pub fn check(&mut self, live: &Live<'_>, action: Permission) -> Result<(), Denial> {
        self.observe(live)?;
        match &self.state {
            State::Pending => Err(Denial::Pending),
            State::Closed(reason) => Err(*reason),
            State::Approved(grants) if grants.0.contains(&action) => live.allows(grants),
            State::Approved(_) => Err(Denial::NotGranted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::{ModifyDocument, ReadDocument, SendContent};

    fn reviewer() -> Reviewer {
        Reviewer {
            tenant_id: 1,
            actor: ActorId::new(11).unwrap(),
        }
    }

    fn read() -> Permission {
        ReadDocument(NodeId::new(5).unwrap())
    }

    fn modify() -> Permission {
        ModifyDocument(NodeId::new(5).unwrap())
    }

    fn rights(items: &[Permission]) -> Permissions {
        Permissions::new(items).unwrap()
    }

    fn live<'a>() -> Live<'a> {
        let target = Scope {
            tenant_id: 1,
            user_id: ActorId::new(2).unwrap(),
            account_id: MailboxId::new(3).unwrap(),
        };
        let requested = rights(&[read(), modify(), SendContent]);
        Live {
            target,
            session: Some(Session {
                scope: target,
                generation: Generation(4),
                login_id: NonZeroU64::new(6).unwrap(),
            }),
            revision: Generation(7),
            organization: Some(requested.clone()),
            user: Some(requested.clone()),
            manifest: Manifest {
                extension_id: "monthly.report",
                source: "internal.tools",
                version: "1.2.3",
                host_app: "documents",
                package_digest: Digest([8; 32]),
                requested,
            },
        }
    }

    fn approved<'a>(snapshot: &'a Live<'a>) -> ExtensionApproval<'a> {
        let mut review = ExtensionApproval::new(snapshot).unwrap();
        let decision = Decision::Approve(snapshot.manifest.requested.clone());
        assert_eq!(
            review.decide(reviewer(), snapshot, decision),
            Ok(reviewer().actor)
        );
        review
    }

    #[test]
    fn review_exposes_exact_metadata_and_grants_nothing_by_default() {
        let current = live();
        let mut review = ExtensionApproval::new(&current).unwrap();
        let (scope, manifest) = review.details();
        assert_eq!(scope, current.target);
        assert_eq!(manifest.source, "internal.tools");
        assert_eq!(manifest.version, "1.2.3");
        assert_eq!(manifest.host_app, "documents");
        assert_eq!(
            manifest.requested.items().collect::<Vec<_>>(),
            [read(), modify(), SendContent]
        );
        for action in [read(), modify(), SendContent] {
            assert_eq!(review.check(&current, action), Err(Denial::Pending));
        }
        let foreign = Reviewer {
            tenant_id: 9,
            ..reviewer()
        };
        let allow = Decision::Approve(rights(&[read()]));
        assert_eq!(
            review.decide(foreign, &current, allow),
            Err(Denial::Forbidden)
        );
        assert_eq!(review.check(&current, read()), Err(Denial::Pending));
    }

    #[test]
    fn actions_and_document_ids_are_independent() {
        let current = live();
        let mut review = ExtensionApproval::new(&current).unwrap();
        let other = ReadDocument(NodeId::new(6).unwrap());
        let extra = Decision::Approve(rights(&[read(), other]));
        assert_eq!(
            review.decide(reviewer(), &current, extra),
            Err(Denial::NotGranted)
        );
        assert_eq!(review.check(&current, read()), Err(Denial::Pending));

        let allow = Decision::Approve(rights(&[read()]));
        review.decide(reviewer(), &current, allow).unwrap();
        assert_eq!(review.check(&current, read()), Ok(()));
        for action in [other, modify(), SendContent] {
            assert_eq!(review.check(&current, action), Err(Denial::NotGranted));
        }
    }

    #[test]
    fn changing_an_approval_in_either_direction_retires_the_old_grant() {
        let current = live();
        let mut review = ExtensionApproval::new(&current).unwrap();
        let allow = Decision::Approve(rights(&[read()]));
        review.decide(reviewer(), &current, allow).unwrap();
        let wider = Decision::Approve(rights(&[read(), SendContent]));
        assert_eq!(
            review.decide(reviewer(), &current, wider),
            Err(Denial::NeedsReview)
        );
        assert_eq!(
            review.check(&current, SendContent),
            Err(Denial::NeedsReview)
        );

        let mut fresh = approved(&current);
        let reordered = Decision::Approve(rights(&[SendContent, modify(), read()]));
        fresh.decide(reviewer(), &current, reordered).unwrap();
        for action in [read(), modify(), SendContent] {
            assert_eq!(fresh.check(&current, action), Ok(()));
        }
        let narrower = Decision::Approve(rights(&[read()]));
        assert_eq!(
            fresh.decide(reviewer(), &current, narrower),
            Err(Denial::NeedsReview)
        );
        assert_eq!(fresh.check(&current, SendContent), Err(Denial::NeedsReview));
    }

    #[test]
    fn both_setjoin_policies_limit_the_admin_selection() {
        for (organization, user, denial) in [
            (
                rights(&[read()]),
                rights(&[read(), SendContent]),
                Denial::OrganizationDenied,
            ),
            (
                rights(&[read(), SendContent]),
                rights(&[read()]),
                Denial::UserDenied,
            ),
        ] {
            let current = Live {
                organization: Some(organization),
                user: Some(user),
                ..live()
            };
            let mut review = ExtensionApproval::new(&current).unwrap();
            let send = Decision::Approve(rights(&[SendContent]));
            assert_eq!(review.decide(reviewer(), &current, send), Err(denial));
            let allow = Decision::Approve(rights(&[read()]));
            review.decide(reviewer(), &current, allow).unwrap();
            assert_eq!(review.check(&current, read()), Ok(()));
        }
    }

    #[test]
    fn rejection_and_revocation_require_a_new_review() {
        let current = live();
        for (decision, denial) in [
            (Decision::Reject, Denial::Rejected),
            (Decision::Revoke, Denial::Revoked),
        ] {
            let mut review = approved(&current);
            review.decide(reviewer(), &current, decision).unwrap();
            let retry = Decision::Approve(rights(&[read()]));
            assert_eq!(review.decide(reviewer(), &current, retry), Err(denial));
            for action in [read(), modify(), SendContent] {
                assert_eq!(review.check(&current, action), Err(denial));
            }
        }
    }

    fn assert_invalidated(changed: Live<'_>, reason: Denial) {
        let original = live();
        let mut review = approved(&original);
        assert_eq!(review.check(&changed, read()), Err(reason));
        assert_eq!(review.check(&original, SendContent), Err(reason));
    }

    #[test]
    fn loss_of_policy_or_session_survives_rollback() {
        assert_invalidated(
            Live {
                organization: None,
                ..live()
            },
            Denial::OrganizationDenied,
        );
        assert_invalidated(
            Live {
                user: None,
                ..live()
            },
            Denial::UserDenied,
        );
        assert_invalidated(
            Live {
                session: None,
                ..live()
            },
            Denial::SignedOut,
        );
        assert_invalidated(
            Live {
                revision: Generation(8),
                ..live()
            },
            Denial::NeedsReview,
        );
        let mut changed = live();
        changed.organization = Some(rights(&[read()]));
        assert_invalidated(changed, Denial::NeedsReview);
        let mut changed = live();
        changed.user = Some(rights(&[modify()]));
        assert_invalidated(changed, Denial::NeedsReview);
    }

    #[test]
    fn target_and_signed_in_account_must_both_match_the_review() {
        let scope = live().target;
        for target in [
            Scope {
                tenant_id: 2,
                ..scope
            },
            Scope {
                user_id: ActorId::new(9).unwrap(),
                ..scope
            },
            Scope {
                account_id: MailboxId::new(9).unwrap(),
                ..scope
            },
        ] {
            let mut changed = Live { target, ..live() };
            assert_invalidated(changed.clone(), Denial::InvalidScope);
            changed.session.as_mut().unwrap().scope = target;
            assert_invalidated(changed, Denial::NeedsReview);
        }
        let mut changed = live();
        changed.session.as_mut().unwrap().generation = Generation(5);
        assert_invalidated(changed, Denial::NeedsReview);
        let mut changed = live();
        changed.session.as_mut().unwrap().login_id = NonZeroU64::new(7).unwrap();
        assert_invalidated(changed, Denial::NeedsReview);
    }

    #[test]
    fn package_and_request_changes_invalidate_even_pending_reviews() {
        let original = live();
        let m = &original.manifest;
        for manifest in [
            Manifest {
                extension_id: "other",
                ..m.clone()
            },
            Manifest {
                source: "mirror",
                ..m.clone()
            },
            Manifest {
                version: "1.2.4",
                ..m.clone()
            },
            Manifest {
                host_app: "mail",
                ..m.clone()
            },
            Manifest {
                package_digest: Digest([9; 32]),
                ..m.clone()
            },
            Manifest {
                requested: rights(&[read()]),
                ..m.clone()
            },
            Manifest {
                requested: rights(&[
                    read(),
                    modify(),
                    SendContent,
                    ReadDocument(NodeId::new(9).unwrap()),
                ]),
                ..m.clone()
            },
        ] {
            let changed = Live { manifest, ..live() };
            let mut pending = ExtensionApproval::new(&original).unwrap();
            let allow = Decision::Approve(rights(&[read()]));
            assert_eq!(
                pending.decide(reviewer(), &changed, allow),
                Err(Denial::NeedsReview)
            );
            assert_invalidated(changed, Denial::NeedsReview);
        }
    }

    #[test]
    fn malformed_evidence_fails_closed_and_limits_are_inclusive() {
        let mut current = live();
        let limit = "a".repeat(MAX_LABEL_BYTES);
        current.manifest.source = &limit;
        assert!(ExtensionApproval::new(&current).is_ok());
        let oversized = "x".repeat(MAX_LABEL_BYTES + 1);
        for source in [
            "",
            "*",
            "a..b",
            "public/url",
            " leading",
            "a\nb",
            &oversized,
        ] {
            let mut invalid = live();
            invalid.manifest.source = source;
            assert_invalidated(invalid, Denial::InvalidManifest);
        }
        let mut invalid = live();
        invalid.manifest.package_digest = Digest([0; 32]);
        assert_invalidated(invalid, Denial::InvalidManifest);
        assert_invalidated(
            Live {
                revision: Generation(0),
                ..live()
            },
            Denial::InvalidScope,
        );

        assert_eq!(Permissions::new(&[]), Err(Denial::InvalidPermissions));
        assert_eq!(
            Permissions::new(&[read(), read()]),
            Err(Denial::InvalidPermissions)
        );
        let mut items: Vec<_> = (1..=MAX_PERMISSIONS)
            .map(|id| ReadDocument(NodeId::new(i64::try_from(id).unwrap()).unwrap()))
            .collect();
        let full = rights(&items);
        items.reverse();
        assert_eq!(rights(&items), full);
        items.push(SendContent);
        assert_eq!(Permissions::new(&items), Err(Denial::InvalidPermissions));
    }
}
