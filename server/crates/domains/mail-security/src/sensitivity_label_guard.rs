//! U01 Stage A (#985). Offline admission for one immutable message revision.
//! The author selects only a policy ID. Supply the current organization allowlist
//! for the authenticated author, the full resolved envelope (including Bcc and
//! redirects), and independent, current grants in envelope order. Never infer
//! grants or enforcement from headers, client claims or encryption alone.
//! Replan on changes, retries and new forward destinations. Other transport and
//! inherited rights checks still apply. A failed protection step stops delivery.
#![forbid(unsafe_code)]

use crate::exchange_smime_facade::MAX_RECIPIENTS;
use std::collections::BTreeSet;

pub const MAX_POLICIES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub author_id: i64,
    pub message_id: i64,
    pub revision: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recipient {
    pub tenant_id: i64,
    pub user_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Deliver,
    Forward,
    Download,
    Export,
    Print,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Restrictions {
    pub no_forward: bool,
    /// Covers both download and export, including attachments.
    pub no_download: bool,
    pub no_print: bool,
}

impl Restrictions {
    fn blocks(self, action: Action) -> bool {
        match action {
            Action::Deliver => false,
            Action::Forward => self.no_forward,
            Action::Download | Action::Export => self.no_download,
            Action::Print => self.no_print,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    Ordinary,
    Advisory,
    Enforced(Restrictions),
    /// Requires separate provider qualification, unavailable in Stage A.
    Purview,
}

/// The ID resolves display text in the organization's catalog. Even ordinary
/// mail requires an explicit entry, so an unknown ID cannot remove protection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub id: i64,
    pub protection: Protection,
}

pub struct Catalog<'a> {
    pub scope: Scope,
    pub allowed: &'a [Policy],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyMode {
    Unprotected,
    Protected,
}

/// Trusted recipient authorization and the controls available on this path.
/// Protected confirms that copies retain protection across all permitted uses.
/// A true capability means the path can enforce that restriction if requested.
#[derive(Clone, Copy)]
pub enum Access {
    Denied,
    Unprotected,
    Protected { capabilities: Restrictions },
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub policy: Policy,
    pub recipient: Recipient,
    pub access: Access,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidCatalog,
    PolicyNotAllowed,
    PurviewUnsupported,
    InvalidEnvelope,
    GrantMismatch,
    RecipientDenied,
    CopyModeMismatch,
    CannotEnforce(Action),
    Restricted(Action),
}

/// Only a fully verified envelope can produce a plan. Keep it local to this
/// evaluation and discard it on any change in permissions or capabilities.
#[must_use]
pub struct Plan {
    scope: Scope,
    policy: Policy,
    mode: CopyMode,
    recipients: BTreeSet<i64>,
}

impl Catalog<'_> {
    fn resolve(&self, policy_id: i64) -> Result<Policy, Denial> {
        if !(1..=MAX_POLICIES).contains(&self.allowed.len()) {
            return Err(Denial::InvalidCatalog);
        }
        let mut ids = BTreeSet::new();
        let mut selected = None;
        for &policy in self.allowed {
            if policy.id <= 0
                || !ids.insert(policy.id)
                || policy.protection == Protection::Enforced(Restrictions::default())
            {
                return Err(Denial::InvalidCatalog);
            }
            if policy.id == policy_id {
                selected = Some(policy);
            }
        }
        selected.ok_or(Denial::PolicyNotAllowed)
    }

    pub fn plan(
        &self,
        scope: Scope,
        policy_id: i64,
        envelope: &[Recipient],
        grants: &[Grant],
    ) -> Result<Plan, Denial> {
        if scope != self.scope
            || scope.tenant_id <= 0
            || scope.mailbox_id <= 0
            || scope.author_id <= 0
            || scope.message_id <= 0
            || scope.revision <= 0
        {
            return Err(Denial::InvalidScope);
        }
        let policy = self.resolve(policy_id)?;
        let mode = match policy.protection {
            Protection::Ordinary | Protection::Advisory => CopyMode::Unprotected,
            Protection::Enforced(_) => CopyMode::Protected,
            Protection::Purview => return Err(Denial::PurviewUnsupported),
        };
        if !(1..=MAX_RECIPIENTS).contains(&envelope.len()) || grants.len() != envelope.len() {
            return Err(Denial::InvalidEnvelope);
        }
        let mut recipients = BTreeSet::new();
        for (&recipient, grant) in envelope.iter().zip(grants) {
            if recipient.tenant_id != scope.tenant_id
                || recipient.user_id <= 0
                || !recipients.insert(recipient.user_id)
            {
                return Err(Denial::InvalidEnvelope);
            }
            if grant.scope != scope || grant.policy != policy || grant.recipient != recipient {
                return Err(Denial::GrantMismatch);
            }
            match (policy.protection, grant.access) {
                (_, Access::Denied) => return Err(Denial::RecipientDenied),
                (Protection::Ordinary | Protection::Advisory, Access::Unprotected) => {}
                (Protection::Enforced(required), Access::Protected { capabilities }) => {
                    for action in [Action::Forward, Action::Download, Action::Print] {
                        if required.blocks(action) && !capabilities.blocks(action) {
                            return Err(Denial::CannotEnforce(action));
                        }
                    }
                }
                _ => return Err(Denial::CopyModeMismatch),
            }
        }
        Ok(Plan {
            scope,
            policy,
            mode,
            recipients,
        })
    }
}

impl Plan {
    /// Author-visible classification and exact restrictions.
    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn copy_mode(&self) -> CopyMode {
        self.mode
    }

    /// Check the actual path and authenticated recipient before releasing any
    /// data. Forward checks the source right only. Replan the new envelope.
    pub fn check(
        &self,
        scope: Scope,
        recipient: Recipient,
        action: Action,
        mode: CopyMode,
    ) -> Result<(), Denial> {
        if scope != self.scope || recipient.tenant_id != scope.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if !self.recipients.contains(&recipient.user_id) {
            return Err(Denial::RecipientDenied);
        }
        if mode != self.mode {
            return Err(Denial::CopyModeMismatch);
        }
        if let Protection::Enforced(required) = self.policy.protection {
            if required.blocks(action) {
                return Err(Denial::Restricted(action));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Deliver, Download, Export, Forward, Print};
    use CopyMode::{Protected, Unprotected};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        mailbox_id: 2,
        author_id: 3,
        message_id: 4,
        revision: 5,
    };
    const ALICE: Recipient = Recipient {
        tenant_id: 1,
        user_id: 6,
    };
    const BOB: Recipient = Recipient {
        user_id: 7,
        ..ALICE
    };
    const ORDINARY: Policy = Policy {
        id: 1,
        protection: Protection::Ordinary,
    };
    const ADVISORY: Policy = Policy {
        id: 2,
        protection: Protection::Advisory,
    };
    const ALL: Restrictions = Restrictions {
        no_forward: true,
        no_download: true,
        no_print: true,
    };
    const RESTRICTED: Policy = Policy {
        id: 3,
        protection: Protection::Enforced(ALL),
    };
    const READY: Access = Access::Protected { capabilities: ALL };
    const CATALOG: Catalog<'static> = Catalog {
        scope: SCOPE,
        allowed: &[ORDINARY, ADVISORY, RESTRICTED],
    };

    fn grant(recipient: Recipient, policy: Policy, access: Access) -> Grant {
        Grant {
            scope: SCOPE,
            policy,
            recipient,
            access,
        }
    }

    #[test]
    fn ordinary_and_advisory_are_distinct_and_neither_promises_controls() -> Result<(), Denial> {
        for policy in [ORDINARY, ADVISORY] {
            let grants = [grant(ALICE, policy, Access::Unprotected)];
            let plan = CATALOG.plan(SCOPE, policy.id, &[ALICE], &grants)?;
            assert_eq!(plan.policy(), policy);
            assert_eq!(plan.copy_mode(), Unprotected);
            for action in [Deliver, Forward, Download, Export, Print] {
                plan.check(SCOPE, ALICE, action, Unprotected)?;
                assert_eq!(
                    plan.check(SCOPE, BOB, action, Unprotected),
                    Err(Denial::RecipientDenied)
                );
            }
            assert_eq!(
                plan.check(SCOPE, ALICE, Deliver, Protected),
                Err(Denial::CopyModeMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn each_control_has_an_independent_effect_and_export_obeys_download() -> Result<(), Denial> {
        for (no_forward, no_download, no_print, blocked) in [
            (true, false, false, [Forward].as_slice()),
            (false, true, false, [Download, Export].as_slice()),
            (false, false, true, [Print].as_slice()),
            (
                true,
                true,
                true,
                [Forward, Download, Export, Print].as_slice(),
            ),
        ] {
            let required = Restrictions {
                no_forward,
                no_download,
                no_print,
            };
            let policy = Policy {
                id: 8,
                protection: Protection::Enforced(required),
            };
            let catalog = Catalog {
                scope: SCOPE,
                allowed: &[policy],
            };
            let exact = Access::Protected {
                capabilities: required,
            };
            let grants = [grant(ALICE, policy, exact), grant(BOB, policy, READY)];
            let plan = catalog.plan(SCOPE, policy.id, &[ALICE, BOB], &grants)?;
            assert_eq!(plan.policy(), policy);
            assert_eq!(plan.copy_mode(), Protected);
            for recipient in [ALICE, BOB] {
                for action in [Deliver, Forward, Download, Export, Print] {
                    let expected = if blocked.contains(&action) {
                        Err(Denial::Restricted(action))
                    } else {
                        Ok(())
                    };
                    assert_eq!(plan.check(SCOPE, recipient, action, Protected), expected);
                    assert_eq!(
                        plan.check(SCOPE, recipient, action, Unprotected),
                        Err(Denial::CopyModeMismatch)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn a_single_failed_grant_rejects_the_entire_envelope() {
        for (access, denial) in [
            (Access::Denied, Denial::RecipientDenied),
            (Access::Unprotected, Denial::CopyModeMismatch),
            (
                Access::Protected {
                    capabilities: Restrictions {
                        no_forward: false,
                        ..ALL
                    },
                },
                Denial::CannotEnforce(Forward),
            ),
            (
                Access::Protected {
                    capabilities: Restrictions {
                        no_download: false,
                        ..ALL
                    },
                },
                Denial::CannotEnforce(Download),
            ),
            (
                Access::Protected {
                    capabilities: Restrictions {
                        no_print: false,
                        ..ALL
                    },
                },
                Denial::CannotEnforce(Print),
            ),
        ] {
            let grants = [
                grant(ALICE, RESTRICTED, READY),
                grant(BOB, RESTRICTED, access),
            ];
            assert_eq!(
                CATALOG
                    .plan(SCOPE, RESTRICTED.id, &[ALICE, BOB], &grants)
                    .err(),
                Some(denial)
            );
        }
    }

    #[test]
    fn scope_and_recipient_are_checked_on_admission_and_use() -> Result<(), Denial> {
        let valid = grant(ALICE, RESTRICTED, READY);
        let plan = CATALOG.plan(SCOPE, RESTRICTED.id, &[ALICE], &[valid])?;
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                mailbox_id: 9,
                ..SCOPE
            },
            Scope {
                author_id: 9,
                ..SCOPE
            },
            Scope {
                message_id: 9,
                ..SCOPE
            },
            Scope {
                revision: 9,
                ..SCOPE
            },
        ] {
            assert_eq!(
                CATALOG.plan(scope, RESTRICTED.id, &[ALICE], &[valid]).err(),
                Some(Denial::InvalidScope)
            );
            let stale = Grant { scope, ..valid };
            assert_eq!(
                CATALOG.plan(SCOPE, RESTRICTED.id, &[ALICE], &[stale]).err(),
                Some(Denial::GrantMismatch)
            );
            assert_eq!(
                plan.check(scope, ALICE, Deliver, Protected),
                Err(Denial::InvalidScope)
            );
        }
        let foreign = Recipient {
            tenant_id: 9,
            ..ALICE
        };
        assert_eq!(
            plan.check(SCOPE, foreign, Export, Protected),
            Err(Denial::InvalidScope)
        );
        for mode in [Unprotected, Protected] {
            assert_eq!(
                plan.check(SCOPE, BOB, Deliver, mode),
                Err(Denial::RecipientDenied)
            );
        }
        for recipient in [
            foreign,
            Recipient {
                user_id: 0,
                ..ALICE
            },
        ] {
            let grants = [grant(recipient, RESTRICTED, READY)];
            assert_eq!(
                CATALOG
                    .plan(SCOPE, RESTRICTED.id, &[recipient], &grants)
                    .err(),
                Some(Denial::InvalidEnvelope)
            );
        }
        Ok(())
    }

    #[test]
    fn grants_must_exactly_cover_the_resolved_envelope_and_policy() {
        let alice = grant(ALICE, ADVISORY, Access::Unprotected);
        let bob = grant(BOB, ADVISORY, Access::Unprotected);
        let refusal = |envelope: &[Recipient], grants: &[Grant]| {
            CATALOG.plan(SCOPE, ADVISORY.id, envelope, grants).err()
        };
        assert_eq!(refusal(&[], &[]), Some(Denial::InvalidEnvelope));
        assert_eq!(
            refusal(&[ALICE, BOB], &[alice]),
            Some(Denial::InvalidEnvelope)
        );
        assert_eq!(
            refusal(&[ALICE], &[alice, bob]),
            Some(Denial::InvalidEnvelope)
        );
        assert_eq!(
            refusal(&[ALICE, ALICE], &[alice, alice]),
            Some(Denial::InvalidEnvelope)
        );
        assert_eq!(
            refusal(&[ALICE, BOB], &[alice, alice]),
            Some(Denial::GrantMismatch)
        );
        assert_eq!(
            refusal(&[ALICE, BOB], &[bob, alice]),
            Some(Denial::GrantMismatch)
        );
        let changed = Policy {
            id: ADVISORY.id,
            ..RESTRICTED
        };
        for policy in [ORDINARY, changed] {
            let wrong = Grant { policy, ..alice };
            assert_eq!(refusal(&[ALICE], &[wrong]), Some(Denial::GrantMismatch));
        }
        let denied = Grant {
            access: Access::Denied,
            ..alice
        };
        assert_eq!(refusal(&[ALICE], &[denied]), Some(Denial::RecipientDenied));
    }

    #[test]
    fn no_implicit_plaintext_ambiguous_policy_or_purview_claim() {
        let grants = [grant(ALICE, ORDINARY, Access::Unprotected)];
        let refusal = |allowed: &[Policy], id| {
            Catalog {
                scope: SCOPE,
                allowed,
            }
            .plan(SCOPE, id, &[ALICE], &grants)
            .err()
        };
        let empty = Policy {
            id: 4,
            protection: Protection::Enforced(Restrictions::default()),
        };
        let duplicate = Policy {
            id: ORDINARY.id,
            ..ADVISORY
        };
        let invalid = Policy { id: 0, ..ADVISORY };
        assert_eq!(refusal(&[], ORDINARY.id), Some(Denial::InvalidCatalog));
        for bad in [duplicate, empty, invalid] {
            assert_eq!(
                refusal(&[ORDINARY, bad], ORDINARY.id),
                Some(Denial::InvalidCatalog)
            );
        }
        assert_eq!(
            refusal(&[RESTRICTED], ORDINARY.id),
            Some(Denial::PolicyNotAllowed)
        );
        let purview = Policy {
            id: 5,
            protection: Protection::Purview,
        };
        assert_eq!(
            refusal(&[purview], purview.id),
            Some(Denial::PurviewUnsupported)
        );
        let scope = Scope {
            revision: 0,
            ..SCOPE
        };
        let invalid_catalog = Catalog { scope, ..CATALOG };
        assert_eq!(
            invalid_catalog
                .plan(scope, ORDINARY.id, &[ALICE], &grants)
                .err(),
            Some(Denial::InvalidScope)
        );
    }

    #[test]
    fn inventory_limits_are_inclusive() -> Result<(), Denial> {
        let mut policies = (1..=128)
            .map(|id| Policy { id, ..ORDINARY })
            .collect::<Vec<_>>();
        let mut recipients = (1..=1_000)
            .map(|user_id| Recipient { user_id, ..ALICE })
            .collect::<Vec<_>>();
        let mut grants = recipients
            .iter()
            .map(|&r| grant(r, ORDINARY, Access::Unprotected))
            .collect::<Vec<_>>();
        assert_eq!(policies.len(), MAX_POLICIES);
        assert_eq!(recipients.len(), MAX_RECIPIENTS);
        let catalog = Catalog {
            scope: SCOPE,
            allowed: &policies,
        };
        let plan = catalog.plan(SCOPE, ORDINARY.id, &recipients, &grants)?;
        plan.check(SCOPE, ALICE, Deliver, Unprotected)?;
        let extra = Recipient {
            user_id: 1_001,
            ..ALICE
        };
        recipients.push(extra);
        grants.push(grant(extra, ORDINARY, Access::Unprotected));
        assert_eq!(
            catalog.plan(SCOPE, ORDINARY.id, &recipients, &grants).err(),
            Some(Denial::InvalidEnvelope)
        );
        policies.push(Policy {
            id: 129,
            ..ORDINARY
        });
        let oversized = Catalog {
            scope: SCOPE,
            allowed: &policies,
        };
        assert_eq!(
            oversized
                .plan(
                    SCOPE,
                    ORDINARY.id,
                    &[extra],
                    &[grant(extra, ORDINARY, Access::Unprotected)]
                )
                .err(),
            Some(Denial::InvalidCatalog)
        );
        Ok(())
    }
}
