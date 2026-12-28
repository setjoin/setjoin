//! U01 (#985). Exercise label selection through release of a specific message revision.

use setjoin_mail_security::{
    exchange_smime_facade::MAX_RECIPIENTS,
    sensitivity_label_guard::{
        Access, Action, Catalog, CopyMode, Denial, Grant, Policy, Protection, Recipient,
        Restrictions, Scope, MAX_POLICIES,
    },
};
use Action::{Deliver, Download, Export, Forward, Print};
use CopyMode::{Protected, Unprotected};

const SCOPE: Scope = Scope {
    tenant_id: 11,
    mailbox_id: 12,
    author_id: 13,
    message_id: 14,
    revision: 1,
};
const TO: Recipient = Recipient {
    tenant_id: SCOPE.tenant_id,
    user_id: 21,
};
const BCC: Recipient = Recipient { user_id: 22, ..TO };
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
const READY: Access = Access::Protected { capabilities: ALL };
const ACTIONS: [Action; 5] = [Deliver, Forward, Download, Export, Print];

fn grant(recipient: Recipient, policy: Policy, access: Access) -> Grant {
    Grant {
        scope: SCOPE,
        policy,
        recipient,
        access,
    }
}

#[test]
fn ordinary_and_advisory_grants_are_distinct_even_on_the_same_path() -> Result<(), Denial> {
    let catalog = Catalog {
        scope: SCOPE,
        allowed: &[ORDINARY, ADVISORY],
    };
    for (selected, other) in [(ORDINARY, ADVISORY), (ADVISORY, ORDINARY)] {
        let issue = |access| grant(TO, selected, access);
        let grants = [issue(Access::Unprotected)];
        let plan = catalog.plan(SCOPE, selected.id, &[TO], &grants)?;
        assert_eq!(plan.policy(), selected);
        assert_eq!(plan.copy_mode(), Unprotected);
        for action in ACTIONS {
            plan.check(SCOPE, TO, action, Unprotected)?;
        }
        assert_eq!(
            plan.check(SCOPE, TO, Deliver, Protected),
            Err(Denial::CopyModeMismatch)
        );
        assert_eq!(
            catalog.plan(SCOPE, other.id, &[TO], &grants).err(),
            Some(Denial::GrantMismatch)
        );
        assert_eq!(
            catalog
                .plan(SCOPE, selected.id, &[TO], &[issue(READY)])
                .err(),
            Some(Denial::CopyModeMismatch)
        );
    }
    Ok(())
}

#[test]
fn enforced_labels_block_only_selected_actions_on_every_copy() -> Result<(), Denial> {
    let controls = |no_forward, no_download, no_print| Restrictions {
        no_forward,
        no_download,
        no_print,
    };
    for (no_forward, no_download, no_print, blocked) in [
        (true, false, false, &[Forward][..]),
        (false, true, false, &[Download, Export][..]),
        (false, false, true, &[Print][..]),
        (true, true, false, &[Forward, Download, Export][..]),
        (true, false, true, &[Forward, Print][..]),
        (false, true, true, &[Download, Export, Print][..]),
        (true, true, true, &[Forward, Download, Export, Print][..]),
    ] {
        let required = controls(no_forward, no_download, no_print);
        let label = Policy {
            id: 3,
            protection: Protection::Enforced(required),
        };
        let catalog = Catalog {
            scope: SCOPE,
            allowed: &[ADVISORY, label],
        };
        let mut grants = [
            grant(TO, label, READY),
            grant(
                BCC,
                label,
                Access::Protected {
                    capabilities: required,
                },
            ),
        ];
        let plan = catalog.plan(SCOPE, label.id, &[TO, BCC], &grants)?;
        assert_eq!(plan.policy(), label);
        assert_eq!(plan.copy_mode(), Protected);
        for recipient in [TO, BCC] {
            for action in ACTIONS {
                let expected = if blocked.contains(&action) {
                    Err(Denial::Restricted(action))
                } else {
                    Ok(())
                };
                assert_eq!(
                    plan.check(SCOPE, recipient, action, Protected),
                    expected,
                    "{label:?} {recipient:?} {action:?}"
                );
                assert_eq!(
                    plan.check(SCOPE, recipient, action, Unprotected),
                    Err(Denial::CopyModeMismatch)
                );
            }
        }
        for (action, capabilities) in [
            (Forward, controls(false, no_download, no_print)),
            (Download, controls(no_forward, false, no_print)),
            (Print, controls(no_forward, no_download, false)),
        ] {
            if capabilities == required {
                continue;
            }
            grants[1].access = Access::Protected { capabilities };
            assert_eq!(
                catalog.plan(SCOPE, label.id, &[TO, BCC], &grants).err(),
                Some(Denial::CannotEnforce(action))
            );
        }
    }
    Ok(())
}

#[test]
fn forwarding_requires_fresh_grants_for_the_new_revision_and_destination() -> Result<(), Denial> {
    let label = Policy {
        id: 3,
        protection: Protection::Enforced(Restrictions {
            no_forward: false,
            ..ALL
        }),
    };
    let source = Catalog {
        scope: SCOPE,
        allowed: &[label],
    };
    let plan = source.plan(SCOPE, label.id, &[TO], &[grant(TO, label, READY)])?;
    plan.check(SCOPE, TO, Forward, Protected)?;
    let destination = Recipient { user_id: 23, ..TO };
    assert_eq!(
        plan.check(SCOPE, destination, Deliver, Protected),
        Err(Denial::RecipientDenied)
    );

    let next = Scope {
        revision: SCOPE.revision + 1,
        ..SCOPE
    };
    let stale = grant(destination, label, READY);
    assert_eq!(
        source.plan(next, label.id, &[destination], &[stale]).err(),
        Some(Denial::InvalidScope)
    );
    assert_eq!(
        plan.check(next, TO, Forward, Protected),
        Err(Denial::InvalidScope)
    );
    let catalog = Catalog {
        scope: next,
        ..source
    };
    let replan = |proof| catalog.plan(next, label.id, &[destination], &[proof]);
    assert_eq!(replan(stale).err(), Some(Denial::GrantMismatch));
    let fresh = Grant {
        scope: next,
        ..stale
    };
    let changed = Policy {
        protection: Protection::Enforced(ALL),
        ..label
    };
    assert_eq!(
        replan(Grant {
            policy: changed,
            ..fresh
        })
        .err(),
        Some(Denial::GrantMismatch)
    );
    let forwarded = replan(fresh)?;
    forwarded.check(next, destination, Deliver, Protected)?;
    assert_eq!(
        forwarded.check(next, destination, Export, Protected),
        Err(Denial::Restricted(Export))
    );
    let foreign = Recipient {
        tenant_id: next.tenant_id + 1,
        ..destination
    };
    assert_eq!(
        forwarded.check(next, foreign, Deliver, Protected),
        Err(Denial::InvalidScope)
    );
    Ok(())
}

#[test]
fn malformed_catalogs_and_unsupported_choices_never_fall_back_to_ordinary() {
    let grants = [grant(TO, ORDINARY, Access::Unprotected)];
    let refusal = |allowed: &[Policy], id| {
        let catalog = Catalog {
            scope: SCOPE,
            allowed,
        };
        catalog.plan(SCOPE, id, &[TO], &grants).err()
    };
    assert_eq!(refusal(&[], ORDINARY.id), Some(Denial::InvalidCatalog));
    for invalid in [
        Policy { id: 0, ..ADVISORY },
        Policy {
            id: ORDINARY.id,
            ..ADVISORY
        },
        Policy {
            id: 3,
            protection: Protection::Enforced(Restrictions::default()),
        },
    ] {
        assert_eq!(
            refusal(&[ORDINARY, invalid], ORDINARY.id),
            Some(Denial::InvalidCatalog)
        );
    }
    let purview = Policy {
        id: 4,
        protection: Protection::Purview,
    };
    assert_eq!(
        refusal(&[ORDINARY, purview], purview.id),
        Some(Denial::PurviewUnsupported)
    );
    assert_eq!(
        refusal(&[ADVISORY], ORDINARY.id),
        Some(Denial::PolicyNotAllowed)
    );
}

#[test]
fn the_resolved_envelope_requires_unique_local_recipients_and_ordered_grants() {
    let catalog = Catalog {
        scope: SCOPE,
        allowed: &[ADVISORY],
    };
    let refusal = |envelope: &[Recipient], grants: &[Grant]| {
        catalog.plan(SCOPE, ADVISORY.id, envelope, grants).err()
    };
    let issue = |recipient| grant(recipient, ADVISORY, Access::Unprotected);
    let grants = [issue(TO), issue(BCC)];
    assert_eq!(refusal(&[], &[]), Some(Denial::InvalidEnvelope));
    assert_eq!(refusal(&[TO], &grants), Some(Denial::InvalidEnvelope));
    assert_eq!(refusal(&[BCC, TO], &grants), Some(Denial::GrantMismatch));
    for invalid in [
        TO,
        Recipient { user_id: 0, ..BCC },
        Recipient {
            tenant_id: SCOPE.tenant_id + 1,
            ..BCC
        },
    ] {
        assert_eq!(
            refusal(&[TO, invalid], &[issue(TO), issue(invalid)]),
            Some(Denial::InvalidEnvelope)
        );
    }
}

#[test]
fn last_policy_and_last_recipient_are_checked_at_both_limits() -> Result<(), Denial> {
    let label = Policy {
        id: 128,
        protection: Protection::Enforced(ALL),
    };
    let mut policies: Vec<_> = (1..128).map(|id| Policy { id, ..ORDINARY }).collect();
    policies.push(label);
    policies.push(Policy {
        id: 129,
        ..ORDINARY
    });
    let recipients: Vec<_> = (1..=1_001)
        .map(|user_id| Recipient { user_id, ..TO })
        .collect();
    let mut grants: Vec<_> = recipients.iter().map(|&r| grant(r, label, READY)).collect();
    assert_eq!(MAX_POLICIES, 128);
    assert_eq!(MAX_RECIPIENTS, 1_000);
    let catalog = Catalog {
        scope: SCOPE,
        allowed: &policies[..MAX_POLICIES],
    };
    let envelope = &recipients[..MAX_RECIPIENTS];
    let admit = |proofs: &[Grant]| catalog.plan(SCOPE, label.id, envelope, proofs);
    let plan = admit(&grants[..MAX_RECIPIENTS])?;
    assert_eq!(plan.policy(), label);
    let last = MAX_RECIPIENTS - 1;
    plan.check(SCOPE, envelope[last], Deliver, Protected)?;
    assert_eq!(
        plan.check(SCOPE, envelope[last], Forward, Protected),
        Err(Denial::Restricted(Forward))
    );

    let oversized = Catalog {
        allowed: &policies,
        ..catalog
    };
    assert_eq!(
        oversized
            .plan(SCOPE, label.id, &envelope[..1], &grants[..1])
            .err(),
        Some(Denial::InvalidCatalog)
    );
    assert_eq!(
        catalog.plan(SCOPE, label.id, &recipients, &grants).err(),
        Some(Denial::InvalidEnvelope)
    );
    assert_eq!(admit(&grants[..last]).err(), Some(Denial::InvalidEnvelope));
    for (access, reason) in [
        (Access::Unprotected, Denial::CopyModeMismatch),
        (Access::Denied, Denial::RecipientDenied),
    ] {
        grants[last].access = access;
        assert_eq!(admit(&grants[..MAX_RECIPIENTS]).err(), Some(reason));
    }
    Ok(())
}
