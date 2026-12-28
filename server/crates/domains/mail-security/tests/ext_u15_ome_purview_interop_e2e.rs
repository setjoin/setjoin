//! U15 (#1060). Local preflight and synthetic comparisons only. Live Outlook
//! Classic, licensed protection service and second-device checks remain pending.

use setjoin_mail_security::{
    exchange_smime_facade::{self as ome, Encryption, EncryptionPolicy, OmeRights},
    sensitivity_label_guard::{
        Access, Action, Catalog, CopyMode, Denial, Grant, Policy, Protection, Recipient,
        Restrictions, Scope,
    },
};
use std::process::Command;

#[test]
fn external_recipient_requires_exact_ome_rights_on_send_and_forward() {
    use ome::Action::{Forward, Send};
    use ome::Denial::{ForwardForbidden, PlaintextDowngrade, RightsMismatch, RightsUnconfirmed};
    use OmeRights::{DoNotForward, EncryptOnly};

    let external = ome::Mailbox {
        address: "recipient@external.test",
        certificate: None,
    };
    for (required, other, forward) in [
        (DoNotForward, EncryptOnly, Err(ForwardForbidden)),
        (EncryptOnly, DoNotForward, Ok(())),
    ] {
        let policy = ome::Policy {
            encryption: EncryptionPolicy::Ome(required),
            require_signature: false,
        };
        let check = |action, encryption, confirmed_rights| {
            let submission = ome::Submission {
                action,
                encryption,
                confirmed_rights,
                signer: None,
                recipients: &[external],
            };
            ome::evaluate(policy, &submission, 1_900_000_000).decision
        };
        let method = Encryption::Ome(required);
        assert_eq!(check(Send, method, Some(required)), Ok(()));
        assert_eq!(check(Forward, method, Some(required)), forward);
        for confirmation in [None, Some(other)] {
            assert_eq!(
                check(Send, method, confirmation),
                Err(RightsUnconfirmed),
                "{required:?} confirmed as {confirmation:?}"
            );
        }
        assert_eq!(
            check(Send, Encryption::Ome(other), Some(other)),
            Err(RightsMismatch)
        );
        assert_eq!(check(Send, Encryption::Smime, None), Err(RightsMismatch));
        assert_eq!(
            check(Send, Encryption::Plaintext, None),
            Err(PlaintextDowngrade)
        );
    }
}

const SCOPE: Scope = Scope {
    tenant_id: 1,
    mailbox_id: 2,
    author_id: 3,
    message_id: 1060,
    revision: 1,
};
const ADVISORY: Policy = Policy {
    id: 128,
    protection: Protection::Advisory,
};

#[test]
fn local_controls_cannot_qualify_purview_or_upgrade_an_advisory_copy() {
    let purview = Policy {
        id: 1,
        protection: Protection::Purview,
    };
    let catalog = Catalog {
        scope: SCOPE,
        allowed: &[purview, ADVISORY],
    };
    let recipient = Recipient {
        tenant_id: SCOPE.tenant_id,
        user_id: 4,
    };
    let protected = Access::Protected {
        capabilities: Restrictions {
            no_forward: true,
            no_download: true,
            no_print: true,
        },
    };
    let refusal = |policy: Policy, access| {
        let grant = Grant {
            scope: SCOPE,
            policy,
            recipient,
            access,
        };
        catalog.plan(SCOPE, policy.id, &[recipient], &[grant]).err()
    };
    for access in [Access::Unprotected, protected] {
        assert_eq!(refusal(purview, access), Some(Denial::PurviewUnsupported));
    }
    assert_eq!(refusal(ADVISORY, protected), Some(Denial::CopyModeMismatch));
    assert_eq!(
        refusal(ADVISORY, Access::Denied),
        Some(Denial::RecipientDenied)
    );
}

#[test]
fn advisory_actions_stay_unprotected_and_bound_to_the_full_envelope() -> Result<(), Denial> {
    use Action::{Deliver, Download, Export, Forward, Print};
    use CopyMode::{Protected, Unprotected};

    let policies: Vec<_> = (1..=129).map(|id| Policy { id, ..ADVISORY }).collect();
    let recipients: Vec<_> = (1..=1_001)
        .map(|user_id| Recipient {
            tenant_id: SCOPE.tenant_id,
            user_id,
        })
        .collect();
    let mut grants: Vec<_> = recipients
        .iter()
        .map(|&recipient| Grant {
            scope: SCOPE,
            policy: ADVISORY,
            recipient,
            access: Access::Unprotected,
        })
        .collect();
    let catalog = Catalog {
        scope: SCOPE,
        allowed: &policies[..128],
    };
    let envelope = &recipients[..1_000];
    let admit = |proofs: &[Grant]| catalog.plan(SCOPE, ADVISORY.id, envelope, proofs);
    let plan = admit(&grants[..1_000])?;
    assert_eq!(plan.policy(), ADVISORY);
    assert_eq!(plan.copy_mode(), Unprotected);
    let last = envelope[999];
    for action in [Deliver, Forward, Download, Export, Print] {
        plan.check(SCOPE, last, action, Unprotected)?;
        assert_eq!(
            plan.check(SCOPE, last, action, Protected),
            Err(Denial::CopyModeMismatch)
        );
    }
    assert_eq!(
        plan.check(SCOPE, recipients[1_000], Forward, Unprotected),
        Err(Denial::RecipientDenied)
    );
    let revised = Scope {
        revision: 2,
        ..SCOPE
    };
    assert_eq!(
        plan.check(revised, last, Export, Unprotected),
        Err(Denial::InvalidScope)
    );
    let oversized = Catalog {
        allowed: &policies,
        ..catalog
    };
    assert_eq!(
        oversized
            .plan(SCOPE, ADVISORY.id, envelope, &grants[..1_000])
            .err(),
        Some(Denial::InvalidCatalog)
    );
    assert_eq!(
        catalog.plan(SCOPE, ADVISORY.id, &recipients, &grants).err(),
        Some(Denial::InvalidEnvelope)
    );
    assert_eq!(admit(&grants[..999]).err(), Some(Denial::InvalidEnvelope));
    grants[999].scope = revised;
    assert_eq!(admit(&grants[..1_000]).err(), Some(Denial::GrantMismatch));
    let foreign = Recipient {
        tenant_id: SCOPE.tenant_id + 1,
        ..last
    };
    let foreign_grant = Grant {
        recipient: foreign,
        scope: SCOPE,
        ..grants[999]
    };
    assert_eq!(
        catalog
            .plan(SCOPE, ADVISORY.id, &[foreign], &[foreign_grant])
            .err(),
        Some(Denial::InvalidEnvelope)
    );
    Ok(())
}

// Invoke the pure webmail evaluator directly so the fixture exercises the same
// validation, redaction and frozen snapshots as the acceptance report.
fn check_evidence(probes: &str) {
    let fixture = r#"
        import assert from 'node:assert/strict';
        import { buildOmePurviewInterop } from '../../../../webmail/src/lib/acceptance/omePurviewInterop.ts';

        const prerequisites = {
            externalAdminApproved: true, syntheticOnly: true, isolatedEnvironment: true,
            outlookClassicAvailable: true, outlookClassicTestLicense: true,
            purviewMessageEncryptionTestLicense: true, purviewLabelsTestLicense: true,
            isolatedProtectionService: true, rightsManagementActive: true
        };
        const scope = {
            environmentId: 'synthetic', approvalId: 'fixture-a', reviewerId: 'fixture-r',
            outlookClassicBuild: 'reference', candidateBuild: 'candidate', serviceVersion: 'v1',
            configurationId: 'config', identityId: 'guest', role: 'external-recipient',
            language: 'en', region: 'test', sampleId: 'sample'
        };
        const referenceCopy = { copyId: 'ref', stepsId: 'steps', sha256: 'AB'.repeat(32) };
        const candidateCopy = { ...referenceCopy, copyId: 'candidate', sha256: 'ab'.repeat(32) };
        const outcomes = {
            'sensitivity-label': 'expected-label', 'external-recipient': 'allowed',
            forward: 'blocked', copy: 'blocked', 'offline-before-expiry': 'allowed',
            'offline-at-expiry': 'expired', 'after-revocation': 'revoked'
        };
        const comparisons = Object.fromEntries(Object.entries(outcomes).map(([check, code]) =>
            [check, { source: 'synthetic', reference: code, candidate: code, review: 'matched' }]));
        const complete = { prerequisites, scope, referenceCopy, candidateCopy, comparisons,
            nativeSmime: 'local-success' };

        function assess(input, blockers) {
            const report = buildOmePurviewInterop(input);
            assert.deepEqual(report.blockers, blockers);
            const { returnToSource, ...admission } = report.microsoft;
            assert.deepEqual(admission, {
                status: 'unverified', enabled: false, canExecute: false, canDecrypt: false,
                pending: ['outlook-classic', 'licensed-protection-service', 'second-device'],
                supported: [], readOnly: []
            });
            assert.deepEqual(returnToSource.map(row => row.check), Object.keys(outcomes));
            for (const snapshot of [report, report.scope, report.blockers, report.microsoft,
                report.microsoft.pending, returnToSource, ...returnToSource]) {
                assert.ok(Object.isFrozen(snapshot));
            }
            for (const row of returnToSource) {
                assert.equal(row.liveComparison, 'pending');
                if (blockers.length) assert.equal(row.synthetic, null, row.check);
            }
            return report;
        }
    "#;
    let status = Command::new("node")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--input-type=module", "--eval"])
        .arg(format!("{fixture}\n{probes}"))
        .status()
        .expect("Node with TypeScript support is required for U15");
    assert!(status.success(), "U15 evidence checks exited with {status}");
}

#[test]
fn every_prerequisite_and_independent_copy_is_required_before_comparison() {
    check_evidence(
        r#"
        const empty = assess(undefined, [
            ...Object.keys(prerequisites), ...Object.keys(scope), 'referenceCopy', 'candidateCopy'
        ]);
        assert.equal(empty.nativeSmime, 'unverified');
        for (const key of Object.keys(prerequisites)) {
            for (const value of [undefined, false, 'true']) {
                assess({ ...complete, prerequisites: { ...prerequisites, [key]: value } }, [key]);
            }
        }
        for (const key of Object.keys(scope)) {
            assess({ ...complete, scope: { ...scope, [key]: 'x'.repeat(96) } }, []);
            for (const value of [undefined, ' ', 'x'.repeat(97)]) {
                assess({ ...complete, scope: { ...scope, [key]: value } }, [key]);
            }
        }
        for (const key of ['referenceCopy', 'candidateCopy']) {
            assess({ ...complete, [key]: undefined }, [key]);
            for (const sha256 of ['a'.repeat(63), 'a'.repeat(65), 'z'.repeat(64)]) {
                assess({ ...complete, [key]: { ...complete[key], sha256 } }, [key]);
            }
        }
        for (const [change, reason] of [
            [{ copyId: 'ref' }, 'shared-copy'],
            [{ sha256: 'c'.repeat(64) }, 'different-sample'],
            [{ stepsId: 'other' }, 'different-steps']
        ]) {
            assess({ ...complete, candidateCopy: { ...candidateCopy, ...change } }, [reason]);
        }
        "#,
    );
}

#[test]
fn synthetic_reviews_never_establish_live_rights_or_carry_between_identities() {
    check_evidence(
        r#"
        const first = assess(complete, []);
        assert.equal(first.nativeSmime, 'local-success');
        assert.equal(first.reference.sha256, candidateCopy.sha256);
        for (const { check, synthetic } of first.microsoft.returnToSource) {
            assert.deepEqual(synthetic, {
                reference: outcomes[check], candidate: outcomes[check], different: false,
                conclusion: 'matched', decisionId: null
            });
            assert.ok(Object.isFrozen(synthetic));
        }
        const difference = { ...comparisons.forward, candidate: 'allowed',
            review: 'intentional-difference' };
        const mixed = assess({ ...complete, comparisons: {
            'sensitivity-label': comparisons.forward,
            'external-recipient': { ...comparisons.forward, source: 'native-smime' },
            forward: { ...difference, approvedDecisionId: ' ' },
            copy: { ...difference, approvedDecisionId: 'decision-1', body: 'discard-me' },
            'offline-before-expiry': comparisons['after-revocation'],
            'offline-at-expiry': { ...comparisons['offline-at-expiry'], review: 'rejected' },
            'after-revocation': { ...comparisons['after-revocation'], candidate: 'allowed' }
        } }, []);
        const rows = Object.fromEntries(mixed.microsoft.returnToSource.map(r => [r.check, r.synthetic]));
        for (const key of ['sensitivity-label', 'external-recipient', 'offline-before-expiry']) {
            assert.equal(rows[key], null, key);
        }
        assert.deepEqual(rows.forward, { reference: 'blocked', candidate: 'allowed',
            different: true, conclusion: 'unresolved', decisionId: null });
        assert.deepEqual(rows.copy, { reference: 'blocked', candidate: 'allowed',
            different: true, conclusion: 'documented-difference', decisionId: 'decision-1' });
        assert.equal(rows['offline-at-expiry'].conclusion, 'rejected');
        assert.equal(rows['after-revocation'].conclusion, 'unresolved');
        assert.ok(!JSON.stringify(mixed).includes('discard-me'));

        scope.identityId = 'another-guest';
        const next = assess({ ...complete, comparisons: {} }, []);
        assert.equal(first.scope.identityId, 'guest');
        assert.equal(next.scope.identityId, 'another-guest');
        for (const row of next.microsoft.returnToSource) assert.equal(row.synthetic, null);
        "#,
    );
}
