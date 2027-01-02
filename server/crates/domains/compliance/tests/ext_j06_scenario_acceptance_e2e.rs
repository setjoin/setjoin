//! J06 (#1056) exercises the Webmail preflight and a synthetic compliance audit record.
//! The local targets detect stale receipts. They cannot authenticate runs or signers.

use setjoin_compliance::audit_hash_chain_guard::{
    verify, AuditEntry, Checkpoint, Error, Link, VerificationSummary,
};
use setjoin_contracts::ids::Digest;
use std::process::Command;

// Use the lane's native TypeScript support to exercise the actual evaluator.
const FIXTURE: &str = r#"
import assert from 'node:assert/strict';
import { evaluateScenarioAcceptanceRequest } from './src/lib/acceptance/scenarioAcceptanceRequest.ts';

const day = '2024-03-02';
const scope = {
    scenario: 'recover a revision', combination: 'desktop-reader',
    claim: 'all pages readable', environment: 'fixture-a', version: 'build-7',
    authorizationRef: 'permit-3', role: 'reader', dataset: 'three-pages',
    threshold: 'three readable pages', knownLosses: 'timestamp changes',
    recoveryDrillRef: 'restore-4', ownerId: 'owner-1', ownerRole: 'operator',
    reviewerId: 'reviewer-2', reviewerRole: 'auditor'
};
const layers = ['synthetic', 'controlled-device', 'representative-environment'];
const evidence = layers.map((layer, i) => ({
    layer, scope, source: 'run', runEnvironment: 'fixture-' + layer,
    procedureRef: 'read-3', rawResultRef: 'result-' + layer,
    observedOn: i === 1 ? '2024-02-29' : '2024-02-28', validThrough: day,
    withdrawn: false, retried: false,
    expected: 'three pages', actual: 'three pages', thresholdMet: true
}));
const draft = { scope, evidence };

function check(request, asOf = day) {
    const result = evaluateScenarioAcceptanceRequest(request, asOf);
    assert.equal(result.asOf, asOf);
    for (const flag of ['approved', 'canSwitch', 'canPublish']) {
        assert.equal(result[flag], false, flag);
    }
    return result;
}

function pending(request, blockers, asOf) {
    const result = check(request, asOf);
    assert.equal(result.status, 'pending');
    assert.deepEqual(result.blockers, blockers);
    return result;
}

const needsOwner = 'owner-sign-off-required';
const needsReview = 'independent-review-required';
function blocked(request, reason, asOf) {
    const result = pending(request, [reason, needsOwner], asOf);
    assert.equal(result.ownerTarget, null);
    assert.equal(result.reviewTarget, null);
}

const initial = pending(draft, [needsOwner]);
assert.equal(initial.reviewTarget, null);
assert.deepEqual(JSON.parse(initial.ownerTarget), { scope, evidence: initial.evidence });
const ownerSignOff = {
    receiptRef: 'owner-copy', signerId: scope.ownerId, signerRole: scope.ownerRole,
    signedOn: '2024-03-01', decision: 'signed', withdrawn: false, target: initial.ownerTarget
};
const owned = pending({ ...draft, ownerSignOff }, [needsReview]);
assert.deepEqual(JSON.parse(owned.reviewTarget), ownerSignOff);
const independentReview = {
    receiptRef: 'review-copy', signerId: scope.reviewerId, signerRole: scope.reviewerRole,
    signedOn: day, decision: 'signed', withdrawn: false, target: owned.reviewTarget
};
const reviewed = { ...draft, ownerSignOff, independentReview };
const savedRequest = structuredClone(reviewed);
const ready = check(reviewed);
assert.equal(ready.status, 'ready-to-request');
assert.deepEqual(ready.blockers, []);
const savedResult = structuredClone(ready);

function assertRestored() {
    assert.deepEqual(reviewed, savedRequest);
    assert.deepEqual(check(reviewed), savedResult);
}
"#;

fn preflight(cases: &str) -> String {
    let output = Command::new("node")
        .current_dir("../../../../webmail")
        .args(["--input-type=module", "--eval"])
        .arg(format!("{FIXTURE}\n{cases}"))
        .output()
        .expect("J06 requires Node with native TypeScript support");
    assert!(
        output.status.success(),
        "J06 preflight failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 preflight output")
}

#[test]
fn each_named_combination_requires_three_distinct_matching_runs() {
    preflight(
        r#"
const empty = pending({ scope: {}, evidence: [], status: 'ready-to-request',
    approved: true, canSwitch: true, canPublish: true }, [
    ...Object.keys(scope).map(field => 'missing:' + field),
    ...layers.map(layer => layer + ':missing'), needsOwner
]);
assert.equal(empty.ownerTarget, null);
assert.equal(empty.reviewTarget, null);
for (const field of Object.keys(scope)) {
    const blank = { ...scope, [field]: '  ' };
    blocked({ scope: blank, evidence: evidence.map(row => ({ ...row, scope: blank })) },
        'missing:' + field);
    const other = { ...scope, [field]: 'other' };
    blocked({ ...reviewed, evidence: evidence.with(0, { ...evidence[0], scope: other }) },
        'synthetic:scope-mismatch');
    // Even if every run moves together, the previous receipts cannot follow it.
    const moved = pending({ ...reviewed, scope: other,
        evidence: evidence.map(row => ({ ...row, scope: other })) }, [needsOwner]);
    assert.notEqual(moved.ownerTarget, initial.ownerTarget);
    assert.equal(moved.reviewTarget, null);
}
for (const [i, row] of evidence.entries()) {
    const change = patch => ({ ...reviewed, evidence: evidence.with(i, { ...row, ...patch }) });
    blocked({ ...reviewed, evidence: evidence.toSpliced(i, 1) }, row.layer + ':missing');
    blocked({ ...reviewed, evidence: [...evidence, { ...row, rawResultRef: 'extra' }] },
        row.layer + ':duplicate');
    for (const source of ['installation', 'mock', 'screenshot']) {
        blocked(change({ source }), row.layer + ':missing-run');
    }
    for (const field of ['runEnvironment', 'procedureRef', 'rawResultRef']) {
        blocked(change({ [field]: ' ' }), row.layer + ':missing-run');
    }
    blocked(change({ rawResultRef: ' ' + evidence[(i + 1) % 3].rawResultRef }), 'reused-result');
    for (const flag of ['withdrawn', 'retried']) {
        const missing = structuredClone(reviewed);
        delete missing.evidence[i][flag];
        blocked(missing, row.layer + ':unknown-run-status');
        assertRestored();

        const flagged = structuredClone(reviewed);
        flagged.evidence[i][flag] = true;
        blocked(flagged, row.layer + ':' + flag);
        assertRestored();
    }
}
for (const [receipt, blocker, reviewTarget] of [
    ['ownerSignOff', needsOwner, null],
    ['independentReview', needsReview, owned.reviewTarget]
]) {
    const missing = structuredClone(reviewed);
    delete missing[receipt].withdrawn;
    const withdrawn = structuredClone(reviewed);
    withdrawn[receipt].withdrawn = true;
    for (const request of [missing, withdrawn]) {
        const result = pending(request, [blocker]);
        assert.equal(result.ownerTarget, initial.ownerTarget);
        assert.equal(result.reviewTarget, reviewTarget);
        assertRestored();
    }
}
const extra = { ...evidence[0], layer: 'unlisted', rawResultRef: 'fourth' };
blocked({ ...reviewed, evidence: [...evidence, extra] }, 'unknown-layer');
"#,
    );
}

#[test]
fn calendar_windows_and_measured_outcomes_gate_the_owner_target() {
    preflight(
        r#"
const device = patch => ({ ...reviewed, evidence: evidence.with(1, { ...evidence[1], ...patch }) });
assert.equal(check(draft, '2024-02-29').ownerTarget, initial.ownerTarget);
blocked(reviewed, 'controlled-device:outside-window', '2024-02-28');
blocked(reviewed, 'invalid-review-day', '2024-02-30');
blocked(device({ observedOn: '2024-02-30' }), 'controlled-device:invalid-window');
blocked(device({ validThrough: '2024-02-28' }), 'controlled-device:invalid-window');
blocked(device({ validThrough: '2024-03-01' }), 'controlled-device:outside-window');
const expired = pending(reviewed, [...layers.map(l => l + ':outside-window'), needsOwner], '2024-03-03');
assert.equal(expired.ownerTarget, null);
assert.equal(expired.reviewTarget, null);
assertRestored();

for (const field of ['expected', 'actual']) {
    blocked(device({ [field]: ' ' }), 'controlled-device:missing-outcome');
}
const changed = { actual: 'three pages with new timestamp' };
blocked(device(changed), 'controlled-device:unexplained-difference');
const explained = { ...changed, differenceExplanation: scope.knownLosses };
blocked(device({ ...explained, thresholdMet: false }), 'controlled-device:threshold-not-met');
const rerun = pending(device(explained), [needsOwner]);
assert.equal(JSON.parse(rerun.ownerTarget).evidence[1].actual, changed.actual);
assert.notEqual(rerun.ownerTarget, initial.ownerTarget);
assert.equal(rerun.reviewTarget, null);
"#,
    );
}

#[test]
fn independent_receipts_bind_the_last_run_then_the_exact_owner_decision() {
    preflight(
        r#"
for (const [patch, reason] of [
    [{ reviewerId: ' ＯＷＮＥＲ-1 ' }, 'same-person'],
    [{ reviewerRole: ' OPERATOR ' }, 'same-role'],
    [{ reviewerRole: ' Reader ' }, 'same-role']
]) {
    const alias = { ...scope, ...patch };
    blocked({ scope: alias, evidence: evidence.map(row => ({ ...row, scope: alias })) }, reason);
}
for (const patch of [
    { signedOn: '2024-02-28' }, { signedOn: '2024-03-03' }, { decision: 'declined' },
    { receiptRef: ' ' }, { signerId: scope.reviewerId }, { signerRole: scope.reviewerRole }
]) {
    const result = pending({ ...reviewed, ownerSignOff: { ...ownerSignOff, ...patch } }, [needsOwner]);
    assert.equal(result.reviewTarget, null);
}
for (const patch of [
    { signedOn: '2024-02-29' }, { signedOn: '2024-03-03' }, { decision: 'declined' },
    { receiptRef: ' ' }, { signerId: scope.ownerId }, { signerRole: scope.ownerRole },
    { target: initial.ownerTarget }
]) {
    pending({ ...reviewed, independentReview: { ...independentReview, ...patch } }, [needsReview]);
}
pending({ ...reviewed, independentReview: { ...independentReview, receiptRef: ' owner-copy ' } },
    ['reused-receipt']);
const reissued = { ...ownerSignOff, receiptRef: 'replacement' };
const stale = pending({ ...reviewed, ownerSignOff: reissued }, [needsReview]);
assert.equal(stale.ownerTarget, initial.ownerTarget);
assert.deepEqual(JSON.parse(stale.reviewTarget), reissued);
"#,
    );
}

#[test]
fn ready_snapshot_is_detached_and_audit_rejects_injected_authority() {
    let payload = preflight(
        r#"
const request = structuredClone({ ...reviewed, approved: true, canSwitch: true, canPublish: true });
request.evidence.reverse();
const snapshot = check(request);
assert.deepEqual(snapshot, ready);
assert.deepEqual(snapshot.evidence.map(row => row.layer), layers);
for (const value of [snapshot, snapshot.scope, snapshot.blockers, snapshot.ownerSignOff,
    snapshot.independentReview, snapshot.evidence, ...snapshot.evidence,
    ...snapshot.evidence.map(row => row.scope)]) {
    assert.ok(Object.isFrozen(value));
}
request.scope.version = 'build-8';
request.evidence.pop();
request.independentReview.decision = 'declined';
assert.deepEqual(snapshot, ready);
assertRestored();
process.stdout.write(JSON.stringify(snapshot));
"#,
    );

    // Independent audit-log v1 vector for 17,341 UTF-8 bytes including nested receipt targets.
    let start = Checkpoint {
        tenant_id: 7,
        sequence: 0,
        occurred_at_us: 0,
        digest: Digest([0; 32]),
    };
    let end = Checkpoint {
        tenant_id: 7,
        sequence: 1,
        occurred_at_us: 1,
        digest: Digest::from_hex(
            "b3fb676d71b91b42259a26cc1a428514dcf7c3f46e96ae424c95b482a5de6d08",
        )
        .unwrap(),
    };
    let verify_snapshot = |body: &str| {
        let link = Link {
            entry: AuditEntry {
                tenant_id: end.tenant_id,
                sequence: end.sequence,
                occurred_at_us: end.occurred_at_us,
                action: "j06.preflight",
                payload: body,
            },
            parent_digest: start.digest,
            digest: end.digest,
        };
        verify(start.tenant_id, start, end, &[link])
    };
    assert_eq!(
        verify_snapshot(&payload),
        Ok(VerificationSummary { checked: 1 })
    );
    for flag in ["approved", "canSwitch", "canPublish"] {
        let altered = payload.replace(&format!(r#""{flag}":false"#), &format!(r#""{flag}":true"#));
        assert_ne!(altered, payload);
        assert_eq!(verify_snapshot(&altered), Err(Error::DigestMismatch));
    }
}
