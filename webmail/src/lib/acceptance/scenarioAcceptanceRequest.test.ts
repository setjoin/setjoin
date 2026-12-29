import { describe, expect, it } from 'vitest';
import {
	evaluateScenarioAcceptanceRequest as evaluate,
	type EvidenceLayer,
	type ScenarioAcceptanceRequest,
	type ScenarioEvidence,
	type ScenarioReceipt,
	type ScenarioScope
} from './scenarioAcceptanceRequest';

// All three layers and both signers are fictional fixtures.
const asOf = '2024-06-15';
const scope: ScenarioScope = {
	scenario: 'restore a document',
	combination: 'desktop-editor',
	claim: 'an editor can restore the selected revision',
	environment: 'lab-a',
	version: 'build-3',
	authorizationRef: 'permit-1',
	role: 'editor',
	dataset: 'fixture-2',
	threshold: 'all paragraphs restored',
	knownLosses: 'revision timestamp changes',
	recoveryDrillRef: 'rollback-4',
	ownerId: 'owner-1',
	ownerRole: 'operator',
	reviewerId: 'reviewer-2',
	reviewerRole: 'auditor'
};

function run(layer: EvidenceLayer): ScenarioEvidence {
	return {
		layer,
		scope,
		source: 'run',
		runEnvironment: `lab-a/${layer}`,
		procedureRef: 'restore-procedure-1',
		rawResultRef: `result-${layer}`,
		observedOn: '2024-06-10',
		validThrough: asOf,
		withdrawn: false,
		retried: false,
		expected: '12 paragraphs',
		actual: '12 paragraphs',
		thresholdMet: true
	};
}

const synthetic = run('synthetic');
const device = run('controlled-device');
const representative = run('representative-environment');

function draft(change: Partial<ScenarioEvidence> = {}): ScenarioAcceptanceRequest {
	return { scope, evidence: [synthetic, { ...device, ...change }, representative] };
}

function withOwner(request: ScenarioAcceptanceRequest) {
	const { ownerTarget } = evaluate(request, asOf);
	if (!ownerTarget) throw new Error('Fixture is missing evidence');
	const ownerSignOff: ScenarioReceipt = {
		receiptRef: 'owner-receipt',
		signerId: scope.ownerId,
		signerRole: scope.ownerRole,
		signedOn: '2024-06-12',
		decision: 'signed',
		withdrawn: false,
		target: ownerTarget
	};
	return { ...request, ownerSignOff };
}

function reviewed(request = draft()) {
	const signed = withOwner(request);
	const { reviewTarget } = evaluate(signed, asOf);
	if (!reviewTarget) throw new Error('Fixture is missing owner sign-off');
	const independentReview: ScenarioReceipt = {
		receiptRef: 'review-receipt',
		signerId: scope.reviewerId,
		signerRole: scope.reviewerRole,
		signedOn: asOf,
		decision: 'signed',
		withdrawn: false,
		target: reviewTarget
	};
	return { ...signed, independentReview };
}

function expectPending(request: ScenarioAcceptanceRequest, blocker: string, day = asOf) {
	const result = evaluate(request, day);
	expect(result.blockers).toContain(blocker);
	expect(result).toMatchObject({
		status: 'pending', approved: false, canSwitch: false, canPublish: false
	});
	return result;
}

describe('per-scenario controlled acceptance', () => {
	it('keeps a blank draft pending and requires every scope field before sign-off', () => {
		const empty = evaluate({ scope: {}, evidence: [] }, asOf);
		expect(empty.status).toBe('pending');
		expect(empty.ownerTarget).toBeNull();
		expect(empty.reviewTarget).toBeNull();
		for (const field of Object.keys(scope)) {
			expectPending({ ...draft(), scope: { ...scope, [field]: '  ' } }, `missing:${field}`);
		}
	});

	it('withholds signature targets for malformed reviewer or run evidence', () => {
		const request = reviewed();
		const invalid = 42 as unknown as string;
		for (const result of [
			expectPending({ ...request, scope: { ...scope, reviewerId: invalid } }, 'missing:reviewerId'),
			expectPending({ ...request, ...draft({ rawResultRef: invalid }) }, 'controlled-device:missing-run'),
			expectPending({ ...request, ...draft({ scope: undefined }) }, 'controlled-device:scope-mismatch')
		]) {
			expect(result).toMatchObject({ ownerTarget: null, reviewTarget: null });
		}
	});

	it('requires all three layers with distinct original results', () => {
		const onlySynthetic = { scope, evidence: [synthetic] };
		expectPending(onlySynthetic, 'controlled-device:missing');
		expectPending(onlySynthetic, 'representative-environment:missing');
		expectPending({ scope, evidence: [device, representative] }, 'synthetic:missing');
		expectPending({ scope, evidence: [...draft().evidence, device] }, 'controlled-device:duplicate');
		expectPending(draft({ rawResultRef: synthetic.rawResultRef }), 'reused-result');
	});

	it('keeps an already signed request pending if the run list is missing or malformed', () => {
		const request = reviewed();
		for (const value of [undefined, null, {}]) {
			const evidence = value as unknown as ScenarioEvidence[];
			expect(expectPending({ ...request, evidence }, 'synthetic:missing')).toMatchObject({
				evidence: [], ownerTarget: null, reviewTarget: null
			});
		}
	});

	it('withholds both signature targets when a run slot is empty', () => {
		const evidence = [...draft().evidence];
		evidence.length += 1;
		expect(expectPending({ scope, evidence }, 'unknown-layer')).toMatchObject({
			ownerTarget: null, reviewTarget: null
		});
	});

	// #960 testing decision 6 and #1056 require current, repeatable evidence at every layer.
	it.each([synthetic, device, representative])('rejects a withdrawn or retried $layer run after review', ({ layer }) => {
		const request = reviewed();
		const ready = evaluate(request, asOf);
		expect(ready.status).toBe('ready-to-request');
		expect(ready.ownerTarget).toContain('"withdrawn":false');
		expect(ready.ownerTarget).toContain('"retried":false');
		for (const flag of ['withdrawn', 'retried'] as const) {
			const evidence = request.evidence.map((row) => row.layer === layer ? { ...row, [flag]: true } : row);
			const changed = { ...request, evidence };
			const result = expectPending(changed, `${layer}:${flag}`);
			expect(result).toMatchObject({ ownerTarget: null, reviewTarget: null });
			expect(result.evidence.find((row) => row.layer === layer)?.[flag]).toBe(true);
			expect(evaluate(changed, asOf)).toEqual(result);
		}
		expect(evaluate(request, asOf)).toEqual(ready);
	});

	it('holds signed requests when run status is missing or malformed', () => {
		const request = reviewed();
		for (const flag of ['withdrawn', 'retried'] as const) {
			for (const value of [undefined, null, 0, 'false']) {
				const evidence = [synthetic, { ...device, [flag]: value }, representative];
				const result = expectPending({ ...request, evidence }, 'controlled-device:unknown-run-status');
				expect(result).toMatchObject({ ownerTarget: null, reviewTarget: null });
			}
		}
	});

	it('rejects substitutes for runs and missing observation details', () => {
		for (const source of ['installation', 'screenshot', 'mock'] as const) {
			expectPending(draft({ source }), 'controlled-device:missing-run');
		}
		for (const field of ['runEnvironment', 'procedureRef', 'rawResultRef']) {
			expectPending(draft({ [field]: ' ' }), 'controlled-device:missing-run');
		}
		expectPending(draft({ expected: '' }), 'controlled-device:missing-outcome');
		expectPending(draft({ actual: '' }), 'controlled-device:missing-outcome');
	});

	it('checks each run against the exact named combination and its acceptance terms', () => {
		for (const field of Object.keys(scope)) {
			const other = { ...scope, [field]: 'different' };
			expectPending(draft({ scope: other }), 'controlled-device:scope-mismatch');
		}
	});

	it('uses inclusive calendar days and expires a previously reviewed request', () => {
		expect(evaluate(draft(), device.observedOn).ownerTarget).not.toBeNull();
		const request = reviewed();
		expect(evaluate(request, asOf).status).toBe('ready-to-request');
		expectPending(request, 'synthetic:outside-window', '2024-06-16');
		expectPending(request, 'invalid-review-day', '2024-02-30');
		expectPending(draft({ observedOn: '2024-02-30' }), 'controlled-device:invalid-window');
		expectPending(draft({ validThrough: '2024-06-09' }), 'controlled-device:invalid-window');
		expectPending(draft({ validThrough: '2024-06-14' }), 'controlled-device:outside-window');
		expectPending(draft(), 'controlled-device:outside-window', '2024-06-09');
	});

	it('requires explanations and keeps a failed threshold blocking even with an explanation', () => {
		const change = { actual: '12 paragraphs with a new timestamp' };
		expectPending(draft({ ...change, differenceExplanation: ' ' }), 'controlled-device:unexplained-difference');
		const explained = { ...change, differenceExplanation: scope.knownLosses };
		expectPending(draft({ ...explained, thresholdMet: false }), 'controlled-device:threshold-not-met');
		const result = evaluate(reviewed(draft(explained)), asOf);
		expect(result.status).toBe('ready-to-request');
		expect(result.evidence).toContainEqual({ ...device, ...explained });
	});

	it('blocks the same person or role even under case and spacing changes', () => {
		expectPending({ ...draft(), scope: { ...scope, reviewerId: ' OWNER-1 ' } }, 'same-person');
		for (const reviewerRole of ['Operator', ' EDITOR ']) {
			expectPending({ ...draft(), scope: { ...scope, reviewerRole } }, 'same-role');
		}
	});

	it('requires separate, affirmative, ordered receipts from the designated signers', () => {
		expectPending(draft(), 'owner-sign-off-required');
		expectPending(withOwner(draft()), 'independent-review-required');
		const request = reviewed();
		for (const change of [
			{ receiptRef: ' ' }, { signerId: scope.reviewerId }, { signerRole: scope.reviewerRole },
			{ signedOn: '2024-06-09' }, { decision: 'declined' }
		] as const) {
			const ownerSignOff = { ...request.ownerSignOff, ...change };
			expectPending({ ...request, ownerSignOff }, 'owner-sign-off-required');
		}
		for (const change of [
			{ receiptRef: '' }, { signerId: scope.ownerId }, { signerRole: scope.ownerRole },
			{ signedOn: '2024-06-11' }, { signedOn: '2024-06-16' }, { decision: 'declined' }
		] as const) {
			const independentReview = { ...request.independentReview, ...change };
			expectPending({ ...request, independentReview }, 'independent-review-required');
		}
		const independentReview = { ...request.independentReview, receiptRef: request.ownerSignOff.receiptRef };
		expectPending({ ...request, independentReview }, 'reused-receipt');
	});

	it('invalidates stale sign-off after a run changes and stale review after re-signing', () => {
		const request = reviewed();
		expectPending({ ...request, ...draft({ rawResultRef: 'rerun' }) }, 'owner-sign-off-required');
		const ownerSignOff = { ...request.ownerSignOff, receiptRef: 'reissued' };
		expectPending({ ...request, ownerSignOff }, 'independent-review-required');
	});

	it('requires current withdrawal status for both signed receipts', () => {
		const request = reviewed();
		for (const withdrawn of [true, undefined]) {
			const ownerSignOff = { ...request.ownerSignOff, withdrawn };
			const independentReview = { ...request.independentReview, withdrawn };
			const owner = expectPending({ ...request, ownerSignOff }, 'owner-sign-off-required');
			expect(owner.reviewTarget).toBeNull();
			expect(owner.ownerSignOff?.withdrawn).toBe(withdrawn);
			const reviewer = expectPending({ ...request, independentReview }, 'independent-review-required');
			expect(reviewer.independentReview?.withdrawn).toBe(withdrawn);
		}
	});

	it('returns a detached frozen snapshot, with no approval or rollout even when ready', () => {
		const request = reviewed();
		const evidence = [representative, device, synthetic];
		const result = evaluate({ ...request, evidence }, asOf);
		expect(result).toMatchObject({
			status: 'ready-to-request', blockers: [], approved: false, canSwitch: false, canPublish: false
		});
		expect(result.ownerSignOff).not.toBe(request.ownerSignOff);
		expect(result.independentReview).not.toBe(request.independentReview);
		expect(result.scope).not.toBe(scope);
		expect(result.evidence[0]).not.toBe(synthetic);
		expect(evidence[0]).toBe(representative);
		evidence.pop();
		expect(result.evidence).toHaveLength(3);
		for (const item of [
			result, result.scope, result.blockers, result.ownerSignOff, result.independentReview,
			result.evidence, ...result.evidence, ...result.evidence.map((row) => row.scope)
		]) {
			expect(Object.isFrozen(item)).toBe(true);
		}
	});
});
