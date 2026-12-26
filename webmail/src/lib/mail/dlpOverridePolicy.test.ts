import { describe, expect, it } from 'vitest';
import {
	evaluateDlpOverridePolicy, type DlpOverrideInput, type DlpOverrideReview
} from './dlpOverridePolicy';

const decidedAtMs = Date.parse('2024-06-15T09:00:00Z');
const expiresAtMs = Date.parse('2024-06-15T10:00:00Z');
const nowMs = Date.parse('2024-06-15T09:30:00Z');
const request = Object.freeze({
	requestId: 31, requesterId: 7, submissionFingerprint: 'submission-a',
	justification: 'Provide the required filing to the regulator.'
});
const policy = Object.freeze({ revision: 4, permitsException: true, authorizedReviewerId: 8 });
const review: DlpOverrideReview = Object.freeze({
	decisionId: 42, reviewerId: 8, authority: 'dlp-override', status: 'approved',
	request: Object.freeze({ ...request }), policyRevision: 4, decidedAtMs, expiresAtMs
});

function evaluate(changes: Partial<DlpOverrideInput> = {}) {
	return evaluateDlpOverridePolicy({ request, policy, review, nowMs, ...changes });
}

type Denial = Exclude<ReturnType<typeof evaluate>['reason'], 'criteria-met'>;

function expectDenial(changes: Partial<DlpOverrideInput>, reason: Denial) {
	const result = evaluate(changes);
	expect(result).toMatchObject({ outcome: 'deny', reason, canSend: false });
	expect(result.audit).toMatchObject({ outcome: 'deny', reason });
	expect(Object.isFrozen(result)).toBe(true);
	expect(Object.isFrozen(result.audit)).toBe(true);
}

describe('synthetic DLP override evaluation (#852)', () => {
	it('defaults to rejection even with a separate approval', () => {
		const result = evaluateDlpOverridePolicy({ request, review, nowMs });
		expect(result).toMatchObject({ outcome: 'deny', reason: 'policy-disabled', canSend: false });
		expectDenial({ policy: null }, 'policy-disabled');
		expectDenial({ policy: { ...policy, permitsException: false } }, 'policy-disabled');
		expectDenial({ policy: { ...policy, revision: 0 } }, 'policy-disabled');
	});

	it('requires a nonblank justification and identifiable request and submission', () => {
		expectDenial({ request: { ...request, justification: ' \t\n' } }, 'missing-justification');
		expectDenial({ request: { ...request, requestId: 0 } }, 'invalid-request');
		expectDenial({ request: { ...request, requesterId: NaN } }, 'invalid-request');
		expectDenial({ request: { ...request, submissionFingerprint: '' } }, 'invalid-request');
	});

	it('rejects missing, pending, denied, revoked or unrecorded decisions', () => {
		expectDenial({ review: null }, 'unapproved');
		expectDenial({ review: {
			...review, status: 'pending', decisionId: null, decidedAtMs: null, expiresAtMs: null
		} }, 'unapproved');
		expectDenial({ review: { ...review, status: 'denied' } }, 'unapproved');
		expectDenial({ review: { ...review, status: 'revoked' } }, 'unapproved');
		expectDenial({ review: { ...review, decisionId: null } }, 'unapproved');
	});

	it('requires distinct DLP authority even for an otherwise authorized reviewer', () => {
		expectDenial({ review: { ...review, authority: 'external-send' } }, 'wrong-authority');
		expectDenial({ review: { ...review, authority: 'admin-preview' } }, 'wrong-authority');
		expectDenial({
			review: { ...review, reviewerId: request.requesterId },
			policy: { ...policy, authorizedReviewerId: request.requesterId }
		}, 'self-review');
		expectDenial({ policy: { ...policy, authorizedReviewerId: null } }, 'unauthorized-reviewer');
		expectDenial({ policy: { ...policy, authorizedReviewerId: 9 } }, 'unauthorized-reviewer');
	});

	it('requires fresh review after a change to the request or blocking policy', () => {
		expectDenial({ request: { ...request, requestId: 32 } }, 'request-changed');
		expectDenial({ request: { ...request, requesterId: 9 } }, 'request-changed');
		expectDenial({ request: { ...request, submissionFingerprint: 'submission-b' } }, 'request-changed');
		expectDenial({ request: { ...request, justification: 'Different purpose' } }, 'request-changed');
		const revised = { ...policy, revision: 5 };
		expectDenial({ policy: revised }, 'policy-changed');
		expect(evaluate({ policy: revised }).audit).toMatchObject({
			reviewedPolicyRevision: 4, policyRevision: 5, decisionId: 42
		});
	});

	it('accepts only a valid half-open decision window', () => {
		expectDenial({ nowMs: NaN }, 'invalid-window');
		expectDenial({ nowMs: decidedAtMs - 1 }, 'invalid-window');
		expectDenial({ review: { ...review, decidedAtMs: null } }, 'invalid-window');
		expectDenial({ review: { ...review, expiresAtMs: null } }, 'invalid-window');
		expectDenial({ review: { ...review, expiresAtMs: Infinity } }, 'invalid-window');
		expectDenial({ review: { ...review, expiresAtMs: decidedAtMs } }, 'invalid-window');
		expect(evaluate({ nowMs: decidedAtMs }).outcome).toBe('candidate');
		expect(evaluate({ nowMs: expiresAtMs - 1 }).outcome).toBe('candidate');
		expectDenial({ nowMs: expiresAtMs }, 'expired');
	});

	it('records a frozen candidate without granting send authority or copying free text', () => {
		const result = evaluate();
		expect(result).toMatchObject({ outcome: 'candidate', reason: 'criteria-met', canSend: false });
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.audit)).toBe(true);
		expect(result.audit).toStrictEqual({
			outcome: 'candidate', reason: 'criteria-met', evaluatedAtMs: nowMs,
			requestId: 31, requesterId: 7, submissionFingerprint: 'submission-a',
			policyRevision: 4, reviewedPolicyRevision: 4, decisionId: 42, reviewerId: 8,
			authority: 'dlp-override', status: 'approved', decidedAtMs, expiresAtMs
		});
		expect(evaluate()).toStrictEqual(result);
	});
});
