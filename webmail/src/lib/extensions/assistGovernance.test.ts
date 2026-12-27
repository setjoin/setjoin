import { describe, expect, it, vi } from 'vitest';
import {
	prepareAssist, type AssistApproval, type AssistContext, type AssistResponse, type AssistScope
} from './assistGovernance';

const scope: AssistScope = {
	action: 'rewrite', objectId: 'draft-1', revision: 'v1', start: 7, end: 15
};
const request = { ...scope, requestId: 'request-1' };
const approval: AssistApproval = {
	...scope, tenantId: 'north', accountId: 'alice', approvalId: 'grant-1',
	status: 'approved', expiresAtMs: 200, processorId: 'synthetic-1', processing: 'external',
	processingLocation: 'Test region', retentionPolicy: 'Discard after response',
	exitMechanism: 'Revoke in settings'
};
const source = {
	tenantId: 'north', objectId: 'draft-1', revision: 'v1', text: 'before selected after',
	canRead: true, canWrite: true
};
const context: AssistContext = {
	tenantId: 'north', accountId: 'alice', online: true, nowMs: 100, approval, source
};
const response: AssistResponse = {
	requestId: 'request-1', processorId: 'synthetic-1', resultId: 'result-1', text: 'First line\nSecond line'
};

function required<T>(value: T | null): T {
	if (value === null) throw new Error('Expected an allowed assist step');
	return value;
}

function authorizedRequest() {
	const { preview, authorize } = required(prepareAssist(context, request));
	return required(authorize({ ...context, nowMs: 110 }, { preview, decision: 'allow' }));
}

const denied: Record<string, Partial<AssistContext>> = {
	'no approval': { approval: null },
	'revoked approval': { approval: { ...approval, status: 'revoked' } },
	'exact expiry': { nowMs: 200 },
	'expired approval': { nowMs: 201 },
	'invalid clock': { nowMs: Number.NaN },
	'offline': { online: false },
	'other account': { accountId: 'bob' },
	'other tenant': { tenantId: 'south' },
	'foreign approval': { approval: { ...approval, tenantId: 'south' } },
	'foreign source': { source: { ...source, tenantId: 'south' } },
	'lost read permission': { source: { ...source, canRead: false } },
	'changed document': { source: { ...source, objectId: 'draft-2' } },
	'changed revision': { source: { ...source, revision: 'v2' } },
	'unapproved action': { approval: { ...approval, action: 'translate' } },
	'wider request': { approval: { ...approval, end: scope.end - 1 } }
};

describe('assist disclosure and consent', () => {
	for (const action of ['rewrite', 'translate', 'summarize', 'analyze'] as const) {
		it(`discloses the exact ${action} selection and only hands off the approved projection`, () => {
			const grant = { ...approval, action };
			const active = { ...context, approval: grant };
			const { preview, authorize } = required(prepareAssist(active, { ...request, action }));
			expect(preview).toEqual({
				requestId: request.requestId, approval: grant, text: 'selected', preparedAtMs: 100
			});
			expect(Object.isFrozen(preview)).toBe(true);
			expect(Object.isFrozen(preview.approval)).toBe(true);
			const processor = vi.fn();
			const allowed = authorize(active, { preview, decision: 'allow' });
			if (allowed) processor(allowed.payload);
			expect(processor).toHaveBeenCalledTimes(1);
			expect(processor).toHaveBeenCalledWith({
				requestId: 'request-1', processorId: 'synthetic-1', processing: 'external',
				processingLocation: 'Test region', action, text: 'selected'
			});
			expect(Object.isFrozen(allowed?.payload)).toBe(true);
		});
	}

	it('keeps a local processor local and rejects a switch to external processing', () => {
		const local: AssistContext = {
			...context, approval: { ...approval, processing: 'local', processingLocation: 'Device' }
		};
		const { preview, authorize } = required(prepareAssist(local, request));
		const consent = { preview, decision: 'allow' } as const;
		expect(required(authorize(local, consent)).payload.processing).toBe('local');
		expect(authorize(context, consent)).toBeNull();
	});

	it('blocks missing, refused and stale consent even for identical previews', () => {
		const { preview, authorize } = required(prepareAssist(context, request));
		const other = required(prepareAssist(context, request));
		const processor = vi.fn();
		for (const consent of [null, { preview, decision: 'deny' }, { preview: other.preview, decision: 'allow' }] as const) {
			const allowed = authorize(context, consent);
			if (allowed) processor(allowed.payload);
		}
		expect(processor).not.toHaveBeenCalled();
	});

	for (const [reason, change] of Object.entries(denied)) {
		it(`blocks ${reason} before preview, at handoff, on return and before writeback`, () => {
			const blocked = { ...context, nowMs: 130, ...change };
			expect(prepareAssist(blocked, request)).toBeNull();
			const step = required(prepareAssist(context, request));
			const processor = vi.fn();
			const allowed = step.authorize(blocked, { preview: step.preview, decision: 'allow' });
			if (allowed) processor(allowed.payload);
			expect(processor).not.toHaveBeenCalled();

			const sent = authorizedRequest();
			expect(sent.review(blocked, response)).toBeNull();
			const { result, planWriteback } = required(sent.review({ ...context, nowMs: 120 }, response));
			expect(planWriteback(blocked, { result, decision: 'confirm' })).toBeNull();
		});
	}

	it('snapshots policy and requires a new preview for changes even under the same approval ID', () => {
		const grant = { ...approval };
		const active = { ...context, approval: grant };
		const { preview, authorize } = required(prepareAssist(active, request));
		grant.processingLocation = 'Different region';
		expect(preview.approval.processingLocation).toBe('Test region');
		const consent = { preview, decision: 'allow' } as const;
		expect(authorize(active, consent)).toBeNull();
		for (const change of [
			{ processorId: 'other' }, { retentionPolicy: 'Keep' }, { exitMechanism: 'Contact admin' },
			{ expiresAtMs: 300 }, { approvalId: 'grant-2' }
		]) {
			expect(authorize({ ...context, approval: { ...approval, ...change } }, consent)).toBeNull();
		}
		expect(authorize({ ...context, nowMs: 99 }, consent)).toBeNull();
		expect(authorize({ ...context, source: { ...source, text: 'before modified after' } }, consent)).toBeNull();
	});

	it('rejects malformed or implicit policy, actions and ranges even when the inputs agree', () => {
		for (const change of [
			{ processing: undefined }, { processorId: '' }, { processingLocation: ' ' },
			{ retentionPolicy: 'keep\nforever' }, { exitMechanism: String.fromCharCode(127) },
			{ expiresAtMs: Infinity }, { action: 'unknown' }, { start: -1 }, { start: 7.5 },
			{ end: scope.start }, { end: source.text.length + 1 }
		]) {
			const grant = { ...approval, ...change } as AssistApproval;
			expect(prepareAssist({ ...context, approval: grant }, { ...request, ...grant })).toBeNull();
		}
	});
});

describe('assist result review', () => {
	it('rejects untraceable, mismatched and empty responses', () => {
		const sent = authorizedRequest();
		const active = { ...context, nowMs: 120 };
		for (const change of [
			{ requestId: 'other' }, { processorId: 'other' }, { resultId: '' }, { resultId: 'id\t2' },
			{ text: ' ' }, { text: String.fromCharCode(0) }
		]) {
			expect(sent.review(active, { ...response, ...change })).toBeNull();
		}
	});

	it('requires human confirmation of the exact frozen result and current write access', () => {
		const sent = authorizedRequest();
		const active = { ...context, nowMs: 120 };
		const reply = { ...response };
		const { result, planWriteback } = required(sent.review(active, reply));
		reply.text = 'changed';
		expect(result).toEqual({
			text: response.text,
			trace: { requestId: request.requestId, approval, authorizedAtMs: 110,
				resultId: response.resultId, receivedAtMs: 120 }
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.trace)).toBe(true);
		expect(planWriteback(active, null)).toBeNull();
		expect(planWriteback(active, { result, decision: 'reject' })).toBeNull();
		const other = required(sent.review(active, { ...response, text: 'other' }));
		expect(planWriteback(active, { result: other.result, decision: 'confirm' })).toBeNull();
		const confirmed = { result, decision: 'confirm' } as const;
		expect(planWriteback({ ...active, source: { ...source, canWrite: false } }, confirmed)).toBeNull();
		const plan = required(planWriteback({ ...active, nowMs: 130 }, confirmed));
		expect(plan).toEqual({ ...result, confirmedAtMs: 130 });
		expect(Object.isFrozen(plan)).toBe(true);
	});
});
