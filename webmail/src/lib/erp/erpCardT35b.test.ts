import { describe, expect, it } from 'vitest';
import { assessErpAuditRetention, erpCardT35b, type ErpCardT35bScenario } from './erpCardT35b';

const posture = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;
const at = '2024-06-15T00:00:00Z';
const scope = { organizationId: 'org-1', companyId: 'company-2', actorId: 'actor-3' };
const metadata = {
	eventId: 'event-1', category: 'job', action: 'submit', organizationId: 'org-1',
	companyId: 'company-2', subjectId: 'subject-4', objectKey: 'object-5',
	result: 'external-unknown', occurredAt: '2024-06-01T10:15:00Z', version: 3,
	correlationKey: 'correlation-6'
} as const;
const restore = {
	...metadata, eventId: 'event-2', category: 'ops', action: 'restore', result: 'success'
} as const;

function scenario(operation: ErpCardT35bScenario['operation'] = 'detail') {
	const selection = operation === 'detail' ? [metadata] : [metadata, restore];
	return {
		actor: { ...scope, role: 'auditor' },
		grant: {
			...scope, grantId: 'grant-7', generation: 4, status: 'active', permissions: [operation],
			validFrom: '2024-06-15', expiresOn: '2024-07-01'
		},
		currentGeneration: 4, revision: 8, expectedRevision: 8, requestId: 'request-9', operation, at,
		events: selection.map(row => ({ ...row, expiresOn: '2024-06-30', hold: 'none' as const })),
		receipt: {
			...scope, receiptId: 'receipt-10', status: 'committed', requestId: 'request-9',
			operation, eventIds: selection.map(row => row.eventId), grantId: 'grant-7',
			generation: 4, revision: 8, recordedAt: at
		}
	} satisfies ErpCardT35bScenario;
}

type Denial = Extract<ReturnType<typeof erpCardT35b>, { status: 'blocked' }>;

// Exercise malformed runtime fixtures as well as well-typed denials.
function expectBlocked(input: unknown, reason: Denial['reason']) {
	const result = erpCardT35b(input as ErpCardT35bScenario);
	expect(result).toStrictEqual({ ...posture, status: 'blocked', reason });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T35.AC3 synthetic audit access', () => {
	it.each(['detail', 'export'] as const)('records %s and discloses only fixed metadata', operation => {
		const input = scenario(operation);
		const marker = 'SYNTHETIC_BUSINESS_BODY';
		const result = erpCardT35b({
			...input,
			events: input.events.map(event => ({ ...event, body: marker, attachments: [marker] })),
			receipt: Object.assign({}, input.receipt, { notes: marker })
		});
		expect(result).toStrictEqual({
			...posture, status: 'allowed', rows: operation === 'detail' ? [metadata] : [metadata, restore],
			access: {
				...scope, operation, receiptId: 'receipt-10', requestId: 'request-9', recordedAt: at,
				eventIds: operation === 'detail' ? ['event-1'] : ['event-1', 'event-2'],
				grantId: 'grant-7', generation: 4, revision: 8
			}
		});
		expect(JSON.stringify(result)).not.toContain(marker);
	});

	it('detaches and freezes every output layer while leaving the fixture writable', () => {
		const input = scenario('export');
		const original = scenario('export');
		const result = erpCardT35b(input);
		if (result.status !== 'allowed') throw new Error('Expected a recorded export');
		expect(input).toStrictEqual(original);
		for (const part of [result, result.rows, ...result.rows, result.access, result.access.eventIds]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		for (const part of [
			input, input.actor, input.grant, input.grant.permissions, input.events, ...input.events,
			input.receipt, input.receipt.eventIds
		]) {
			expect(Object.isFrozen(part)).toBe(false);
		}
		input.events[0].expiresOn = '2024-06-02';
		input.events.pop();
		input.receipt.eventIds.reverse();
		input.actor.actorId = 'actor-8';
		expect(result).toStrictEqual(erpCardT35b(original));
	});

	it('separates retention expiry, hold and release at the UTC boundary', () => {
		const input = scenario();
		const event = { ...metadata, expiresOn: '2024-06-15', hold: 'none' } as const;
		const held = { ...event, hold: 'active', body: 'SYNTHETIC_BUSINESS_BODY' } as const;
		const released = { ...held, hold: 'released' } as const;
		expect(assessErpAuditRetention(event, '2024-06-14T23:59:59Z')).toBe('retained');
		expect(assessErpAuditRetention(event, at)).toBe('cleanup-eligible');
		expect(assessErpAuditRetention(held, at)).toBe('held');
		expect(assessErpAuditRetention(released, at)).toBe('cleanup-eligible');
		expectBlocked({ ...input, events: [event] }, 'unavailable');
		expectBlocked({ ...input, events: [released] }, 'unavailable');
		expect(erpCardT35b({ ...input, events: [held] })).toStrictEqual(erpCardT35b(input));
		expectBlocked({
			...input, events: [held], grant: { ...input.grant, expiresOn: '2024-06-15' }
		}, 'unauthorized');
		expectBlocked({ ...input, events: [held], receipt: null }, 'unrecorded');
	});

	it('rejects low privilege, mismatched scope and invalid or stale grants', () => {
		const input = scenario();
		for (const role of ['viewer', 'administrator']) {
			expectBlocked({ ...input, actor: { ...input.actor, role } }, 'unauthorized');
		}
		for (const change of [
			{ organizationId: 'org-2' }, { companyId: 'company-3' }, { actorId: 'actor-8' },
			{ grantId: '' }, { generation: 3 }, { generation: NaN }, { status: 'revoked' },
			{ status: 'other' }, { expiresOn: '2024-06-14' }, { validFrom: '2024-06-16' },
			{ expiresOn: '2024-06-31' }, { permissions: [] }, { permissions: ['export'] },
			{ permissions: ['detail', 'other'] }, { permissions: ['detail', 'detail'] }
		]) {
			expectBlocked({ ...input, grant: { ...input.grant, ...change } }, 'unauthorized');
		}
		const batch = scenario('export');
		expectBlocked({ ...batch, grant: { ...batch.grant, permissions: ['detail'] } }, 'unauthorized');
	});

	it('denies malformed requests and stale or non-finite revisions', () => {
		const input = scenario();
		for (const change of [
			{ requestId: 'request-0' }, { requestId: 'request-1\n' }, { operation: 'other' },
			{ at: '2024-02-30T00:00:00Z' }, { at: '2024-06-15T25:00:00Z' },
			{ events: [] }, { events: scenario('export').events }
		]) {
			expectBlocked({ ...input, ...change }, 'invalid-request');
		}
		expectBlocked({ ...input, expectedRevision: 7 }, 'stale-revision');
		for (const revision of [NaN, Infinity, -Infinity, 0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expectBlocked({ ...input, revision, expectedRevision: revision }, 'stale-revision');
		}
	});

	it('withholds the complete export for a single invalid, expired or contradictory event', () => {
		const input = scenario('export');
		const [first, second] = input.events;
		for (const change of [
			{ companyId: 'company-3' }, { organizationId: 'org-3' }, { eventId: first.eventId },
			{ eventId: '' }, { objectKey: 'SYNTHETIC_BUSINESS_BODY' }, { subjectId: 'subject-01' },
			{ correlationKey: ' ' }, { category: 'other' }, { action: 'submit' }, { action: 'other' },
			{ result: 'other' }, { version: NaN }, { version: Infinity }, { version: -1 },
			{ hold: 'other' }, { hold: null }, { expiresOn: '2024-06-15' }, { expiresOn: '2024-06-01' },
			{ occurredAt: '2024-06-15T00:00:01Z' }, { expiresOn: '2024-02-30', hold: 'active' }
		]) {
			expectBlocked({ ...input, events: [first, { ...second, ...change }] }, 'unavailable');
		}
		expectBlocked({ ...input, events: [first, first] }, 'unavailable');
	});

	it.each(['detail', 'export'] as const)('requires committed, exactly bound %s evidence', operation => {
		const input = scenario(operation);
		expectBlocked({ ...input, receipt: null }, 'unrecorded');
		for (const change of [
			{ status: 'pending' }, { status: 'failed' }, { status: 'other' }, { receiptId: '' },
			{ operation: operation === 'detail' ? 'export' : 'detail' }, { requestId: 'request-1' },
			{ recordedAt: '2024-06-14T23:59:59Z' }, { actorId: 'actor-1' }, { grantId: 'grant-1' },
			{ organizationId: 'org-2' }, { companyId: 'company-1' }, { generation: 3 }, { revision: 7 },
			{ eventIds: [] }, { eventIds: ['event-2'] }, { eventIds: ['event-1', 'event-1'] },
			{ eventIds: ['event-2', 'event-1'] }
		]) {
			expectBlocked({ ...input, receipt: { ...input.receipt, ...change } }, 'unrecorded');
		}
	});
});
