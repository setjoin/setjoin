import { describe, expect, it } from 'vitest';
import { erpCardT35a, evaluateErpCardT35a, type T35aScenario } from './erpCardT35a';

const cases = [
	['authorization-change', 'grant', 'grant-admin'],
	['authorization-change', 'revoke', 'grant-admin'],
	['cross-app-write', 'write', 'writer'],
	['reversal', 'reverse', 'reverser'],
	['export', 'export', 'exporter'],
	['outbound-send', 'send', 'sender'],
] as const;

function fixture([category, action, role]: (typeof cases)[number] = cases[5]): T35aScenario {
	const scope = {
		actorId: 'actor-1', organizationId: 'org-2', companyId: 'company-3', appId: 'app-4',
		category, action,
	};
	const event = {
		...scope, objectKey: 'object-5', version: 6,
		time: '2024-06-15T12:00:00.000Z', correlationKey: 'effect-7',
	};
	return {
		policy: 'minimal', phase: 'new', event, currentVersion: 6, grantRevision: 8,
		currentGrants: [{
			...scope, role, revision: 8, state: 'active',
			validFrom: '2024-06-01T00:00:00.000Z', expiresAt: '2024-07-01T00:00:00.000Z',
		}],
		channelReceipts: [],
		auditReceipts: [{ id: 'audit-9', event, grantRevision: 8, status: 'written', result: 'admitted' }],
	};
}

function submitted(input: T35aScenario): T35aScenario {
	return {
		...input, phase: 'external-submitted',
		channelReceipts: [{
			id: 'channel-10', event: input.event, grantRevision: input.grantRevision, status: 'accepted',
		}],
		auditReceipts: [{ ...input.auditReceipts[0], result: 'external-accepted' }],
	};
}

function expectBlocked(input: T35aScenario) {
	expect(evaluateErpCardT35a(input)).toStrictEqual({
		status: 'blocked', auditRecorded: false, metadata: null,
	});
}

describe('T35.a Stage-0 synthetic mandatory audit', () => {
	it('keeps the live gate closed', () => {
		expect(erpCardT35a).toStrictEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		});
		expect(Object.isFrozen(erpCardT35a)).toBe(true);
	});

	for (const site of cases) {
		const [category, action] = site;
		describe(`${category} / ${action}`, () => {
			it('retains exactly the mandatory fields under both policies', () => {
				const input = fixture(site);
				const event = {
					...input.event, details: ['synthetic-marker'], result: 'synthetic-marker',
					get body(): never { throw new Error('Business content was read'); },
				};
				for (const policy of ['minimal', 'standard'] as const) {
					const output = evaluateErpCardT35a({ ...input, policy, event });
					expect(output).toStrictEqual({
						status: 'would-admit', auditRecorded: true,
						metadata: {
							category, action, actorId: 'actor-1', organizationId: 'org-2',
							companyId: 'company-3', appId: 'app-4', objectKey: 'object-5',
							version: 6, result: 'admitted', time: '2024-06-15T12:00:00.000Z',
							correlationKey: 'effect-7',
						},
					});
					expect(JSON.stringify(output)).not.toContain('synthetic-marker');
				}
			});

			it('blocks new risk on a failed or absent write', () => {
				const input = fixture(site);
				expectBlocked({ ...input, auditReceipts: [] });
				expectBlocked({ ...input, auditReceipts: [{ ...input.auditReceipts[0], status: 'failed' }] });
			});

			it('preserves an accepted effect for reconciliation on write failure', () => {
				const input = submitted(fixture(site));
				const metadata = { ...input.event, result: 'external-accepted' };
				expect(evaluateErpCardT35a(input)).toStrictEqual({
					status: 'recorded', auditRecorded: true, metadata,
				});
				const failed = { ...input.auditReceipts[0], status: 'failed' } as const;
				for (const auditReceipts of [[], [failed], [failed, ...input.auditReceipts]]) {
					expect(evaluateErpCardT35a({ ...input, auditReceipts })).toStrictEqual({
						status: 'pending-reconciliation', auditRecorded: false, metadata,
					});
				}
			});
		});
	}

	it('never infers external success from missing, duplicate or mismatched receipts', () => {
		const input = submitted(fixture());
		const receipt = input.channelReceipts[0];
		for (const channelReceipts of [
			[], [receipt, receipt], [{ ...receipt, id: '' }], [{ ...receipt, grantRevision: 7 }],
			[{ ...receipt, event: { ...receipt.event, correlationKey: 'effect-8' } }],
		]) {
			expect(evaluateErpCardT35a({ ...input, channelReceipts })).toStrictEqual({
				status: 'pending-reconciliation', auditRecorded: false,
				metadata: { ...input.event, result: 'external-unknown' },
			});
		}
		expect(evaluateErpCardT35a({
			...input, channelReceipts: [],
			auditReceipts: [{ ...input.auditReceipts[0], result: 'external-unknown' }],
		})).toStrictEqual({
			status: 'pending-reconciliation', auditRecorded: true,
			metadata: { ...input.event, result: 'external-unknown' },
		});
	});

	it('requires one current in-scope grant with a valid role and time window', () => {
		const input = fixture();
		const grant = input.currentGrants[0];
		expectBlocked({ ...input, currentGrants: [] });
		expectBlocked({ ...input, currentGrants: [grant, grant] });
		expectBlocked({ ...input, currentGrants: [grant, { ...grant, state: 'revoked' }] });
		for (const change of [
			{ role: 'writer' }, { actorId: 'actor-9' }, { organizationId: 'org-9' },
			{ companyId: 'company-9' }, { appId: 'app-9' }, { action: 'reverse' },
			{ state: 'revoked' }, { revision: 7 }, { expiresAt: input.event.time },
			{ validFrom: '2024-06-16T00:00:00.000Z' }, { expiresAt: '2024-06-31T00:00:00.000Z' },
		] as const) {
			expectBlocked({ ...input, currentGrants: [{ ...grant, ...change }] });
		}
	});

	it('rejects malformed fields even when the evidence repeats them', () => {
		for (const change of [
			{ actorId: '' }, { companyId: 'company-0' }, { organizationId: ' org-2' },
			{ appId: 'app-04' }, { objectKey: 'object-5\n' }, { correlationKey: 'synthetic-marker' },
			{ time: '2024-02-30T00:00:00.000Z' }, { time: '2024-06-15' },
			{ category: 'export' }, { category: 'other' }, { action: 'other' },
		]) {
			const input = fixture();
			const event = { ...input.event, ...change };
			expectBlocked({
				...input, event, currentGrants: [{ ...input.currentGrants[0], ...change }],
				auditReceipts: [{ ...input.auditReceipts[0], event }],
			} as T35aScenario);
		}
	});

	it('rejects stale, non-finite, fractional and unsafe versions and grant revisions', () => {
		const input = fixture();
		expectBlocked({ ...input, currentVersion: 7 });
		for (const value of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			const event = { ...input.event, version: value };
			expectBlocked({ ...input, event, currentVersion: value,
				auditReceipts: [{ ...input.auditReceipts[0], event }] });
			expectBlocked({ ...input, grantRevision: value,
				currentGrants: [{ ...input.currentGrants[0], revision: value }],
				auditReceipts: [{ ...input.auditReceipts[0], grantRevision: value }] });
		}
	});

	it('requires an unambiguous audit receipt for this exact attempt and result', () => {
		const input = fixture();
		const receipt = input.auditReceipts[0];
		expectBlocked({ ...input, channelReceipts: submitted(input).channelReceipts });
		expectBlocked({ ...input, auditReceipts: [receipt, receipt] });
		expectBlocked({ ...input, auditReceipts: [receipt, { ...receipt, status: 'failed' }] });
		for (const change of [{ id: '' }, { grantRevision: 7 }, { result: 'external-accepted' }] as const) {
			expectBlocked({ ...input, auditReceipts: [{ ...receipt, ...change }] });
		}
		for (const change of [
			{ actorId: 'actor-2' }, { companyId: 'company-4' }, { organizationId: 'org-3' },
			{ appId: 'app-5' }, { action: 'export' }, { category: 'reversal' },
			{ version: 5 }, { objectKey: 'object-6' }, { correlationKey: 'effect-8' },
			{ time: '2024-06-15T12:00:01.000Z' },
		] as const) {
			const event = { ...receipt.event, ...change };
			expectBlocked({ ...input, auditReceipts: [{ ...receipt, event }] });
		}
	});

	it('fails closed on unrecognized runtime values', () => {
		const input = fixture();
		for (const change of [
			{ policy: 'off' }, { phase: 'retry' },
			{ currentGrants: [{ ...input.currentGrants[0], role: 'other' }] },
			{ currentGrants: [{ ...input.currentGrants[0], state: 'other' }] },
			{ auditReceipts: [{ ...input.auditReceipts[0], status: 'other' }] },
			{ auditReceipts: [{ ...input.auditReceipts[0], result: 'other' }] },
		]) {
			expectBlocked({ ...input, ...change } as T35aScenario);
		}
		const external = submitted(input);
		const channel = { ...external.channelReceipts[0], status: 'other' };
		const output = evaluateErpCardT35a({ ...external, channelReceipts: [channel] } as T35aScenario);
		expect(output.status).toBe('pending-reconciliation');
		expect(output.metadata?.result).toBe('external-unknown');
	});

	it('freezes detached outputs without freezing or changing the fixture', () => {
		const input = submitted(fixture());
		const event = { ...input.event, details: ['synthetic-marker'] };
		const scenario = { ...input, event, auditReceipts: [] };
		const output = evaluateErpCardT35a(scenario);
		expect(Object.isFrozen(output)).toBe(true);
		expect(Object.isFrozen(output.metadata)).toBe(true);
		expect(Object.isFrozen(evaluateErpCardT35a({ ...fixture(), currentGrants: [] }))).toBe(true);
		for (const source of [scenario, event, event.details, input.currentGrants,
			input.currentGrants[0], input.channelReceipts, input.channelReceipts[0], scenario.auditReceipts]) {
			expect(Object.isFrozen(source)).toBe(false);
		}
		event.actorId = 'actor-99';
		expect(output.metadata).toStrictEqual({ ...input.event, result: 'external-accepted' });
	});
});
