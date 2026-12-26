import { describe, expect, it } from 'vitest';
import {
	erpCompanyBootstrapStage, modelErpCompanyBootstrap,
	type CompanyBootstrapInput, type CompanyBootstrapReceipt
} from './erpCompanyBootstrap';

const operator = { organizationId: 1, actorId: 11, deviceId: 51 } as const;
const actor = { ...operator, authenticated: true, role: 'administrator' } as const;
const member = {
	organizationId: 1, memberKey: 41, subjectId: 12, role: 'employee', formalAccount: true
} as const;
const grant = {
	...operator, grantId: 61, source: 'company-administration', status: 'active', companyIds: [21, 22],
	startsAtMs: Date.parse('2024-06-01'), expiresAtMs: Date.parse('2024-07-01')
} as const;
const directory = { organizationId: 1, companyIds: [21, 22, 23] } as const;

function evidence(
	action: CompanyBootstrapReceipt['action'], companyIds: readonly number[], revision: number,
	generation = revision
): CompanyBootstrapReceipt {
	return {
		...operator, memberKey: member.memberKey, subjectId: member.subjectId, grantId: grant.grantId,
		action, companyIds, receiptId: 70 + revision, membershipRevision: revision,
		selectionGeneration: generation, revocationResult: action === 'revoke' ? 'revoked' : 'not-applicable'
	};
}

const assigned = evidence('assign', [21, 22], 1);
const revoked = evidence('revoke', [21], 2, 3);
const regranted = evidence('regrant', [21], 3, 4);

function scenario(
	receipt: CompanyBootstrapReceipt, history: readonly CompanyBootstrapReceipt[] = []
): CompanyBootstrapInput {
	const current = {
		membershipRevision: receipt.membershipRevision - 1,
		selectionGeneration: receipt.selectionGeneration - 1
	};
	return {
		nowMs: Date.parse('2024-06-15'), directory, actor, grant, member, current, history,
		change: { action: receipt.action, companyIds: receipt.companyIds, expected: { ...current }, receipt }
	};
}

const first = scenario(assigned);
const withdrawal = scenario(revoked, [assigned]);
const renewal = scenario(regranted, [assigned, revoked]);

function simulate(input: CompanyBootstrapInput) {
	const result = modelErpCompanyBootstrap(input);
	if (result.outcome !== 'simulated') throw new Error('Expected a synthetic membership');
	return result;
}

function deny(input: CompanyBootstrapInput) {
	const result = modelErpCompanyBootstrap(input);
	expect(result).toEqual({ outcome: 'denied' });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T03.a Stage-0 company membership', () => {
	it('stays off and accepts a first formal employee without a mailbox or company transaction', () => {
		expect(erpCompanyBootstrapStage).toEqual({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		});
		expect(Object.isFrozen(erpCompanyBootstrapStage)).toBe(true);
		expect(simulate(first)).toEqual({
			outcome: 'simulated', receipt: assigned,
			membership: {
				organizationId: 1, memberKey: 41, subjectId: 12, companyIds: [21, 22],
				membershipRevision: 1, selectionGeneration: 1
			}
		});
	});

	it('preserves B when A is withdrawn after a selection change and regrants A with fresh counters', () => {
		const initial = simulate(first);
		const removed = simulate({ ...withdrawal, history: [initial.receipt] });
		expect(removed.receipt).toEqual(revoked);
		expect(removed.membership).toEqual({
			...initial.membership, companyIds: [22], membershipRevision: 2, selectionGeneration: 3
		});
		const restored = simulate({ ...renewal, history: [initial.receipt, removed.receipt] });
		expect(restored.receipt).toEqual(regranted);
		expect(restored.membership).toEqual({
			...initial.membership, membershipRevision: 3, selectionGeneration: 4
		});
	});

	it('retains the member key and withdrawal history even with no companies left', () => {
		const all = evidence('revoke', [22, 21], 2);
		const empty = simulate(scenario(all, [assigned]));
		expect(empty.membership).toMatchObject({ memberKey: 41, companyIds: [], membershipRevision: 2 });
		deny(scenario(evidence('assign', [21], 3), [assigned, all]));
		expect(simulate(scenario(evidence('regrant', [21], 3), [assigned, all])).membership.companyIds)
			.toEqual([21]);
	});

	it('requires a distinct authenticated administrator and a formal employee in the same organization', () => {
		const unknownRole = 'unknown' as CompanyBootstrapInput['actor']['role'];
		for (const role of ['guest', 'customer', 'employee', unknownRole] as const) {
			deny({ ...first, actor: { ...actor, role } });
		}
		for (const role of ['guest', 'customer', 'administrator', unknownRole] as const) {
			deny({ ...first, member: { ...member, role } });
		}
		deny({ ...first, actor: { ...actor, authenticated: false } });
		deny({ ...first, member: { ...member, formalAccount: false } });
		deny({ ...first, member: { ...member, organizationId: 2 } });
		deny({ ...first, actor: { ...actor, organizationId: 2 } });
		deny({ ...first, member: { ...member, subjectId: 13 } });
		const self = scenario({ ...assigned, subjectId: actor.actorId });
		deny({ ...self, member: { ...member, subjectId: actor.actorId } });
		deny({ ...self, member: { ...member, subjectId: actor.actorId }, actor: { ...actor, role: 'guest' } });
	});

	it('binds the active grant to its exact source, organization, administrator, device and time window', () => {
		deny({ ...first, grant: null });
		deny({ ...first, grant: { ...grant, status: 'revoked' } });
		deny({ ...first, grant: { ...grant, status: 'pending' as typeof grant.status } });
		deny({ ...first, grant: { ...grant, source: 'guest' as typeof grant.source } });
		for (const mismatch of [{ organizationId: 2 }, { actorId: 13 }, { deviceId: 52 }, { grantId: 62 }]) {
			deny({ ...first, grant: { ...grant, ...mismatch } });
		}
		deny({ ...first, nowMs: grant.startsAtMs - 1 });
		deny({ ...withdrawal, nowMs: grant.expiresAtMs });
		deny({ ...renewal, grant: { ...grant, status: 'revoked' } });
		expect(simulate({ ...first, nowMs: grant.startsAtMs }).receipt).toEqual(assigned);
	});

	it('rejects an entire batch for an unauthorized, missing or duplicate company', () => {
		deny(scenario(evidence('assign', [21, 23], 1)));
		deny({ ...first, directory: { ...directory, companyIds: [21] } });
		deny({ ...first, directory: { ...directory, companyIds: [21, 22, 21] } });
		deny({ ...first, grant: { ...grant, companyIds: [21, 22, 22] } });
		deny(scenario(evidence('assign', [], 1)));
		deny(scenario(evidence('assign', [21, 21], 1)));
		deny({ ...first, change: { ...first.change, companyIds: [21, 21] } });
	});

	it.each([0, -1, 1.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'fails closed on invalid identifier or time %s', value => {
			deny({ ...first, nowMs: value });
			deny({ ...first, grant: { ...grant, startsAtMs: value } });
			deny({ ...first, grant: { ...grant, expiresAtMs: value } });
			deny(scenario({ ...assigned, receiptId: value }));
			deny(scenario(evidence('assign', [value], 1)));
			deny({ ...scenario({ ...assigned, memberKey: value }), member: { ...member, memberKey: value } });
		}
	);

	it('rejects stale requests, dropped history, counter rollback and unsafe increments', () => {
		for (const expected of [first.current, { ...renewal.current, membershipRevision: 1 },
			{ ...renewal.current, selectionGeneration: 2 }]) {
			deny({ ...renewal, change: { ...renewal.change, expected } });
		}
		deny({ ...renewal, history: [assigned] });
		deny({ ...renewal, history: [revoked, assigned] });
		deny({ ...renewal, history: [assigned, { ...revoked, selectionGeneration: 1 }] });
		deny({ ...renewal, history: [assigned, { ...revoked, membershipRevision: 3 }] });
		deny({ ...renewal, change: { ...renewal.change, receipt: assigned } });
		for (const generation of [NaN, Infinity, -1, 1.5, Number.MAX_SAFE_INTEGER]) {
			deny(scenario({ ...assigned, selectionGeneration: generation + 1 }));
		}
	});

	it('requires a unique receipt bound to the exact action, subject, changed set and outcome', () => {
		deny({ ...withdrawal, change: { ...withdrawal.change, receipt: null } });
		for (const mismatch of [
			{ receiptId: assigned.receiptId }, { memberKey: 42 }, { subjectId: 13 }, { organizationId: 2 },
			{ actorId: 13 }, { deviceId: 52 }, { grantId: 62 }, { companyIds: [22] }, { companyIds: [21, 21] },
			{ action: 'assign' }, { revocationResult: 'not-applicable' }, { revocationResult: 'unknown' },
			{ membershipRevision: NaN }, { membershipRevision: 1 }, { selectionGeneration: 2 }
		] as const) {
			const receipt = { ...revoked, ...mismatch } as CompanyBootstrapReceipt;
			deny({ ...withdrawal, change: { ...withdrawal.change, receipt } });
		}
		deny({ ...renewal, history: [assigned, { ...revoked, revocationResult: 'not-applicable' }] });
	});

	it('rejects unknown actions and contradictory transitions without exposing a partial set', () => {
		deny(scenario({ ...assigned, action: 'replace' as CompanyBootstrapReceipt['action'] }));
		deny(scenario(evidence('revoke', [21], 1)));
		deny(scenario(evidence('regrant', [21], 1)));
		deny(scenario(evidence('assign', [22], 2), [assigned]));
		deny(scenario(evidence('regrant', [21, 22], 3, 4), [assigned, revoked]));
		deny(scenario(evidence('revoke', [21], 3, 4), [assigned, revoked]));
	});

	it('freezes detached projections and leaves caller objects and arrays mutable', () => {
		const companyIds = [22, 21];
		const receipt = { ...assigned, companyIds, extra: { value: 1 } };
		const input = scenario(receipt);
		const result = simulate(input);
		for (const output of [result, result.membership, result.membership.companyIds,
			result.receipt, result.receipt.companyIds]) expect(Object.isFrozen(output)).toBe(true);
		for (const source of [input, input.change, input.history, receipt, receipt.extra, companyIds]) {
			expect(Object.isFrozen(source)).toBe(false);
		}
		expect(companyIds).toEqual([22, 21]);
		companyIds.pop();
		receipt.receiptId = 99;
		expect(result.membership.companyIds).toEqual([21, 22]);
		expect(result.receipt).toEqual({ ...assigned, companyIds: [22, 21] });
	});
});
