import { describe, expect, it } from 'vitest';
import {
	evaluateErpContentionJobOutcome as evaluate,
	type ErpContentionJobInput as Input
} from './erpContentionJobOutcome';

type Scenario = Input['scenario'];
type Intent = Input['foreground'];
type Evidence = Input['evidence'];
type Terminal = Intent['expected'][number];

const off = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;
const clock = '2024-06-15T12:00:00.000Z';
const expiry = '2024-06-15T13:00:00.000Z';

function intent(suffix: string, sequence: number, expected: readonly Terminal[]): Intent {
	return {
		operationId: 'op-' + suffix, orderId: 'order-' + suffix,
		requestDigest: 'digest-' + suffix, effectKey: 'effect-' + suffix, sequence, expected,
		lines: [
			{ lineId: 'b', revision: 4, beforeValue: 'old', dynamicValue: 'blue', units: 2 },
			{ lineId: 'a', revision: 2, beforeValue: 'initial', dynamicValue: 'green', units: 1 }
		]
	};
}

function attempt(plan: Intent, outcome: Terminal, startEvent: number, finishEvent: number) {
	const { operationId, orderId, requestDigest, effectKey, sequence, lines } = plan;
	return {
		operationId, orderId, requestDigest, effectKey, sequence,
		lines: lines.map(line => ({ ...line })).reverse(), lockOrder: ['a', 'b'],
		connectionId: 'connection-' + operationId, writerId: 'writer', startEvent, finishEvent,
		reported: outcome,
		receipt: { id: 'receipt-' + operationId, operationId, effectKey, event: finishEvent, outcome }
	} satisfies Evidence['job'];
}

function order(plan: Intent, committed: boolean) {
	return {
		orderId: plan.orderId, committedOperationId: committed ? plan.operationId : null,
		sequence: committed ? plan.sequence : null,
		lines: plan.lines.map(line => ({
			lineId: line.lineId, sourceRevision: line.revision,
			dynamicValue: committed ? line.dynamicValue : line.beforeValue,
			reserved: committed ? line.units : 0
		}))
	};
}

function fixture(scenario: Scenario = 'independent-job', jobResult: Terminal = 'late-failure') {
	const scope = {
		registrationId: 'registration', buildId: 'build', fixedClock: clock, organizationId: 'org',
		companyId: 'company', subjectId: 'subject', writerId: 'writer', contractId: 'contract',
		grantGeneration: 3, queueWatermark: 20
	};
	const stock = {
		companyId: 'company', productId: 'item', warehouseId: 'warehouse', locationId: 'bin',
		lotId: 'lot', ownerId: 'owner', unitId: 'piece'
	};
	const same = scenario === 'same-order';
	const foreground = intent('one', 7, ['committed']);
	const job: Intent = same
		? { ...foreground, operationId: 'op-two', expected: [jobResult] }
		: intent('two', scenario === 'sequence-conflict' ? 7 : 8, [jobResult]);
	const onHand = jobResult === 'stock-conflict' ? 6 : 10;
	const reserved = jobResult === 'committed' ? 7 : 4;
	return {
		scenario, scope, stock, foreground, job,
		before: { onHand, reserved: 1, available: onHand - 1 },
		grant: {
			source: 'host', role: 'inventory-manager', organizationId: 'org', companyId: 'company',
			subjectId: 'subject', generation: 3, revoked: false, expiresAt: expiry
		},
		evidence: {
			row: 18, scope: { ...scope }, stock: { ...stock },
			writerCoverageId: 'coverage', negativeControlId: 'control',
			foreground: attempt(foreground, 'committed', 1, 3), job: attempt(job, jobResult, 2, 4),
			lease: {
				id: 'lease', operationId: 'op-two', connectionId: 'connection-op-two',
				action: 'reserve', grantGeneration: 3, expiresAt: expiry, acceptanceId: 'acceptance',
				status: jobResult === 'committed' || jobResult === 'duplicate' ? 'accepted' : 'isolated'
			},
			readback: {
				event: 6, balance: { onHand, reserved, available: onHand - reserved },
				orders: same ? [order(foreground, true)] :
					[order(foreground, true), order(job, jobResult === 'committed')]
			}
		}
	} satisfies Input;
}

type Fixture = ReturnType<typeof fixture>;

function observe(input: Fixture, patch: Partial<Evidence>) {
	return evaluate({ ...input, evidence: { ...input.evidence, ...patch } });
}

function reject(input: Input): void {
	expect(evaluate(input)).toMatchObject({ ...off, status: 'blocked' });
}

describe('T10.AC2 synthetic dynamic_race outcomes', () => {
	it('counts one effect for the same order and rejects a second commit or a changed request', () => {
		const input = fixture('same-order', 'duplicate');
		expect(evaluate(input)).toEqual({
			...off, status: 'matched', scenario: 'same-order', foreground: 'committed', job: 'duplicate',
			reconciled: false, balance: { onHand: 10, reserved: 4, available: 6 },
			committedOperationIds: ['op-one']
		});
		reject(fixture('same-order', 'committed'));
		reject({ ...input, job: { ...input.job, requestDigest: 'different' } });
		const { readback } = input.evidence;
		expect(observe(input, { readback: { ...readback, orders: [...readback.orders, order(input.job, true)] } }))
			.toMatchObject({ status: 'blocked', reason: 'readback' });
	});

	it('allows the job to win the same-order race on a distinct connection', () => {
		const input = fixture('same-order', 'duplicate');
		const foreground: Intent = { ...input.foreground, expected: ['duplicate', 'committed'] };
		const job: Intent = { ...input.job, expected: ['duplicate', 'committed'] };
		const evidence = {
			...input.evidence, foreground: attempt(foreground, 'duplicate', 1, 4),
			job: attempt(job, 'committed', 2, 3),
			readback: { ...input.evidence.readback, orders: [order(job, true)] }
		};
		expect(evaluate({ ...input, foreground, job, evidence })).toMatchObject({
			status: 'matched', foreground: 'duplicate', job: 'committed', committedOperationIds: ['op-two']
		});
	});

	it('distinguishes stock competition, sequence collisions, constraints and late rollback', () => {
		const cases: readonly (readonly [Scenario, Terminal])[] = [
			['different-orders', 'stock-conflict'], ['sequence-conflict', 'sequence-conflict'],
			['constraint-failure', 'constraint-failure'], ['independent-job', 'late-failure']
		];
		for (const [scenario, job] of cases) {
			const input = fixture(scenario, job);
			expect(evaluate(input)).toMatchObject({
				...off, status: 'matched', scenario, foreground: 'committed', job,
				balance: { reserved: 4 }, committedOperationIds: ['op-one']
			});
			expect(observe(input, { lease: { ...input.evidence.lease, status: 'accepted' } }))
				.toMatchObject({ status: 'blocked', reason: 'lease' });
		}
		reject(fixture('sequence-conflict', 'committed'));
		reject(fixture('constraint-failure', 'late-failure'));
		reject(fixture('different-orders', 'sequence-conflict'));
	});

	it('allows both distinct effects only with sufficient stock', () => {
		const input = fixture('different-orders', 'committed');
		expect(evaluate(input)).toMatchObject({
			status: 'matched', committedOperationIds: ['op-one', 'op-two'],
			balance: { onHand: 10, reserved: 7, available: 3 }
		});
		expect(evaluate(fixture('independent-job', 'committed'))).toMatchObject({ status: 'matched' });
		reject({ ...input, before: { onHand: 6, reserved: 1, available: 5 } });
	});

	it('requires lookup first, then a bound later receipt and a newer readback', () => {
		const input = fixture();
		const { job, lease, readback } = input.evidence;
		const unknown = { ...job, reported: 'unknown', receipt: null } as const;
		const pending = { job: unknown, lease: { ...lease, status: 'pending' }, readback: null } as const;
		const result = observe(input, pending);
		expect(result).toEqual({ ...off, status: 'query-required', operationIds: ['op-two'] });
		expect(Object.isFrozen(result)).toBe(true);
		if (result.status !== 'query-required') throw new Error('Missing lookup');
		expect(Object.isFrozen(result.operationIds)).toBe(true);
		expect(observe(input, { ...pending, readback })).toMatchObject({ status: 'blocked' });
		const settled = { ...unknown, receipt: { ...job.receipt, event: 5 } };
		expect(observe(input, { job: settled })).toMatchObject({
			status: 'matched', reconciled: true, job: 'late-failure', committedOperationIds: ['op-one']
		});
		for (const event of [4, 6, Infinity]) {
			expect(observe(input, { job: { ...settled, receipt: { ...settled.receipt, event } } }))
				.toMatchObject({ status: 'blocked' });
		}
	});

	it('rejects missing, reused, cross-operation and contradictory receipts', () => {
		const input = fixture();
		const { foreground, job } = input.evidence;
		const patches: readonly Partial<Evidence>[] = [
			{ job: { ...job, receipt: null } }, { readback: null },
			{ job: { ...job, receipt: { ...job.receipt, id: foreground.receipt.id } } },
			{ job: { ...job, receipt: { ...job.receipt, operationId: foreground.operationId } } },
			{ job: { ...job, receipt: { ...job.receipt, effectKey: foreground.effectKey } } },
			{ job: { ...job, reported: 'committed' } }, { negativeControlId: '' }
		];
		for (const patch of patches) expect(observe(input, patch)).toMatchObject({ status: 'blocked' });
	});

	it('binds row 18, preregistration, company, authority generation and the active lease', () => {
		const input = fixture();
		const { grant, evidence } = input;
		const { scope, lease } = evidence;
		for (const change of [
			{ role: 'viewer' }, { source: 'request' }, { companyId: 'other' }, { subjectId: 'other' },
			{ revoked: true }, { expiresAt: clock }, { expiresAt: '2024-02-31T12:00:00.000Z' },
			{ generation: 2 }
		]) reject({ ...input, grant: { ...grant, ...change } as Input['grant'] });
		const patches: readonly Partial<Evidence>[] = [
			{ row: 22 as 18 }, { scope: { ...scope, buildId: 'other' } },
			{ scope: { ...scope, registrationId: 'other' } }, { scope: { ...scope, queueWatermark: 21 } },
			{ scope: { ...scope, contractId: 'other' } }, { stock: { ...input.stock, lotId: 'other' } },
			{ lease: { ...lease, expiresAt: clock } }, { lease: { ...lease, grantGeneration: 2 } },
			{ lease: { ...lease, connectionId: 'other' } }, { lease: { ...lease, acceptanceId: '' } }
		];
		for (const patch of patches) expect(observe(input, patch)).toMatchObject({ status: 'blocked' });
	});

	it('requires overlapping attempts, distinct events and canonical locks on the exact revisions', () => {
		const input = fixture();
		const { foreground, job } = input.evidence;
		const [a, b] = job.lines;
		const changes: readonly Partial<Evidence['job']>[] = [
			{ writerId: 'other' }, { connectionId: foreground.connectionId }, { startEvent: 1 },
			{ startEvent: 3 }, { lockOrder: ['b', 'a'] }, { lockOrder: ['a', 'a'] },
			{ lines: [a] }, { lines: [a, a] }, { lines: [a, { ...b, revision: 3 }] },
			{ lines: [a, { ...b, dynamicValue: 'other' }] }, { sequence: 7 }, { requestDigest: 'other' }
		];
		for (const change of changes) {
			expect(observe(input, { job: { ...job, ...change } }))
				.toMatchObject({ status: 'blocked', reason: 'interleaving' });
		}
		expect(observe(input, { job: attempt(input.job, 'late-failure', 2, 3),
			foreground: attempt(input.foreground, 'committed', 1, 4) }))
			.toMatchObject({ status: 'blocked', reason: 'outcome' });
	});

	it('detects partial effects or rollback contamination even when totals look right', () => {
		const input = fixture();
		const { readback } = input.evidence;
		const [winner, loser] = readback.orders;
		const [a, b] = loser.lines;
		for (const orders of [
			[winner], [winner, winner], [loser, loser], [winner, { ...loser, sequence: 8 }],
			[{ ...winner, lines: [winner.lines[0]] }, loser],
			[winner, { ...loser, lines: [a, a] }],
			[winner, { ...loser, lines: [a, { ...b, reserved: 1 }] }],
			[winner, { ...loser, lines: [a, { ...b, dynamicValue: 'green' }] }],
			[order(input.foreground, false), order(input.job, true)]
		]) {
			expect(observe(input, { readback: { ...readback, orders } }))
				.toMatchObject({ status: 'blocked', reason: 'readback' });
		}
		for (const balance of [
			{ onHand: 10, reserved: 7, available: 3 }, { onHand: 3, reserved: 4, available: -1 },
			{ onHand: 10, reserved: 4, available: NaN }, { onHand: 10, reserved: 4, available: 5 }
		]) expect(observe(input, { readback: { ...readback, balance } })).toMatchObject({ status: 'blocked' });
	});

	it('fails closed on malformed IDs, numeric values, duplicate plans and unknown runtime enums', () => {
		const input = fixture();
		const { job, evidence } = input;
		const [line] = job.lines;
		for (const value of [NaN, Infinity, -Infinity, -1, 0.25, Number.MAX_SAFE_INTEGER + 1]) {
			reject({ ...input, job: { ...job, lines: [{ ...line, units: value }] } });
			reject({ ...input, scope: { ...input.scope, queueWatermark: value } });
		}
		for (const operationId of ['', '  ', 'op\n', 'op/invalid', input.foreground.operationId]) {
			reject({ ...input, job: { ...job, operationId } });
		}
		reject({ ...input, job: { ...job, lines: [line, line] } });
		reject({ ...input, job: { ...job, expected: ['late-failure', 'late-failure'] } });
		reject({ ...input, job: { ...job, expected: ['late-failure', 'duplicate'] } });
		reject({ ...input, scenario: 'other' as Scenario });
		reject({ ...input, job: { ...job, expected: ['other' as Terminal] } });
		expect(observe(input, { job: { ...evidence.job, reported: 'other' as Terminal } }))
			.toMatchObject({ status: 'blocked' });
		expect(observe(input, { lease: { ...evidence.lease, status: 'other' as 'pending' } }))
			.toMatchObject({ status: 'blocked' });
	});

	it('freezes detached results without freezing or sorting caller data', () => {
		const input = fixture();
		const result = evaluate(input);
		expect(result).toEqual(evaluate(input));
		if (result.status !== 'matched') throw new Error('Expected a synthetic match');
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.balance)).toBe(true);
		expect(Object.isFrozen(result.committedOperationIds)).toBe(true);
		expect(input.job.lines.map(line => line.lineId)).toEqual(['b', 'a']);
		expect(Object.isFrozen(input.job.lines)).toBe(false);
		input.evidence.readback.balance.reserved = 9;
		input.evidence.foreground.operationId = 'changed';
		expect(result.balance.reserved).toBe(4);
		expect(result.committedOperationIds).toEqual(['op-one']);
		expect(Object.isFrozen(evaluate(input))).toBe(true);
	});
});
