import { describe, expect, it } from 'vitest';
import {
	modelErpCardT09, type T09Operation, type T09Receipt, type T09Scenario, type T09Snapshot
} from './erpCardT09';

const scope = {
	organizationId: 'org-a', companyId: 'company-a', buildId: 'build-a',
	snapshotId: 'snapshot-a', model: 'item', fieldKey: 'x_code'
} as const;
const definition = { type: 'text', required: true, unique: true, visibility: 'company' } as const;
const a = { rowId: 'row-a', revision: 3, value: 'blue' } as const;
const b = { rowId: 'row-b', revision: 7, value: 'green' } as const;
const active: T09Snapshot = {
	scope, revision: 1, state: 'active', definition, otherFieldKeys: ['name'],
	referenceIds: [], rows: [a, b]
};
const absent: T09Snapshot = {
	...active, state: 'absent', revision: 0, definition: null,
	rows: active.rows.map(row => ({ ...row, value: null }))
};
const create = {
	action: 'create', definition, changes: absent.rows.map((row, i) => ({
		...row, value: i === 0 ? 'blue' : 'green'
	}))
} as const;
const upgrade = {
	action: 'upgrade', definition: { ...definition, type: 'number' },
	changes: [{ ...a, value: 0 }, { ...b, value: 2 }], backfill: 'complete'
} as const;
const write = { action: 'write', changes: [{ ...a, value: 'red' }] } as const;
const withdraw = { action: 'withdraw' } as const;

// Synthetic expectations are fixed before replay. Neither observation is live evidence.
function scenario(
	operation: T09Operation = write,
	expected: T09Receipt['result'] = 'accepted',
	snapshot: T09Snapshot = active,
	operationId = 'op-a',
	expectedRevision = snapshot.revision
): T09Scenario {
	const binding = {
		scope, operationId, action: operation.action, writerId: 'admin-a', grantId: 'grant-a',
		expectedRevision, authSource: 'normal'
	} as const;
	return {
		snapshot, operation,
		tx: {
			...binding, asOf: '2024-06-15', role: 'customization-admin',
			isolatedSynthetic: true, runtimeDdl: false, ownerAccess: false
		},
		grant: { scope, id: 'grant-a', writerId: 'admin-a', expiresOn: '2024-06-16', revoked: false },
		receipts: [
			{ ...binding, id: 'freeze', source: 'T01', result: 'frozen-F1-F9' },
			{ ...binding, id: 'call', source: 'T06', result: 'authorized' },
			{ ...binding, id: 'inventory', source: 'T07', result: 'guarded' },
			{ ...binding, id: 'rescan', source: 'T07-rescan', result: 'matched' },
			{ ...binding, id: 'observation-a', source: 'reference', result: expected },
			{ ...binding, id: 'observation-b', source: 'rust', result: expected }
		]
	};
}

const posture = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;

function replay(input: T09Scenario, expected: T09Receipt['result']): T09Snapshot {
	const result = modelErpCardT09(input);
	expect(result).toMatchObject({ ...posture, status: 'simulated', result: expected });
	if (result.status !== 'simulated') throw new Error(result.reason);
	if (expected !== 'accepted') expect(result.snapshot).toEqual(input.snapshot);
	return result.snapshot;
}

function blocked(input: T09Scenario, reason: string) {
	const result = modelErpCardT09(input);
	expect(result).toEqual({ ...posture, status: 'blocked', reason, snapshot: null });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T09.AC1 synthetic field samples', () => {
	it('creates one field with a complete initial value set and rejects a second creation', () => {
		const created = replay(scenario(create, 'accepted', absent), 'accepted');
		expect(created).toEqual({
			...active, rows: [{ ...a, revision: 4 }, { ...b, revision: 8 }]
		});
		replay(scenario(create, 'name-conflict', created, 'op-b'), 'name-conflict');
		replay(scenario(create, 'name-conflict', {
			...absent, otherFieldKeys: ['x_code']
		}), 'name-conflict');
	});

	it('rejects unknown field types, invalid flags and unsupported visibility', () => {
		for (const bad of [{ type: 'binary' }, { unique: 1 }, { required: null }, { visibility: 'all' }]) {
			const op = { ...create, definition: { ...definition, ...bad } } as unknown as T09Operation;
			replay(scenario(op, 'invalid-definition', absent), 'invalid-definition');
		}
	});

	it('allows repeated nulls only on an optional field', () => {
		const op = { ...create, changes: absent.rows };
		replay(scenario(op, 'missing-value', absent), 'missing-value');
		const optional = { ...op, definition: { ...definition, required: false } };
		expect(replay(scenario(optional, 'accepted', absent), 'accepted').rows.map(r => r.value))
			.toEqual([null, null]);
	});

	it('rejects missing values, type coercion and duplicate values', () => {
		const samples = [
			[null, 'missing-value'], ['  ', 'missing-value'], [12, 'wrong-type'], [b.value, 'unique-conflict']
		] as const;
		for (const [value, expected] of samples) {
			replay(scenario({ ...write, changes: [{ ...a, value }] }, expected), expected);
		}
		const duplicate = { ...create, changes: [a, { ...b, value: a.value }] };
		replay(scenario(duplicate, 'unique-conflict', absent), 'unique-conflict');
	});

	it('checks uniqueness against the locked winner even when the losing row revision is current', () => {
		const winner = replay(scenario(), 'accepted');
		expect(winner.rows).toEqual([{ ...a, revision: 4, value: 'red' }, b]);
		const loser = { ...write, changes: [{ ...b, value: 'red' }] };
		replay(scenario(loser, 'unique-conflict', winner, 'op-b'), 'unique-conflict');
	});
});

describe('T09.AC2 synthetic upgrade and withdrawal', () => {
	it('publishes the complete upgrade together and rejects stale field and row revisions', () => {
		const upgraded = replay(scenario(upgrade), 'accepted');
		expect(upgraded).toEqual({
			...active, revision: 2, definition: upgrade.definition,
			rows: [{ ...a, revision: 4, value: 0 }, { ...b, revision: 8, value: 2 }]
		});
		replay(scenario(withdraw, 'stale-revision', upgraded, 'op-b', 1), 'stale-revision');
		replay(scenario(upgrade, 'stale-revision', upgraded, 'op-c'), 'stale-revision');
	});

	it('leaves both old values readable after a failed backfill or invalid second row', () => {
		const failed = { ...upgrade, backfill: 'failed' } as const;
		const original = replay(scenario(failed, 'backfill-failed'), 'backfill-failed');
		expect(original.rows.map(row => row.value)).toEqual(['blue', 'green']);
		for (const value of [NaN, Infinity, -Infinity, '2']) {
			const op = { ...upgrade, changes: [upgrade.changes[0], { ...b, value }] };
			replay(scenario(op, 'wrong-type'), 'wrong-type');
		}
	});

	it('protects references and retains values in a withdrawn snapshot that rejects writes', () => {
		blocked(scenario(write, 'inactive', { ...active, state: 'withdrawn' }), 'snapshot');
		replay(scenario(withdraw, 'referenced', { ...active, referenceIds: ['view-a'] }), 'referenced');
		const retired = replay(scenario(withdraw), 'accepted');
		expect(retired).toEqual({ ...active, state: 'withdrawn', revision: 2 });
		replay(scenario(write, 'inactive', retired, 'op-b'), 'inactive');
	});

	it('blocks incomplete, foreign, duplicate and unordered row keys and invalid revisions', () => {
		for (const changes of [[a], [a, a], [b, a], [a, { ...b, rowId: 'row-z' }],
			[a, { ...b, revision: Infinity }], [a, { ...b, revision: 1.5 }]]) {
			blocked(scenario({ ...upgrade, changes }), 'operation');
		}
		blocked(scenario(write, 'accepted', active, 'op-a', NaN), 'operation');
		blocked(scenario(withdraw, 'accepted', { ...active, revision: Number.MAX_SAFE_INTEGER }), 'operation');
		const last = { ...a, revision: Number.MAX_SAFE_INTEGER };
		blocked(scenario({ ...write, changes: [last] }, 'accepted', { ...active, rows: [last] }), 'operation');
		for (const op of [
			{ ...write, action: 'erase' }, { ...upgrade, backfill: 'pending' },
			{ ...withdraw, changes: [a] }, { ...write, definition }, { ...create, backfill: 'failed' }
		]) {
			blocked(scenario(op as unknown as T09Operation), 'operation');
		}
	});

	it('blocks inconsistent inventories and invalid stored data', () => {
		const input = scenario();
		for (const patch of [
			{ rows: [a, a] }, { rows: [a, { ...b, value: a.value }] },
			{ rows: [{ ...a, value: NaN }] }, { rows: [{ ...a, rowId: '' }] },
			{ otherFieldKeys: ['x_code'] }, { otherFieldKeys: ['name', 'name'] },
			{ referenceIds: ['view-a', 'view-a'] }, { revision: -1 }, { definition: null },
			{ state: 'unknown' }
		]) {
			blocked({ ...input, snapshot: { ...active, ...patch } as T09Snapshot }, 'snapshot');
		}
	});

	it('denies unauthorized context, runtime DDL, owner access and invalid or expired grants', () => {
		const input = scenario();
		for (const patch of [
			{ role: 'viewer' }, { role: 'unknown' }, { authSource: 'direct' }, { isolatedSynthetic: false },
			{ runtimeDdl: true }, { ownerAccess: true }, { asOf: '2024-02-31' },
			{ scope: { ...scope, companyId: 'company-b' } }, { operationId: 'bad id' }, { writerId: '' }
		]) {
			blocked({ ...input, tx: { ...input.tx, ...patch } as T09Scenario['tx'] }, 'authority');
		}
		for (const patch of [
			{ revoked: true }, { expiresOn: '2024-06-15' }, { expiresOn: '2024-06-14' },
			{ expiresOn: 'invalid' }, { id: 'grant-b' }, { writerId: 'admin-b' },
			{ scope: { ...scope, companyId: 'company-b' } }, { scope: { ...scope, fieldKey: 'x_other' } }
		]) {
			blocked({ ...input, grant: { ...input.grant, ...patch } }, 'authority');
		}
	});
});

describe('T09.AC3 independent synthetic receipts', () => {
	it('requires exactly one scoped receipt for every prerequisite and observation', () => {
		const input = scenario();
		const { receipts } = input;
		for (const receipt of receipts) {
			blocked({ ...input, receipts: receipts.filter(r => r !== receipt) }, 'receipts');
			for (const patch of [
				{ scope: { ...scope, buildId: 'build-b' } }, { scope: { ...scope, snapshotId: 'snapshot-b' } },
				{ operationId: 'op-b' }, { expectedRevision: 0 }, { grantId: 'grant-b' },
				{ action: 'withdraw' }, { writerId: 'admin-b' }, { authSource: 'direct' },
				{ source: 'unknown' }, { id: '' }, { result: 'wrong-type' }
			]) {
				const bad = { ...receipt, ...patch } as T09Receipt;
				blocked({ ...input, receipts: receipts.map(r => r === receipt ? bad : r) }, 'receipts');
			}
		}
		for (const patch of [{ id: 'observation-a' }, { source: 'reference' }] as const) {
			blocked({ ...input, receipts: receipts.map(r => r.source === 'rust' ? { ...r, ...patch } : r) },
				'receipts');
		}
	});

	it('returns detached frozen trees without freezing or mutating caller data', () => {
		const input = structuredClone(scenario(upgrade));
		const before = structuredClone(input);
		const result = modelErpCardT09(input);
		expect(input).toEqual(before);
		function checkTree(value: unknown, frozen: boolean) {
			if (value === null || typeof value !== 'object') return;
			expect(Object.isFrozen(value)).toBe(frozen);
			for (const child of Object.values(value)) checkTree(child, frozen);
		}
		checkTree(input, false);
		checkTree(result, true);
		expect(result.snapshot?.definition).toEqual(upgrade.definition);
		expect(result.snapshot?.scope).not.toBe(input.snapshot.scope);
		const rejected = replay(scenario(withdraw, 'referenced', {
			...active, referenceIds: ['view-a']
		}), 'referenced');
		checkTree(rejected, true);
		expect(rejected.rows[0]).not.toBe(a);
	});
});
