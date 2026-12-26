import { describe, expect, it } from 'vitest';
import { modelErpSemanticWriterRegistry, type ErpSemanticWriterScenario } from './erpSemanticWriterRegistry';

type Scenario = ErpSemanticWriterScenario;
type Writer = Scenario['declarations'][number];
type Result = ReturnType<typeof modelErpSemanticWriterRegistry>;
type Reason = Extract<Result, { status: 'blocked' }>['reason'];

const posture = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;
const buildId = 'build-7';
const companyId = 'company-a';
const actorId = 'maintainer-a';
const grant = {
	id: 'grant-1', source: 'host', actorId, companyId, role: 'maintainer',
	revoked: false, expiresOn: '2024-07-01'
} as const;

const policy = {
	buildId, ownerDomain: 'catalog', revision: 3, allowedCommit: 'reducer', minimumRole: 'request'
} as const;
const model = { ...policy, factId: 'item', kind: 'model' } as const;
const field = { ...policy, factId: 'item.name', kind: 'field' } as const;
const dynamic = { ...policy, factId: 'item.code', kind: 'dynamic-value', revision: 5 } as const;
const auxiliary = {
	...policy, factId: 'item.code.unique', kind: 'auxiliary-unique',
	allowedCommit: 'single-statement', minimumRole: 'worker'
} as const;
const facts = [model, field, dynamic, auxiliary] as const;

const item = {
	buildId, factId: 'item', revision: 3, domain: 'catalog', rustCalculatorId: 'prepare-item',
	sqlCommitId: 'save-item', commitKind: 'reducer', databaseRole: 'request'
} as const;
const name = { ...item, factId: 'item.name' } as const;
const code = {
	...item, factId: 'item.code', revision: 5, rustCalculatorId: 'normalize-code', sqlCommitId: 'save-code'
} as const;
const unique = {
	...item, factId: 'item.code.unique', rustCalculatorId: 'derive-key',
	sqlCommitId: 'reserve-key', commitKind: 'single-statement', databaseRole: 'worker'
} as const;
const declarations = [item, name, code, unique] as const;
const scan = {
	buildId, receiptId: 'scan-7', complete: true, points: [unique, code, name, item]
} as const;
const executeItem = { role: 'request', sqlCommitId: 'save-item', privilege: 'execute' } as const;
const executeCode = { ...executeItem, sqlCommitId: 'save-code' } as const;
const reserveKey = { role: 'worker', sqlCommitId: 'reserve-key', privilege: 'write' } as const;
const before = {
	buildId, physicalOwner: 'schema-owner', receiptId: 'roles-1',
	permissions: [executeItem, executeCode, reserveKey]
} as const;
const after = {
	...before, receiptId: 'roles-2', permissions: [reserveKey, executeCode, executeItem]
} as const;
const currentRow = { companyId, factId: 'item.code', rowId: 'row-2', rowRevision: 11 } as const;
const change = {
	...currentRow, buildId, operationId: 'op-4', factRevision: 5, grantId: 'grant-1', sqlCommitId: 'save-code'
} as const;
const receipt = { ...change, id: 'change-4', result: 'committed' } as const;
const scenario = {
	buildId, companyId, actorId, role: 'maintainer', asOf: '2024-06-15', grant,
	facts, declarations, scan, before, after, currentRow, change, receipt
} as const satisfies Scenario;

function reject(patch: Partial<Scenario>, reason: Reason, factId: string | null = null) {
	const result = modelErpSemanticWriterRegistry({ ...scenario, ...patch });
	expect(result).toEqual({ ...posture, status: 'blocked', reason, factId });
	expect(Object.isFrozen(result)).toBe(true);
}

function scannedCode(patch: Partial<Writer>) {
	return { ...scan, points: [unique, { ...code, ...patch }, name, item] };
}

describe('T07 Stage-0 synthetic semantic writer registry', () => {
	it('traces the change to one Rust calculation and SQL commit under a shared role', () => {
		const result = modelErpSemanticWriterRegistry(scenario);
		expect(result).toEqual({
			...posture, status: 'matched',
			trace: {
				buildId, companyId, actorId, operationId: 'op-4', grantId: 'grant-1',
				rowId: 'row-2', rowRevision: 11, factId: 'item.code', kind: 'dynamic-value',
				factRevision: 5, receiptId: 'change-4'
			},
			staticOwnership: {
				domain: 'catalog', rustCalculatorId: 'normalize-code', sqlCommitId: 'save-code',
				commitKind: 'reducer', scanReceiptId: 'scan-7', checkedFacts: 4
			},
			database: {
				physicalOwner: 'schema-owner', role: 'request', privilege: 'execute',
				beforeReceiptId: 'roles-1', afterReceiptId: 'roles-2', minimumPreserved: true
			}
		});
	});

	it('traces a separately allowed single statement on the auxiliary unique structure', () => {
		const row = { ...currentRow, factId: auxiliary.factId };
		const write = { ...change, ...row, factRevision: 3, sqlCommitId: 'reserve-key' };
		expect(modelErpSemanticWriterRegistry({
			...scenario, currentRow: row, change: write, receipt: { ...receipt, ...write }
		})).toMatchObject({
			...posture, status: 'matched', trace: { kind: 'auxiliary-unique' },
			staticOwnership: { commitKind: 'single-statement', sqlCommitId: 'reserve-key' },
			database: { role: 'worker', privilege: 'write' }
		});
	});

	it('requires a declaration and a scanned point for every fact, including unrelated facts', () => {
		for (const { factId } of facts) {
			const others = declarations.filter(writer => writer.factId !== factId);
			reject({ declarations: others }, 'undeclared-point', factId);
			reject({ scan: { ...scan, points: others } }, 'missing-writer', factId);
			reject({ declarations: others, scan: { ...scan, points: others } }, 'missing-writer', factId);
		}
		reject({ scan: { ...scan, points: [...scan.points, { ...code, factId: 'extra' }] } },
			'unknown-fact', 'extra');
		reject({ facts: [] }, 'invalid-fact');
	});

	it('rejects missing or stale scan evidence and mixed builds', () => {
		reject({ scan: { ...scan, complete: false } }, 'incomplete-scan');
		reject({ scan: { ...scan, receiptId: '' } }, 'incomplete-scan');
		reject({ scan: { ...scan, buildId: 'build-6' } }, 'build-mismatch');
		reject({ facts: [{ ...model, buildId: 'build-6' }, field, dynamic, auxiliary] }, 'build-mismatch', 'item');
		reject({ declarations: [{ ...item, buildId: 'build-6' }, name, code, unique] }, 'build-mismatch', 'item');
		reject({ scan: scannedCode({ buildId: 'build-6' }) }, 'build-mismatch', code.factId);
		reject({ scan: scannedCode({ revision: 4 }) }, 'stale-revision', code.factId);
	});

	it('rejects duplicate and contradictory entries even with matching counts', () => {
		reject({ facts: [...facts, { ...dynamic, ownerDomain: 'shipping' }] }, 'duplicate-fact', code.factId);
		reject({ declarations: [item, name, code, code] }, 'duplicate-owner', code.factId);
		reject({ declarations: [...declarations, { ...code, domain: 'shipping' }] }, 'duplicate-owner', code.factId);
		reject({ scan: { ...scan, points: [...scan.points, code] } }, 'second-writer', code.factId);
		const second = { ...code, sqlCommitId: 'overwrite-code' };
		reject({ scan: { ...scan, points: [...scan.points, second] } }, 'second-writer', code.factId);
	});

	it('keeps semantic ownership independent of role access and physical ownership', () => {
		for (const domain of ['shipping', 'request', 'schema-owner']) {
			const wrong = [item, name, { ...code, domain }, unique];
			reject({ declarations: wrong }, 'wrong-owner', code.factId);
			reject({ declarations: wrong, scan: scannedCode({ domain }) }, 'wrong-owner', code.factId);
			reject({ scan: scannedCode({ domain }) }, 'cross-domain-write', code.factId);
		}
		const shared = [item, { ...name, domain: 'shipping' }, code, unique];
		reject({
			facts: [model, { ...field, ownerDomain: 'shipping' }, dynamic, auxiliary],
			declarations: shared, scan: { ...scan, points: shared }
		}, 'commit-policy', field.factId);
	});

	it('compares both responsibilities and enforces the independent commit classification', () => {
		reject({ scan: scannedCode({ rustCalculatorId: 'other' }) }, 'writer-mismatch', code.factId);
		reject({ scan: scannedCode({ sqlCommitId: 'other' }) }, 'writer-mismatch', code.factId);
		reject({ scan: scannedCode({ databaseRole: 'worker' }) }, 'commit-policy', code.factId);
		const direct = { ...code, commitKind: 'single-statement' } as const;
		reject({ declarations: [item, name, direct, unique], scan: scannedCode(direct) },
			'commit-policy', code.factId);
	});

	it('compares both effective role snapshots to the exact minimum after reconfiguration', () => {
		const excess = [...before.permissions, { ...executeCode, privilege: 'write' }] as const;
		reject({ after: { ...after, permissions: excess } }, 'role-drift');
		reject({ before: { ...before, permissions: excess }, after: { ...after, permissions: excess } }, 'role-drift');
		reject({ before: { ...before, permissions: [executeItem, reserveKey] } }, 'role-drift');
		reject({ after: { ...after, permissions: [executeItem, executeItem, reserveKey] } }, 'role-drift');
		reject({ after: { ...after, permissions: [executeItem, { ...executeCode, role: 'worker' }, reserveKey] } },
			'role-drift');
		reject({ after: { ...after, buildId: 'build-6' } }, 'role-drift');
		reject({ after: { ...after, receiptId: '' } }, 'role-drift');
		reject({ after: before }, 'invalid-receipt');
	});

	it('requires a current host grant bound to the maintainer and company', () => {
		reject({ role: 'viewer' }, 'unauthorized');
		reject({ actorId: 'maintainer-b' }, 'unauthorized');
		reject({ companyId: 'company-b' }, 'unauthorized');
		reject({ grant: { ...grant, revoked: true } }, 'invalid-grant');
		for (const expiresOn of ['2024-06-14', '2024-06-15', '2024-02-30', 'invalid']) {
			reject({ grant: { ...grant, expiresOn } }, 'invalid-grant');
		}
		reject({ asOf: '2024-13-01' }, 'invalid-scope');
	});

	it('binds the receipt to the full row, operation, grant, revisions and writer', () => {
		reject({ receipt: null }, 'invalid-receipt');
		for (const patch of [
			{ id: '' }, { buildId: 'build-6' }, { companyId: 'company-b' }, { operationId: 'op-5' },
			{ grantId: 'grant-2' }, { rowId: 'row-1' }, { factId: 'item.name' }, { rowRevision: 10 },
			{ factRevision: 4 }, { sqlCommitId: 'save-item' }
		]) {
			reject({ receipt: { ...receipt, ...patch } }, 'invalid-receipt');
		}
		reject({ change: { ...change, rowId: 'row-1' } }, 'invalid-change');
		reject({ change: { ...change, companyId: 'company-b' } }, 'invalid-change');
		reject({ change: { ...change, grantId: 'grant-2' } }, 'invalid-change');
		reject({ change: { ...change, sqlCommitId: 'save-item' } }, 'invalid-change');
		reject({ change: { ...change, rowRevision: 10 } }, 'stale-revision', code.factId);
		reject({ change: { ...change, factRevision: 4 } }, 'stale-revision', code.factId);
	});

	it('rejects invalid identifiers and non-finite, fractional or unsafe revisions', () => {
		for (const id of ['', ' ', ' leading', 'trailing ', 'a\nb', 'a/b', 'x'.repeat(129)]) {
			reject({ buildId: id }, 'invalid-scope');
			reject({ scan: scannedCode({ rustCalculatorId: id }) }, 'invalid-writer');
			reject({ change: { ...change, operationId: id } }, 'invalid-change');
		}
		for (const revision of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			reject({ facts: [model, field, { ...dynamic, revision }, auxiliary] }, 'invalid-fact');
			reject({ currentRow: { ...currentRow, rowRevision: revision } }, 'stale-revision', code.factId);
		}
	});

	it('fails closed on unknown runtime enums', () => {
		const malformed: readonly unknown[] = [
			{ role: 'admin' }, { grant: { ...grant, source: 'self' } },
			{ facts: [{ ...model, kind: 'unknown' }, field, dynamic, auxiliary] },
			{ scan: { ...scan, points: [{ ...unique, commitKind: 'direct' }, item, name, code] } },
			{ declarations: [item, name, { ...code, databaseRole: 'owner' }, unique] },
			{ before: { ...before, physicalOwner: 'request' } },
			{ after: { ...after, permissions: [executeItem, executeCode, { ...reserveKey, privilege: 'all' }] } },
			{ receipt: { ...receipt, result: 'pending' } }
		];
		for (const patch of malformed) {
			expect(modelErpSemanticWriterRegistry({ ...scenario, ...patch as Partial<Scenario> }))
				.toMatchObject({ ...posture, status: 'blocked' });
		}
	});

	it('freezes only detached output and leaves caller data mutable and in order', () => {
		const writer = { ...code, domain: 'catalog' };
		const points = [unique, writer, name, item];
		const input = { ...scenario, scan: { ...scan, points }, receipt: { ...receipt, id: 'change-4' } };
		const result = modelErpSemanticWriterRegistry(input);
		if (result.status !== 'matched') throw new Error(result.reason);
		for (const part of [result, result.trace, result.staticOwnership, result.database]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		for (const part of [input, input.scan, points, writer, input.grant, input.facts, input.after, input.receipt]) {
			expect(Object.isFrozen(part)).toBe(false);
		}
		expect(points.map(point => point.factId)).toEqual(scan.points.map(point => point.factId));
		writer.domain = 'shipping';
		input.receipt.id = 'changed';
		expect(result.staticOwnership.domain).toBe('catalog');
		expect(result.trace.receiptId).toBe('change-4');
	});
});
