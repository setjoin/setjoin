import { describe, expect, it } from 'vitest';
import {
	evaluateTodoConnectorApplicability as evaluate,
	type SyntheticTodoPull,
	type TodoConnectorEvidence,
} from './todoConnectorApplicability';

const approved: TodoConnectorEvidence = Object.freeze({
	isolatedEnvironmentApproved: true,
	approvedBuild: 'fixture-2024-06-15',
	observedBuild: 'fixture-2024-06-15',
	connectorEligible: true,
	reviewerAssigned: true,
	testAccountApproved: true,
	consent: 'granted',
	taskScope: 'Tasks.ReadWrite',
	syntheticOnly: true,
	privacyApproved: true,
	egressApproved: true,
	connection: 'online',
});

const source = Object.freeze({ accountId: 'account-a', listId: 'list-a', taskId: 'task-a' });
const local = Object.freeze({ source, status: 'in-progress' });
const pull: SyntheticTodoPull = Object.freeze({
	source: Object.freeze({ ...source }),
	status: 'in-progress',
	localTasks: Object.freeze([local]),
});

const safeDefaults = {
	localTasks: 'unchanged',
	sourceMappings: 'retain',
	connectorEnabled: false,
	writebackAllowed: false,
	externalVerification: 'pending',
} as const;

describe('Microsoft To Do connector applicability (#1059)', () => {
	it('starts off with no assumed evidence or measured duplicates', () => {
		expect(evaluate()).toEqual({
			...safeDefaults,
			syntheticRoundTrip: 'pending',
			missing: Object.keys(approved),
			rejected: [],
			pull: 'not-checked',
			duplicateCount: null,
		});
	});

	for (const key of Object.keys(approved) as (keyof TodoConnectorEvidence)[]) {
		it(`keeps missing ${key} pending and skips the pull`, () => {
			const partial = { ...approved };
			delete partial[key];
			expect(evaluate(partial, pull)).toMatchObject({
				...safeDefaults,
				syntheticRoundTrip: 'pending',
				missing: [key],
				rejected: [],
				pull: 'not-checked',
			});
		});
	}

	it('does not equate two empty build labels with approval', () => {
		expect(evaluate({ ...approved, approvedBuild: ' ', observedBuild: ' ' })).toMatchObject({
			syntheticRoundTrip: 'pending',
			missing: ['approvedBuild', 'observedBuild'],
		});
	});

	it('keeps malformed build evidence pending without interrupting revocation', () => {
		const build = 42 as unknown as string;
		const evidence = { ...approved, approvedBuild: build, observedBuild: build };
		expect(evaluate(evidence, pull)).toMatchObject({
			syntheticRoundTrip: 'pending', missing: ['approvedBuild', 'observedBuild'], pull: 'not-checked',
		});
		expect(evaluate({ ...evidence, consent: 'revoked' }, pull).syntheticRoundTrip).toBe('revoked');
	});

	const denials: readonly TodoConnectorEvidence[] = [
		{ isolatedEnvironmentApproved: false },
		{ observedBuild: 'fixture-2024-06-15-preview' },
		{ connectorEligible: false },
		{ reviewerAssigned: false },
		{ testAccountApproved: false },
		{ consent: 'denied' },
		{ taskScope: 'none' },
		{ taskScope: 'Tasks.Read' },
		{ syntheticOnly: false },
		{ privacyApproved: false },
		{ egressApproved: false },
		{ connection: 'offline' },
		{ connection: 'unavailable' },
	];
	it.each(denials)('blocks %j independently without changing local tasks', (denial) => {
		expect(evaluate({ ...approved, ...denial }, pull)).toEqual({
			...safeDefaults,
			syntheticRoundTrip: 'blocked',
			missing: [],
			rejected: Object.keys(denial),
			pull: 'not-checked',
			duplicateCount: null,
		});
	});

	it('exits on revocation even with cached write scope, lost connectivity and missing evidence', () => {
		expect(evaluate(approved, pull).syntheticRoundTrip).toBe('eligible');
		const revoked = evaluate({ consent: 'revoked', taskScope: 'Tasks.ReadWrite', connection: 'offline' }, pull);
		expect(revoked).toMatchObject({
			...safeDefaults,
			syntheticRoundTrip: 'revoked',
			rejected: ['consent', 'connection'],
			pull: 'not-checked',
		});
		expect(revoked.missing).toContain('reviewerAssigned');
	});

	it('recognizes the same source after an outage without exposing identifiers or granting writeback', () => {
		const first = evaluate(approved, pull);
		expect(first).toEqual({
			...safeDefaults,
			syntheticRoundTrip: 'eligible',
			missing: [],
			rejected: [],
			pull: 'already-mapped',
			duplicateCount: 0,
		});
		expect(evaluate({ ...approved, connection: 'offline' }, pull)).toMatchObject(safeDefaults);
		expect(evaluate(approved, pull)).toEqual(first);
		expect(Object.isFrozen(first)).toBe(true);
		expect(Object.isFrozen(first.missing)).toBe(true);
		expect(Object.isFrozen(first.rejected)).toBe(true);
	});

	it('does not reuse another account, list or task mapping', () => {
		for (const key of ['accountId', 'listId', 'taskId'] as const) {
			const other = { ...source, [key]: 'other' };
			expect(evaluate(approved, { ...pull, source: other }).pull).toBe('unmapped');
			const blank = { ...source, [key]: ' ' };
			expect(evaluate(approved, { ...pull, source: blank }).pull).toBe('not-checked');
			const localTasks = [local, { ...local, source: blank }];
			expect(evaluate(approved, { ...pull, localTasks })).toMatchObject({
				pull: 'not-checked', duplicateCount: null,
			});
		}
	});

	it('counts only surplus tasks mapped to the same source', () => {
		const localTasks = [local];
		localTasks.length = 2;
		expect(evaluate(approved, { ...pull, localTasks })).toMatchObject({ pull: 'not-checked', duplicateCount: null });
		const other = { ...local, source: { ...source, listId: 'list-b' } };
		const result = evaluate(approved, { ...pull, localTasks: [local, other, { ...local }, { ...local }] });
		expect(result).toMatchObject({ ...safeDefaults, pull: 'duplicate', duplicateCount: 2 });
	});

	it('does not infer a status match from absent or blank observations', () => {
		for (const value of [undefined, ' ']) {
			const status = value as unknown as SyntheticTodoPull['status'];
			const localTasks = [{ ...local, status }];
			for (const incomplete of [{ ...pull, status }, { ...pull, localTasks }, { ...pull, status, localTasks }]) {
				expect(evaluate(approved, incomplete)).toMatchObject({ pull: 'not-checked', duplicateCount: null });
			}
		}
	});

	it('leaves conflicting statuses unresolved and preserves the source', () => {
		const result = evaluate(approved, { ...pull, status: 'completed' });
		expect(result).toMatchObject({ ...safeDefaults, pull: 'status-conflict', duplicateCount: 0 });
		expect(local.status).toBe('in-progress');
	});
});
