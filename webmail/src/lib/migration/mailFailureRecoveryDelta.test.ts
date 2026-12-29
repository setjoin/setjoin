// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	assessMailFailureRecoveryDelta,
	type MailFailureRecoverySample,
	type MailRecoveryScope,
} from './mailFailureRecoveryDelta';

const scope: MailRecoveryScope = {
	runId: 'rehearsal-2024-06-15', sampleId: 'mail-01', sourceFingerprint: 'a'.repeat(64),
	sourceVersion: 'exchange-fixture-1', targetVersion: 'candidate-2', environment: 'synthetic',
};
const delta = {
	id: 'new', accepted: 2, acceptedBy: 'target', queue: 'delivered', writeOwner: 'target',
} as const;
const sourceIds = ['old-a', 'old-b', 'old-c'] as const;
const readable = (id: string) => ({ id, readable: true });
const sample: MailFailureRecoverySample = {
	before: scope, after: { ...scope }, evidence: 'current',
	sourceIds, checkpoint: 2, resume: { from: 2, writtenIds: ['old-c'] },
	cutover: 1, delta, failure: 3, recovery: 4, method: 'checkpoint-resume',
	readback: ['new', 'old-c', 'old-a', 'old-b'].map(readable),
};

function assess(changes: Partial<MailFailureRecoverySample> = {}) {
	return assessMailFailureRecoveryDelta({ ...sample, ...changes });
}

const cleanDiff = { missingIds: [], duplicateIds: [], unexpectedIds: [] };

describe('T09 synthetic failure after target acceptance', () => {
	it('matches the same sample and one new message without granting live acceptance', () => {
		expect(assess()).toEqual({
			scope, changedFields: [], comparison: 'matching', disposition: 'await-lab',
			authorizesSourceRetirement: false, provesFullRecovery: false,
			liveExchangeLab: 'pending', gaps: [], differences: [],
			resumeDiff: cleanDiff, readbackDiff: cleanDiff, unreadableIds: [], unknownReadIds: [],
		});
	});

	it('does not count a scalar manifest or receipt as separate single-character inserts', () => {
		const input = {
			...sample, sourceIds: ['a', 'b'], checkpoint: 0, resume: { from: 0, writtenIds: ['a', 'b'] },
			readback: ['a', 'b', 'new'].map(readable),
		};
		expect(assess(input).comparison).toBe('matching');
		const changed = { ...input };
		Reflect.set(changed, 'sourceIds', 'ab');
		expect(assess(changed)).toMatchObject({ comparison: 'incomplete', gaps: ['manifest'] });
		Reflect.set(input.resume, 'writtenIds', 'ab');
		expect(assess(input)).toMatchObject({ comparison: 'incomplete', gaps: ['resume'] });
	});

	it('detects committed prefix replay and skipped inserts even with a clean final inventory', () => {
		expect(assess({ resume: { from: 1, writtenIds: ['old-b', 'new'] } })).toMatchObject({
			comparison: 'different', differences: ['resume-offset', 'resume-writes'],
			resumeDiff: { missingIds: ['old-c'], duplicateIds: ['old-b'], unexpectedIds: ['new'] },
			readbackDiff: cleanDiff,
		});
	});

	it('allows a completed prefix to resume without inserts and catches a repeated suffix', () => {
		expect(assess({ checkpoint: 3, resume: { from: 3, writtenIds: [] } }).comparison).toBe('matching');
		expect(assess({ resume: { from: 2, writtenIds: ['old-c', 'old-c'] } }).resumeDiff)
			.toEqual({ ...cleanDiff, duplicateIds: ['old-c'] });
	});

	it('keeps invalid checkpoints and absent resume receipts inconclusive', () => {
		for (const checkpoint of [null, -1, 1.5, 4, Number.NaN]) {
			expect(assess({ checkpoint })).toMatchObject({
				comparison: 'incomplete', gaps: ['checkpoint'], resumeDiff: null,
			});
		}
		expect(assess({ resume: null })).toMatchObject({ comparison: 'incomplete', gaps: ['resume'] });
		expect(assess({ checkpoint: null, resume: null }).gaps).toEqual(['checkpoint', 'resume']);
	});

	it('reports the missing accepted message even when the total count still matches', () => {
		expect(assess({ readback: [...sourceIds, 'old-b'].map(readable) })).toMatchObject({
			comparison: 'different', disposition: 'reconcile-and-recheck', differences: ['copies'],
			readbackDiff: { missingIds: ['new'], duplicateIds: ['old-b'], unexpectedIds: [] },
		});
	});

	it('counts every copy and keeps unknown reads alongside confirmed differences', () => {
		const report = assess({
			readback: [
				readable('new'), { id: 'new', readable: false }, readable('unexpected'),
				{ id: 'old-b', readable: null },
			],
		});
		expect(report).toMatchObject({
			comparison: 'different', gaps: ['readability'], differences: ['copies', 'unreadable'],
			readbackDiff: { missingIds: ['old-a', 'old-c'], duplicateIds: ['new'], unexpectedIds: ['unexpected'] },
			unreadableIds: ['new'], unknownReadIds: ['old-b'],
		});
	});

	it('requires positive readback of the delta and distinguishes unknown from absent', () => {
		const originals = sourceIds.map(readable);
		expect(assess({ readback: [...originals, { id: 'new', readable: null }] })).toMatchObject({
			comparison: 'incomplete', disposition: 'collect-evidence', unknownReadIds: ['new'],
		});
		expect(assess({ readback: [...originals, { id: 'new', readable: false }] })).toMatchObject({
			comparison: 'different', unreadableIds: ['new'], readbackDiff: cleanDiff,
		});
		expect(assess({ readback: null })).toMatchObject({
			comparison: 'incomplete', gaps: ['readback'], readbackDiff: null,
		});
		expect(assess({ readback: [] }).readbackDiff?.missingIds).toEqual(['new', ...sourceIds]);
	});

	it('requires cutover, target acceptance, failure and recovery in strict order', () => {
		for (const changes of [{ cutover: 2 }, { failure: 1 }, { recovery: 3 }]) {
			expect(assess(changes).differences).toEqual(['event-order']);
		}
		expect(assess({ delta: { ...delta, acceptedBy: 'source' } }).differences).toEqual(['wrong-acceptor']);
		expect(assess({ failure: null })).toMatchObject({ comparison: 'incomplete', gaps: ['timeline'] });
	});

	it('rejects DNS-only fallback, outstanding or lost mail and conflicting writes', () => {
		expect(assess({ method: 'dns-only' })).toMatchObject({
			comparison: 'different', differences: ['dns-only'], liveExchangeLab: 'pending',
		});
		expect(assess({ delta: { ...delta, queue: 'queued', writeOwner: 'both' } }).differences)
			.toEqual(['still-queued', 'wrong-write-owner']);
		expect(assess({ delta: { ...delta, queue: 'lost', writeOwner: 'source' } }).differences)
			.toEqual(['queue-loss', 'wrong-write-owner']);
	});

	it('retains unresolved queue and ownership checks even when readback matches', () => {
		expect(assess({
			method: 'unknown', delta: { ...delta, acceptedBy: 'unknown', queue: 'unknown', writeOwner: 'unknown' },
		})).toMatchObject({
			comparison: 'incomplete', gaps: ['acceptance', 'queue', 'write-owner', 'method'],
			readbackDiff: cleanDiff, liveExchangeLab: 'pending',
		});
	});

	it('returns changed inputs to root without comparing across runs', () => {
		for (const key of ['runId', 'sampleId', 'sourceFingerprint', 'sourceVersion', 'targetVersion', 'environment'] as const) {
			expect(assess({ after: { ...scope, [key]: 'changed' } })).toMatchObject({
				comparison: 'STALE', changedFields: [key], disposition: 'return-to-root',
				resumeDiff: null, readbackDiff: null, liveExchangeLab: 'pending',
			});
		}
	});

	it('never promotes historical, unexecuted or unbound evidence', () => {
		for (const evidence of ['historical', 'not-run', 'unknown'] as const) {
			expect(assess({ evidence })).toMatchObject({
				comparison: 'incomplete', gaps: [evidence], readbackDiff: null, liveExchangeLab: 'pending',
			});
		}
		expect(assess({ after: null }).gaps).toEqual(['scope']);
		expect(assess({ before: { ...scope, sourceFingerprint: '' } }).gaps).toEqual(['scope']);
	});

	it('refuses empty or ambiguous manifests instead of silently collapsing IDs', () => {
		for (const ids of [[], ['old-a', 'old-a'], ['new'], [' '], ['old\nb']]) {
			expect(assess({ sourceIds: ids })).toMatchObject({
				comparison: 'incomplete', gaps: ['manifest'], readbackDiff: null,
			});
		}
	});

	it('freezes the report without freezing or retaining caller objects', () => {
		const before = { ...scope, extra: { ignored: true } };
		const row = readable('old-b');
		const report = assess({ before, readback: [row] });
		before.runId = 'changed';
		row.id = 'new';
		expect(report.scope).toEqual(scope);
		expect(report.readbackDiff?.missingIds).toEqual(['new', 'old-a', 'old-c']);
		for (const value of [
			report, report.scope, report.changedFields, report.gaps, report.differences,
			report.unreadableIds, report.unknownReadIds, report.resumeDiff, report.readbackDiff,
			report.readbackDiff?.missingIds, report.readbackDiff?.duplicateIds, report.readbackDiff?.unexpectedIds,
		]) expect(Object.isFrozen(value)).toBe(true);
	});
});
