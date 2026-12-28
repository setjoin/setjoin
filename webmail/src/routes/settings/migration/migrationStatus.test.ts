import { describe, expect, it } from 'vitest';
import { parseLatestReceipt, type LatestReceipt } from './latestReceipt';
import { canResume, delegateDiff, migrationStatus, pstAccounting } from './migrationStatus';

type Job = Exclude<LatestReceipt, { status: 'none' }>;
const owner = { userId: 71, mailboxId: 'a1' };
const scope = { owner_id: 71, mailbox_id: 'a1', job_id: '42', authorized: true, same_tenant: true };
const access = { full_access: true, send_as: false, send_on_behalf: false };
const delegate = { mailbox_id: '18', delegate_id: '31', source: access, target: access };
const checkpoint = { watermark: 0, resumable: false, finished: true, errors: 0, skipped: 0 };
const recurring = { total: 3, preserved: 3 };
const exchange = { delegates: [delegate], recurring, checkpoint };
const pst = { source_manifest_sha256: 'ab'.repeat(32), total: 10, imported: 10, skipped: 0, corrupt: 0 };
const paused = { ...checkpoint, watermark: 9, finished: false, resumable: true };

function wire(review: object, sources = ['ews'], status = 'completed') {
	return { projection: 'latest', status, id: '42', sources, progress: { review: { ...scope, ...review } } };
}

function job(review: object, sources?: string[], status?: string): Job {
	const result = parseLatestReceipt(wire(review, sources, status), owner);
	if (!result || result.status === 'none') throw new Error('Expected an owned receipt');
	return result;
}

describe('shared mailbox permission comparisons', () => {
	it('preserves FullAccess without implying either sending permission', () => {
		expect(delegateDiff(delegate)).toEqual({
			state: 'preserved',
			rows: [
				{ permission: 'full_access', source: true, target: true },
				{ permission: 'send_as', source: false, target: false },
				{ permission: 'send_on_behalf', source: false, target: false }
			]
		});
	});

	it.each(['send_as', 'send_on_behalf'])('flags added %s even if FullAccess was removed', permission => {
		const target = { ...access, full_access: false, [permission]: true };
		const result = migrationStatus(job({ ...exchange, delegates: [{ ...delegate, target }] }));
		expect(result.diffs?.[0].state).toBe('escalation');
		expect(result.complete).toBe(false);
	});

	it('distinguishes a reduction from preservation and rejects ambiguous pairs', () => {
		expect(delegateDiff({ ...delegate, target: { ...access, full_access: false } }).state).toBe('reduced');
		expect(parseLatestReceipt(wire({ delegates: [delegate, delegate] }), owner)).toBeNull();
		expect(parseLatestReceipt(wire({ delegates: [{ ...delegate, target: { full_access: true } }] }), owner)).toBeNull();
	});
});

describe('checkpoint and recurring series evidence', () => {
	it('accepts a verified zero watermark and exact UID counts only on a fresh terminal job', () => {
		const receipt = job(exchange);
		expect(migrationStatus(receipt)).toMatchObject({ uid: 'matched', complete: true, resumable: false });
		expect(migrationStatus(receipt, true).complete).toBe(false);
		expect(migrationStatus({ ...receipt, status: 'importing' }).complete).toBe(false);
		expect(migrationStatus(job({ ...exchange, recurring: { total: 0, preserved: 0 } })).uid).toBe('noSeries');
	});

	it.each([
		{ ...checkpoint, errors: 1 }, { ...checkpoint, skipped: 1 },
		{ ...checkpoint, watermark: null }, { ...checkpoint, finished: false },
		{ ...checkpoint, resumable: true }
	])('rejects a terminal claim with incomplete checkpoint %#', evidence => {
		expect(migrationStatus(job({ ...exchange, checkpoint: evidence })).complete).toBe(false);
	});

	it('requires UID evidence and checks failure and skip counters outside the checkpoint', () => {
		expect(migrationStatus(job({ ...exchange, recurring: { total: 3, preserved: 2 } })))
			.toMatchObject({ uid: 'mismatch', complete: false });
		expect(migrationStatus(job({ checkpoint, delegates: [] })).complete).toBe(false);
		expect(migrationStatus(job({ delegates: [], recurring })).complete).toBe(false);
		const receipt = job(exchange);
		for (const counts of [{ connector: { items_failed: 1 } }, { ics: { skipped: 1 } }, { vcf: { skipped: 1 } }]) {
			expect(migrationStatus({ ...receipt, progress: { ...receipt.progress, ...counts } }).complete).toBe(false);
		}
	});
});

describe('PST manifest accounting', () => {
	it('reconciles all buckets without counting quarantined or skipped items as imports', () => {
		expect(migrationStatus(job({ checkpoint, pst }, ['pst'])).complete).toBe(true);
		const partial = { ...pst, imported: 4, skipped: 2, corrupt: 1 };
		expect(pstAccounting(partial)).toEqual({ pending: 3, blocked: true, state: 'unacknowledged' });
		const acknowledged = { ...partial, corrupt_acknowledged: true };
		expect(pstAccounting(acknowledged)).toEqual({ pending: 3, blocked: false, state: 'pending' });
		const finished = job({ checkpoint, pst: { ...acknowledged, imported: 7 } }, ['pst']);
		expect(migrationStatus(finished)).toMatchObject({ complete: false, accounting: { pending: 0, state: 'exceptions' } });
	});

	it('blocks unacknowledged corruption even when all items are accounted for', () => {
		const corrupt = { ...pst, imported: 9, corrupt: 1, corrupt_acknowledged: false };
		const result = migrationStatus(job({ checkpoint, pst: corrupt }, ['pst']));
		expect(result).toMatchObject({ complete: false, accounting: { pending: 0, blocked: true } });
	});

	it('requires the same checkpoint and manifest before a restart', () => {
		const partial = { ...pst, imported: 4 };
		const previous = job({ checkpoint: paused, pst: partial }, ['pst'], 'paused');
		expect(canResume(previous)).toBe(true);
		expect(canResume(job({ checkpoint: paused }, ['pst'], 'paused'))).toBe(false);
		for (const changed of [
			{ checkpoint: { ...paused, watermark: null }, pst: partial },
			{ checkpoint: { ...paused, watermark: 8 }, pst: partial },
			{ checkpoint: paused, pst: { ...partial, total: 11 } },
			{ checkpoint: paused, pst: { ...partial, source_manifest_sha256: 'cd'.repeat(32) } },
			{ checkpoint: paused, pst: { ...partial, corrupt: 1 } }
		]) {
			expect(canResume(job(changed, ['pst'], 'paused'), previous)).toBe(false);
		}
	});

	it.each([
		{ total: -1 }, { corrupt: 0.5 }, { imported: '10' }, { skipped: 1 },
		{ total: Number.MAX_SAFE_INTEGER + 1 }, { corrupt_acknowledged: 'true' },
		{ source_manifest_sha256: '0'.repeat(64) }, { source_manifest_sha256: 'g'.repeat(64) },
		{ source_manifest_sha256: 'a'.repeat(63) }
	])('rejects malformed manifest or impossible counts %#', fields => {
		expect(parseLatestReceipt(wire({ pst: { ...pst, ...fields } }, ['pst']), owner)).toBeNull();
	});
});

describe('review scope', () => {
	it.each([
		{ owner_id: 72 }, { mailbox_id: 'a2' }, { job_id: '43' }, { authorized: false },
		{ same_tenant: false }, { same_tenant: undefined }, { revoked: true },
		{ checkpoint: { ...checkpoint, cursor: 'redacted' } }, { recurring: { total: 1, preserved: 2 } }
	])('rejects mismatched, revoked or malformed evidence %#', fields => {
		expect(parseLatestReceipt(wire({ ...exchange, ...fields }), owner)).toBeNull();
	});

	it('requires an authenticated owner and matching source', () => {
		expect(parseLatestReceipt(wire(exchange))).toBeNull();
		expect(parseLatestReceipt(wire({ pst }), owner)).toBeNull();
	});
});
