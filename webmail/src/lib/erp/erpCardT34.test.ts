import { describe, expect, it } from 'vitest';
import {
	erpCardT34, modelErpCardT34, type ExportCheck, type ExportEvent,
	type ExportFile, type ExportRequest
} from './erpCardT34';

const scope = { organizationId: 'org-a', companyId: 'company-a', subjectId: 'reader-a' };
const binding = { ...scope, grantGeneration: 3, effectKey: 'export-a', requestDigest: 'request-a' };
const source = { sourceId: 'report-a', version: 4, originalChecksum: 'source-a', filterRevision: 2 };
const selection = { ...source, rowCount: 3, fields: ['number', 'amount'] };
const request = {
	...binding, ...selection, action: 'export', contract: 'T34.v1'
} as const satisfies ExportRequest;
const current = {
	...scope, ...source, role: 'report-user', grant: 'active', grantGeneration: 3,
	grantExpiresOn: '2024-07-01', applicableFields: ['number', 'amount', 'date'],
	allowedFields: ['number', 'amount'], rowIds: ['row-a', 'row-b', 'row-c']
} as const satisfies ExportCheck;
const job = {
	...binding, jobId: 'job-a', action: 'export', contract: 'T34.v1',
	submission: 'submitted', acceptance: 'accepted', leaseUntil: '2024-06-17'
} as const;
const create = {
	kind: 'create', on: '2024-06-15', current, request, job
} as const satisfies ExportEvent;
const file = {
	...selection, jobId: job.jobId, referenceId: 'file-a', audienceId: scope.subjectId,
	byteLength: 128, contentDigest: 'content-a', state: 'active',
	expiresOn: '2024-06-20', retainUntil: '2024-06-25'
} as const satisfies ExportFile;
const commit = {
	...binding, jobId: job.jobId, referenceId: file.referenceId, contentDigest: file.contentDigest,
	receiptId: 'commit-a', on: '2024-06-16', phase: 'generation', status: 'committed'
} as const;
const generate = {
	kind: 'generate', on: commit.on, current, file, pages: [['row-a', 'row-b'], ['row-c']], commit
} as const satisfies ExportEvent;
const audit = {
	...commit, receiptId: 'audit-a', on: '2024-06-18', phase: 'download'
} as const;
const download = {
	kind: 'download', on: audit.on, current, file, audit
} as const satisfies ExportEvent;
const cancel = {
	kind: 'cancel', on: '2024-06-16', current, jobId: job.jobId
} as const satisfies ExportEvent;

function blocked(status: ReturnType<typeof modelErpCardT34>['status'], ...events: readonly ExportEvent[]) {
	expect(modelErpCardT34(events)).toMatchObject({ status, wouldDeliver: false, downloads: [] });
}

describe('T34.AC1 confirmed export scope', () => {
	it('keeps Stage 0 off and returns a detached, frozen confirmation', () => {
		expect(erpCardT34).toEqual({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		});
		expect(Object.isFrozen(erpCardT34)).toBe(true);
		const fields = [...selection.fields];
		const input = { ...create, request: { ...request, fields } };
		const result = modelErpCardT34([input]);
		expect(result).toMatchObject({
			...erpCardT34, status: 'queued', taskCount: 1, wouldDeliver: false, retention: 'no-file',
			selection: { sourceId: 'report-a', version: 4, filterRevision: 2, rowCount: 3, fields }
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.selection)).toBe(true);
		expect(Object.isFrozen(result.selection?.fields)).toBe(true);
		expect(Object.isFrozen(input.request)).toBe(false);
		fields.push('date');
		expect(result.selection?.fields).toEqual(['number', 'amount']);
	});

	it('rejects malformed identity, counts, revisions and field lists before admission', () => {
		const invalid: readonly Partial<ExportRequest>[] = [
			{ organizationId: '' }, { companyId: ' ' }, { subjectId: 'reader\ta' }, { effectKey: 'a/b' },
			{ sourceId: 'report a' }, { requestDigest: '' }, { originalChecksum: '' },
			{ fields: [] }, { fields: ['number', 'number'] }, { fields: [''] },
			{ version: NaN }, { grantGeneration: Infinity }, { filterRevision: 0 },
			{ rowCount: NaN }, { rowCount: -Infinity }, { rowCount: 0 }, { rowCount: 1.5 },
			{ rowCount: Number.MAX_SAFE_INTEGER + 1 }
		];
		for (const patch of invalid) {
			const result = modelErpCardT34([{ ...create, request: { ...request, ...patch } }]);
			expect(result).toMatchObject({ status: 'invalid-request', taskCount: 0, wouldDeliver: false });
		}
		blocked('stale', { ...create, request: { ...request, rowCount: 2 } });
		blocked('stale', { ...create, current: { ...current, rowIds: ['a', 'a', 'b'] } });
		blocked('unauthorized', { ...create, request: { ...request, fields: ['date'] } });
		blocked('unauthorized', { ...create, current: { ...current, applicableFields: ['number'] } });
	});

	it('requires a submitted, accepted job bound to this request and a valid lease', () => {
		for (const patch of [
			{ jobId: '' }, { requestDigest: 'other' }, { grantGeneration: 2 },
			{ effectKey: 'other' }, { acceptance: 'rejected' }, { submission: 'failed' },
			{ leaseUntil: '2024-02-30' }
		] as const) blocked('invalid-job', { ...create, job: { ...job, ...patch } });
		blocked('invalid-job', { ...create, job: null });
		blocked('expired-lease', { ...create, job: { ...job, leaseUntil: create.on } });
	});
});

describe('T34.AC2 generation and download each recheck current evidence', () => {
	it('denies loss of scope or permission at each phase, including after generation', () => {
		const denied: readonly Partial<ExportCheck>[] = [
			{ role: 'viewer' }, { organizationId: 'org-b' }, { companyId: 'company-b' },
			{ subjectId: 'reader-b' }, { grant: 'revoked' }, { grantGeneration: 4 },
			{ grantExpiresOn: '2024-02-30' }, { grantExpiresOn: create.on },
			{ allowedFields: ['amount'] }, { applicableFields: ['number'] },
			{ allowedFields: ['amount', 'number', 'amount'] }
		];
		for (const patch of denied) {
			const changed = { ...current, ...patch };
			blocked('unauthorized', { ...create, current: changed });
			blocked('unauthorized', create, { ...generate, current: changed }, download);
			blocked('unauthorized', create, generate, { ...download, current: changed }, download);
		}
		blocked('unauthorized', create, generate, {
			...download, current: { ...current, grantExpiresOn: download.on }
		});
	});

	it('requires the same source, revision and ordered rows even at equal counts', () => {
		for (const patch of [
			{ sourceId: 'other' }, { version: 5 }, { originalChecksum: 'changed' },
			{ filterRevision: 3 }, { rowIds: ['row-a', 'row-b', 'row-d'] }
		]) {
			const changed = { ...current, ...patch };
			blocked('stale', create, { ...generate, current: changed });
			blocked('stale', create, generate, { ...download, current: changed });
		}
		for (const pages of [
			[], [[]], [['row-a', 'row-b']], [['row-a'], ['row-b', 'row-b']],
			[['row-b', 'row-a', 'row-c']], [current.rowIds, ['row-d']]
		]) blocked('page-mismatch', create, { ...generate, pages });
		expect(modelErpCardT34([create, { ...generate, pages: [current.rowIds] }]).status)
			.toBe('generated');
	});

	it('fences the generation lease and requires a matching commit before download', () => {
		blocked('expired-lease', create, { ...generate, on: job.leaseUntil });
		blocked('missing-commit', create, { ...generate, commit: null }, download);
		blocked('missing-commit', create, { ...generate, commit: { ...commit, status: 'failed' } });
		blocked('missing-commit', create, { ...generate, commit: { ...commit, jobId: 'other' } });
		blocked('invalid-file', create, download);
		blocked('job-conflict', create, generate, generate);
	});

	it('invalidates frozen, revoked, substituted or inconsistent references', () => {
		const changes: readonly Partial<ExportFile>[] = [
			{ state: 'frozen' }, { state: 'revoked' }, { referenceId: 'other' }, { jobId: 'other' },
			{ audienceId: 'reader-b' }, { fields: ['amount', 'number'] }, { version: 5 },
			{ sourceId: 'report-b' }, { originalChecksum: 'changed' }, { filterRevision: 3 },
			{ byteLength: NaN }, { byteLength: Infinity }, { byteLength: 129 },
			{ contentDigest: 'other' }, { expiresOn: '2024-06-21' }, { retainUntil: '2024-06-19' }
		];
		for (const patch of changes) {
			blocked('invalid-file', create, generate, { ...download, file: { ...file, ...patch } });
		}
		blocked('invalid-file', create, { ...generate, file: { ...file, byteLength: 0 } });
	});

	it('keeps cancellation terminal and separates expiry from removal due', () => {
		blocked('cancelled', create, cancel, generate, download);
		blocked('cancelled', create, generate, cancel, download);
		blocked('invalid-job', create, { ...cancel, jobId: 'other' });
		const cancelled = modelErpCardT34([create, generate, cancel]);
		expect(cancelled).toMatchObject({ status: 'cancelled', retention: 'retained' });
		for (const on of [create.on, file.retainUntil]) {
			expect(modelErpCardT34([create, generate, cancel, { ...download, on }])).toStrictEqual(cancelled);
		}
		for (const [on, retention] of [[file.expiresOn, 'retained'], [file.retainUntil, 'removal-due']]) {
			expect(modelErpCardT34([create, generate, { ...download, on }])).toMatchObject({
				status: 'expired-file', expiresOn: file.expiresOn, retainUntil: file.retainUntil,
				retention, wouldDeliver: false, downloads: []
			});
		}
	});

	it('rejects missing history, time reversal and unknown runtime states', () => {
		blocked('invalid-event');
		blocked('invalid-event', generate);
		blocked('invalid-event', create, generate, { ...download, on: create.on });
		blocked('invalid-event', create, { ...generate, kind: 'retry' } as unknown as ExportEvent);
		blocked('invalid-request', {
			...create, request: { ...request, action: 'print' }
		} as unknown as ExportEvent);
		blocked('unauthorized', create, {
			...generate, current: { ...current, role: 'unknown' }
		} as unknown as ExportEvent);
		blocked('invalid-file', create, generate, {
			...download, file: { ...file, state: 'unknown' }
		} as unknown as ExportEvent);
	});
});

describe('T34.AC3 one transfer task and an audited simulated download', () => {
	it('coalesces repeated clicks and keeps one detached audit record without a file reference', () => {
		const events = [create, create, generate, download];
		const result = modelErpCardT34(events);
		expect(result).toMatchObject({
			status: 'simulated-download', taskCount: 1, wouldDeliver: true, retention: 'retained'
		});
		expect(result.downloads).toEqual([{
			...scope, on: download.on, receiptId: audit.receiptId, jobId: job.jobId,
			grantGeneration: 3, contentDigest: file.contentDigest
		}]);
		expect(Object.isFrozen(result.downloads)).toBe(true);
		expect(Object.isFrozen(result.downloads[0])).toBe(true);
		expect(Object.isFrozen(audit)).toBe(false);
		expect(Object.isFrozen(file)).toBe(false);
		expect(modelErpCardT34([...events, download])).toMatchObject({
			status: 'duplicate', taskCount: 1, wouldDeliver: false, downloads: result.downloads
		});
		expect(modelErpCardT34([...events, { ...download, current: { ...current, grant: 'revoked' } }]))
			.toMatchObject({ status: 'unauthorized', wouldDeliver: false, downloads: result.downloads });
	});

	it('rejects conflicting duplicates without trusting the digest alone', () => {
		blocked('job-conflict', create, { ...create, job: { ...job, jobId: 'job-b' } });
		blocked('job-conflict', create, { ...create, request: { ...request, fields: ['number'] } });
		const changed = { requestDigest: 'changed' };
		blocked('job-conflict', create, {
			...create, job: { ...job, ...changed }, request: { ...request, ...changed }
		});
		expect(modelErpCardT34([create, generate, download, {
			...download, audit: { ...audit, receiptId: 'audit-b' }
		}])).toMatchObject({ status: 'job-conflict', taskCount: 1, wouldDeliver: false });
	});

	it('withholds delivery for missing, failed, reused or mismatched audit receipts', () => {
		blocked('audit-failed', create, generate, { ...download, audit: null }, download);
		for (const patch of [
			{ status: 'failed' }, { receiptId: '' }, { receiptId: commit.receiptId }, { on: generate.on },
			{ phase: 'generation' }, { effectKey: 'other' }, { requestDigest: 'other' },
			{ companyId: 'company-b' }, { subjectId: 'reader-b' }, { grantGeneration: 4 },
			{ jobId: 'job-b' }, { referenceId: 'file-b' }, { contentDigest: 'other' }
		] as const) blocked('audit-failed', create, generate, { ...download, audit: { ...audit, ...patch } });
	});
});
