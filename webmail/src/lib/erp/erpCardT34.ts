import { SvelteDate, SvelteSet } from 'svelte/reactivity';

// Stage-0 pure synthetic TypeScript ERP boundary model. No file or transfer is created.
export const erpCardT34 = Object.freeze({
	stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Scope = Readonly<{ organizationId: string; companyId: string; subjectId: string }>;
type Source = Readonly<{
	sourceId: string;
	version: number;
	originalChecksum: string;
	filterRevision: number;
}>;
type Selection = Source & Readonly<{ rowCount: number; fields: readonly string[] }>;
type Binding = Scope & Readonly<{
	effectKey: string;
	requestDigest: string;
	grantGeneration: number;
}>;

export type ExportRequest = Binding & Selection & Readonly<{
	action: 'export';
	contract: 'T34.v1';
}>;

export type ExportCheck = Scope & Source & Readonly<{
	role: 'report-user' | 'viewer';
	grantGeneration: number;
	grant: 'active' | 'revoked';
	grantExpiresOn: string;
	applicableFields: readonly string[];
	allowedFields: readonly string[];
	/** Complete ordered result for the confirmed filter. */
	rowIds: readonly string[];
}>;

type JobReceipt = Binding & Readonly<{
	jobId: string;
	action: 'export';
	contract: 'T34.v1';
	submission: 'submitted' | 'failed';
	acceptance: 'accepted' | 'rejected';
	leaseUntil: string;
}>;

export type ExportFile = Selection & Readonly<{
	jobId: string;
	referenceId: string;
	audienceId: string;
	byteLength: number;
	contentDigest: string;
	state: 'active' | 'frozen' | 'revoked';
	expiresOn: string;
	retainUntil: string;
}>;

type Receipt = Binding & Readonly<{
	receiptId: string;
	jobId: string;
	referenceId: string;
	contentDigest: string;
	on: string;
	phase: 'generation' | 'download';
	status: 'committed' | 'failed';
}>;

export type ExportEvent = Readonly<{ on: string; current: ExportCheck }> & (
	| Readonly<{ kind: 'create'; request: ExportRequest; job: JobReceipt | null }>
	| Readonly<{ kind: 'cancel'; jobId: string }>
	| Readonly<{
		kind: 'generate';
		file: ExportFile;
		pages: readonly (readonly string[])[];
		commit: Receipt | null;
	}>
	| Readonly<{ kind: 'download'; file: ExportFile; audit: Receipt | null }>
);

type Outcome = 'queued' | 'generated' | 'simulated-download' | 'duplicate' | 'cancelled'
	| 'invalid-event' | 'invalid-request' | 'job-conflict' | 'unauthorized' | 'stale'
	| 'invalid-job' | 'expired-lease' | 'invalid-file' | 'expired-file'
	| 'page-mismatch' | 'missing-commit' | 'audit-failed';

type DownloadRecord = Scope & Readonly<{
	on: string;
	jobId: string;
	receiptId: string;
	contentDigest: string;
	grantGeneration: number;
}>;

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === value;
}

function isList(value: unknown): value is readonly unknown[] {
	return Array.isArray(value);
}

function uniqueIds(values: readonly string[]): boolean {
	if (!isList(values) || !values.length) return false;
	const seen = new SvelteSet<string>();
	for (const value of values) {
		if (!id(value) || seen.has(value)) return false;
		seen.add(value);
	}
	return true;
}

function sameList(expected: readonly string[], actual: readonly string[]): boolean {
	return isList(actual) && expected.length === actual.length
		&& expected.every((value, index) => value === actual[index]);
}

function sameBinding(a: Binding, b: Binding): boolean {
	return a.organizationId === b.organizationId && a.companyId === b.companyId
		&& a.subjectId === b.subjectId && a.effectKey === b.effectKey
		&& a.requestDigest === b.requestDigest && a.grantGeneration === b.grantGeneration;
}

function sameSource(a: Source, b: Source): boolean {
	return a.sourceId === b.sourceId && a.version === b.version
		&& a.originalChecksum === b.originalChecksum && a.filterRevision === b.filterRevision;
}

function sameSelection(a: Selection, b: Selection): boolean {
	return sameSource(a, b) && a.rowCount === b.rowCount && sameList(a.fields, b.fields);
}

function validRequest(r: ExportRequest): boolean {
	return !!r && r.action === 'export' && r.contract === 'T34.v1'
		&& [r.organizationId, r.companyId, r.subjectId, r.effectKey, r.requestDigest,
			r.sourceId, r.originalChecksum].every(id)
		&& [r.version, r.filterRevision, r.rowCount, r.grantGeneration].every(positive)
		&& uniqueIds(r.fields);
}

function checkAccess(
	r: ExportRequest, current: ExportCheck, on: string, rows?: readonly string[]
): 'unauthorized' | 'stale' | null {
	if (!current || current.role !== 'report-user' || current.grant !== 'active'
		|| current.organizationId !== r.organizationId || current.companyId !== r.companyId
		|| current.subjectId !== r.subjectId || current.grantGeneration !== r.grantGeneration
		|| !day(current.grantExpiresOn) || on >= current.grantExpiresOn
		|| !uniqueIds(current.applicableFields) || !uniqueIds(current.allowedFields)
		|| !r.fields.every(field => current.applicableFields.includes(field)
			&& current.allowedFields.includes(field))) return 'unauthorized';
	if (!sameSource(r, current) || !uniqueIds(current.rowIds)
		|| current.rowIds.length !== r.rowCount || (rows && !sameList(rows, current.rowIds))) return 'stale';
	return null;
}

function validFile(file: ExportFile, request: ExportRequest, jobId: string): boolean {
	return !!file && file.jobId === jobId && file.audienceId === request.subjectId
		&& file.state === 'active' && sameSelection(request, file)
		&& id(file.referenceId) && id(file.contentDigest) && positive(file.byteLength)
		&& day(file.expiresOn) && day(file.retainUntil) && file.expiresOn <= file.retainUntil;
}

function matchesReceipt(receipt: Receipt | null, phase: Receipt['phase'], on: string,
	request: ExportRequest, file: ExportFile): receipt is Receipt {
	return !!receipt && id(receipt.receiptId) && receipt.phase === phase
		&& receipt.status === 'committed' && receipt.on === on && sameBinding(request, receipt)
		&& receipt.jobId === file.jobId && receipt.referenceId === file.referenceId
		&& receipt.contentDigest === file.contentDigest;
}

function reconciles(rows: readonly string[], pages: readonly (readonly string[])[]): boolean {
	if (!isList(pages)) return false;
	let index = 0;
	for (const page of pages) {
		if (!isList(page) || !page.length) return false;
		for (const row of page) {
			if (index >= rows.length || row !== rows[index++]) return false;
		}
	}
	return index === rows.length;
}

/** Replay one effect in order. A failed check stops the trace. Dates are exclusive cutoffs. */
export function modelErpCardT34(events: readonly ExportEvent[]) {
	let created: Readonly<{ request: ExportRequest; job: JobReceipt; rows: readonly string[] }> | undefined;
	let generated: Readonly<{ file: ExportFile; receiptId: string }> | undefined;
	let download: DownloadRecord | undefined;
	let lastDay = '';
	let outcome: Outcome = 'invalid-event';

	function result(status: Outcome) {
		const request = created?.request;
		const selection = request && Object.freeze({
			sourceId: request.sourceId, version: request.version, filterRevision: request.filterRevision,
			rowCount: request.rowCount, fields: Object.freeze([...request.fields])
		});
		return Object.freeze({
			...erpCardT34, status, selection, taskCount: created ? 1 : 0,
			wouldDeliver: status === 'simulated-download',
			downloads: Object.freeze(download ? [download] : []),
			expiresOn: generated?.file.expiresOn,
			retainUntil: generated?.file.retainUntil,
			retention: !generated ? 'no-file' : lastDay >= generated.file.retainUntil
				? 'removal-due' : 'retained'
		} as const);
	}

	if (!isList(events)) return result('invalid-event');
	for (const event of events) {
		if (!event || !day(event.on) || event.on < lastDay) return result('invalid-event');
		lastDay = event.on;
		if (event.kind === 'create') {
			const { request, job, current } = event;
			if (!validRequest(request)) return result('invalid-request');
			const denied = checkAccess(request, current, lastDay, created?.rows);
			if (denied) return result(denied);
			if (!job || !sameBinding(request, job) || !id(job.jobId)
				|| job.contract !== request.contract || job.action !== request.action
				|| job.submission !== 'submitted' || job.acceptance !== 'accepted'
				|| !day(job.leaseUntil)) return result('invalid-job');
			if (created) {
				if (!sameBinding(created.request, request) || !sameSelection(created.request, request)
					|| created.job.jobId !== job.jobId || created.job.leaseUntil !== job.leaseUntil)
					return result('job-conflict');
				outcome = 'duplicate';
			} else {
				if (lastDay >= job.leaseUntil) return result('expired-lease');
				created = { request, job, rows: current.rowIds };
				outcome = 'queued';
			}
			continue;
		}

		if (!created) return result('invalid-event');
		const { request, job, rows } = created;
		const denied = checkAccess(request, event.current, lastDay, rows);
		if (denied) return result(denied);
		if (event.kind === 'cancel') {
			if (event.jobId !== job.jobId) return result('invalid-job');
			return result('cancelled');
		}
		if (event.kind !== 'generate' && event.kind !== 'download') return result('invalid-event');
		const { file } = event;
		if (!validFile(file, request, job.jobId)) return result('invalid-file');
		if (lastDay >= file.expiresOn) return result('expired-file');
		if (event.kind === 'generate') {
			if (generated) return result('job-conflict');
			if (lastDay >= job.leaseUntil) return result('expired-lease');
			if (!reconciles(rows, event.pages)) return result('page-mismatch');
			if (!matchesReceipt(event.commit, 'generation', lastDay, request, file))
				return result('missing-commit');
			generated = { file, receiptId: event.commit.receiptId };
			outcome = 'generated';
			continue;
		}

		const original = generated?.file;
		if (!original || original.referenceId !== file.referenceId || original.byteLength !== file.byteLength
			|| original.contentDigest !== file.contentDigest || original.expiresOn !== file.expiresOn
			|| original.retainUntil !== file.retainUntil) return result('invalid-file');
		const { audit } = event;
		if (!matchesReceipt(audit, 'download', lastDay, request, file)
			|| audit.receiptId === generated?.receiptId) return result('audit-failed');
		if (download) {
			if (audit.receiptId !== download.receiptId || lastDay !== download.on)
				return result('job-conflict');
			outcome = 'duplicate';
			continue;
		}
		download = Object.freeze({
			organizationId: request.organizationId, companyId: request.companyId,
			subjectId: request.subjectId, grantGeneration: request.grantGeneration,
			on: lastDay, jobId: job.jobId, receiptId: audit.receiptId, contentDigest: file.contentDigest
		});
		outcome = 'simulated-download';
	}
	return result(outcome);
}
