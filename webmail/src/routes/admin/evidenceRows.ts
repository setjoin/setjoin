import { parseAdminTimestamp } from './adminTimestamp';

export type MailRow = { id: number; subject: string; from: string; mailbox: string; receivedAt: string };
export type Criteria = { keywords: string; fromAddr?: string; dateFrom?: string; dateTo?: string };
export type ActiveCase = { id: number; name: string };

function fail(): never { throw new Error('Invalid response'); }

function has(o: Record<string, unknown>, key: string): boolean {
	return Object.prototype.hasOwnProperty.call(o, key);
}

function text(v: unknown): v is string { return typeof v === 'string'; }
function count(v: unknown): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0; }

export function record(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function id(v: unknown): v is number {
	return typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
}

export function statusOf(e: unknown): number | undefined {
	if (!record(e) || typeof e.status !== 'number' || !Number.isSafeInteger(e.status)) return undefined;
	return e.status;
}

export function readRows(value: unknown): MailRow[] {
	if (!Array.isArray(value) || value.length > 500) fail();
	const seen = new Set<number>();
	const rows: MailRow[] = [];
	for (const item of value) {
		if (!record(item)) fail();
		const row = item;
		if (!has(row, 'id') || !has(row, 'subject') || !has(row, 'from') || !has(row, 'mailbox') || !has(row, 'receivedAt')) fail();
		const rowId = row.id;
		const subject = row.subject;
		const from = row.from;
		const mailbox = row.mailbox;
		const receivedAt = row.receivedAt;
		if (!id(rowId) || !text(subject) || !text(from) || !text(mailbox) || !text(receivedAt)) fail();
		if (!mailbox.trim() || !Number.isFinite(parseAdminTimestamp(receivedAt))) fail();
		if (seen.has(rowId)) fail();
		seen.add(rowId);
		rows.push({ id: rowId, subject, from, mailbox, receivedAt });
	}
	return rows;
}

export function readSearch(value: unknown): MailRow[] {
	if (!record(value) || !has(value, 'results') || !has(value, 'total')) fail();
	const rows = readRows(value.results);
	if (!count(value.total) || rows.length !== value.total) fail();
	return rows;
}

export function readCases(value: unknown): ActiveCase[] {
	if (!Array.isArray(value)) fail();
	const seen = new Set<number>();
	const cases: ActiveCase[] = [];
	for (const item of value) {
		if (!record(item) || !has(item, 'id') || !has(item, 'name') || !has(item, 'status')) fail();
		const caseId = item.id;
		const name = item.name;
		const status = item.status;
		if (!id(caseId) || !text(name) || !text(status)) fail();
		if (seen.has(caseId)) fail();
		seen.add(caseId);
		if (status === 'active') {
			if (!name.trim()) fail();
			cases.push({ id: caseId, name });
		}
	}
	return cases;
}

export function readPurge(value: unknown, n: number): { deleted: number; held: number; notFound: number } {
	if (!record(value) || !id(n) || n > 500) fail();
	if (!has(value, 'deleted') || !has(value, 'held') || !has(value, 'notFound')) fail();
	const { deleted, held, notFound } = value;
	if (!count(deleted) || !count(held) || !count(notFound) || deleted + held + notFound !== n) fail();
	return { deleted, held, notFound };
}

export function readHold(value: unknown, n: number): { held: number; total: number } {
	if (!record(value) || !id(n) || n > 500) fail();
	if (!has(value, 'held') || !has(value, 'total')) fail();
	const { held, total } = value;
	if (!count(held) || !count(total) || total !== n || held > total) fail();
	return { held, total };
}

type WireStatus = 'running' | 'pending' | 'complete' | 'failed' | 'cancelled';
type JobStatus = WireStatus | 'unavailable';
function wireStatus(v: unknown): WireStatus | undefined {
	if (v === 'running' || v === 'pending' || v === 'complete' || v === 'failed' || v === 'cancelled') return v;
	return undefined;
}
function sameFilter(actual: unknown, expected: string | undefined): boolean {
	const empty = expected === undefined || expected === '';
	if (empty) return actual === undefined || actual === '';
	return text(actual) && actual === expected;
}
function sameCase(actual: unknown, expected: number | null): boolean {
	if (expected === null) return actual === undefined || actual === null;
	return id(actual) && actual === expected;
}

export function readJob(value: unknown, jobId: number, caseId: number | null, filters: Criteria): { status: JobStatus; rows: MailRow[]; total?: number } {
	if (!id(jobId) || (caseId !== null && !id(caseId))) fail();
	if (!record(value) || !has(value, 'search') || !has(value, 'results') || !record(value.search)) fail();
	const search = value.search;
	if (!has(search, 'id') || !has(search, 'status')) fail();
	if (!id(search.id) || search.id !== jobId) fail();
	const status = wireStatus(search.status);
	if (status === undefined) fail();
	if (!sameFilter(search.keywords, filters.keywords)) fail();
	if (!sameFilter(search.fromAddr, filters.fromAddr)) fail();
	if (!sameFilter(search.dateFrom, filters.dateFrom)) fail();
	if (!sameFilter(search.dateTo, filters.dateTo)) fail();
	if (!sameCase(search.caseId, caseId)) fail();
	// These screens do not submit KQL or a list of mailbox ids.
	if (!sameFilter(search.kql, undefined) || (search.mailboxIds !== undefined &&
		(!Array.isArray(search.mailboxIds) || search.mailboxIds.length > 0))) fail();
	const rawResults = value.results;
	if (rawResults !== null && !Array.isArray(rawResults)) fail();
	if (status !== 'complete') {
		if (rawResults !== null) fail();
		return { status, rows: [] };
	}
	const rawTotal = search.resultCount;
	const rows = rawResults === null ? [] : readRows(rawResults);
	if (rawTotal === undefined || rawTotal === null) return { status: 'unavailable', rows: [] };
	if (!count(rawTotal)) fail();
	if (caseId === null) return { status: 'unavailable', rows: [], total: rawTotal };
	if (rawTotal === 0) {
		if (rows.length !== 0) fail();
		return { status: 'complete', rows: [], total: 0 };
	}
	if (!rows.length) return { status: 'unavailable', rows: [], total: rawTotal };
	if (rows.length > rawTotal) fail();
	return { status: 'complete', rows, total: rawTotal };
}
