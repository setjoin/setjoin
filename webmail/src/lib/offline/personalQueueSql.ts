import type { NativeBatchStatement } from '$lib/native/types';
import { admitBatch, DEFAULT_BATCH_BUDGET } from './nativeBatch';
import { type Issue, type Operation, unavailable } from './personalQueueRecords';

const max = Number.MAX_SAFE_INTEGER;
const pendingFields = ['id', 'type', 'payload', 'status', 'attempts', 'last_error', 'created_at'];
const issueFields = ['id', 'kind', 'action_type', 'payload', 'error', 'created_at'];

// SQL identifiers are fixed here. Only values travel as bound parameters.
function integer(field: string): boolean {
	return field === 'id' || field === 'created_at' || field === 'attempts';
}

function valid(field: string): string {
	if (!integer(field)) return `typeof(${field})='text'`;
	const lower = field === 'id' ? 1 : 0;
	const upper = field === 'attempts' ? 3 : max;
	return `typeof(${field})='integer' AND ${field} BETWEEN ${lower} AND ${upper}`;
}

function projection(fields: string[]): string {
	return fields.map((field) => {
		const value = integer(field) ? field : `hex(${field})`;
		return `CASE WHEN ${valid(field)} THEN ${value} END AS ${field}`;
	}).join(', ');
}

function predicate(fields: string[]): string {
	return fields.map((field) =>
		`${valid(field)} AND ${field} = ?${integer(field) ? '' : ' COLLATE BINARY'}`
	).join(' AND ');
}

export const pendingSql = `SELECT ${projection(pendingFields)} FROM action_queue ORDER BY created_at, id`;
export const issuesSql = `SELECT ${projection(issueFields)} FROM sync_issues ORDER BY created_at DESC, id DESC`;
export const pendingMatch = predicate(pendingFields) + " AND status='pending' AND attempts<3";
const claimedMatch = predicate(pendingFields) + " AND status='awaiting_receipt' AND attempts<3";
const issueMatch = predicate(issueFields);

export function queueParams(row: Operation) {
	return [row.id, row.type, row.raw, row.status, row.attempts, row.error, row.at];
}

function issueParams(row: Issue) {
	return [row.id, row.kind, row.type, row.raw, row.error, row.at];
}

export function insert(type: string, raw: string, at: number): NativeBatchStatement {
	return {
		sql: "INSERT INTO action_queue (type,payload,status,attempts,last_error,created_at) VALUES (?,?,'pending',0,'',?)",
		params: [type, raw, at]
	};
}

export function claim(row: Operation): NativeBatchStatement[] {
	return [{
		sql: `UPDATE action_queue SET status='awaiting_receipt' WHERE ${pendingMatch}`,
		params: queueParams(row)
	}];
}

export function ack(row: Operation): NativeBatchStatement[] {
	return [{ sql: `DELETE FROM action_queue WHERE ${claimedMatch}`, params: queueParams(row) }];
}

export function transport(row: Operation): NativeBatchStatement[] {
	return [{
		sql: `UPDATE action_queue SET attempts=attempts+1, last_error='transport', status=CASE WHEN attempts=2 THEN 'failed' ELSE 'pending' END WHERE ${claimedMatch}`,
		params: queueParams(row)
	}];
}

export type Rejection = 'stateMismatch' | 'forbidden' | 'rejected';

export function failure(row: Operation, error: Rejection, at: number): NativeBatchStatement[] {
	const kind = error === 'stateMismatch' ? 'stale' : 'rejected';
	return [
		{
			sql: `INSERT INTO sync_issues (kind,action_type,payload,error,created_at) SELECT ?,type,payload,?,? FROM action_queue WHERE ${claimedMatch}`,
			params: [kind, error, at, ...queueParams(row)]
		},
		{
			sql: `DELETE FROM action_queue WHERE ${claimedMatch} AND changes()=1`,
			params: queueParams(row)
		}
	];
}

export function retry(row: Issue, at: number): NativeBatchStatement[] {
	return [
		{
			sql: `INSERT INTO action_queue (type,payload,status,attempts,last_error,created_at) SELECT action_type,payload,'pending',0,'',? FROM sync_issues WHERE ${issueMatch}`,
			params: [at, ...issueParams(row)]
		},
		{
			sql: `DELETE FROM sync_issues WHERE ${issueMatch} AND changes()=1`,
			params: issueParams(row)
		}
	];
}

export function discard(row: Issue): NativeBatchStatement[] {
	return [{ sql: `DELETE FROM sync_issues WHERE ${issueMatch}`, params: issueParams(row) }];
}

export function preflight(batch: NativeBatchStatement[]): void {
	if (admitBatch('mail', 'mail', DEFAULT_BATCH_BUDGET, batch).kind !== 'admitted') unavailable();
}

// The original JSON appears twice in each move. Measure the actual statements
// including both bindings of the longest future status and prior error.
export function reserve(type: string, raw: string): void {
	const row = { id: max, type, raw, at: max, error: 'transport', attempts: 2 };
	const held = { ...row, status: 'awaiting_receipt' };
	preflight(claim({ ...row, status: 'pending' }));
	preflight(ack(held));
	preflight(transport(held));
	for (const error of ['stateMismatch', 'forbidden', 'rejected'] as const) {
		const kind = error === 'stateMismatch' ? 'stale' : 'rejected';
		const issue: Issue = { id: max, type, raw, at: max, kind, error };
		preflight(failure(held, error, max));
		preflight(retry(issue, max));
		preflight(discard(issue));
	}
}
