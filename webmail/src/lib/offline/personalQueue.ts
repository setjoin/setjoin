import type { NativeBatchStatement, OfflineDbBridge } from '$lib/native/types';
import type { SyncIssue } from './store';
import { DEFAULT_BATCH_BUDGET, executeBatch } from './nativeBatch';
import {
	assertQueueInput, encodeAction, issue, legacyIssue, operation, sameOwner,
	unavailable, validOwner, type Issue, type Operation, type Owner
} from './personalQueueRecords';
import * as sql from './personalQueueSql';

export { assertQueueInput };
export type PersonalLease = Readonly<{
	origin: string; userId: number; mailboxId: string; isCurrent: () => boolean;
}>;
export type QueuedMail = { type: string; payload: Record<string, unknown> };
export type LegacyOp = QueuedMail & { id: number };
// personal identifies a protected claim under the initiating personal lease.
// Only a validated v2 record carries a separate destination.
export type PendingMail = LegacyOp & { personal: boolean; delegatedTarget?: string };
export type QueueResult = 'committed' | 'stale' | 'unknown';
export type PersonalIssue = Readonly<{
	id: number; kind: 'stale' | 'rejected'; actionType: string; at: number;
	subject?: string; error?: sql.Rejection;
}>;
type Outcome = 'ack' | 'transport' | sql.Rejection;
export interface PersonalQueue {
	enqueue(lease: PersonalLease, actions: readonly QueuedMail[]): Promise<QueueResult>;
	enqueueDelegated?(lease: PersonalLease, targetId: string, actions: readonly QueuedMail[]): Promise<QueueResult>;
	issues(lease: PersonalLease): Promise<{ rows: PersonalIssue[]; incomplete: boolean }>;
	pending(lease: PersonalLease): Promise<{ rows: PendingMail[]; incomplete: boolean; unsettled: number }>;
	claim(lease: PersonalLease, row: PendingMail): Promise<PendingMail | 'stale' | 'unknown'>;
	settle(lease: PersonalLease, claim: PendingMail, outcome: Outcome): Promise<QueueResult>;
	retry(lease: PersonalLease, issue: PersonalIssue): Promise<QueueResult>;
	discard(lease: PersonalLease, issue: PersonalIssue): Promise<QueueResult>;
}

function capture(lease: PersonalLease) {
	const { origin, userId, mailboxId, isCurrent } = lease;
	const owner: Owner = { v: 1, origin, userId, mailboxId };
	if (!validOwner(owner)) unavailable();
	function check() {
		if (!sameOwner(owner, lease) || lease.isCurrent !== isCurrent || !isCurrent()) unavailable();
	}
	check();
	return { lease, owner, check };
}
type Ticket = ReturnType<typeof capture>;
type Evidence = { ticket: Ticket; serial: symbol; source: Issue | Operation };
type Columns = Record<string, unknown>;

// Even a still-accessible target cannot identify who staged an old edit.
// Only missing-account rows retain the legacy quarantine path.
function unownedOverride(owner: Owner | undefined, payload: Record<string, unknown>): boolean {
	return !owner && Object.hasOwn(payload, 'acct');
}

function timestamp() {
	const at = Date.now();
	if (!Number.isSafeInteger(at) || at < 0) unavailable();
	return at;
}

function settlement(row: Operation, result: Outcome) {
	switch (result) {
		case 'ack': return sql.ack(row);
		case 'transport': return sql.transport(row);
		case 'stateMismatch':
		case 'forbidden':
		case 'rejected': return sql.failure(row, result, timestamp());
		default: unavailable();
	}
}

// Staged pages and the restricted metadata adapter forward the original set.
// Track only completed scans, including those with no temporary mapping yet.
const mappedScans = new WeakSet<Set<string>>();

export function hasNativeMappings(ids: Set<string>): boolean {
	return mappedScans.has(ids);
}

export function makeQueueStorage(db: OfflineDbBridge) {
	// Only the adapter-issued object identifies its original row. A competing
	// click on another projection of that row consumes the same serial.
	const evidence = new WeakMap<object, Evidence>();
	const sessions = new WeakMap<PersonalLease, {
		pending: Map<string, symbol>; issues: Map<string, symbol>; revision: number;
	}>();
	const busy = new Set<string>();
	const legacy = new WeakMap<LegacyOp, { source: Operation; ticket?: Ticket }>();
	const oldIssues = new Map<number, Issue>();
	function session(ticket: Ticket) {
		let state = sessions.get(ticket.lease);
		if (!state) {
			state = { pending: new Map(), issues: new Map(), revision: 0 };
			sessions.set(ticket.lease, state);
		}
		return state;
	}

	function key(source: Issue | Operation, ticket: Ticket): string {
		const { origin, userId, mailboxId } = ticket.owner;
		const table = 'kind' in source ? 'sync_issues' : 'action_queue';
		return JSON.stringify([origin, userId, mailboxId, table, source.id]);
	}

	function prune(versions: Map<string, symbol>, seen: Set<string>) {
		for (const id of versions.keys()) if (!seen.has(id)) versions.delete(id);
	}

	function bind<T extends object>(handle: T, source: Issue | Operation, ticket: Ticket): T {
		const id = key(source, ticket);
		const versions = 'kind' in source ? session(ticket).issues : session(ticket).pending;
		const serial = versions.get(id) ?? Symbol();
		versions.set(id, serial);
		evidence.set(handle, { ticket, serial, source });
		return Object.freeze(handle);
	}

	function protectedHandle(source: Operation, payload: Columns, owner: Owner, ticket: Ticket): PendingMail {
		return bind({
			id: source.id, type: source.type, payload, personal: true,
			...(owner.v === 2 && { delegatedTarget: owner.targetId })
		}, source, ticket);
	}

	async function ready(ticket: Ticket) {
		ticket.check();
		if (typeof db.transactionBatch !== 'function') unavailable();
		try {
			if (await db.isOpen('mail') !== true) unavailable();
		} catch {
			unavailable();
		}
		ticket.check();
	}

	async function read(query: string, ticket?: Ticket, mode: 'scan' | 'claim' = 'scan') {
		const start = ticket && session(ticket).revision;
		if (ticket) await ready(ticket);
		ticket?.check();
		try {
			const rows = await db.query<Columns>('mail', query, []);
			ticket?.check();
			if (!Array.isArray(rows) || (mode === 'scan' && ticket && start !== session(ticket).revision)) unavailable();
			return rows;
		} catch {
			unavailable();
		}
	}

	async function commit(ticket: Ticket, statements: NativeBatchStatement[], insert = false): Promise<QueueResult> {
		sql.preflight(statements);
		await ready(ticket);
		ticket.check();
		const state = session(ticket);
		state.revision++;
		try {
			const changed = await executeBatch(db, 'mail', statements);
			ticket.check();
			if (changed === statements.length) return 'committed';
			return changed === 0 && !insert ? 'stale' : 'unknown';
		} catch {
			// Once submitted, IPC loss cannot prove rollback or grant dispatch.
			return 'unknown';
		} finally {
			state.revision++;
		}
	}

	async function useHandle(
		lease: PersonalLease,
		handle: object,
		action: 'claim' | 'retry' | 'discard' | Outcome
	): Promise<PendingMail | QueueResult> {
		const item = evidence.get(handle);
		if (!item || lease !== item.ticket.lease) return 'stale';
		const { source, ticket, serial } = item;
		const id = key(source, ticket);
		const versions = 'kind' in source ? session(ticket).issues : session(ticket).pending;
		if (versions.get(id) !== serial || busy.has(id)) return 'stale';
		const resolving = action === 'retry' || action === 'discard';
		if (resolving !== ('kind' in source)) return 'stale';
		if ('status' in source && (action === 'claim' ? source.status !== 'pending'
			: source.status !== 'awaiting_receipt')) return 'stale';
		busy.add(id);
		try {
			ticket.check();
			if ('kind' in source) {
				// Admission can reject a large Retry while a single Discard still
				// fits. Keep the handle until commit returns a receipt or unknown.
				if (action === 'retry') sql.reserve(source.type, source.raw);
				const statements = action === 'discard'
					? sql.discard(source) : sql.retry(source, timestamp());
				const result = await commit(ticket, statements);
				versions.delete(id);
				evidence.delete(handle);
				return result;
			}
			versions.delete(id);
			evidence.delete(handle);
			if (action === 'retry' || action === 'discard') return 'stale';
			if (action !== 'claim') return await commit(ticket, settlement(source, action));
			const result = await commit(ticket, sql.claim(source));
			if (result !== 'committed') return result;
			// A read-only scan never reconstructs this right after a crash.
			try {
				// This row is busy and checked byte-for-byte below. An unrelated
				// commit must not strand it in awaiting_receipt before dispatch.
				const rows = await read(sql.pendingSql, ticket, 'claim');
				ticket.check();
				const matching = rows.filter((row) => row.id === source.id);
				if (matching.length !== 1) return 'unknown';
				const observed = operation(matching[0]);
				const expected = sql.queueParams({ ...source, status: 'awaiting_receipt' });
				if (!observed.owner || !sameOwner(observed.owner, lease) ||
					sql.queueParams(observed.source).some((v, i) => v !== expected[i])) return 'unknown';
				return protectedHandle(observed.source, observed.data, observed.owner, ticket);
			} catch {
				return 'unknown';
			}
		} finally {
			busy.delete(id);
		}
	}

	async function change(lease: PersonalLease, handle: object, action: 'retry' | 'discard' | Outcome): Promise<QueueResult> {
		const result = await useHandle(lease, handle, action);
		return typeof result === 'string' ? result : 'unknown';
	}

	function oldHandle(source: Operation, payload: Record<string, unknown>, ticket?: Ticket) {
		const handle = Object.freeze({ id: source.id, type: source.type, payload, personal: false });
		legacy.set(handle, { source, ticket });
		return handle;
	}

	async function legacySettlement(id: number, expected?: LegacyOp, failure?: string) {
		const entry = expected && legacy.get(expected);
		if (!expected || !entry || entry.source.id !== id) unavailable();
		legacy.delete(expected);
		entry.ticket?.check();
		const params = sql.queueParams(entry.source);
		const changed = failure === undefined
			? await db.exec('mail', `DELETE FROM action_queue WHERE ${sql.pendingMatch}`, params)
			: await db.exec('mail', `UPDATE action_queue SET attempts=attempts+1, last_error=?,
				status=CASE WHEN attempts=2 THEN 'failed' ELSE 'pending' END WHERE ${sql.pendingMatch}`,
				[failure, ...params]);
		entry.ticket?.check();
		if (changed !== 1) unavailable();
	}

	function enqueueBatch(ticket: Ticket, owner: Owner, actions: readonly QueuedMail[]) {
		if (!Array.isArray(actions) || !actions.length ||
			actions.length > DEFAULT_BATCH_BUDGET.maxStatements) unavailable();
		assertQueueInput(actions);
		const now = timestamp();
		const batch = actions.map((action) => {
			const raw = encodeAction(action, owner);
			sql.reserve(action.type, raw);
			return sql.insert(action.type, raw, now);
		});
		return commit(ticket, batch, true);
	}

	const personalQueue: PersonalQueue = {
		async enqueue(lease, actions) {
			const ticket = capture(lease);
			return enqueueBatch(ticket, ticket.owner, actions);
		},
		async enqueueDelegated(lease, targetId, actions) {
			const ticket = capture(lease);
			const owner = { ...ticket.owner, v: 2, targetId };
			if (!validOwner(owner)) unavailable();
			return enqueueBatch(ticket, owner, actions);
		},
		async issues(lease) {
			const ticket = capture(lease);
			const records = await read(sql.issuesSql, ticket);
			ticket.check();
			const rows: PersonalIssue[] = [];
			const seen = new Set<string>();
			let incomplete = false;
			for (const record of records) {
				try {
					const decoded = issue(record);
					if (!decoded || !sameOwner(decoded.owner, lease)) continue;
					const { source, subject } = decoded;
					const id = key(source, ticket);
					seen.add(id);
					if (busy.has(id)) { incomplete = true; continue; }
					rows.push(bind({
						id: source.id, kind: source.kind, actionType: source.type, at: source.at,
						error: source.error as sql.Rejection, ...(subject === undefined ? {} : { subject })
					}, source, ticket));
				} catch {
					incomplete = true;
				}
			}
			prune(session(ticket).issues, seen);
			return { rows, incomplete };
		},
		async pending(lease) {
			const ticket = capture(lease);
			const records = await read(sql.pendingSql, ticket);
			ticket.check();
			const rows: PendingMail[] = [];
			const seen = new Set<string>();
			let incomplete = false;
			let unsettled = 0;
			for (const record of records) {
				try {
					const { source, owner, data } = operation(record);
					if (source.status === 'failed' || (owner && !sameOwner(owner, lease))) continue;
					if (unownedOverride(owner, data)) continue;
					const id = key(source, ticket);
					// Preserve the winner's settlement right during another scan,
					// even when its claim is excluded from personal counters.
					if (owner) seen.add(id);
					if (source.status === 'awaiting_receipt') {
						if (owner?.v === 1) unsettled++;
						continue;
					}
					if (owner && busy.has(id)) {
						if (owner.v === 1) incomplete = true;
						continue;
					}
					rows.push(owner ? protectedHandle(source, data, owner, ticket) : oldHandle(source, data, ticket));
				} catch {
					incomplete = true;
				}
			}
			prune(session(ticket).pending, seen);
			return { rows, incomplete, unsettled };
		},
		async claim(lease, row) {
			const result = await useHandle(lease, row, 'claim');
			return result === 'committed' ? 'unknown' : result;
		},
		settle(lease, row, outcome) {
			if (!['ack','transport','stateMismatch','forbidden','rejected'].includes(outcome)) {
				return Promise.resolve<QueueResult>('stale');
			}
			return change(lease, row, outcome);
		},
		retry: (lease, row) => change(lease, row, 'retry'),
		discard: (lease, row) => change(lease, row, 'discard')
	};

	return {
		personalQueue,
		async pendingMessageIds(lease?: PersonalLease) {
			const ticket = lease && capture(lease);
			const records = await read(sql.pendingSql, ticket);
			ticket?.check();
			const ids = new Set<string>();
			for (const record of records) {
				try {
					const { source, owner, data } = operation(record, true);
					if (source.status === 'failed') continue;
					if (owner && !lease) unavailable();
					// The native commit barrier protects delegated IDs across
					// logins. Staging must retain the raw and mapped IDs too.
					if (owner?.v === 1 && lease && !sameOwner(owner, lease)) continue;
					if (typeof data.id === 'string') ids.add(data.id);
				} catch {
					// A partial barrier cannot authorize applying the inbound page.
					unavailable();
				}
			}
			for (const id of [...ids]) {
				if (!id.startsWith('tmp_')) continue;
				ticket?.check();
				try {
					// Keep a malformed row distinct from an absent mapping before
					// the native bridge can encode a BLOB as a base64 string.
					const rows = await db.query<{ value: unknown }>('mail',
						`SELECT CASE WHEN typeof(value) = 'text' THEN value END AS value
						 FROM (SELECT value FROM meta_mail WHERE key = ?)`, ['idmap:' + id]);
					ticket?.check();
					if (!Array.isArray(rows) || rows.length > 1) unavailable();
					if (!rows.length) continue;
					const value = rows[0]?.value;
					if (typeof value !== 'string' || !value.trim()) unavailable();
					ids.add(value);
				} catch {
					unavailable();
				}
			}
			ticket?.check();
			mappedScans.add(ids);
			return ids;
		},
		async listPendingOps() {
			const rows: LegacyOp[] = [];
			for (const record of await read(sql.pendingSql)) {
				try {
					const { source, owner, data } = operation(record);
					if (unownedOverride(owner, data)) continue;
					if (!owner && source.status === 'pending') rows.push(oldHandle(source, data));
				} catch {
					// Ambiguous rows cannot be handed to the compatibility dispatcher.
				}
			}
			return rows;
		},
		ackOp: (id: number, expected?: LegacyOp) => legacySettlement(id, expected),
		failOp: (id: number, error: string, expected?: LegacyOp) => legacySettlement(id, expected, error),
		async listSyncIssues() {
			const rows: SyncIssue[] = [];
			oldIssues.clear();
			for (const record of await read(sql.issuesSql)) {
				try {
					const decoded = legacyIssue(record);
					if (!decoded) continue;
					const { source, data } = decoded;
					oldIssues.set(source.id, source);
					rows.push({ id: source.id, actionType: source.type, payload: data,
						kind: source.kind, error: source.error, at: source.at });
				} catch {
					// Retain unverifiable bytes without projecting them.
				}
			}
			return rows;
		},
		async clearSyncIssue(id: number) {
			const source = oldIssues.get(id);
			if (!source) unavailable();
			oldIssues.delete(id);
			const [statement] = sql.discard(source);
			if (await db.exec('mail', statement.sql, statement.params) !== 1) unavailable();
		}
	};
}
