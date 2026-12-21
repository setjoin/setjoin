import { SvelteMap } from 'svelte/reactivity';
import { captureMailLogin } from '$lib/offline/personalSession';
import type { MailWriteResult } from '$lib/jmap/offline-client';
import type { JmapMethodResponse } from '$lib/types/jmap';

export type Current = () => boolean;
export type ReplyOutcome = 'accepted' | 'held' | 'queued' | 'draft' | 'unknown' | 'failed';
export type DraftOutcome = 'saved' | 'skipped' | 'unknown' | 'failed';
export const pendingEdit = { pending: true } as const;
export type PendingEdit = typeof pendingEdit;

export class MailWriteIssue extends Error {
	constructor(
		readonly reason: 'stale' | 'unavailable' | 'unknown' | 'rejected' | 'draft' | 'busy',
		message = reason === 'unavailable' ? 'Cannot send while offline' : 'Mail operation unavailable',
		readonly code?: string,
	) {
		super(message);
	}
}

export function requireCurrent(current: Current): void {
	if (!current()) throw new MailWriteIssue('stale');
}

function record(value: unknown): value is object {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

export function checkAccount(response: JmapMethodResponse, account: string | null) {
	if (!record(response) || (account !== null && response.accountId !== undefined && response.accountId !== account)) {
		throw new MailWriteIssue('unknown');
	}
}

type Rejection = NonNullable<JmapMethodResponse['notCreated']>[string];

// These callers request a single kind of mutation. Validate every bucket
// before interpreting a refusal: a partial result must never authorize cleanup.
function requireReceipt(
	response: JmapMethodResponse,
	operation: 'created' | 'updated',
	ids: string[],
	failure?: string,
	onRejected?: (rejection: Rejection) => Error,
) {
	const unknown = () => new MailWriteIssue('unknown', failure);
	if (!record(response) || response.type !== undefined || !ids.length) throw unknown();
	const negative = operation === 'created' ? 'notCreated' : 'notUpdated';
	if (response.destroyed != null && (!Array.isArray(response.destroyed) || response.destroyed.length)) {
		throw unknown();
	}
	for (const key of ['created', 'updated', 'notCreated', 'notUpdated', 'notDestroyed'] as const) {
		const bucket = response[key];
		if (bucket == null) continue;
		if (!record(bucket) || (key !== operation && key !== negative && Object.keys(bucket).length)) {
			throw unknown();
		}
	}

	const accepted = Object.keys(response[operation] ?? {});
	const refusals = response[negative];
	const refused = Object.keys(refusals ?? {});
	const requested = new Set(ids);
	const complete = (keys: string[]) => keys.length === ids.length && keys.every(id => requested.has(id));
	if (refusals && refused.length) {
		// A whole-thread denial must cover every requested item with one
		// reason. Never infer it from the first denied message in a batch.
		if (accepted.length || !complete(refused)) throw unknown();
		const rejection = refusals[ids[0]];
		for (const id of ids) {
			const item: Rejection = refusals[id];
			if (!record(item) || !Object.hasOwn(item, 'type') ||
				typeof item.type !== 'string' || !item.type.trim() || item.type !== rejection.type ||
				(item.description != null && typeof item.description !== 'string') ||
				(item.addresses != null && (!Array.isArray(item.addresses) ||
					!item.addresses.every(address => typeof address === 'string')))) throw unknown();
		}
		if (onRejected) throw onRejected(rejection);
		const message = operation === 'created' ? rejection.description || failure : undefined;
		throw new MailWriteIssue('rejected', message, rejection.type);
	}

	if (!complete(accepted)) throw unknown();
	if (operation === 'updated' && !accepted.every((id) => response.updated?.[id] === null)) throw unknown();
}

export function confirmedEdit(result: MailWriteResult, ids: string[], account: string | null): PendingEdit | null {
	if (result.kind === 'queued' && result.operation === 'edit') return pendingEdit;
	if (!result.kind) throw new MailWriteIssue('unavailable');
	if (result.kind !== 'online') throw new MailWriteIssue('unknown');
	checkAccount(result.response, account);
	requireReceipt(result.response, 'updated', ids);
	return null;
}

export function createdItem(
	response: JmapMethodResponse, key: string, failure: string,
	onRejected?: (rejection: Rejection) => Error,
) {
	requireReceipt(response, 'created', [key], failure, onRejected);
	const item = response.created?.[key] as { id: string; heldForApproval?: boolean; emailId?: string } | undefined;
	if (!record(item) || typeof item.id !== 'string' || !item.id.trim()) throw new MailWriteIssue('unknown', failure);
	if (item.heldForApproval !== undefined && typeof item.heldForApproval !== 'boolean') {
		throw new MailWriteIssue('unknown');
	}
	return item;
}

// A window, its draft and the staged message can all identify the same
// outstanding operation. Never retain the editor, message text or recipients.
type SendState = 'sending' | 'saving' | 'queued' | 'unknown' | 'draft';
type Ticket = { current: Current; state: SendState };
const active = new SvelteMap<string, Ticket>();

export function sendState(key: string): SendState | null {
	const ticket = active.get(key);
	return ticket?.current() ? ticket.state : null;
}

export function sendBlocked(key: string): boolean {
	return sendState(key) !== null;
}

export function beginSend(key: string, aliases: readonly string[] = [], state: 'sending' | 'saving' = 'sending') {
	for (const [id, entry] of active) if (!entry.current()) active.delete(id);
	const keys = new Set([key, ...aliases]);
	for (const id of keys) if (sendBlocked(id)) return null;
	const current = captureMailLogin();
	if (!current()) return null;
	const ticket = { current, state };
	for (const id of keys) active.set(id, ticket);

	const addAlias = (id: string) => {
		if (!current() || active.get(key) !== ticket) throw new MailWriteIssue('stale');
		if (keys.has(id)) return;
		if (sendBlocked(id)) throw new MailWriteIssue('busy');
		keys.add(id);
		active.set(id, ticket);
	};
	const finish = (outcome: ReplyOutcome | DraftOutcome) => {
		// Publish one immutable result so even a reopened editor observes it.
		// Draft-only quick replies have no server draft to guard on reopen.
		const pending: Ticket | null = current() &&
			(outcome === 'queued' || outcome === 'unknown' || (outcome === 'draft' && keys.size > 1))
			? { current, state: outcome } : null;
		for (const id of keys) {
			if (active.get(id) !== ticket) continue;
			if (pending) active.set(id, pending);
			else active.delete(id);
		}
	};
	return Object.assign(finish, { addAlias });
}
