import { SvelteMap } from 'svelte/reactivity';
import { captureMailLogin } from '$lib/offline/personalSession';
import type { MailWriteResult } from '$lib/jmap/offline-client';
import type { JmapMethodResponse } from '$lib/types/jmap';

export type Current = () => boolean;
export type ReplyOutcome = 'accepted' | 'held' | 'queued' | 'draft' | 'unknown' | 'failed';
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
	const refused = Object.keys(response[negative] ?? {});
	if (refused.length) {
		if (accepted.length || ids.length !== 1 || refused.length !== 1 || refused[0] !== ids[0]) throw unknown();
		const rejection: Rejection | undefined = response[negative]?.[ids[0]];
		if (!record(rejection) || typeof rejection.type !== 'string' || !rejection.type.trim() ||
			(rejection.description != null && typeof rejection.description !== 'string') ||
			(rejection.addresses != null && (!Array.isArray(rejection.addresses) ||
				!rejection.addresses.every((address) => typeof address === 'string')))) throw unknown();
		if (onRejected) throw onRejected(rejection);
		const message = operation === 'created' ? rejection.description || failure : undefined;
		throw new MailWriteIssue('rejected', message, rejection.type);
	}

	const requested = new Set(ids);
	if (accepted.length !== ids.length || !accepted.every((id) => requested.has(id))) throw unknown();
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

// An editor can unmount while its operation is still in flight. Retain only
// the operation key and login ticket, never message text or recipients.
const active = new SvelteMap<string, Current>();

export function sendBlocked(key: string): boolean {
	return active.get(key)?.() === true;
}

export function beginSend(key: string) {
	for (const [id, valid] of active) if (!valid()) active.delete(id);
	if (sendBlocked(key)) return null;
	const current = captureMailLogin();
	if (!current()) return null;
	active.set(key, current);
	return (outcome: ReplyOutcome) => {
		if (active.get(key) !== current) return;
		// A queued or uncertain delivery cannot be retried by a second click
		// or by reopening this same draft in the same login.
		if (outcome !== 'queued' && outcome !== 'unknown') active.delete(key);
	};
}
