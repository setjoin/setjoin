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

export function checkAccount(response: JmapMethodResponse, account: string | null) {
	if (account !== null && response.accountId !== undefined && response.accountId !== account) {
		throw new MailWriteIssue('unknown');
	}
}

export function confirmedEdit(result: MailWriteResult, ids: string[], account: string | null): PendingEdit | null {
	if (result.kind === 'queued' && result.operation === 'edit') return pendingEdit;
	if (!result.kind) throw new MailWriteIssue('unavailable');
	if (result.kind !== 'online') throw new MailWriteIssue('unknown');
	checkAccount(result.response, account);
	const { updated, notUpdated } = result.response;
	for (const id of ids) {
		const rejected = notUpdated?.[id];
		if (rejected) throw new MailWriteIssue('rejected', undefined, rejected.type);
		if (!updated || Array.isArray(updated) || !Object.hasOwn(updated, id)) {
			throw new MailWriteIssue('unknown');
		}
	}
	if (Object.keys(updated ?? {}).length !== ids.length || Object.keys(notUpdated ?? {}).length) {
		throw new MailWriteIssue('unknown');
	}
	return null;
}

export function createdItem(response: JmapMethodResponse, key: string, failure: string) {
	const rejected = response.notCreated?.[key];
	if (rejected) throw new MailWriteIssue('rejected', rejected.description || failure, rejected.type);
	if (Object.keys(response.created ?? {}).length !== 1 || Object.keys(response.notCreated ?? {}).length) {
		throw new MailWriteIssue('unknown', failure);
	}
	const item = response.created?.[key] as { id: string; heldForApproval?: boolean; emailId?: string } | undefined;
	if (typeof item?.id !== 'string' || !item.id.trim()) throw new MailWriteIssue('unknown', failure);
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
