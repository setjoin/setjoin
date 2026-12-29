import { SvelteDate, SvelteSet } from 'svelte/reactivity';
import type { Freq } from '../calendar/rrule';

// Normalized metadata for one existing personal resource. Never a DAV request body.
type Repeat = Readonly<{ freq: Freq; interval: number; count: number }>;

export type PimFields =
	| Readonly<{ kind: 'contact'; groupIds: readonly string[] }>
	| Readonly<{
			kind: 'event';
			startUtc: string;
			endUtc: string;
			timeZone: string;
			recurrence: Repeat | null;
			reminderMinutes: number | null;
	  }>;

type Scope = Readonly<{
	accountId: string;
	deviceId: string;
	loginGeneration: number;
	kind: PimFields['kind'];
	collectionId: string;
	resourceId: string;
}>;

export type PimReplica = Readonly<{
	scope: Scope;
	syncToken: string;
	ctag: string;
	baseEtag: string | null;
	// A queued delete still needs If-Match. A confirmed tombstone must never be replayed.
	pending: 'clean' | 'delete' | 'tombstone' | PimFields;
}>;

/** Trusted current context. acceptedSyncToken is the accepted request cursor,
 * never the next cursor. Only a complete collection sync can advance it. */
export type PimObservation = Readonly<{ approved: false }> | Readonly<{
	scope: Scope;
	approved: true;
	acceptedSyncToken: string | null;
	ctag: string;
	resource: 'deleted' | Readonly<{ etag: string; fields: PimFields }>;
}>;

type Refusal = 'scope' | 'stale-token' | 'invalid-version' | 'groups' | 'time-range'
	| 'time-zone' | 'recurrence' | 'reminder';

export type PimSyncDecision =
	| Readonly<{ action: 'wipe'; replica: null }>
	| Readonly<{ action: 'refuse'; reason: Refusal }>
	| Readonly<{ action: 'refresh-collection' }>
	| Readonly<{ action: 'conflict'; reason: 'edit-edit' | 'delete-edit' | 'tombstone' }>
	| Readonly<{ action: 'tombstone'; discardedEdit: boolean }>
	| Readonly<{ action: 'apply'; etag: string; fields: PimFields }>
	| Readonly<{ action: 'update'; ifMatch: string; fields: PimFields }>
	| Readonly<{ action: 'delete'; ifMatch: string }>;

function opaque(value: string): boolean {
	return typeof value === 'string' && /^[!-~]{1,1024}$/.test(value);
}

function strongEtag(value: string | null): value is string {
	return typeof value === 'string' && /^"[!#-~]{1,256}"$/.test(value);
}

function validZone(zone: string): boolean {
	if (zone === 'UTC') return true;
	if (!opaque(zone) || zone.length > 64 || !zone.includes('/')) return false;
	try {
		new Intl.DateTimeFormat('en', { timeZone: zone });
		return true;
	} catch {
		return false;
	}
}

function utcInstant(value: string): number {
	if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) return NaN;
	const ms = Date.parse(value);
	// Reject rolled dates and 24:00 instead of changing the user's day.
	const canonical = value.length === 20 ? value.slice(0, -1) + '.000Z' : value;
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString() === canonical ? ms : NaN;
}

// Synthetic work budget in nominal days. No expansion or DST arithmetic.
const periodDays = Object.freeze({ DAILY: 1, WEEKLY: 7, MONTHLY: 31, YEARLY: 366 });

function boundedRepeat(rule: Repeat): boolean {
	if (!rule || Object.keys(rule).length !== 3) return false;
	const { freq, interval, count } = rule;
	return typeof freq === 'string' && Object.hasOwn(periodDays, freq) &&
		Number.isSafeInteger(interval) && interval >= 1 && interval <= 30 &&
		Number.isSafeInteger(count) && count >= 1 && count <= 366 &&
		(count - 1) * interval * periodDays[freq] <= 5 * 366;
}

function snapshot(fields: PimFields): PimFields | Refusal {
	if (fields.kind === 'contact') {
		const { groupIds } = fields;
		if (!Array.isArray(groupIds) || groupIds.length > 128) return 'groups';
		const ids: string[] = [...groupIds];
		if (!ids.every(opaque) || new SvelteSet(ids).size !== ids.length) return 'groups';
		return Object.freeze({ kind: 'contact', groupIds: Object.freeze(ids) });
	}
	const { startUtc, endUtc, timeZone, recurrence, reminderMinutes } = fields;
	if (!(utcInstant(startUtc) < utcInstant(endUtc))) return 'time-range';
	if (!validZone(timeZone)) return 'time-zone';
	if (recurrence !== null && !boundedRepeat(recurrence)) return 'recurrence';
	if (reminderMinutes !== null && (!Number.isSafeInteger(reminderMinutes) ||
		reminderMinutes < 0 || reminderMinutes > 1440)) return 'reminder';
	return Object.freeze({
		kind: 'event', startUtc, endUtc, timeZone, reminderMinutes,
		recurrence: recurrence === null ? null : Object.freeze({ ...recurrence })
	});
}

function refuse(reason: Refusal): PimSyncDecision {
	return Object.freeze({ action: 'refuse', reason });
}

/** Replace the old replica with null on wipe. No persistence, authorization or I/O. */
export function planPimClientSync(local: PimReplica, current: PimObservation | null): PimSyncDecision {
	if (current?.approved !== true) return Object.freeze({ action: 'wipe', replica: null });
	const { scope } = local;
	if (!opaque(scope.accountId) || !opaque(scope.deviceId) ||
		!Number.isSafeInteger(scope.loginGeneration) || scope.loginGeneration < 0 ||
		scope.accountId !== current.scope.accountId || scope.deviceId !== current.scope.deviceId ||
		scope.loginGeneration !== current.scope.loginGeneration) {
		return Object.freeze({ action: 'wipe', replica: null });
	}
	if (!opaque(scope.collectionId) || !opaque(scope.resourceId) ||
		scope.collectionId !== current.scope.collectionId || scope.resourceId !== current.scope.resourceId ||
		scope.kind !== current.scope.kind || (scope.kind !== 'contact' && scope.kind !== 'event')) {
		return refuse('scope');
	}
	if (!opaque(local.syncToken) || local.syncToken !== current.acceptedSyncToken) {
		return refuse('stale-token');
	}
	if (!opaque(local.ctag) || !opaque(current.ctag)) return refuse('invalid-version');

	const { pending, baseEtag } = local;
	const { resource } = current;
	// A deletion can discard an edit only if it belongs to this resource kind.
	if (pending !== 'clean' && pending !== 'delete' && pending !== 'tombstone' &&
		pending?.kind !== scope.kind) return refuse('scope');
	if (resource === 'deleted') {
		return Object.freeze({ action: 'tombstone', discardedEdit: typeof pending === 'object' });
	}
	if (pending === 'tombstone') {
		return Object.freeze({ action: 'conflict', reason: 'tombstone' });
	}
	if (!strongEtag(baseEtag) || !strongEtag(resource.etag)) return refuse('invalid-version');
	if (resource.fields.kind !== scope.kind) return refuse('scope');
	if (pending !== 'clean' && baseEtag !== resource.etag) {
		return Object.freeze({ action: 'conflict', reason: pending === 'delete' ? 'delete-edit' : 'edit-edit' });
	}
	// Collection drift alone cannot establish which item changed.
	if (local.ctag !== current.ctag) return Object.freeze({ action: 'refresh-collection' });
	if (pending === 'delete') return Object.freeze({ action: 'delete', ifMatch: baseEtag });

	const source = pending === 'clean' ? resource.fields : pending;
	const fields = snapshot(source);
	if (typeof fields === 'string') return refuse(fields);
	return pending === 'clean'
		? Object.freeze({ action: 'apply', etag: resource.etag, fields })
		: Object.freeze({ action: 'update', ifMatch: baseEtag, fields });
}
