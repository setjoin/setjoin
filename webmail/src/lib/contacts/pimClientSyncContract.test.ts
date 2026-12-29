import { describe, expect, it } from 'vitest';
import {
	planPimClientSync,
	type PimFields,
	type PimObservation,
	type PimReplica
} from './pimClientSyncContract';

const contact = { kind: 'contact', groupIds: ['team', 'friends'] } as const;
const event = {
	kind: 'event',
	startUtc: '2024-06-15T15:45:00Z',
	endUtc: '2024-06-15T16:15:00Z',
	timeZone: 'Asia/Shanghai',
	recurrence: { freq: 'WEEKLY', interval: 2, count: 10 },
	reminderMinutes: 15
} as const;

function pair(fields: PimFields = contact): [PimReplica, Extract<PimObservation, { approved: true }>] {
	const scope = {
		accountId: 'member-1', deviceId: 'device-1', loginGeneration: 3,
		kind: fields.kind, collectionId: 'personal', resourceId: 'item-1'
	};
	const syncToken = 'https://setjoin.invalid/ns/sync/17';
	const etag = '"v1"';
	return [
		{ scope, syncToken, ctag: 'c1', baseEtag: etag, pending: fields },
		{ scope, approved: true, acceptedSyncToken: syncToken, ctag: 'c1', resource: { etag, fields } }
	];
}

describe('personal DAV scope and cursors', () => {
	it('drops the entire replica on removal, revocation, switch or same-account sign-in', () => {
		for (const fields of [contact, event]) {
			const [local, current] = pair(fields);
			const wipe = { action: 'wipe', replica: null };
			expect(planPimClientSync(local, null)).toEqual(wipe);
			expect(planPimClientSync(local, { approved: false })).toEqual(wipe);
			for (const change of [{ accountId: 'member-2' }, { deviceId: 'device-2' }, { loginGeneration: 4 }]) {
				expect(planPimClientSync(local, {
					...current, scope: { ...current.scope, ...change }, acceptedSyncToken: null
				})).toEqual(wipe);
			}
		}
	});

	it('never matches another collection, resource or payload by ETag alone', () => {
		const [local, current] = pair();
		const refusal = { action: 'refuse', reason: 'scope' };
		for (const change of [{ collectionId: 'other' }, { resourceId: 'item-2' }]) {
			expect(planPimClientSync(local, { ...current, scope: { ...current.scope, ...change } }))
				.toEqual(refusal);
		}
		expect(planPimClientSync({ ...local, pending: event }, current)).toEqual(refusal);
		expect(planPimClientSync(local, { ...current, resource: { etag: '"v1"', fields: event } }))
			.toEqual(refusal);
	});

	it('never discards a queued edit of another kind on remote deletion', () => {
		for (const fields of [contact, event]) {
			const [local, current] = pair(fields);
			const pending = fields.kind === 'contact' ? event : contact;
			expect(planPimClientSync({ ...local, pending }, { ...current, resource: 'deleted' }))
				.toEqual({ action: 'refuse', reason: 'scope' });
		}
	});

	it('blocks reads, edits, deletes and incoming tombstones without the accepted base token', () => {
		const [local, current] = pair();
		const refusal = { action: 'refuse', reason: 'stale-token' };
		for (const pending of ['clean', contact, 'delete'] as const) {
			for (const acceptedSyncToken of [null, '', local.syncToken + '0']) {
				expect(planPimClientSync({ ...local, pending }, { ...current, acceptedSyncToken }))
					.toEqual(refusal);
			}
		}
		for (const token of ['', ' ', 'bad\ntoken', 'x'.repeat(1025)]) {
			expect(planPimClientSync({ ...local, syncToken: token }, {
				...current, acceptedSyncToken: token, resource: 'deleted'
			})).toEqual(refusal);
		}
	});

	it('checks authority and the cursor before inspecting queued private fields', () => {
		const [local, current] = pair();
		const locked = {
			...local,
			get pending(): never {
				throw new Error('Read a fenced edit');
			}
		};
		expect(planPimClientSync(locked, { approved: false }).action).toBe('wipe');
		expect(planPimClientSync(locked, { ...current, acceptedSyncToken: null }))
			.toEqual({ action: 'refuse', reason: 'stale-token' });
	});
});

describe('offline reconciliation', () => {
	it('conditions writes on the exact strong ETag and refreshes on isolated CTag drift', () => {
		const [local, current] = pair();
		expect(planPimClientSync({ ...local, pending: 'delete' }, current))
			.toEqual({ action: 'delete', ifMatch: '"v1"' });
		expect(planPimClientSync(local, { ...current, ctag: 'C1' }))
			.toEqual({ action: 'refresh-collection' });
		const invalid = { action: 'refuse', reason: 'invalid-version' };
		expect(planPimClientSync(local, { ...current, ctag: '' })).toEqual(invalid);
		for (const etag of ['', '*', 'v1', 'W/"v1"', '"v1","v2"', '"v1\r"']) {
			expect(planPimClientSync({ ...local, baseEtag: etag }, current)).toEqual(invalid);
			expect(planPimClientSync(local, { ...current, resource: { etag, fields: contact } }))
				.toEqual(invalid);
		}
	});

	it('applies clean changes but never overwrites a competing edit or deletes it silently', () => {
		for (const fields of [contact, event]) {
			const [local, current] = pair(fields);
			const changed = { ...current, resource: { etag: '"V1"', fields } };
			expect(planPimClientSync({ ...local, pending: 'clean' }, changed))
				.toEqual({ action: 'apply', etag: '"V1"', fields });
			expect(planPimClientSync(local, { ...changed, ctag: 'c2' }))
				.toEqual({ action: 'conflict', reason: 'edit-edit' });
			expect(planPimClientSync({ ...local, pending: 'delete' }, changed))
				.toEqual({ action: 'conflict', reason: 'delete-edit' });
		}
	});

	it('marks a conflicting offline edit as discarded and fences replay after deletion', () => {
		for (const fields of [contact, event]) {
			const [local, current] = pair(fields);
			const removed = { ...current, ctag: 'c2', resource: 'deleted' } as const;
			expect(planPimClientSync(local, removed)).toEqual({ action: 'tombstone', discardedEdit: true });
			expect(planPimClientSync({ ...local, pending: 'delete' }, removed))
				.toEqual({ action: 'tombstone', discardedEdit: false });
			const tombstone = { ...local, pending: 'tombstone', baseEtag: null } as const;
			expect(planPimClientSync(tombstone, removed)).toEqual({ action: 'tombstone', discardedEdit: false });
			expect(planPimClientSync(tombstone, current)).toEqual({ action: 'conflict', reason: 'tombstone' });
		}
	});
});

describe('personal fields', () => {
	it('snapshots group membership and preserves explicit removal from all groups', () => {
		const [local, current] = pair();
		const groupIds = [...contact.groupIds];
		const plan = planPimClientSync({ ...local, pending: { kind: 'contact', groupIds } }, current);
		groupIds.pop();
		expect(plan).toEqual({ action: 'update', ifMatch: '"v1"', fields: contact });
		if (plan.action !== 'update' || plan.fields.kind !== 'contact') throw new Error('Expected groups');
		expect(Object.isFrozen(plan)).toBe(true);
		expect(Object.isFrozen(plan.fields)).toBe(true);
		expect(Object.isFrozen(plan.fields.groupIds)).toBe(true);
		const empty = { kind: 'contact', groupIds: [] } as const;
		expect(planPimClientSync({ ...local, pending: empty }, current))
			.toEqual({ action: 'update', ifMatch: '"v1"', fields: empty });
	});

	it('rejects ambiguous or oversized group lists', () => {
		const [local, current] = pair();
		for (const groupIds of [['x', 'x'], [''], ['x\ny'], Array.from({ length: 129 }, (_, i) => String(i))]) {
			expect(planPimClientSync({ ...local, pending: { kind: 'contact', groupIds } }, current))
				.toEqual({ action: 'refuse', reason: 'groups' });
		}
	});

	it('keeps the zone, reminder and bounded series across local midnight', () => {
		const [local, current] = pair(event);
		const recurrence = { ...event.recurrence };
		const plan = planPimClientSync({ ...local, pending: { ...event, recurrence } }, current);
		expect(plan).toEqual({ action: 'update', ifMatch: '"v1"', fields: event });
		if (plan.action !== 'update' || plan.fields.kind !== 'event') throw new Error('Expected event');
		expect(plan.fields.recurrence).not.toBe(recurrence);
		expect(Object.isFrozen(plan.fields.recurrence)).toBe(true);
	});

	it('preserves distinct UTC instants in the repeated DST hour and a zero-minute alarm', () => {
		const fields = {
			...event, timeZone: 'America/New_York', startUtc: '2024-11-03T05:30:00Z',
			endUtc: '2024-11-03T06:30:00Z', recurrence: null, reminderMinutes: 0
		};
		const [local, current] = pair(fields);
		expect(planPimClientSync({ ...local, pending: 'clean' }, current))
			.toEqual({ action: 'apply', etag: '"v1"', fields });
	});

	it('rejects unknown zones, floating times, impossible dates and nonpositive durations', () => {
		const [local, current] = pair(event);
		for (const timeZone of ['', '+08:00', 'Mars/Olympus', 'A/'.repeat(33)]) {
			const resource = { etag: '"v1"', fields: { ...event, timeZone } };
			expect(planPimClientSync({ ...local, pending: 'clean' }, { ...current, resource }))
				.toEqual({ action: 'refuse', reason: 'time-zone' });
		}
		for (const startUtc of ['2024-06-15T10:00:00', '2024-02-30T01:00:00Z', event.endUtc]) {
			expect(planPimClientSync({ ...local, pending: { ...event, startUtc } }, current))
				.toEqual({ action: 'refuse', reason: 'time-range' });
		}
	});

	it('bounds count, interval and nominal span before expansion', () => {
		const [local, current] = pair(event);
		const daily = { freq: 'DAILY', count: 366, interval: 1 } as const;
		expect(planPimClientSync({ ...local, pending: { ...event, recurrence: daily } }, current).action)
			.toBe('update');
		for (const recurrence of [
			{ ...daily, count: 0 }, { ...daily, count: 367 }, { ...daily, count: Infinity },
			{ ...daily, interval: 0 }, { ...daily, interval: 1.5 }, { ...daily, interval: 31, count: 2 },
			{ ...daily, freq: 'YEARLY', count: 7 }, { ...daily, byDay: ['MO'] }
		] as const) {
			expect(planPimClientSync({ ...local, pending: { ...event, recurrence } }, current))
				.toEqual({ action: 'refuse', reason: 'recurrence' });
		}
	});

	it('rejects an array that coerces to a supported frequency', () => {
		const [local, current] = pair(event);
		const recurrence = { ...event.recurrence, freq: ['WEEKLY'] } as unknown as typeof event.recurrence;
		expect(planPimClientSync({ ...local, pending: { ...event, recurrence } }, current))
			.toEqual({ action: 'refuse', reason: 'recurrence' });
	});

	it('distinguishes cleared and out-of-range reminders', () => {
		const [local, current] = pair(event);
		for (const reminderMinutes of [null, 1440]) {
			const fields = { ...event, reminderMinutes };
			expect(planPimClientSync({ ...local, pending: fields }, current))
				.toEqual({ action: 'update', ifMatch: '"v1"', fields });
		}
		for (const reminderMinutes of [-1, 0.5, 1441, NaN]) {
			expect(planPimClientSync({ ...local, pending: { ...event, reminderMinutes } }, current))
				.toEqual({ action: 'refuse', reason: 'reminder' });
		}
	});
});
