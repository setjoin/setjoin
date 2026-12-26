import { describe, expect, it } from 'vitest';
import {
	classicCalendarView, classicDelegateAccess, searchClassicGal,
	type ClassicCalendarWindow, type ClassicDirectory, type ClassicGrant, type ClassicOperation
} from './classicDirectoryContract';

const scope = { orgId: 'north', actorId: 'alex', loginId: 'login-1', revision: 3 };
const target = { scope, mailboxId: 'team' };
const team = {
	orgId: 'north', mailboxId: 'team', displayName: 'Lee', email: 'team@example.test',
	kind: 'shared', visible: true
} as const;
const person = { ...team, mailboxId: 'lee', email: 'lee@example.test', kind: 'person' } as const;
const room = { ...team, mailboxId: 'room', displayName: 'Room', email: 'room@example.test', kind: 'resource' } as const;
const grant: ClassicGrant = { ...target, active: true, permissions: ['read'], calendar: 'none' };

function directory(changes: Partial<ClassicGrant> = {}): ClassicDirectory {
	return {
		scope, active: true, actorEmail: 'alex@example.test',
		entries: [
			{ ...team, orgId: 'south', mailboxId: 'foreign', email: 'foreign@example.test' },
			{ ...team, visible: false, mailboxId: 'hidden', email: 'hidden@example.test' },
			person, team, room
		],
		grants: [{ ...grant, ...changes }]
	};
}

const denied = { ok: false, reason: 'denied' };
const stale = { ok: false, reason: 'stale-session' };
const unavailable = { ok: false, reason: 'unavailable' };
const unknown = { ok: false, reason: 'unknown' };

const at = (hour: string) => `2024-06-15T${hour}:00:00Z`;
const request = { ...target, start: at('09'), end: at('15') };
const event = {
	occurrenceId: 'series-1/1', start: at('10'), end: at('11'),
	status: 'busy', privacy: 'public', subject: 'Planning'
} as const;
const page: ClassicCalendarWindow = { ...request, complete: true, occurrences: [event] };

describe('Classic GAL selection', () => {
	it('keeps visible namesakes distinct and projects only selection fields', () => {
		const result = searchClassicGal(directory(), scope, 'LEE');
		expect(result).toStrictEqual({ ok: true, matches: [
			{ mailboxId: 'lee', displayName: 'Lee', email: person.email, kind: 'person' },
			{ mailboxId: 'team', displayName: 'Lee', email: team.email, kind: 'shared' }
		] });
		if (!result.ok) throw new Error('expected matches');
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.matches)).toBe(true);
		expect(result.matches.every(Object.isFrozen)).toBe(true);
		expect(classicDelegateAccess(directory(), { scope, mailboxId: 'lee' }, 'read')).toEqual(denied);
		expect(classicDelegateAccess(directory(), target, 'read')).toEqual({
			ok: true, operation: 'read', mailboxId: 'team'
		});
	});

	it.each(['foreign', 'hidden', 'absent', 'Lee'])('refuses direct lookup of %s even with a grant', mailboxId => {
		const current = directory({ mailboxId });
		expect(classicDelegateAccess(current, { scope, mailboxId }, 'read')).toStrictEqual(unavailable);
	});

	it('rejects blank searches, conflicting IDs and malformed addresses', () => {
		expect(searchClassicGal(directory(), scope, ' ')).toEqual(unavailable);
		expect(searchClassicGal(directory(), scope, 'foreign')).toEqual({ ok: true, matches: [] });
		expect(searchClassicGal({ ...directory(), entries: [team, team] }, scope, 'Lee')).toEqual(unavailable);
		const bad = { ...team, email: 'team@example.test\nBcc: other@example.test' };
		expect(classicDelegateAccess({ ...directory(), entries: [bad] }, target, 'read')).toEqual(unavailable);
	});
});

describe('Classic delegate operations', () => {
	const operations: ClassicOperation[] = ['read', 'send_as', 'send_on_behalf', 'manage_calendar'];
	it.each(operations)('%s grants only the requested operation', permission => {
		const current = directory({ permissions: [permission] });
		for (const operation of operations) {
			expect(classicDelegateAccess(current, target, operation).ok).toBe(operation === permission);
		}
		expect(classicCalendarView(current, request, 'freebusy', page)).toEqual(denied);
		expect(classicCalendarView(current, request, 'details', page)).toEqual(denied);
	});

	it('preserves the selected recipient-facing identity when both send modes are available', () => {
		const current = directory({ permissions: ['send_as', 'send_on_behalf'] });
		expect(classicDelegateAccess(current, target, 'send_as')).toStrictEqual({
			ok: true, operation: 'send_as', mailboxId: 'team', from: team.email, sender: null
		});
		expect(classicDelegateAccess(current, target, 'send_on_behalf')).toStrictEqual({
			ok: true, operation: 'send_on_behalf', mailboxId: 'team', from: team.email, sender: current.actorEmail
		});
		for (const actorEmail of ['', team.email.toUpperCase(), 'bad@example.test\r']) {
			expect(classicDelegateAccess({ ...current, actorEmail }, target, 'send_on_behalf')).toEqual(denied);
		}
	});

	it('refuses broad, missing, duplicate and misbound grants without falling back', () => {
		const broad = 'full_access' as ClassicOperation;
		for (const grants of [
			[], [grant, grant], [{ ...grant, permissions: ['read' as const, broad] }],
			[{ ...grant, scope: { ...scope, actorId: 'another' } }]
		]) {
			expect(classicDelegateAccess({ ...directory(), grants }, target, 'read')).toStrictEqual(denied);
		}
		expect(classicDelegateAccess(directory(), target, broad)).toEqual(denied);
	});

	it('invalidates every operation and calendar read on revocation or login loss', () => {
		const revoked = directory({ active: false, permissions: operations, calendar: 'read' });
		for (const op of operations) expect(classicDelegateAccess(revoked, target, op)).toEqual(denied);
		expect(classicCalendarView(revoked, request, 'details', page)).toStrictEqual(denied);
		const closed = { ...directory(), active: false };
		expect(searchClassicGal(closed, scope, 'Lee')).toEqual(stale);
		expect(classicDelegateAccess(closed, target, 'read')).toEqual(stale);
	});

	it.each([{ orgId: 'south' }, { actorId: 'other' }, { loginId: 'login-2' }, { revision: 5 }])(
		'refuses stale selections and replies after a scope change %j', change => {
			const next = { ...scope, ...change };
			const current = { ...directory({ scope: next, calendar: 'read' }), scope: next,
				entries: [{ ...team, orgId: next.orgId }] };
			expect(searchClassicGal(current, scope, 'Lee')).toEqual(stale);
			expect(classicDelegateAccess(current, target, 'read')).toEqual(stale);
			expect(classicDelegateAccess(current, { ...target, scope: next }, 'read').ok).toBe(true);
			expect(classicCalendarView(current, request, 'details', page)).toEqual(stale);
			expect(classicCalendarView(current, { ...request, scope: next }, 'details', page)).toEqual(unknown);
		}
	);
});

describe('Classic calendar projection', () => {
	const availability = directory({ permissions: [], calendar: 'freebusy' });
	const details = directory({ permissions: [], calendar: 'read' });

	it('clips and merges only blocking times, including tentative and moved instances', () => {
		const original = { ...event, occurrenceId: 'move', start: at('16'), end: at('17') };
		const moved = { ...original, exception: { ...event, start: at('13'), end: at('16') } };
		const data: ClassicCalendarWindow = { ...page, occurrences: [
			moved, { ...event, occurrenceId: 'cancel', start: at('11'), end: at('12'), exception: 'cancelled' },
			{ ...event, occurrenceId: 'free', start: at('12'), end: at('13'), status: 'free' },
			event, { ...event, occurrenceId: 'early', start: at('08'), end: at('10'), status: 'tentative' },
			{ ...event, occurrenceId: 'outside', start: at('15'), end: at('18') }
		] };
		const result = classicCalendarView(availability, request, 'freebusy', data);
		expect(result).toStrictEqual({ ok: true, view: 'freebusy', busy: [
			{ start: at('09'), end: at('11') }, { start: at('13'), end: at('15') }
		] });
		if (!result.ok || result.view !== 'freebusy') throw new Error('expected busy times');
		expect(Object.isFrozen(result.busy)).toBe(true);
		expect(result.busy.every(Object.isFrozen)).toBe(true);
		expect(classicCalendarView(availability, request, 'details', data)).toEqual(denied);
		expect(classicDelegateAccess(details, target, 'read')).toEqual(denied);
	});

	it('replaces the original subject and time and withholds private and secret details', () => {
		const data: ClassicCalendarWindow = { ...page, occurrences: [
			{ ...event, exception: { ...event, start: at('11'), end: at('12'), privacy: 'private' } },
			{ ...event, occurrenceId: 'secret', privacy: 'secret' },
			{ ...event, occurrenceId: 'public', start: at('12'), end: at('13'), subject: 'Review' }
		] };
		expect(classicCalendarView(details, request, 'details', data)).toStrictEqual({
			ok: true, view: 'details', events: [
				{ start: at('10'), end: at('11') }, { start: at('11'), end: at('12') },
				{ start: at('12'), end: at('13'), subject: 'Review' }
			]
		});
		expect(classicCalendarView(details, request, 'freebusy', data)).toStrictEqual({
			ok: true, view: 'freebusy', busy: [{ start: at('10'), end: at('13') }]
		});
	});

	it('allows scoped room availability without opening the resource mailbox or sending as it', () => {
		const current = directory({ mailboxId: 'room', calendar: 'freebusy', permissions: ['read', 'send_as'] });
		const selection = { ...request, mailboxId: 'room' };
		expect(classicCalendarView(current, selection, 'freebusy', { ...page, mailboxId: 'room' }))
			.toStrictEqual({ ok: true, view: 'freebusy', busy: [{ start: event.start, end: event.end }] });
		expect(classicDelegateAccess(current, selection, 'read')).toEqual(denied);
		expect(classicDelegateAccess(current, selection, 'send_as')).toEqual(denied);
	});

	it('never publishes a partial or mismatched window as free', () => {
		const invalid: ClassicCalendarWindow[] = [
			{ ...page, complete: false, occurrences: [] }, { ...page, mailboxId: 'room' },
			{ ...page, end: at('16') }, { ...page, occurrences: [event, event] },
			{ ...page, occurrences: [event, { ...event, occurrenceId: 'bad', start: '2024-02-30T10:00:00Z' }] },
			{ ...page, occurrences: [{ ...event, exception: { ...event, end: event.start } }] }
		];
		for (const data of invalid) {
			expect(classicCalendarView(availability, request, 'freebusy', data)).toStrictEqual(unknown);
		}
		expect(classicCalendarView(availability, request, 'freebusy', { ...page, occurrences: [] }))
			.toStrictEqual({ ok: true, view: 'freebusy', busy: [] });
	});
});
