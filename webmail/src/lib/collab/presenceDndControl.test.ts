import { describe, expect, it } from 'vitest';
import { resolvePresenceDndControl, type PresenceDndInput } from './presenceDndControl';

const start = Date.parse('2024-06-15T09:00:00Z');
const member = { tenantId: 'org-a', memberId: 'member-1' } as const;
const subject = {
	...member,
	currentSessionId: 'desktop-1',
	visibility: { contact: 'presence', colleague: 'freeBusy' },
} as const;
const desktop = {
	...member,
	sessionId: subject.currentSessionId,
	atMs: start,
	state: 'available',
} as const;
const busy = { ...member, state: 'busy', atMs: start, untilMs: start + 90_000 } as const;
const dnd = { ...member, atMs: start + 1_000, untilMs: start + 60_000 } as const;
const cancel = { ...member, atMs: start + 3_000, untilMs: null } as const;
const fixture = {
	nowMs: start + 5_000,
	viewerTenantId: member.tenantId,
	surface: 'local',
	relationship: 'contact',
	subject,
	devices: [desktop],
	calendar: [busy],
	manual: [],
} as const satisfies PresenceDndInput;

function resolve(changes: Partial<PresenceDndInput> = {}) {
	return resolvePresenceDndControl({ ...fixture, enabled: true, ...changes });
}

const unknown = { presence: 'unknown', freeBusy: 'unknown' } as const;

describe('G08 synthetic contact visibility', () => {
	it('requires explicit opt-in, local scope and a positive relationship grant', () => {
		expect(resolvePresenceDndControl(fixture)).toBeUndefined();
		expect(resolve({ enabled: false })).toBeUndefined();
		expect(resolve({ viewerTenantId: 'org-b' })).toBeUndefined();
		expect(resolve({ viewerTenantId: '', subject: { ...subject, tenantId: '' } })).toBeUndefined();
		expect(resolve({ subject: { ...subject, memberId: ' ' } })).toBeUndefined();
		expect(resolve({ surface: 'federated' })).toBeUndefined();
		expect(resolve({ surface: 'external' })).toBeUndefined();
		expect(resolve({ relationship: 'blocked' })).toBeUndefined();
		expect(resolve({ subject: { ...subject, visibility: {} } })).toBeUndefined();
		expect(resolve({ subject: { ...subject, visibility: { contact: 'hidden' } } })).toBeUndefined();
	});

	it('exposes only frozen scalar fields, even when source objects contain private details', () => {
		const calendar = [Object.freeze({ ...busy, title: 'Synthetic review', location: 'Room 12' })];
		const devices = [Object.freeze({ ...desktop, preciseLocation: 'Desk 42' })];
		const contact = resolve({ calendar, devices });
		const colleague = resolve({ calendar, devices, relationship: 'colleague', manual: [dnd] });
		expect(contact).toStrictEqual({ presence: 'busy', freeBusy: 'busy' });
		expect(colleague).toStrictEqual({ freeBusy: 'busy' });
		expect(Object.isFrozen(contact)).toBe(true);
		expect(Object.isFrozen(colleague)).toBe(true);
		expect(resolve({ relationship: 'colleague', calendar: [] })).toStrictEqual({
			freeBusy: 'unknown',
		});
	});

	it.each([
		{ ...member, tenantId: 'org-b' },
		{ ...member, memberId: 'member-2' },
	])('isolates all sources from $tenantId/$memberId', (other) => {
		const foreign = { ...other, atMs: start + 4_000 };
		expect(resolve({
			devices: [desktop, { ...desktop, ...foreign, state: 'offline' }],
			calendar: [{ ...busy, ...foreign }],
			manual: [{ ...dnd, ...foreign }],
		})).toStrictEqual({ presence: 'available', freeBusy: 'unknown' });
		expect(resolve({ devices: [{ ...desktop, ...other }] })).toStrictEqual(unknown);
	});
});

describe('G08 manual override and reset', () => {
	it('recomputes busy → DND → busy, or restores the updated calendar and device on cancel', () => {
		const manual = Object.freeze([cancel, dnd]);
		expect(resolve({ manual, nowMs: start })).toStrictEqual({ presence: 'busy', freeBusy: 'busy' });
		expect(resolve({ manual, nowMs: dnd.atMs })).toStrictEqual({ presence: 'dnd', freeBusy: 'busy' });
		expect(resolve({ manual, nowMs: cancel.atMs })).toStrictEqual({ presence: 'busy', freeBusy: 'busy' });

		const free = { ...busy, atMs: start + 2_000, state: 'free' } as const;
		const changes = {
			manual,
			calendar: [free, busy],
			devices: [{ ...desktop, atMs: free.atMs, state: 'away' }, desktop],
		} as const;
		expect(resolve({ ...changes, nowMs: free.atMs })?.presence).toBe('dnd');
		expect(resolve(changes)).toStrictEqual({ presence: 'away', freeBusy: 'free' });
		expect(resolve({ ...changes, relationship: 'colleague' })).toStrictEqual({ freeBusy: 'free' });
	});

	it('expires exactly at each deadline without reviving superseded records or inferring free', () => {
		const manual = [{ ...dnd, atMs: start, untilMs: busy.untilMs }, dnd];
		expect(resolve({ manual, nowMs: dnd.untilMs - 1 })?.presence).toBe('dnd');
		expect(resolve({ manual, nowMs: dnd.untilMs })?.presence).toBe('busy');
		const calendar = [busy, { ...busy, atMs: start - 1, untilMs: start + 180_000 }];
		expect(resolve({ calendar, nowMs: busy.untilMs })).toStrictEqual({
			presence: 'available',
			freeBusy: 'unknown',
		});
	});

	it('discards invalid clocks, observations and deadlines', () => {
		expect(resolve({ nowMs: Number.NaN })).toStrictEqual(unknown);
		expect(resolve({ devices: [{ ...desktop, atMs: start + 6_000 }] })).toStrictEqual(unknown);
		expect(resolve({
			manual: [{ ...dnd, untilMs: Infinity }, { ...dnd, atMs: Number.NaN }],
			calendar: [{ ...busy, untilMs: start }],
		})).toStrictEqual({ presence: 'available', freeBusy: 'unknown' });
	});

	it('treats an incomplete observation list as an unknown source', () => {
		const calendar = [busy];
		const manual = [dnd];
		calendar.length = 2;
		manual.length = 2;
		expect(resolve({ calendar })).toStrictEqual({ presence: 'available', freeBusy: 'unknown' });
		expect(resolve({ manual })).toStrictEqual({ presence: 'busy', freeBusy: 'busy' });
	});

	it('accepts duplicates and drops conflicting same-time observations in either order', () => {
		const clear = { ...cancel, atMs: dnd.atMs };
		expect(resolve({ manual: [dnd, dnd] })?.presence).toBe('dnd');
		expect(resolve({ manual: [dnd, clear] })?.presence).toBe('busy');
		expect(resolve({ manual: [clear, dnd] })?.presence).toBe('busy');
		expect(resolve({ devices: [desktop, { ...desktop, state: 'offline' }] })).toStrictEqual(unknown);
	});
});

describe('G08 device freshness', () => {
	it('hides calendar and DND on disconnect, missing session or stale heartbeat', () => {
		const manual = [dnd];
		const lost = { ...desktop, state: 'disconnected', atMs: start + 2_000 } as const;
		expect(resolve({ manual, devices: [lost, desktop] })).toStrictEqual(unknown);
		expect(resolve({ manual, subject: { ...subject, currentSessionId: null } })).toStrictEqual(unknown);
		expect(resolve({ devices: [], relationship: 'colleague' })).toStrictEqual({ freeBusy: 'unknown' });
		expect(resolve({ nowMs: start + 119_999 })?.presence).toBe('available');
		const stale = {
			nowMs: start + 120_000,
			manual: [{ ...dnd, untilMs: start + 180_000 }],
			calendar: [{ ...busy, untilMs: start + 180_000 }],
		};
		expect(resolve(stale)).toStrictEqual(unknown);
		expect(resolve({ ...stale, devices: [{ ...desktop, atMs: stale.nowMs }] })?.presence).toBe('dnd');
	});

	it('distinguishes explicit offline from loss and lets a newer heartbeat recover', () => {
		const offline = { ...desktop, state: 'offline', atMs: start + 2_000 } as const;
		expect(resolve({ devices: [offline, desktop] })).toStrictEqual({
			presence: 'offline',
			freeBusy: 'unknown',
		});
		const recovered = { ...desktop, atMs: start + 4_000 };
		expect(resolve({ devices: [recovered, offline] })?.presence).toBe('busy');
	});

	it('fences the previous session even when its offline report arrives later', () => {
		const switched = { ...subject, currentSessionId: 'phone-2' };
		expect(resolve({ subject: switched })).toStrictEqual(unknown);
		const phone = { ...desktop, sessionId: 'phone-2', atMs: start + 2_000 } as const;
		const late = { ...desktop, state: 'offline', atMs: start + 4_000 } as const;
		const changes = { subject: switched, devices: [phone, late] } as const;
		expect(resolve({ ...changes, manual: [dnd] })?.presence).toBe('dnd');
		expect(resolve({ ...changes, manual: [cancel, dnd] })?.presence).toBe('busy');
	});
});
