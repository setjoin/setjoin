import { describe, expect, it } from 'vitest';
import { projectDirectoryCalendarDeviceSync } from '../../collab/directoryCalendarDeviceSync';
import { resolvePresenceDndControl, type PresenceDndInput } from '../../collab/presenceDndControl';
import { checkedAvailability } from '../../jmap/calendarAvailability';

describe('directory availability privacy', () => {
	const interval = { start: '2026-01-05T09:00:00Z', end: '2026-01-05T09:30:00Z' };
	const query = { windows: [interval], personIds: ['42'], durationMinutes: 30, timeZone: 'UTC' };
	const organizer = { index: 0, state: 'known', busy: [] };

	function response(peer: unknown) {
		return {
			accountId: '10',
			durationMinutes: 30,
			windows: [{ ...interval, people: [organizer, peer] }],
			slots: []
		};
	}

	it('accepts a busy interval but refuses private event details and presence reasons', () => {
		const peer = { index: 1, state: 'known', busy: [interval] };
		expect(checkedAvailability('10', query, response(peer))).toStrictEqual(response(peer));
		for (const exposed of [
			{ ...peer, busy: [{ ...interval, title: 'Private appointment' }] },
			{ ...peer, presence: 'dnd' }
		]) {
			expect(() => checkedAvailability('10', query, response(exposed)))
				.toThrow('Invalid calendar availability response.');
		}
	});

	it('keeps an unresolved directory entry unknown even when the response claims it is free', () => {
		const unresolved = { ...query, personIds: [null] };
		const unknown = response({ index: 1, state: 'unknown' });
		expect(checkedAvailability('10', unresolved, unknown)).toStrictEqual(unknown);
		const free = response({ index: 1, state: 'known', busy: [] });
		expect(checkedAvailability('10', query, free)).toStrictEqual(free);
		expect(() => checkedAvailability('10', unresolved, free))
			.toThrow('Invalid calendar availability response.');
	});
});

describe('calendar presence by relationship and tenant', () => {
	const member = { tenantId: 'org-a', memberId: '42' };
	const observation = { ...member, atMs: 1000 };
	const input = {
		enabled: true,
		nowMs: 2000,
		viewerTenantId: member.tenantId,
		surface: 'local',
		relationship: 'colleague',
		subject: {
			...member,
			currentSessionId: 'desktop',
			visibility: { colleague: 'presence', contact: 'freeBusy' }
		},
		devices: [{ ...observation, sessionId: 'desktop', state: 'available' }],
		calendar: [{ ...observation, state: 'free', untilMs: 5000 }],
		manual: [{ ...observation, untilMs: 3000 }]
	} as const satisfies PresenceDndInput;

	it('makes DND indistinguishable from calendar busy for a free/busy-only contact', () => {
		const contact = { ...input, relationship: 'contact' } as const;
		expect(resolvePresenceDndControl(input)).toStrictEqual({ presence: 'dnd', freeBusy: 'busy' });
		expect(resolvePresenceDndControl(contact)).toStrictEqual({ freeBusy: 'busy' });
		expect(resolvePresenceDndControl({
			...contact,
			manual: [],
			calendar: [{ ...observation, state: 'busy', untilMs: 5000 }]
		})).toStrictEqual({ freeBusy: 'busy' });
		expect(resolvePresenceDndControl({ ...contact, nowMs: 3000 })).toStrictEqual({ freeBusy: 'free' });
	});

	it('refuses a foreign viewer and ignores foreign overrides for the same member ID', () => {
		expect(resolvePresenceDndControl({ ...input, viewerTenantId: 'org-b' })).toBeUndefined();
		const foreign = { ...observation, tenantId: 'org-b', atMs: 1500, untilMs: 4000 };
		expect(resolvePresenceDndControl({
			...input,
			manual: [foreign],
			calendar: [...input.calendar, { ...foreign, state: 'busy' }]
		})).toStrictEqual({ presence: 'available', freeBusy: 'free' });
	});

	it('propagates DND to directory and recents only within the selected organization', () => {
		const scope = { orgId: 'org-a', userId: 'viewer', mailboxId: 'primary', sessionId: 'desktop' };
		const contactId = member.memberId;
		const contact = {
			scope, contactId, identity: 'local', privacy: 'share-presence',
			inGroup: true, hasRecentConversation: true,
			status: { observedAtMs: 1000, expiresAtMs: 3000, online: true, calendarBusy: false, manualDnd: true }
		} as const;
		const selection = {
			scope, contactId, contact, nowMs: 2000, invitations: [],
			entry: { scope, contactId, source: 'recent', route: 'internal', meetingId: 'meeting' }
		} as const;
		const local = projectDirectoryCalendarDeviceSync(selection);
		expect(local.directory).toStrictEqual({ presence: 'dnd' });
		expect(local.recent).toStrictEqual({ presence: 'dnd' });

		const foreign = projectDirectoryCalendarDeviceSync({
			...selection,
			contact: { ...contact, scope: { ...scope, orgId: 'org-b' } }
		});
		expect(foreign.directory).toBeNull();
		expect(foreign.recent).toBeNull();
		expect(foreign.join).toBe('contact-unavailable');
	});
});
