import { describe, expect, it } from 'vitest';
import {
	projectDirectoryCalendarDeviceSync as project,
	type DirectoryCalendarDeviceInput,
} from './directoryCalendarDeviceSync';

const nowMs = Date.parse('2024-06-15T12:00:00Z');
const sample = { observedAtMs: nowMs - 1000, expiresAtMs: nowMs + 1000 } as const;
const scope = { orgId: 'org', userId: 'viewer', mailboxId: 'personal', sessionId: 'session' } as const;
const status = { ...sample, online: true, calendarBusy: true, manualDnd: true } as const;
const contact = {
	scope,
	contactId: 'colleague',
	identity: 'local',
	privacy: 'share-presence',
	inGroup: true,
	hasRecentConversation: true,
	status,
} as const;
const meeting = { scope, meetingId: 'meeting' } as const;
const entry = { ...meeting, source: 'calendar', route: 'internal', linkId: 'link' } as const;
const invitation = { ...meeting, linkId: entry.linkId, state: 'direct', expiresAtMs: nowMs + 5000 } as const;
const target = { scope, deviceId: 'laptop' } as const;
const device = { ...target, ...sample, status: 'online' } as const;
const telemetryOptIn = { ...target, enabled: true } as const;
const approval = { ...meeting, access: 'invited', approvedSwitchDeviceId: target.deviceId } as const;
const input = {
	scope,
	nowMs,
	contactId: contact.contactId,
	contact,
	entry,
	invitations: [invitation],
	approval,
	targetDeviceId: target.deviceId,
	device,
} as const satisfies DirectoryCalendarDeviceInput;

describe('directory and recent conversations', () => {
	it('shares a frozen projection and keeps manual DND independent of joining and free/busy', () => {
		const view = project(input);
		expect(view).toStrictEqual({
			directory: { presence: 'dnd' },
			recent: { presence: 'dnd' },
			join: 'review-join',
			deviceSwitch: 'unavailable',
			keepOriginalEntry: true,
			connected: false,
		});
		expect(view.directory).toBe(view.recent);
		expect(Object.isFrozen(view)).toBe(true);
		expect(Object.isFrozen(view.directory)).toBe(true);
		const cleared = { ...status, manualDnd: false };
		expect(project({ ...input, contact: { ...contact, status: cleared } }).recent?.presence).toBe('busy');
		const free = { ...cleared, calendarBusy: false };
		expect(project({ ...input, contact: { ...contact, status: free } }).directory?.presence).toBe('available');
	});

	it.each(['contact-group', 'recent'] as const)('checks privacy before a %s entry', (source) => {
		const selected = {
			...input,
			entry: { ...meeting, source, contactId: contact.contactId, route: 'internal' },
		} as const;
		const limited = project({ ...selected, contact: { ...contact, privacy: 'contact-only' } });
		expect(limited.directory).toStrictEqual({});
		expect(limited.recent).toBe(limited.directory);
		expect(limited.join).toBe('review-join');
		const blocked = project({ ...selected, contact: { ...contact, privacy: 'blocked' } });
		expect(blocked).toMatchObject({ directory: null, recent: null, join: 'contact-unavailable' });
		expect(project({ ...selected, contactId: 'other' }).join).toBe('contact-unavailable');
		const absent = { ...contact, inGroup: source !== 'contact-group', hasRecentConversation: source !== 'recent' };
		expect(project({ ...selected, contact: absent }).join).toBe('contact-unavailable');
	});

	it.each(['external', 'federated'] as const)('omits %s presence even with an independent invite', (identity) => {
		const view = project({ ...input, contact: { ...contact, identity } });
		expect(view).toMatchObject({ directory: null, recent: null, join: 'review-join' });
	});
});

describe('entry and meeting review', () => {
	it('requires the current meeting grant even when a forwarded link was reviewed', () => {
		const forwarded = { ...input, invitations: [{ ...invitation, state: 'forwarded' }] } as const;
		const reviewed = { ...approval, reviewedForwardedLinkId: entry.linkId };
		expect(project({ ...forwarded, telemetryOptIn }).join).toBe('forward-review-required');
		expect(project({ ...forwarded, approval: { ...reviewed, reviewedForwardedLinkId: 'other' } }).join)
			.toBe('forward-review-required');
		expect(project({ ...forwarded, approval: reviewed }).join).toBe('review-join');
		expect(project({ ...forwarded, approval: { ...reviewed, access: 'denied' } }).join).toBe('not-approved');
		expect(project({ ...forwarded, approval: { ...reviewed, meetingId: 'other' } }).join).toBe('not-approved');
	});

	it('collapses duplicates and rejects conflicting copies in either order', () => {
		const revoked = { ...invitation, state: 'revoked' } as const;
		expect(project({ ...input, invitations: [invitation, { ...invitation }] })).toStrictEqual(project(input));
		for (const invitations of [[revoked, invitation], [invitation, revoked]]) {
			expect(project({ ...input, invitations }).join).toBe('conflicting-invitations');
		}
		expect(project({ ...input, invitations: [revoked] }).join).toBe('invalid-link');
		expect(project({ ...input, invitations: [] }).join).toBe('invalid-link');
		expect(project({ ...input, nowMs: invitation.expiresAtMs }).join).toBe('expired-link');
	});

	it('checks desktop links too and permits independent linkless desktop review', () => {
		const desktop = { ...meeting, source: 'desktop', route: 'internal' } as const;
		const selected = { ...input, entry: desktop, invitations: [] } as const;
		expect(project(selected).join).toBe('review-join');
		expect(project({ ...selected, entry: { ...desktop, linkId: 'missing' } }).join).toBe('invalid-link');
	});

	it.each(['legacy-sip', 'external'] as const)('keeps the original %s entry without reporting connection', (route) => {
		expect(project({ ...input, telemetryOptIn, entry: { ...entry, route } })).toMatchObject({
			join: 'original-only',
			keepOriginalEntry: true,
			connected: false,
			deviceSwitch: 'unavailable',
		});
	});
});

describe('scope and device status', () => {
	it.each(['orgId', 'userId', 'mailboxId', 'sessionId'] as const)('isolates every source by %s', (key) => {
		const other = { ...scope, [key]: 'different' };
		const selected = { ...input, telemetryOptIn };
		expect(project({ ...selected, scope: other })).toStrictEqual({
			directory: null,
			recent: null,
			join: 'out-of-scope',
			keepOriginalEntry: true,
			connected: false,
			deviceSwitch: 'unavailable',
		});
		expect(project({ ...selected, approval: { ...approval, scope: other } }).join).toBe('not-approved');
		expect(project({ ...selected, invitations: [{ ...invitation, scope: other }] }).join).toBe('invalid-link');
		expect(project({ ...selected, device: { ...device, scope: other } }).deviceStatus).toBe('unknown');
	});

	it('requires opt-in for this device and a separate switch review for this meeting', () => {
		expect(project(input)).not.toHaveProperty('deviceStatus');
		for (const consent of [{ ...telemetryOptIn, enabled: false }, { ...telemetryOptIn, deviceId: 'phone' }]) {
			expect(project({ ...input, telemetryOptIn: consent })).not.toHaveProperty('deviceStatus');
		}
		const selected = { ...input, telemetryOptIn };
		expect(project(selected)).toMatchObject({
			deviceStatus: 'online', deviceSwitch: 'review-switch', connected: false,
		});
		const other = { ...approval, approvedSwitchDeviceId: 'phone' };
		expect(project({ ...selected, approval: other }).deviceSwitch).toBe('unavailable');
		expect(project({ ...selected, device: { ...device, deviceId: 'phone' } }).deviceStatus).toBe('unknown');
	});

	it.each([
		{ expiresAtMs: nowMs },
		{ expiresAtMs: nowMs - 1 },
		{ expiresAtMs: Infinity },
		{ observedAtMs: nowMs + 1 },
		{ observedAtMs: NaN },
	])('expires contact and device observations without inferring offline for %o', (change) => {
		const view = project({
			...input,
			telemetryOptIn,
			device: { ...device, ...change },
			contact: { ...contact, status: { ...status, ...change } },
		});
		expect(view.directory?.presence).toBe('unknown');
		expect(view.recent?.presence).toBe('unknown');
		expect(view.deviceStatus).toBe('unknown');
		expect(view.deviceSwitch).toBe('unavailable');
	});

	it('distinguishes fresh offline signals from expiry and preserves the approved entry', () => {
		const view = project({
			...input,
			telemetryOptIn,
			nowMs: sample.expiresAtMs - 1,
			device: { ...device, status: 'offline' },
			contact: { ...contact, status: { ...status, online: false } },
		});
		expect(view).toMatchObject({
			directory: { presence: 'offline' },
			deviceStatus: 'offline',
			deviceSwitch: 'unavailable',
			join: 'review-join',
			connected: false,
		});
	});
});
