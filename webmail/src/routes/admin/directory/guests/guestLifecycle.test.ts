import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import { exampleGuest, reviewGuestAccess, type GuestScenario } from './guestLifecycle';

const now = Date.parse('2028-02-28T12:00:00Z');
const accepted: Readonly<GuestScenario> = Object.freeze({
	inviteExpiresAt: '2028-02-29T12:00',
	accountExpiresAt: '2028-03-29T12:00',
	requestedRole: 'guest',
	externalBadge: true,
	disclosureAccepted: true
});

describe('guest access preview', () => {
	it('starts and resets with a fresh example that has not accepted the disclosure', () => {
		const draft = exampleGuest(now);
		expect(draft).toStrictEqual({ ...accepted, disclosureAccepted: false });
		expect(reviewGuestAccess(draft, now)).toStrictEqual({
			allowed: false, blockers: ['disclosureRequired']
		});
		draft.disclosureAccepted = true;
		expect(reviewGuestAccess(draft, now)).toStrictEqual({ allowed: true, blockers: [] });
		expect(exampleGuest(now).disclosureAccepted).toBe(false);
	});

	it('requires explicit acceptance and a visible External badge even when fields are absent', () => {
		const { inviteExpiresAt, accountExpiresAt, requestedRole } = accepted;
		expect(reviewGuestAccess({ inviteExpiresAt, accountExpiresAt, requestedRole }, now))
			.toStrictEqual({ allowed: false, blockers: ['externalBadgeRequired', 'disclosureRequired'] });
		expect(reviewGuestAccess({ ...accepted, externalBadge: false }, now))
			.toStrictEqual({ allowed: false, blockers: ['externalBadgeRequired'] });
	});

	it.each(['member', 'admin', 'Guest', 'guest ', ''])('rejects a requested role of "%s"', requestedRole => {
		expect(reviewGuestAccess({ ...accepted, requestedRole }, now))
			.toStrictEqual({ allowed: false, blockers: ['guestRoleRequired'] });
	});

	it('closes the invitation at the exact UTC cutoff while the account is still valid', () => {
		const cutoff = Date.parse('2028-02-29T12:00:00Z');
		expect(reviewGuestAccess(accepted, cutoff - 1)).toStrictEqual({ allowed: true, blockers: [] });
		for (const time of [cutoff, cutoff + 1]) {
			expect(reviewGuestAccess(accepted, time))
				.toStrictEqual({ allowed: false, blockers: ['inviteExpired'] });
		}
	});

	it('closes the account independently even if the invitation is still valid', () => {
		const draft = { ...accepted, accountExpiresAt: '2028-02-28T12:00' };
		expect(reviewGuestAccess(draft, now - 1)).toStrictEqual({ allowed: true, blockers: [] });
		for (const time of [now, now + 1]) {
			expect(reviewGuestAccess(draft, time))
				.toStrictEqual({ allowed: false, blockers: ['accountExpired'] });
		}
	});

	it.each(['', 'invalid', '2029-02-29T12:00', '2028-02-30T10:00', '2028-03-20T24:00',
		'2028-03-20', '2028-03-20T12:00Z', '2028-03-20T12:00+08:00'
	])('rejects an invalid UTC minute "%s" for either expiry', value => {
		expect(reviewGuestAccess({ ...accepted, inviteExpiresAt: value }, now))
			.toStrictEqual({ allowed: false, blockers: ['invalidInviteExpiry'] });
		expect(reviewGuestAccess({ ...accepted, accountExpiresAt: value }, now))
			.toStrictEqual({ allowed: false, blockers: ['invalidAccountExpiry'] });
	});

	it.each([Number.NaN, Infinity, -Infinity])('fails closed for an invalid clock %s', time => {
		expect(reviewGuestAccess(accepted, time))
			.toStrictEqual({ allowed: false, blockers: ['invalidClock'] });
	});

	it('reports every failed check once, in the order of the controls', () => {
		const draft = { ...accepted, requestedRole: 'member', externalBadge: false, disclosureAccepted: false };
		expect(reviewGuestAccess(draft, Date.parse('2028-04-01T00:00:00Z'))).toStrictEqual({
			allowed: false,
			blockers: [
				'inviteExpired', 'accountExpired', 'guestRoleRequired', 'externalBadgeRequired', 'disclosureRequired'
			]
		});
	});

	it('denies an incomplete scenario without applying the sample defaults', () => {
		expect(reviewGuestAccess({}, now)).toStrictEqual({
			allowed: false,
			blockers: [
				'invalidInviteExpiry', 'invalidAccountExpiry', 'guestRoleRequired', 'externalBadgeRequired', 'disclosureRequired'
			]
		});
	});
});

describe('guest preview translations', () => {
	it('names the External badge in every language and uses formal address', () => {
		expect([copy.en.external, copy.zh.external, copy.de.external]).toStrictEqual(['External', '外部', 'Extern']);
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toContain('Sie');
	});

	it('provides nonempty labels and guidance for every blocker in each locale', () => {
		for (const { reasons, ...labels } of Object.values(copy)) {
			expect(Object.keys(reasons).sort()).toStrictEqual(Object.keys(copy.en.reasons).sort());
			for (const text of [...Object.values(labels), ...Object.values(reasons)]) {
				expect(text.trim()).not.toBe('');
			}
		}
	});
});
