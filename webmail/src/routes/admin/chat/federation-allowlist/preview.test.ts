import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import {
	checkPin, evaluatePreview, initialPreview, organizations, roomStates, type Preview
} from './preview';

function approved(): Preview {
	return {
		enabled: true,
		hub: { optedIn: true, peerPin: organizations.member.fingerprint },
		member: { optedIn: true, peerPin: organizations.hub.fingerprint },
		room: 'active'
	};
}

const blocked = { memberCanSend: false, memberCanReceive: false };

describe('bilateral room allowlist', () => {
	it('starts and resets with federation off, independent approvals and no pins', () => {
		const first = initialPreview();
		first.enabled = true;
		first.hub.optedIn = true;
		first.hub.peerPin = organizations.member.fingerprint;
		first.room = 'revoked';
		expect(first.member).toStrictEqual({ optedIn: false, peerPin: '' });
		const reset = initialPreview();
		expect(reset).toStrictEqual({
			enabled: false,
			hub: { optedIn: false, peerPin: '' },
			member: { optedIn: false, peerPin: '' },
			room: 'active'
		});
		expect(evaluatePreview(reset)).toStrictEqual({
			trust: 'off', pins: { hub: 'missing', member: 'missing' }, room: 'active', ...blocked
		});
	});

	it.each(roomStates)('the master switch blocks both directions without hiding %s', room => {
		expect(evaluatePreview({ ...approved(), room, enabled: false })).toStrictEqual({
			trust: 'off', pins: { hub: 'match', member: 'match' }, room, ...blocked
		});
	});

	it.each(['hub', 'member'] as const)('requires current opt-in and the opposite anchor at %s', side => {
		const policy = approved();
		policy[side].optedIn = false;
		expect(evaluatePreview(policy)).toMatchObject({ trust: 'pending', ...blocked });

		policy[side].optedIn = true;
		policy[side].peerPin = '';
		expect(evaluatePreview(policy)).toMatchObject({
			trust: 'untrusted', pins: { [side]: 'missing' }, ...blocked
		});
		policy[side].peerPin = organizations[side].fingerprint;
		expect(evaluatePreview(policy)).toMatchObject({
			trust: 'untrusted', pins: { [side]: 'mismatch' }, ...blocked
		});
		policy[side].peerPin = 'bad';
		expect(evaluatePreview(policy)).toMatchObject({
			trust: 'untrusted', pins: { [side]: 'invalid' }, ...blocked
		});
	});

	it('compares the entire SHA-256 value even when both displayed ends agree', () => {
		const pin = organizations.hub.fingerprint;
		expect(checkPin(pin, pin.toUpperCase())).toBe('match');
		expect(checkPin(pin, pin.slice(0, 30) + 'ff' + pin.slice(32))).toBe('mismatch');
	});

	it.each(['', ' ', 'ab'.repeat(31), 'ab'.repeat(33), 'z'.repeat(64), 'aa'.repeat(32) + '\n'])(
		'rejects incomplete or malformed evidence %j on either side, even when identical',
		value => {
			const pin = organizations.member.fingerprint;
			const reason = value === '' ? 'missing' : 'invalid';
			expect(checkPin(value, pin)).toBe(reason);
			expect(checkPin(pin, value)).toBe(reason);
			expect(checkPin(value, value)).toBe(reason);
		}
	);
});

describe('room membership is separate from peer trust', () => {
	it.each([
		{ room: 'active', memberCanSend: true, memberCanReceive: true },
		{ room: 'parked', memberCanSend: true, memberCanReceive: false },
		{ room: 'revoked', ...blocked }
	] as const)('projects both directions for a trusted $room member', scenario => {
		const policy = Object.freeze({ ...approved(), room: scenario.room });
		expect(evaluatePreview(policy)).toStrictEqual({
			trust: 'ready', pins: { hub: 'match', member: 'match' }, ...scenario
		});
	});

	it('rechecks trust while parked and preserves revocation when trust returns', () => {
		const policy = approved();
		policy.room = 'parked';
		policy.member.optedIn = false;
		expect(evaluatePreview(policy)).toMatchObject({ trust: 'pending', room: 'parked', ...blocked });
		policy.room = 'revoked';
		policy.member.optedIn = true;
		expect(evaluatePreview(policy)).toMatchObject({ trust: 'ready', room: 'revoked', ...blocked });
	});

	it.each(['en', 'zh', 'de'] as const)('distinguishes backlog from read-only removal in %s', locale => {
		const { banner, state } = copy[locale];
		expect(state.parked).not.toBe(state.revoked);
		expect(banner.parked).toMatch(/backlog|积压|Rückstau/);
		expect(banner.parked).not.toMatch(/read-only|只读|schreibgeschützt/);
		expect(banner.revoked).toMatch(/read-only|只读|schreibgeschützt/);
	});

	it('uses formal address in Chinese and German', () => {
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toMatch(/\bSie\b/);
	});
});
