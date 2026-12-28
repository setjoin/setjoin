import { describe, expect, it } from 'vitest';
import { actionDisabled, bannerMode, exitRequest, type MailAccess } from './policy';

const personal: MailAccess = {
	generation: 7, mailboxId: 'primary', mailbox: 'owner@example.test',
	impersonating: false, delegated: false,
};

describe('mail access policy', () => {
	it('has no banner or reset in a personal mailbox', () => {
		const mode = bannerMode(personal);
		expect(mode).toBeNull();
		expect(exitRequest(mode, personal.generation, personal.mailboxId)).toBeNull();
	});

	it('returns to the primary mailbox for delegation alone', () => {
		const mode = bannerMode({ ...personal, delegated: true });
		expect(mode).toBe('delegation');
		expect(exitRequest(mode, 7, 'support')).toStrictEqual({
			generation: 7, mailboxId: 'support', reset: 'primary-mailbox',
		});
	});

	it.each([false, true])('ends impersonation even when delegated is %s', delegated => {
		const access = { ...personal, impersonating: true, delegated };
		const mode = bannerMode(access);
		expect(mode).toBe('impersonation');
		expect(exitRequest(mode, 8, 'team')).toStrictEqual({
			generation: 8, mailboxId: 'team', reset: 'sign-out',
		});
		expect(actionDisabled(access, 'destructive')).toBe(true);
		expect(actionDisabled(access, 'export')).toBe(true);
		expect(actionDisabled(access, 'standard')).toBe(false);
		expect(actionDisabled(access, 'standard', true)).toBe(true);
	});

	it.each(['standard', 'destructive', 'export'] as const)('preserves existing %s permissions', kind => {
		for (const access of [personal, { ...personal, delegated: true }]) {
			expect(actionDisabled(access, kind)).toBe(false);
			expect(actionDisabled(access, kind, true)).toBe(true);
		}
	});
});
