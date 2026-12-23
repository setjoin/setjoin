import { describe, it, expect } from 'vitest';
import { blockedCopy, supportMailbox } from './blocked';

describe('blockedCopy', () => {
	it('plain browser hard-block → install-app or request, plus contact-admin', () => {
		const c = blockedCopy(/*native*/ false);
		expect(c.titleKey).toContain('blocked.title');
		expect(c.actions.map((a) => a.id)).toContain('contact_admin');
		// a plain browser cannot prove → must offer the native install, not a futile retry
		expect(c.actions.some((a) => a.id === 'install_app' || a.id === 'request_approval')).toBe(true);
	});
	it('offers support without claiming that a native bridge includes approval', () => {
		const c = blockedCopy(/*native*/ true);
		expect(c.actions.map((a) => a.id)).toEqual(['contact_admin']);
		expect(c.actions[0].primary).toBe(true);
	});
});

describe('supportMailbox', () => {
	it('rejects URI delimiters and address-list separators in a configured mailbox', () => {
		for (const configured of [
			'support@example.test?subject=help',
			'support@example.test#help',
			'support@example.test&subject=help',
			'support@example.test%3Fsubject=help',
			'support@example.test,other@example.test',
			'support@example.test;other@example.test'
		]) {
			expect(supportMailbox(configured, 'reviewer@example.test')).toBe('admin@example.test');
		}
		expect(supportMailbox('support@example.test?subject=help', '')).toBeNull();
	});

	it('keeps a valid support mailbox and falls back from the observed organization domain', () => {
		expect(supportMailbox('support@example.test', 'reviewer@example.test')).toBe('support@example.test');
		expect(supportMailbox('', 'reviewer@example.test')).toBe('admin@example.test');
		expect(supportMailbox('support@example.test#help', 'reviewer@example.test')).toBe('admin@example.test');
	});
});
