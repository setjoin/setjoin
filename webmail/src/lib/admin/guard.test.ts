import { describe, it, expect } from 'vitest';
import { consoleForPath, adminNavigation } from './guard';

describe('consoleForPath', () => {
	it('maps /admin/threats to logs', () => {
		expect(consoleForPath('/admin/threats')).toBe('logs');
	});

	it('maps /admin/users to auth', () => {
		expect(consoleForPath('/admin/users')).toBe('auth');
	});

	it('maps /admin/queue to mail', () => {
		expect(consoleForPath('/admin/queue')).toBe('mail');
	});

	it('maps /admin/features to system', () => {
		expect(consoleForPath('/admin/features')).toBe('system');
	});

	it('maps /admin/audit to logs', () => {
		expect(consoleForPath('/admin/audit')).toBe('logs');
	});

	it('maps /admin/alerts to logs', () => {
		expect(consoleForPath('/admin/alerts')).toBe('logs');
	});

	it('maps /admin to mail (dashboard is in mail console)', () => {
		expect(consoleForPath('/admin')).toBe('mail');
	});

	it('maps sub-path /admin/users/123 to auth', () => {
		expect(consoleForPath('/admin/users/123')).toBe('auth');
	});

	it('maps sub-path /admin/mam/devices/abc to mail', () => {
		expect(consoleForPath('/admin/mam/devices/abc')).toBe('mail');
	});

	it('returns null for unknown admin path', () => {
		expect(consoleForPath('/admin/xyz')).toBeNull();
	});

	it('returns null for non-admin path', () => {
		expect(consoleForPath('/inbox')).toBeNull();
	});

	it('maps the read-only server version page through the client-updates prefix', () => {
		expect(consoleForPath('/admin/updates/server')).toBe('system');
	});
});

describe('adminNavigation', () => {
	it('requires both the console and the page grant, including on child paths', () => {
		const nav = adminNavigation(['auth'], ['identity.write', 'queue.read']);
		expect(nav.allowedPath('/admin')).toBe(false);
		expect(nav.allowedPath('/admin/queue')).toBe(false);
		expect(nav.allowedPath('/admin/users/42')).toBe(false);
		expect(nav.allowedPath('/admin/identity')).toBe(true);
		expect(nav.allowedPath('/admin/xyz')).toBe(true);
		expect(nav.firstPath).toBe('/admin/identity');
		expect(adminNavigation(['auth'], ['users.read']).allowedPath('/admin/users/42')).toBe(true);
	});

	it('uses rail order and skips consoles without known destinations', () => {
		const nav = adminNavigation(['auth', 'mail', 'logs'], ['identity.write', 'audit.read']);
		expect(nav.firstPath).toBe('/admin/audit');
		expect(nav.destinations.map(c => c.path)).toEqual(['/admin/audit', '/admin/identity']);
		expect(adminNavigation(['access'], []).firstPath).toBeNull();
		expect(adminNavigation([], []).firstPath).toBeNull();
	});

	it('prefers the rail page over other granted pages', () => {
		expect(adminNavigation(['mail'], ['exchange.assessment.read', 'queue.read']).firstPath).toBe('/admin');
		expect(adminNavigation(['system'], ['system.config']).firstPath).toBe('/admin/system');
		expect(adminNavigation(['auth'], ['users.read', 'identity.write']).firstPath).toBe('/admin/users');
	});
});
