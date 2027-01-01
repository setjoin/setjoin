import { describe, it, expect } from 'vitest';
import { consoleForPath, adminNavigation } from './guard';

describe('consoleForPath', () => {
	it('accounts for every admin page, including deep links outside the sidebar', () => {
		const pages = Object.keys(import.meta.glob('/src/routes/admin/**/+page.svelte'));
		expect(pages.length).toBeGreaterThan(0);
		for (const page of pages) {
			const path = page.replace('/src/routes', '').replace('/+page.svelte', '')
				.replace(/\/\([^)]+\)/g, '').replace(/\[[^\]]+\]/g, '42');
			expect(consoleForPath(path), page).not.toBeNull();
		}
	});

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

	it.each(['/inbox', '/notes/canvas', '/settings/sessions'])('keeps %s outside admin navigation', (path) => {
		expect(consoleForPath(path)).toBeNull();
		expect(adminNavigation(['access'], ['roles.manage']).allowedPath(path)).toBe(false);
	});

	it('maps the read-only server version page through the client-updates prefix', () => {
		expect(consoleForPath('/admin/updates/server')).toBe('system');
	});
});

describe('adminNavigation', () => {
	it('lands scoped Agent auditors on Agent Access without opening global audit routes', () => {
		const hint = { query: true, export: false, accessOnly: true };
		const nav = adminNavigation(['access'], [], hint);
		expect(nav.destinations.map(c => c.path)).toEqual(['/admin/agent-access']);
		expect(nav.allowedPath('/admin/agent-access')).toBe(true);
		expect(nav.allowedPath('/admin/my-roles')).toBe(true);
		expect(adminNavigation([], [], hint).allowedPath('/admin/agent-access')).toBe(false);
		const withLogs = adminNavigation(['logs', 'access'], [], { ...hint, export: true });
		expect(withLogs.allowedPath('/admin/audit')).toBe(false);
		expect(withLogs.allowedPath('/admin/security/audit-log')).toBe(false);
		expect(withLogs.firstPath).toBe('/admin/agent-access');
	});

	it('keeps unrelated Access pages and deep links closed when only Agent audit added the console', () => {
		const grants = [
			'users.read', 'access.policy_read', 'guests.view', 'approvals.view', 'scope_sets.manage',
			'audit.read'
		];
		const hint = { query: true, export: true, accessOnly: true };
		const nav = adminNavigation(['auth', 'logs', 'access'], grants, hint);
		expect(nav.consoles.find(c => c.id === 'access')?.items.map(item => item.path))
			.toEqual(['/admin/my-roles', '/admin/agent-access']);
		for (const path of ['/admin/guests', '/admin/directory/guests', '/admin/security/agent-grants',
			'/admin/approvals', '/admin/user-risk', '/admin/scope-sets', '/admin/roles']) {
			expect(nav.allowedPath(path), path).toBe(false);
		}
		expect(nav.allowedPath('/admin/users/42')).toBe(true);
		expect(nav.allowedPath('/admin/conditional-access')).toBe(true);
		expect(nav.allowedPath('/admin/security/audit-log')).toBe(true);
		expect(nav.firstPath).toBe('/admin/audit');
	});

	it('preserves independently granted Access routes for scoped Agent auditors', () => {
		const hint = { query: true, export: false, accessOnly: false };
		const nav = adminNavigation(['access'], ['roles.manage', 'guests.view'], hint);
		expect(nav.firstPath).toBe('/admin/roles');
		expect(nav.allowedPath('/admin/security/agent-grants')).toBe(true);
		expect(nav.allowedPath('/admin/directory/guests')).toBe(true);
		expect(nav.allowedPath('/admin/agent-access')).toBe(true);
		expect(nav.allowedPath('/admin/approvals')).toBe(false);
		const sharing = adminNavigation(['access'], ['sharing.read'], hint);
		expect(sharing.allowedPath('/admin/agent-access')).toBe(true);
		expect(sharing.firstPath).toBe('/admin/sharing');
		expect(adminNavigation(['access'], ['sharing.read'], null).allowedPath('/admin/agent-access')).toBe(false);
	});

	it('keeps a restricted Access console closed without a valid Agent audit query hint', () => {
		const hint = { query: false, export: false, accessOnly: true };
		const nav = adminNavigation(['access', 'auth'], ['access.policy_read'], hint);
		expect(nav.allowedPath('/admin/agent-access')).toBe(false);
		expect(nav.allowedPath('/admin/security/agent-grants')).toBe(false);
		expect(nav.allowedPath('/admin/my-roles')).toBe(true);
		expect(nav.destinations.map(c => c.path)).toEqual(['/admin/conditional-access']);
	});

	it('does not accept a scoped hint as a list of permissions', () => {
		const nav = adminNavigation(['access'], ['agent.audit.query', 'agent.audit.export']);
		expect(nav.allowedPath('/admin/agent-access')).toBe(false);
		expect(nav.firstPath).toBeNull();
	});

	it('requires both the console and the page grant, including on child paths', () => {
		const nav = adminNavigation(['auth'], ['identity.write', 'queue.read']);
		expect(nav.allowedPath('/admin')).toBe(false);
		expect(nav.allowedPath('/admin/queue')).toBe(false);
		expect(nav.allowedPath('/admin/users/42')).toBe(false);
		expect(nav.allowedPath('/admin/identity')).toBe(true);
		expect(nav.allowedPath('/admin/xyz')).toBe(false);
		expect(nav.allowedPath('/admin/identity/unknown')).toBe(false);
		expect(nav.allowedPath('/admin/identity/people/42')).toBe(true);
		expect(nav.firstPath).toBe('/admin/identity');
		expect(adminNavigation(['auth'], ['users.read']).allowedPath('/admin/users/42')).toBe(true);
	});

	it('checks console and page grants for deep links without adding them to the sidebar', () => {
		const path = '/admin/mdm-compliance';
		expect(adminNavigation(['auth'], ['mam.read']).allowedPath(path)).toBe(false);
		expect(adminNavigation(['mail'], ['queue.read']).allowedPath(path)).toBe(false);
		const nav = adminNavigation(['mail'], ['mam.read']);
		expect(nav.allowedPath(path)).toBe(true);
		expect(nav.consoles.flatMap(c => c.items.map(item => item.path))).not.toContain(path);
		expect(adminNavigation(['access'], ['federation.manage']).allowedPath('/admin/guest-federation')).toBe(true);
		const grants = ['exchange.assessment.read'];
		expect(adminNavigation(['mail'], grants).allowedPath('/admin/exchange-migration')).toBe(false);
		expect(adminNavigation(['mail', 'system'], grants).allowedPath('/admin/exchange-migration')).toBe(true);
	});

	it.each([
		['/admin/mail/accepted-domains', 'mail', 'mail.pipeline', 'domains.read'],
		['/admin/directory/address-book-policies', 'auth', 'identity.write', 'users.read'],
		['/admin/compliance/journaling', 'mail', 'compliance.write', 'mail.pipeline'],
		['/admin/compliance/recoverable-quotas', 'mail', 'compliance.write', 'compliance.read'],
		['/admin/system/sidecars', 'system', 'apps.manage', 'apps.view'],
		['/admin/migration/preflight', 'mail', 'mail.pipeline', 'exchange.assessment.read'],
		['/admin/extensions/governance', 'system', 'apps.manage', 'apps.view'],
		['/admin/system/recovery-status', 'system', 'backup.read', 'system.config'],
		['/admin/system/workloads', 'system', 'system.config', 'apps.manage'],
		['/admin/security/auth-profiles', 'auth', 'identity.write', 'users.read'],
		['/admin/security/certificates', 'mail', 'mail.security', 'mail.pipeline'],
		['/admin/compliance/dlp-policies', 'mail', 'compliance.write', 'mail.security'],
		['/admin/directory/guests', 'access', 'guests.view', 'users.read'],
		['/admin/directory/guests', 'access', 'guests.manage', 'roles.manage'],
		['/admin/chat/federation-allowlist', 'access', 'federation.manage', 'chat.compliance_view'],
		['/admin/security/agent-grants', 'access', 'roles.manage', 'audit.read'],
		['/admin/security/agent-grants', 'access', 'access.policy_read', 'access.policy_write'],
		['/admin/security/agent-grants', 'access', 'users.read', 'users.suspend'],
		['/admin/system/release-lineage', 'system', 'system.config', 'office.view'],
		['/admin/system/release-lineage', 'system', 'system.upgrade', 'apps.manage'],
		['/admin/system/release-lineage', 'system', 'backup.read', 'backup.write'],
		['/admin/system/release-lineage', 'system', 'mail.offline_policy', 'office.manage'],
		['/admin/security/audit-log', 'logs', 'audit.read', 'audit.export']
	] as const)('allows %s with %s and %s', (path, id, grant, other) => {
		expect(consoleForPath(path)).toBe(id);
		expect(adminNavigation([id], []).allowedPath(path)).toBe(false);
		expect(adminNavigation([], [grant]).allowedPath(path)).toBe(false);
		expect(adminNavigation([id], [other]).allowedPath(path)).toBe(false);
		const nav = adminNavigation([id], [grant]);
		expect(nav.allowedPath(path)).toBe(true);
		expect(nav.allowedPath(path + '/unknown')).toBe(false);
		expect(nav.consoles.flatMap(c => c.items.map(item => item.path))).not.toContain(path);
	});

	it('requires a Mail read grant for Background Jobs', () => {
		const path = '/admin/background-jobs';
		for (const grant of ['domains.read', 'queue.read', 'reports.read', 'mail.pipeline', 'mail.security']) {
			expect(adminNavigation(['mail'], [grant]).allowedPath(path)).toBe(true);
		}
		const nav = adminNavigation(['mail'], ['queue.write', 'exchange.assessment.read']);
		expect(nav.allowedPath(path)).toBe(false);
		expect(nav.consoles.flatMap(c => c.items.map(item => item.path))).not.toContain(path);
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
