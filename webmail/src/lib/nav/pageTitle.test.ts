import { afterEach, describe, expect, it } from 'vitest';
import { setLocale, switchLocale, t } from '$lib/i18n';
import { pageTitle, homeLabelFor } from './pageTitle';
import { RAIL_APPS } from './navConfig';

// Route filenames define the input set. Only the public title is asserted.
const pages = Object.keys(import.meta.glob('/src/routes/**/+page.svelte'));
const sample = 'fixture-private-label';
const pathFor = (file: string) =>
	file.replace(/^\/src\/routes/, '').replace(/\/\([^)]+\)/g, '')
		.replace(/\/\+page\.svelte$/, '').replace(/\[[^\]]+\]/g, sample) || '/';

describe('safe browser titles and recovery labels', () => {
	afterEach(() => setLocale('en'));

	it('uses only exact registered paths for static titles, including exceptions', () => {
		for (const [route, key] of [
			['/', 'login.title'],
			['/settings', 'app.settings'],
			['/office/word', 'drive.office.docx'],
			['/office/excel', 'drive.office.xlsx'],
			['/office/powerpoint', 'drive.office.pptx'],
		] as const) {
			expect(pageTitle(route), route).toBe(t(key) + ' · Setjoin');
		}
		for (const [route, key] of [
			['/admin/updates/server', 'shell.page.admin_server_updates'],
			['/admin/identity/sources/new', 'shell.page.admin_identity_source_new'],
			['/admin/conditional-access/simulate', 'shell.page.admin_conditional_access_simulator'],
			['/admin/conditional-access/why', 'shell.page.admin_conditional_access_explanation'],
			['/admin/roles', 'admin.sidebar.roles'],
			['/admin/my-roles', 'admin.jit.my_roles_title'],
		] as const) {
			expect(pageTitle(route), route).toBe(t(key) + ' · ' + t('app.admin') + ' · Setjoin');
		}

		// These spellings would match real keys if we normalized arbitrary input.
		for (const route of ['/settings/quick/steps', '/settings/quick_steps', '/admin/conditional/access/coverage']) {
			expect(pageTitle(route), route).toBe(t('shell.view_unknown'));
		}
	});

	it.each(['en', 'zh', 'de'] as const)('names every registered task using the %s catalog', async (language) => {
		await switchLocale(language);
		expect(pages.length).toBeGreaterThan(100);
		for (const file of pages) {
			const route = pathFor(file);
			const title = pageTitle(route);
			expect(title, route).not.toContain(sample);
			expect(title, route).not.toMatch(/(?:\b(?:shell|login|admin|errors|app)\.[\w.]+|undefined|\{.+\})/);
			expect(title, route).not.toBe(t('shell.view_unknown'));
			expect(title, route).not.toMatch(/^\s*(?:·|$)/);
			expect(pageTitle(route + '/'), route).toBe(title);
		}
		for (const [route, key] of [
			['/admin/mail/accepted-domains', 'shell.page.admin_mail_accepted_domains'],
			['/admin/directory/address-book-policies', 'shell.page.admin_directory_address_book_policies'],
			['/admin/compliance/journaling', 'shell.page.admin_compliance_journaling'],
			['/admin/compliance/recoverable-quotas', 'shell.page.admin_compliance_recoverable_quotas'],
			['/admin/system/sidecars', 'shell.page.admin_system_sidecars'],
			['/admin/migration/preflight', 'shell.page.admin_migration_preflight'],
			['/admin/extensions/governance', 'shell.page.admin_extensions_governance'],
			['/admin/system/recovery-status', 'shell.page.admin_system_recovery_status'],
			['/admin/system/workloads', 'shell.page.admin_system_workloads'],
			['/admin/security/auth-profiles', 'shell.page.admin_security_auth_profiles'],
			['/admin/security/certificates', 'shell.page.admin_security_certificates'],
			['/admin/compliance/dlp-policies', 'shell.page.admin_compliance_dlp_policies'],
			['/admin/directory/guests', 'shell.page.admin_directory_guests'],
			['/admin/chat/federation-allowlist', 'shell.page.admin_chat_federation_allowlist'],
			['/admin/security/agent-grants', 'shell.page.admin_security_agent_grants'],
			['/admin/system/release-lineage', 'shell.page.admin_system_release_lineage'],
			['/admin/security/audit-log', 'shell.page.admin_security_audit_log']
		] as const) {
			expect(pageTitle(route)).toBe(t(key) + ' · ' + t('app.admin') + ' · Setjoin');
		}
		expect(pageTitle('/settings/quick-steps')).toBe(t('shell.page.settings_quick_steps') + ' · Setjoin');
		expect(pageTitle('/notes/canvas')).toBe(t('shell.page.notes_canvas') + ' · Setjoin');
		expect(pageTitle('/settings/sessions')).toBe(t('shell.page.settings_sessions') + ' · Setjoin');
		expect(pageTitle('/office/grid/calc')).toBe(t('shell.page.office_grid_calc') + ' · Setjoin');
		expect(pageTitle('/office/handoff')).toBe(t('shell.page.office_handoff') + ' · Setjoin');
		expect(pageTitle('/office/slides/show')).toBe(t('shell.page.office_slides_show') + ' · Setjoin');
		expect(pageTitle('/office/word/outline')).toBe(t('shell.page.office_word_outline') + ' · Setjoin');
		expect(pageTitle('/drive/shared')).toBe(t('shell.page.drive_shared') + ' · Setjoin');
		expect(pageTitle('/book/' + sample)).not.toBe(pageTitle('/book/confirm'));
		expect(pageTitle('/settings')).not.toBe(pageTitle('/settings/security'));
		expect(pageTitle('/settings/about').match(/Setjoin/g)).toHaveLength(1);
		expect(pageTitle('/admin/users')).not.toBe(pageTitle('/admin/roles'));
		expect(pageTitle('/admin/identity/sources/new')).not.toBe(pageTitle('/admin/identity/sources/' + sample));
		expect(pageTitle('/not-a-route/' + sample)).toBe(t('shell.view_unknown'));
		expect(pageTitle('/inbox', 404)).toContain(t('errors.not_found.title'));
		expect(pageTitle('/admin/users', 503)).toContain(t('errors.route.title'));
		for (const app of RAIL_APPS) {
			expect(homeLabelFor(app.path), app.id).not.toBe(homeLabelFor('/apps'));
		}
	});
});
