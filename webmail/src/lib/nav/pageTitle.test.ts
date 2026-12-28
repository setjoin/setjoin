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
			['/admin/system/sidecars', 'shell.page.admin_system_sidecars']
		] as const) {
			expect(pageTitle(route)).toBe(t(key) + ' · ' + t('app.admin') + ' · Setjoin');
		}
		expect(pageTitle('/settings/quick-steps')).toBe(t('shell.page.settings_quick_steps') + ' · Setjoin');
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
