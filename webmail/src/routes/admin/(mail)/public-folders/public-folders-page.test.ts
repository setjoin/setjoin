import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import Page from './+page.svelte';

const email = 'operator@example.test';
const admin = { email, userId: 1, isAdmin: true, accountType: 'member' } as const;

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

function openPage() {
	return renderAsUser(Page, {}, admin, {
		username: email,
		capabilities: capabilities(['mail'], ['mail.pipeline'])
	});
}

function panel() {
	return screen.getByRole('region', { name: 'Exchange public folder mappings' });
}

function expectDenied() {
	expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Exchange public folders');
	expect(screen.getByRole('alert')).toHaveTextContent('You do not have access');
	expect(screen.getByRole('status')).toHaveTextContent(/^$/);
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('link', { name: 'Back to apps' })).toHaveAttribute('href', '/apps');
}

describe('/admin/public-folders', () => {
	beforeEach(() => {
		resetStores();
		sessionResolved.set(true);
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		resetStores();
		authGeneration.set(0);
		sessionResolved.set(false);
		impersonating.set(false);
		setLocale('en');
	});

	it('reports unavailable mappings without claiming an empty inventory, offering actions or making requests', async () => {
		const requests = stubFetchRoutes([]);
		await openPage();
		expect(screen.getByRole('status')).toHaveTextContent('Read-only preview');
		expect(within(panel()).getByRole('alert')).toHaveTextContent('Public folder mappings are unavailable.');
		expect(screen.queryByText('No public folders to review.')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(requests).not.toHaveBeenCalled();
	});

	it('keeps the heading and live regions mounted and announces access checks only once', async () => {
		sessionResolved.set(false);
		const { container } = await openPage();
		const heading = screen.getByRole('heading', { level: 1 });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toHaveTextContent(/^$/);
		expect(container.querySelector('[aria-hidden="true"] [role="status"][aria-busy="true"]')).toBeInTheDocument();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(panel()).toBeVisible();
		expect(status).toHaveTextContent('Read-only preview');
		expect(alert).toBeInTheDocument();
		expect(alert).toHaveTextContent(/^$/);
		expect(container.querySelector('[aria-busy="true"]')).toBeNull();

		authInitializing.set(true);
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toHaveTextContent(/^$/);

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it('denies a direct visit without a discovery username even with both grants', async () => {
		await renderAsUser(Page, {}, admin, { capabilities: capabilities(['mail'], ['mail.pipeline']) });
		expectDenied();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['guest account', () => user.update(actor => actor && { ...actor, accountType: 'guest' })],
		['guest session', () => jmapSession.update(session => session && { ...session, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['admin revocation', () => user.update(actor => actor && { ...actor, isAdmin: false })],
		['missing discovery', () => jmapSession.set(null)],
		['blank username', () => jmapSession.update(session => session && { ...session, username: '' })],
		['mismatched username', () => jmapSession.update(session => session && { ...session, username: 'other@example.test' })]
	] as const)('withdraws the panel on %s', async (_, revoke) => {
		await openPage();
		expect(panel()).toBeVisible();
		revoke();
		await tick();
		expectDenied();
	});

	it.each([
		{ consoles: ['system'], permissions: ['mail.pipeline'] },
		{ consoles: [], permissions: ['mail.pipeline'] },
		{ consoles: ['mail'], permissions: [] },
		{ consoles: ['mail', 'system'], permissions: ['users.create', 'exchange.assessment.read', 'compliance.write'] }
	])('requires both mail console and migration access for $consoles with $permissions', async ({ consoles, permissions }) => {
		await openPage();
		expect(panel()).toBeVisible();
		jmapSession.update(session => session && { ...session, capabilities: capabilities(consoles, permissions) });
		await tick();
		expectDenied();
	});

	it('denies a login revoked before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts, withdraws on current abort and admits a fresh login', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		await openPage();
		signal.mockReturnValue(current.signal);
		authGeneration.update(generation => generation + 1);
		await tick();
		const active = panel();
		previous.abort();
		await tick();
		expect(panel()).toBe(active);
		current.abort();
		await tick();
		expectDenied();

		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(generation => generation + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(screen.queryByText(/You do not have access/)).toBeNull();
	});

	it.each([
		['account switch', () => user.update(actor => actor && { ...actor, userId: 2 })],
		['auth rotation', () => authGeneration.update(generation => generation + 1)],
		['discovery refresh', () => jmapSession.update(session => session)]
	] as const)('remounts after %s even when grants match', async (_, rotate) => {
		await openPage();
		const previous = panel();
		rotate();
		await tick();
		expect(previous).not.toBeInTheDocument();
		expect(panel()).toBeVisible();
	});

	it.each([
		['zh', 'Exchange 公用文件夹', '只读预览。您', 'Exchange 公用文件夹映射', '公用文件夹映射暂不可用。',
			'您在当前会话中无权访问', '返回应用列表', '正在检查访问权限…'],
		['de', 'Öffentliche Exchange-Ordner', 'Schreibgeschützte Vorschau. Sie', 'Zuordnung öffentlicher Exchange-Ordner',
			'Die Ordnerzuordnungen sind nicht verfügbar.', 'haben Sie keinen Zugriff', 'Zurück zu den Apps', 'Zugriff wird geprüft…']
	] as const)('localizes the page and panel in place in %s', async (language, title, preview, label, unavailable, denied, back, checking) => {
		await openPage();
		const region = panel();
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1, name: title })).toBeInTheDocument();
		expect(screen.getByRole('status')).toHaveTextContent(preview);
		expect(screen.getByRole('region', { name: label })).toBe(region);
		expect(within(region).getByRole('alert')).toHaveTextContent(unavailable);
		impersonating.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		expect(screen.getByRole('link', { name: back })).toHaveAttribute('href', '/apps');
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(checking);
	});
});
