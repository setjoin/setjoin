import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import Page from './+page.svelte';

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

function openPage() {
	const email = 'reviewer@example.test';
	return renderAsUser(Page, {}, { email, userId: 1, isAdmin: true, accountType: 'member' }, {
		username: email,
		capabilities: capabilities(['mail'], ['compliance.write'])
	});
}

function queue() {
	return screen.getByRole('region', { name: 'Supervision review queue' });
}

function expectDenied() {
	expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Supervision review');
	expect(screen.getByRole('alert')).toHaveTextContent('does not have access');
	expect(screen.getByRole('status')).toHaveTextContent(/^$/);
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('link', { name: 'Back to apps' })).toHaveAttribute('href', '/apps');
}

describe('/admin/supervision-review', () => {
	beforeEach(() => {
		resetStores();
		sessionResolved.set(true);
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		resetStores();
		authGeneration.set(0);
		sessionResolved.set(false);
		impersonating.set(false);
		setLocale('en');
		vi.unstubAllGlobals();
	});

	it('shows an unavailable queue without claiming it is empty, offering decisions or making requests', async () => {
		const requests = stubFetchRoutes([]);
		await openPage();
		expect(screen.getByRole('heading', { level: 1, name: 'Supervision review' })).toHaveClass('sr-only');
		expect(screen.getByText(/Read-only preview/)).toHaveAttribute('role', 'status');
		expect(screen.getByRole('alert')).toHaveTextContent(/^$/);
		expect(within(queue()).getByRole('status')).toHaveTextContent('Review queue unavailable.');
		expect(screen.queryByText('No messages are waiting for review.')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(requests).not.toHaveBeenCalled();
	});

	it('keeps the heading and live regions through discovery, reauthentication and denial', async () => {
		sessionResolved.set(false);
		await openPage();
		const heading = screen.getByRole('heading', { level: 1 });
		const status = screen.getByRole('status', { name: '' });
		const alert = screen.getByRole('alert');
		expect(screen.getByRole('status', { name: /Checking access/ })).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent(/^$/);
		expect(alert).toHaveTextContent(/^$/);
		expect(screen.queryByRole('region')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(queue()).toBeVisible();
		expect(status).toHaveTextContent('Read-only preview');
		expect(screen.queryByRole('status', { name: /Checking access/ })).toBeNull();

		authInitializing.set(true);
		await tick();
		expect(screen.getByRole('status', { name: /Checking access/ })).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('region')).toBeNull();
		expect(status).toHaveTextContent(/^$/);
		expect(alert).toHaveTextContent(/^$/);

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it('denies a direct visit without a discovery username even when both grants are present', async () => {
		await renderAsUser(Page, {}, { isAdmin: true, accountType: 'member' }, {
			capabilities: capabilities(['mail'], ['compliance.write'])
		});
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
		['different user', () => jmapSession.update(session => session && { ...session, username: 'other@example.test' })]
	] as const)('withdraws the queue on %s', async (_, revoke) => {
		await openPage();
		expect(queue()).toBeVisible();
		revoke();
		await tick();
		expectDenied();
	});

	it.each([
		{ consoles: ['system'], permissions: ['compliance.write'] },
		{ consoles: [], permissions: ['compliance.write'] },
		{ consoles: ['mail'], permissions: [] },
		{ consoles: ['mail', 'system'], permissions: ['compliance.read'] }
	])('requires both grants for $consoles with $permissions', async ({ consoles, permissions }) => {
		await openPage();
		expect(queue()).toBeVisible();
		jmapSession.update(session => session && { ...session, capabilities: capabilities(consoles, permissions) });
		await tick();
		expectDenied();
	});

	it('denies a login already revoked before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores a stale abort, withdraws on the current abort and admits a fresh login', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		await openPage();
		signal.mockReturnValue(current.signal);
		authGeneration.update(generation => generation + 1);
		await tick();
		const panel = queue();
		previous.abort();
		await tick();
		expect(queue()).toBe(panel);
		current.abort();
		await tick();
		expectDenied();

		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(generation => generation + 1);
		await tick();
		expect(queue()).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent(/^$/);
	});

	it.each([
		['account switch', () => user.update(actor => actor && { ...actor, userId: 2 })],
		['auth rotation', () => authGeneration.update(generation => generation + 1)],
		['discovery refresh', () => jmapSession.update(session => session)]
	] as const)('remounts the queue after %s even when grants match', async (_, rotate) => {
		await openPage();
		const previous = queue();
		rotate();
		await tick();
		expect(previous).not.toBeInTheDocument();
		expect(queue()).toBeVisible();
	});

	it.each([
		['zh', '监督审核', '只读预览', '监督审核队列', '审核队列不可用。', '无权', '返回应用列表', '正在检查访问权限…'],
		['de', 'Aufsichtsprüfung', 'Schreibgeschützte Vorschau', 'Warteschlange für die Aufsichtsprüfung',
			'Warteschlange nicht verfügbar.', 'keinen Zugriff', 'Zurück zu den Apps', 'Zugriff wird geprüft…']
	] as const)('updates the page and panel in place in %s', async (language, title, preview, label, unavailable, denied, back, checking) => {
		await openPage();
		const panel = queue();
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1, name: title })).toHaveClass('sr-only');
		expect(screen.getByText(preview, { exact: false })).toBeVisible();
		expect(screen.getByRole('region', { name: label })).toBe(panel);
		expect(within(panel).getByRole('status')).toHaveTextContent(unavailable);
		impersonating.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		expect(screen.getByRole('link', { name: back })).toHaveAttribute('href', '/apps');
		expect(screen.queryByRole('region')).toBeNull();
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status', { name: checking })).toHaveAttribute('aria-busy', 'true');
	});
});
