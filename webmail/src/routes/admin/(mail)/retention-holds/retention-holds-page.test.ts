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
	return renderAsUser(Page, {}, { userId: 1, isAdmin: true, accountType: 'member' }, {
		capabilities: capabilities(['mail'], ['compliance.write'])
	});
}

function expectNoPreview() {
	expect(screen.getByRole('heading', { level: 1 })).toHaveClass('sr-only');
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByText(/Read-only preview/)).toBeNull();
}

describe('/admin/retention-holds', () => {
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

	it('waits for discovery and withdraws the panel during reauthentication', async () => {
		sessionResolved.set(false);
		await openPage();
		expectNoPreview();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');

		sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('region', { name: 'Mailbox holds' })).toBeVisible();

		authInitializing.set(true);
		await tick();
		expectNoPreview();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access');
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['guest account', () => user.update(actor => actor && { ...actor, accountType: 'guest' })],
		['guest session', () => jmapSession.update(session => session && { ...session, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['admin revocation', () => user.update(actor => actor && { ...actor, isAdmin: false })],
		['missing discovery', () => jmapSession.set(null)],
		['different user', () => jmapSession.update(session => session && { ...session, username: 'other@example.test' })]
	] as const)('removes the preview on %s', async (_, revoke) => {
		await openPage();
		expect(screen.getByRole('region', { name: 'Mailbox holds' })).toBeVisible();
		revoke();
		await tick();
		expectNoPreview();
		expect(screen.getByRole('alert')).toHaveTextContent('does not have access');
	});

	it.each([
		['system only', ['system'], []],
		['system with compliance.write', ['system'], ['compliance.write']],
		['mail without compliance.write', ['mail'], []]
	])('allows mail with compliance.write and withdraws the preview for %s', async (_, consoles, permissions) => {
		await openPage();
		expect(screen.getByRole('region', { name: 'Mailbox holds' })).toBeVisible();
		jmapSession.update(session => session && { ...session, capabilities: capabilities(consoles, permissions) });
		await tick();
		expectNoPreview();
		expect(screen.getByRole('alert')).toHaveTextContent('does not have access');
	});

	it('denies a login that was already revoked before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectNoPreview();
		expect(screen.getByRole('alert')).toHaveTextContent('does not have access');
	});

	it('ignores a previous login abort and withdraws immediately when the current login ends', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		const { authUser } = await openPage();
		signal.mockReturnValue(current.signal);
		user.set({ ...authUser, userId: 2 });
		await tick();
		previous.abort();
		await tick();
		expect(screen.getByRole('region', { name: 'Mailbox holds' })).toBeVisible();
		current.abort();
		await tick();
		expectNoPreview();
		expect(screen.getByRole('alert')).toHaveTextContent('does not have access');
	});

	it.each([
		['account switch', () => user.update(actor => actor && { ...actor, userId: 2 })],
		['auth rotation', () => authGeneration.update(generation => generation + 1)],
		['discovery refresh', () => jmapSession.update(session => session)]
	] as const)('remounts the panel with closed disclosures after %s', async (_, rotate) => {
		await openPage();
		const items = () => screen.getByRole('region', { name: 'Recoverable Items' });
		const previous = items();
		within(previous).getByText('Deletions').closest('summary')!.click();
		expect(previous.querySelector('details[open]')).toBeInTheDocument();

		rotate();
		await tick();
		expect(previous).not.toBeInTheDocument();
		expect(items()).toBeVisible();
		expect(items().querySelector('details[open]')).toBeNull();
	});

	it('keeps holds unknown and tags and quota unavailable without a live snapshot', async () => {
		const requests = stubFetchRoutes([]);
		await openPage();
		expect(screen.getByRole('heading', { level: 1, name: 'Mailbox retention and holds' })).toHaveClass('sr-only');
		expect(screen.getByText(/Read-only preview/)).toHaveAttribute('role', 'status');
		const holds = screen.getByRole('region', { name: 'Mailbox holds' });
		expect(within(holds).getAllByText('Unknown')).toHaveLength(2);
		expect(screen.getByRole('region', { name: 'MRM retention policy tags' })).toHaveTextContent('Data unavailable');
		const items = screen.getByRole('region', { name: 'Recoverable Items' });
		expect(within(items).getByRole('status')).toHaveTextContent('Data unavailable');
		expect(screen.queryByRole('meter')).toBeNull();
		expect(requests).not.toHaveBeenCalled();
	});

	it.each([
		['zh', '邮箱保留策略与保留状态', '只读预览', '邮箱保留状态', '未知', '无权查看'],
		['de', 'Aufbewahrung und Sperren für Postfächer', 'Schreibgeschützte Vorschau', 'Postfachsperren', 'Unbekannt', 'keinen Zugriff']
	] as const)('updates the page and panel together in %s', async (language, title, preview, label, unknown, denied) => {
		await openPage();
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1, name: title })).toHaveClass('sr-only');
		expect(screen.getByText(preview, { exact: false })).toBeVisible();
		expect(within(screen.getByRole('region', { name: label })).getAllByText(unknown)).toHaveLength(2);
		impersonating.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		expect(screen.queryByRole('region')).toBeNull();
	});
});
