import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/admin/ExchangeHybridCoexistencePanel.svelte';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const email = 'operator@example.test';
const admin = { email, userId: 1, isAdmin: true, accountType: 'member' } as const;

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

const session = { username: email, capabilities: capabilities(['mail'], ['mail.pipeline']) };
const openPage = () => renderAsUser(Page, {}, admin, session);
const panel = () => screen.getByRole('region', { name: 'Exchange hybrid coexistence' });

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('link', { name: 'Back to apps' })).toHaveAttribute('href', '/apps');
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('You do not have access to Exchange hybrid coexistence in this session.');
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	authGeneration.set(0);
	impersonating.set(false);
	setLocale('en');
	expect(requests).toBe(0);
});

describe('/admin/hybrid-coexistence', () => {
	it('keeps the heading and live regions through discovery and grant revocation', async () => {
		sessionResolved.set(false);
		const { container } = await openPage();
		const heading = screen.getByRole('heading', { level: 1, name: 'Exchange hybrid coexistence' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(heading.querySelector('bdi')).toHaveAttribute('dir', 'auto');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const original = panel();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(screen.getAllByRole('status')).toContain(status);
		expect(status).toHaveTextContent('Read-only preview');
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();
		const control = within(panel()).getByRole('status');
		control.focus();
		expect(control).toHaveFocus();

		jmapSession.update(current => current && { ...current, capabilities: capabilities(['mail'], []) });
		await tick();
		expect(original).not.toBeInTheDocument();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(heading).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['missing account type', { accountType: undefined }, {}],
		['guest account', { accountType: 'guest' }, {}],
		['guest session', {}, { isGuest: true }],
		['non-admin member', { isAdmin: false }, {}],
		['missing discovery username', {}, { username: undefined }],
		['blank discovery username', {}, { username: '' }],
		['another account', {}, { username: 'other@example.test' }],
		['missing mail console', {}, { capabilities: capabilities(['system'], ['mail.pipeline']) }],
		['missing pipeline permission', {}, { capabilities: capabilities(['mail'], ['exchange.assessment.read']) }]
	] as const)('denies a direct visit for %s', async (_, account, discovery) => {
		await renderAsUser(Page, {}, { ...admin, ...account }, { ...session, ...discovery });
		expectDenied();
	});

	it('moves focus from the denied link to the heading when impersonation ends', async () => {
		impersonating.set(true);
		await openPage();
		expectDenied();
		const back = screen.getByRole('link');
		back.focus();
		expect(back).toHaveFocus();
		impersonating.set(false);
		await tick();
		expect(panel()).toBeVisible();
		expect(back).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
	});

	it('withholds content during authentication and denies sign-out without taking outside focus', async () => {
		const { container } = await openPage();
		const outside = document.createElement('button');
		container.append(outside);
		outside.focus();
		authInitializing.set(true);
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(outside).toHaveFocus();

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(outside).toHaveFocus();
	});

	it('passes null batches and plan and keeps the preview unavailable', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		expect(renderPanel).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ batches: null, plan: null }));
		expect(screen.getByText('Read-only preview. You cannot start migrations or change the MX destination here.'))
			.toHaveAttribute('role', 'status');
		expect(within(panel()).getByRole('status')).toHaveTextContent('Migration batches are unavailable.');
		expect(container).not.toHaveTextContent('No migration batches are scheduled.');
		expect(container.querySelector('ol, dl, button, dialog, a')).toBeNull();
	});

	it('returns focus to the heading and retires the listener on owner changes', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await openPage();
		const heading = screen.getByRole('heading', { level: 1 });
		function listenerLifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(value => value + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const previous = panel();
			const control = within(panel()).getByRole('status');
			control.focus();
			expect(control).toHaveFocus();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(heading).toHaveFocus();
			expect(panel()).toBeVisible();
		}
		const lifetime = listenerLifetime();
		expect(lifetime?.aborted).toBe(false);
		unmount();
		expect(lifetime?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and closes on current logout until a fresh login', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		await openPage();
		signal.mockReturnValue(current.signal);
		authGeneration.update(value => value + 1);
		await tick();
		const replacement = panel();
		const control = within(panel()).getByRole('status');
		control.focus();
		previous.abort();
		await tick();
		expect(panel()).toBe(replacement);
		expect(control).toHaveFocus();
		current.abort();
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
		jmapSession.update(session => session && { ...session });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
	});

	it.each([
		['zh', 'Exchange 混合共存', '只读预览。您无法在此启动迁移或更改 MX 目标。', '迁移批次暂不可用。',
			'您在当前会话中无权查看 Exchange 混合共存设置。', '返回应用列表', '正在检查访问权限…'],
		['de', 'Exchange im Hybridbetrieb', 'Schreibgeschützte Vorschau. Sie können hier keine Migrationen starten oder das MX-Ziel ändern.',
			'Die Migrationswellen sind nicht verfügbar.', 'Sie haben in dieser Sitzung keinen Zugriff auf den Exchange-Hybridbetrieb.',
			'Zurück zu den Apps', 'Zugriff wird geprüft…']
	] as const)('keeps focus through %s and localizes preview, denial and discovery', async (language, title, preview, message, denied, link, checking) => {
		await openPage();
		const original = panel();
		const status = within(original).getByRole('status');
		status.focus();
		expect(status).toHaveFocus();
		setLocale(language);
		await tick();
		const heading = screen.getByRole('heading', { level: 1, name: title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(screen.getByRole('region', { name: title })).toBe(original);
		expect(screen.getByText(preview)).toHaveAttribute('role', 'status');
		expect(status).toHaveTextContent(message);
		expect(status).toHaveFocus();

		impersonating.set(true);
		await tick();
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		expect(screen.getByRole('link', { name: link })).toHaveAttribute('href', '/apps');
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(checking);
		expect(screen.queryByRole('link')).toBeNull();
	});

	it('keeps a wrapping touch target and visible focus in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', clipPath: 'none', height: 'auto', width: 'auto', overflow: 'visible'
		});
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal'
		});
		const forced = '(forced-colors: active)';
		expect(style('a', forced)).toMatchObject({
			paddingInline: 'var(--space-1)', borderColor: 'buttonborder', boxShadow: 'none'
		});
		for (const focus of ['h1:focus-visible', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
