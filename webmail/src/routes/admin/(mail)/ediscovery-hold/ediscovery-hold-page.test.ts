import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/admin/EdiscoveryHoldCapPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/admin/ediscovery-hold';
const titleKey = 'shell.page.admin_ediscovery_hold';
const heading = () => screen.getByRole('heading', { level: 1 });

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

function openPage(overrides: Record<string, unknown> = {}) {
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member', isAdmin: true, email: 'admin@example.test' }, {
		username: 'admin@example.test',
		capabilities: capabilities(['mail'], ['compliance.write']),
		effectiveCapabilities: { apps: { mail: true }, features: {} },
		...overrides
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
	const link = screen.getByRole('link');
	expect(link).toHaveAttribute('href', '/apps');
	expect(link).toHaveAccessibleName(i18n.t('shell.back_to_apps'));
	expect(link).toHaveAccessibleDescription(i18n.t('shell.page_access_denied'));
}

async function replaceFocusedView(change: () => void) {
	const focused = screen.queryByRole('link') ?? within(screen.getByRole('region')).getByRole('heading');
	const target = heading();
	focused.focus();
	expect(focused).toHaveFocus();
	const blur = vi.fn(() => focused.isConnected);
	focused.addEventListener('blur', blur, { once: true });
	change();
	await tick();
	expect(blur).toHaveReturnedWith(true);
	expect(focused).not.toBeInTheDocument();
	expect(heading()).toBe(target);
	expect(target).toHaveFocus();
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	impersonating.set(false);
	authGeneration.set(0);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe(path, () => {
	it('keeps one heading and stable announcements through discovery, reauthentication and logout', async () => {
		sessionResolved.set(false);
		const mount = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		const title = heading();
		expect(title).toHaveAccessibleName('eDiscovery legal holds');
		expect(title).toHaveClass('sr-only');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title.parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('eDiscovery legal holds · Admin · Setjoin');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(status.closest('[aria-busy="true"]')).toBeNull();
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-busy="true"] [aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
		expect(mount).not.toHaveBeenCalled();

		sessionResolved.set(true);
		await tick();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(container.querySelector('[aria-busy="false"]')).toContainElement(screen.getByRole('region'));
		expect(status).toHaveTextContent(i18n.t('shell.admin_ediscovery_hold_hint'));
		expect(alert).toBeEmptyDOMElement();
		expect(mount).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ report: null }));
		const panel = screen.getByRole('region', { name: 'eDiscovery legal holds' });
		expect(within(panel).getByRole('status')).toHaveTextContent('Hold counts are unavailable. Please try again later.');
		expect(panel.querySelector('button, form, dl, ul, table, time, h3, [role="timer"]')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		await replaceFocusedView(() => authInitializing.set(true));
		expect(panel).not.toBeInTheDocument();
		expect(status).toHaveTextContent('Checking access…');
		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(heading()).toBe(title);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['missing capabilities', undefined],
		['disabled mail', { mail: false }],
		['missing app', { tasks: true }],
		['non-boolean grant', { mail: 'true' }],
		['inherited grant', Object.create({ mail: true })],
		['array grant', Object.assign([], { mail: true })]
	] as const)('rejects a direct visit with %s', async (_, apps) => {
		const mount = vi.spyOn(panelModule, 'default');
		await openPage({ effectiveCapabilities: apps && { apps, features: {} } });
		expectDenied();
		expect(mount).not.toHaveBeenCalled();
	});

	it.each([
		['missing username', { username: undefined }],
		['malformed guest flag', { isGuest: 'false' }],
		['missing admin grants', { capabilities: {} }],
		['unrelated permissions', { capabilities: capabilities(['mail'], ['compliance.read', 'mail.export', 'audit.export', 'mail.security']) }]
	] as const)('never mounts for %s', async (_, overrides) => {
		const mount = vi.spyOn(panelModule, 'default');
		await openPage(overrides);
		expectDenied();
		expect(mount).not.toHaveBeenCalled();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['lost admin role', () => user.update(u => u && { ...u, isAdmin: false })],
		['blank username', () => jmapSession.update(s => s && { ...s, username: '' })],
		['different actor', () => jmapSession.update(s => s && { ...s, username: 'other@example.test' })],
		['wrong console', () => jmapSession.update(s => s && {
			...s, capabilities: capabilities(['system'], ['compliance.write'])
		})],
		['wrong permission', () => jmapSession.update(s => s && {
			...s, capabilities: capabilities(['mail'], ['mail.pipeline'])
		})],
		['revoked mail grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { mail: false }, features: {} }
		})]
	] as const)('withdraws the panel and moves focus before disconnection on %s', async (_, revoke) => {
		await openPage();
		expect(screen.getByRole('region')).toBeVisible();
		await replaceFocusedView(revoke);
		expectDenied();
	});

	it('returns focus from the denial link before access is restored', async () => {
		impersonating.set(true);
		await openPage();
		expectDenied();
		const back = screen.getByRole('link');
		back.focus();
		i18n.setLocale('de');
		await tick();
		expect(back).toHaveAccessibleName(i18n.t('shell.back_to_apps'));
		expect(back).toHaveFocus();
		await replaceFocusedView(() => impersonating.set(false));
		expect(screen.getByRole('region')).toBeVisible();
	});

	it('remounts on actor, auth and session replacement and disposes each abort listener', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount, container } = await openPage();
		function lifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(n => n + 1),
			() => jmapSession.update(s => s && { ...s })
		]) {
			const old = screen.getByRole('region');
			const signal = lifetime();
			expect(signal?.aborted).toBe(false);
			await replaceFocusedView(change);
			expect(signal?.aborted).toBe(true);
			expect(old).not.toBeInTheDocument();
			expect(screen.getByRole('region')).toBeVisible();
		}
		const outside = container.appendChild(document.createElement('button'));
		outside.focus();
		authGeneration.update(n => n + 1);
		await tick();
		expect(outside).toHaveFocus();
		const signal = lifetime();
		expect(signal?.aborted).toBe(false);
		unmount();
		expect(signal?.aborted).toBe(true);
	});

	it('rejects an already ended login', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and requires a new login after the active one ends', async () => {
		const old = new AbortController();
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		signal.mockReturnValue(active.signal);
		authGeneration.update(n => n + 1);
		await tick();
		const replacement = screen.getByRole('region');
		const focused = within(replacement).getByRole('heading');
		focused.focus();
		old.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
		expect(focused).toHaveFocus();
		await replaceFocusedView(() => active.abort());
		expectDenied();
		jmapSession.update(s => s && { ...s });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.getByRole('region')).toBeVisible();
	});

	it.each([
		['en', 'eDiscovery legal holds', 'Hold counts are unavailable. Please try again later.', 'You',
			'This view is read-only. You cannot place or release holds here.'],
		['zh', '电子取证案件的诉讼保留', '暂时无法获取保留统计信息。请您稍后再试。', '您',
			'此页面为只读。您无法在此设置或解除诉讼保留。'],
		['de', 'Rechtliche Sperren in eDiscovery', 'Die Sperrstatistik ist nicht verfügbar. Versuchen Sie es später erneut.', 'Sie',
			'Diese Ansicht ist schreibgeschützt. Sie können hier keine Sperren einrichten oder aufheben.']
	] as const)('localizes the view in %s without replacing focused content', async (language, title, message, formal, hint) => {
		await openPage();
		const panel = screen.getByRole('region');
		const focused = within(panel).getByRole('heading');
		focused.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading().parentElement).toHaveAttribute('lang', language);
		expect(heading()).toHaveAccessibleName(title);
		expect(i18n.t(titleKey)).toBe(title);
		expect(pageTitle(path)).toBe(title + ' · ' + i18n.t('app.admin') + ' · Setjoin');
		expect(screen.getByRole('region', { name: title })).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(within(panel).getByRole('status')).toHaveTextContent(message);
		expect(screen.getByText(hint)).toHaveAttribute('role', 'status');
		expect(focused).toHaveFocus();
		await replaceFocusedView(() => impersonating.set(true));
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(i18n.t('shell.checking_access'));
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) => key === titleKey
			? 'A\u0000\u0085\u034f\u200b\u202e\u2066\u2028\u2029\ufeffB' : translate(key, params));
		await openPage();
		expect(heading().querySelector('bdi[dir="auto"]')?.textContent).toBe('AB');
	});

	it('reveals programmatic focus, preserves contrast and keeps a wrapping touch target', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		const layout = style('.ediscovery-hold-page');
		expect(layout?.minWidth).toMatch(/^0(?:px)?$/);
		expect(layout?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible',
			margin: '0 0 var(--space-3)', fontSize: 'var(--text-xl)'
		});
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('a')).toMatchObject({
			display: 'inline-flex', minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-1)', paddingBlock: 'var(--space-1)'
		});
		expect(style('a')?.border).toContain('var(--text-caption)');
		expect(style('a:hover')?.borderColor).toBe('var(--text-primary)');
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		expect(style('p[role="alert"]', forced)?.color.toLowerCase()).toBe('canvastext');
		expect(style('a', forced)?.borderColor.toLowerCase()).toBe('buttonborder');
		expect(style('a:hover', forced)?.borderColor.toLowerCase()).toBe('highlight');
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, normal)?.outline).toBe('none');
			expect(style(focus, normal)?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
