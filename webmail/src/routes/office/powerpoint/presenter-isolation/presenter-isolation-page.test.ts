import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/office/PptxPresenterIsolationPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/office/powerpoint/presenter-isolation';
const en = {
	title: 'PowerPoint audience view privacy', panel: 'Audience view privacy',
	message: 'Privacy checks are unavailable. Please keep the audience screen blank.',
	checking: 'Checking access…',
	denied: 'You cannot view this page with this account.',
	link: 'Go to Drive'
};
const copy = {
	en,
	zh: {
		title: 'PowerPoint 观众视图隐私检查', panel: '观众视图隐私检查',
		message: '暂时无法检查隐私。请您暂时将观众屏幕设为黑屏。',
		checking: '正在检查访问权限…',
		denied: '您无法使用此账户查看此页面。',
		link: '转到云盘'
	},
	de: {
		title: 'Datenschutz in der PowerPoint-Publikumsansicht', panel: 'Datenschutz in der Publikumsansicht',
		message: 'Die Datenschutzprüfungen sind nicht verfügbar. Lassen Sie den Bildschirm für das Publikum schwarz.',
		checking: 'Zugriff wird geprüft…',
		denied: 'Sie können diese Seite mit diesem Konto nicht aufrufen.',
		link: 'Zu Drive'
	}
} satisfies Record<i18n.Locale, typeof en>;

const account = { userId: 1, accountType: 'member', email: 'member@example.test', isAdmin: false } as const;
const session = {
	username: account.email,
	effectiveCapabilities: { apps: { drive: true }, features: {} }
};
const openPage = () => renderAsUser(Page, {}, account, session);

function expectDenied(labels = en) {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(labels.denied);
	expect(screen.queryByRole('link')).toBeNull();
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
	authGeneration.set(0);
	impersonating.set(false);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe(path, () => {
	it('keeps one heading and persistent live regions through discovery, reauthentication and sign-out', async () => {
		sessionResolved.set(false);
		const signal = vi.spyOn(login, 'mailLoginSignal');
		const { container } = await openPage();
		const heading = screen.getByRole('heading', { level: 1, name: en.title });
		expect(heading).toHaveAttribute('tabindex', '-1');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(en.checking);
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(signal).not.toHaveBeenCalled();

		sessionResolved.set(true);
		await tick();
		const panel = screen.getByRole('region', { name: en.panel });
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(screen.getAllByRole('status')).toContain(status);
		expect(status).toBeEmptyDOMElement();
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();
		within(panel).getByRole('heading', { level: 2 }).focus();
		authInitializing.set(true);
		await tick();
		expect(heading).toHaveFocus();
		expect(panel).not.toBeInTheDocument();
		expect(status).toHaveTextContent(en.checking);

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it('passes a null report without inventing data or enabling actions', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		expect(renderPanel).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ report: null }));
		const panel = screen.getByRole('region', { name: en.panel });
		expect(within(panel).getByRole('status')).toHaveTextContent(en.message);
		expect(container).not.toHaveTextContent(account.email);
		expect(panel.querySelector('dl, strong')).toBeNull();
		const tips = within(panel).getByRole('button', { name: 'Show sharing tips' });
		expect(tips).toBeDisabled();
		expect(tips).toHaveAttribute('aria-expanded', 'false');
	});

	it.each([
		['unknown account type', { accountType: undefined }, {}],
		['guest account', { accountType: 'guest' }, {}],
		['guest session', {}, { isGuest: true }],
		['missing capabilities', {}, { effectiveCapabilities: undefined }],
		['unrelated grant', {}, { effectiveCapabilities: { apps: { calendar: true }, features: {} } }],
		['inherited grant', {}, { effectiveCapabilities: { apps: Object.create({ drive: true }), features: {} } }],
		['non-boolean grant', {}, { effectiveCapabilities: { apps: { drive: 'true' }, features: {} } }]
	] as const)('denies a direct visit before observing the login for %s', async (_, actor, discovery) => {
		const signal = vi.spyOn(login, 'mailLoginSignal');
		await renderAsUser(Page, {}, { ...account, ...actor }, { ...session, ...discovery });
		expectDenied();
		expect(signal).not.toHaveBeenCalled();
	});

	it.each([
		['removed user', () => user.set(null)],
		['impersonation', () => impersonating.set(true)],
		['missing session', () => jmapSession.set(null)],
		['revoked drive access', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { drive: false }, features: {} }
		})]
	] as const)('withdraws the panel on %s without taking outside focus', async (_, revoke) => {
		const { container } = await openPage();
		const outside = container.appendChild(document.createElement('button'));
		outside.focus();
		expect(screen.getByRole('region')).toBeVisible();
		revoke();
		await tick();
		expectDenied();
		expect(outside).toHaveFocus();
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
			const previous = screen.getByRole('region');
			const control = within(previous).getByRole('heading', { level: 2 });
			control.focus();
			expect(control).toHaveFocus();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(heading).toHaveFocus();
			expect(screen.getByRole('region')).toBeVisible();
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
		const replacement = screen.getByRole('region');
		const control = within(replacement).getByRole('heading', { level: 2 });
		control.focus();
		previous.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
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
		expect(screen.getByRole('region')).toBeVisible();
	});

	it.each(['en', 'zh', 'de'] as const)('localizes all states in %s without replacing focused content', async language => {
		await openPage();
		const panel = screen.getByRole('region');
		const control = screen.getByRole('link');
		control.focus();
		i18n.setLocale(language);
		await tick();
		const labels = copy[language];
		const heading = screen.getByRole('heading', { level: 1, name: labels.title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(pageTitle(path)).toBe(labels.title + ' · Setjoin');
		expect(screen.getByRole('region', { name: labels.panel })).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(within(panel).getByRole('status')).toHaveTextContent(labels.message);
		expect(control).toHaveAccessibleName(labels.link);
		expect(control).toHaveAttribute('href', '/drive');
		expect(control).toHaveFocus();

		impersonating.set(true);
		await tick();
		expectDenied(labels);
		expect(heading).toHaveFocus();
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(labels.checking);
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		expect(screen.queryByRole('link')).toBeNull();
		expect(heading).toHaveFocus();
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) =>
			key === 'shell.page.office_powerpoint_presenter_isolation' ? 'A\u0000\u0085\u202e\u2066\u2028\u2029B' : translate(key, params));
		await openPage();
		const title = screen.getByRole('heading', { level: 1 }).querySelector('bdi');
		expect(title).toHaveAttribute('dir', 'auto');
		expect(title?.textContent).toBe('AB');
	});

	it('reveals focused headings and keeps wrapping touch targets visible in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible'
		});
		expect(style('a')).toMatchObject({
			display: 'inline-flex', minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-1)', paddingBlock: 'var(--space-1)'
		});
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		const forced = '(forced-colors: active)';
		expect(style('a', forced)).toMatchObject({ borderColor: 'buttonborder', boxShadow: 'none' });
		expect(style('a:hover', forced)?.borderColor).toBe('highlight');
		for (const focus of ['h1:focus-visible', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
