import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/admin/MailflowLoopDepthPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/admin/mailflow-loop-depth';
const en = {
	title: 'Transport rule loop prevention',
	hint: 'This view is read-only. You cannot change transport rules here.',
	message: 'The loop prevention report is unavailable. Please try again later.',
	checking: 'Checking access…',
	denied: 'You cannot view this page with this account.',
	link: 'Back to apps'
};
const copy = {
	en,
	zh: {
		title: '传输规则循环防护',
		hint: '此页面为只读。您无法在此更改传输规则。',
		message: '暂时无法获取循环防护报告。请您稍后再试。',
		checking: '正在检查访问权限…',
		denied: '您无法使用此账户查看此页面。',
		link: '返回应用列表'
	},
	de: {
		title: 'Schleifenschutz für Transportregeln',
		hint: 'Diese Ansicht ist schreibgeschützt. Sie können hier keine Transportregeln ändern.',
		message: 'Der Bericht zum Schleifenschutz ist nicht verfügbar. Versuchen Sie es später erneut.',
		checking: 'Zugriff wird geprüft…',
		denied: 'Sie können diese Seite mit diesem Konto nicht aufrufen.',
		link: 'Zurück zu den Apps'
	}
} satisfies Record<i18n.Locale, typeof en>;

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

const account = { userId: 1, accountType: 'member', email: 'member@example.test', isAdmin: true } as const;
const session = {
	username: account.email,
	capabilities: capabilities(['mail'], ['mail.pipeline']),
	effectiveCapabilities: { apps: { mail: true }, features: {} }
};
const openPage = () => renderAsUser(Page, {}, account, session);

function expectDenied(labels = en) {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(labels.denied);
	const back = screen.getByRole('link', { name: labels.link });
	expect(back).toHaveAttribute('href', '/apps');
	expect(back).toHaveAccessibleDescription(labels.denied);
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
		expect(heading).toHaveClass('sr-only');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(en.checking);
		expect(status.closest('[aria-busy="true"]')).toBeNull();
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		const skeleton = container.querySelector('[aria-hidden="true"] > .sj-skeleton');
		expect(skeleton).toBeVisible();
		expect(skeleton?.parentElement?.parentElement).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(signal).not.toHaveBeenCalled();

		sessionResolved.set(true);
		await tick();
		const panel = screen.getByRole('region', { name: en.title });
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(panel.closest('[aria-busy]')).toHaveAttribute('aria-busy', 'false');
		expect(screen.getAllByRole('status')).toContain(status);
		expect(status).toHaveTextContent(en.hint);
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

	it('passes report as null without enabling actions or inventing results', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		expect(renderPanel).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ report: null }));
		const panel = screen.getByRole('region', { name: en.title });
		expect(within(panel).getByRole('status')).toHaveTextContent(en.message);
		expect(container).not.toHaveTextContent(account.email);
		expect(within(panel).getByRole('status')).toHaveAttribute('aria-atomic', 'true');
		expect(panel.querySelector('dl, ul, table, button, form, meter')).toBeNull();
		expect(renderPanel.mock.calls[0][1].onRefresh).toBeUndefined();
		expect(screen.queryByRole('link')).toBeNull();
	});

	it.each([
		['unknown account type', { accountType: undefined }, {}],
		['guest account', { accountType: 'guest' }, {}],
		['guest session', {}, { isGuest: true }],
		['malformed guest flag', {}, { isGuest: 'false' }],
		['non-admin', { isAdmin: false }, {}],
		['missing admin grants', {}, { capabilities: {} }],
		['inherited mail capability', {}, { capabilities: Object.create(session.capabilities) }],
		['inherited permissions', {}, { capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: Object.assign(Object.create({ permissions: ['mail.pipeline'] }), { consoles: ['mail'] }) }
		} }],
		['array admin record', {}, { capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: Object.assign([], { consoles: ['mail'], permissions: ['mail.pipeline'] }) }
		} }],
		['non-array grants', {}, { capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: 'mail', permissions: 'mail.pipeline' } }
		} }],
		['missing username', {}, { username: undefined }],
		['empty username', {}, { username: '' }],
		['whitespace username', { email: '   ' }, { username: '   ' }],
		['another account', {}, { username: 'other@example.test' }],
		['missing mail console', {}, { capabilities: capabilities(['system'], ['mail.pipeline']) }],
		['unrelated permission', {}, { capabilities: capabilities(['mail'], ['mail.security']) }],
		['missing capabilities', {}, { effectiveCapabilities: undefined }],
		['array capabilities', {}, { effectiveCapabilities: Object.assign([], { apps: { mail: true } }) }],
		['inherited apps', {}, { effectiveCapabilities: Object.create({ apps: { mail: true } }) }],
		['array grant', {}, { effectiveCapabilities: { apps: Object.assign([], { mail: true }), features: {} } }],
		['disabled grant', {}, { effectiveCapabilities: { apps: { mail: false }, features: {} } }],
		['unrelated grant', {}, { effectiveCapabilities: { apps: { calendar: true }, features: {} } }],
		['inherited grant', {}, { effectiveCapabilities: { apps: Object.create({ mail: true }), features: {} } }],
		['non-boolean grant', {}, { effectiveCapabilities: { apps: { mail: 'true' }, features: {} } }]
	] as const)('denies a direct visit before observing the login for %s', async (_, actor, discovery) => {
		const signal = vi.spyOn(login, 'mailLoginSignal');
		await renderAsUser(Page, {}, { ...account, ...actor }, { ...session, ...discovery });
		expectDenied();
		expect(signal).not.toHaveBeenCalled();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['removed user', () => user.set(null)],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['changed username', () => jmapSession.update(s => s && { ...s, username: 'other@example.test' })],
		['impersonation', () => impersonating.set(true)],
		['missing session', () => jmapSession.set(null)],
		['lost admin status', () => user.update(u => u && { ...u, isAdmin: false })],
		['revoked console', () => jmapSession.update(s => s && { ...s, capabilities: capabilities([], ['mail.pipeline']) })],
		['revoked permission', () => jmapSession.update(s => s && { ...s, capabilities: capabilities(['mail'], []) })],
		['revoked mail access', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { mail: false }, features: {} }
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
			const connected: boolean[] = [];
			control.addEventListener('blur', () => connected.push(control.isConnected));
			control.focus();
			expect(control).toHaveFocus();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(connected).toEqual([true]);
			expect(control.isConnected).toBe(false);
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
		const connected: boolean[] = [];
		control.addEventListener('blur', () => connected.push(control.isConnected));
		control.focus();
		previous.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
		expect(control).toHaveFocus();
		current.abort();
		await tick();
		expect(connected).toEqual([true]);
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
		const control = within(panel).getByRole('heading', { level: 2 });
		control.focus();
		i18n.setLocale(language);
		await tick();
		const labels = copy[language];
		const heading = screen.getByRole('heading', { level: 1, name: labels.title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(i18n.t('shell.page.admin_mailflow_loop_depth')).toBe(labels.title);
		expect(pageTitle(path)).toBe(labels.title + ' · ' + i18n.t('app.admin') + ' · Setjoin');
		expect(screen.getByRole('region', { name: labels.title })).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(within(panel).getByRole('status')).toHaveTextContent(labels.message);
		expect(screen.getByText(labels.hint)).toHaveAttribute('role', 'status');
		expect(control).toHaveFocus();

		impersonating.set(true);
		await tick();
		expectDenied(labels);
		expect(heading).toHaveFocus();
		const back = screen.getByRole('link');
		const connected: boolean[] = [];
		back.addEventListener('blur', () => connected.push(back.isConnected));
		back.focus();
		i18n.setLocale('en');
		await tick();
		expect(back).toHaveFocus();
		expect(back).toHaveAccessibleName(en.link);
		expect(connected).toEqual([]);
		i18n.setLocale(language);
		sessionResolved.set(false);
		await tick();
		expect(connected).toEqual([true]);
		expect(screen.getByRole('status')).toHaveTextContent(labels.checking);
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		expect(screen.queryByRole('link')).toBeNull();
		expect(heading).toHaveFocus();
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) =>
			key === 'shell.page.admin_mailflow_loop_depth' ? 'A\u0000\u0085\u034f\u00ad\u180e\u200b\u202e\u2066\u2028\u2029\ufeff\u{e0020}\u034fB' : translate(key, params));
		await openPage();
		const title = screen.getByRole('heading', { level: 1 }).querySelector('bdi');
		expect(title).toHaveAttribute('dir', 'auto');
		expect(title?.textContent).toBe('AB');
		expect(pageTitle(path)).toBe('AB · ' + i18n.t('app.admin') + ' · Setjoin');
	});

	it('keeps the heading visible on focus and the return link usable in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		expect(style('.mailflow-loop-depth-page')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.mailflow-loop-depth-page')?.gridTemplateColumns).toMatch(/^minmax\(0(?:px)?,\s*1fr\)$/);
		expect(source).not.toContain('h1:focus-visible');
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible'
		});
		expect(style('a')).toMatchObject({
			display: 'inline-flex', minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-1)', paddingBlock: 'var(--space-1)'
		});
		expect(style('a')?.getPropertyValue('border')).toBe('1px solid var(--text-caption)');
		expect(style('a:hover')?.borderColor).toBe('var(--text-primary)');
		const forced = '(forced-colors: active)';
		expect(style('a', forced)?.boxShadow).toBe('none');
		expect(style('a', forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		expect(style('a:hover', forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('p[role="alert"]', forced)?.color).toMatch(/^CanvasText$/i);
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.outline).toBe('none');
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
