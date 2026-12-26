import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/office/XlsxSparklineBudgetPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/office/excel/sparkline-budget';
const member = { userId: 1, accountType: 'member' } as const;
const openPage = () => renderAsUser(Page, {}, member, {
	effectiveCapabilities: { apps: { drive: true }, features: {} }
});
const panel = () => screen.getByRole('region', { name: 'Sparkline limits' });
const heading = () => screen.getByRole('heading', { level: 1 });
const control = () => screen.getByRole('link');

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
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
	it('keeps one heading and persistent live regions through discovery and revocation', async () => {
		sessionResolved.set(false);
		const { container } = await openPage();
		const title = heading();
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(title).toHaveAccessibleName('Excel sparkline limits');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title).not.toHaveClass('sr-only');
		expect(status).toHaveAttribute('aria-atomic', 'true');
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
		expect(status).toBeEmptyDOMElement();
		expect(alert).toBeEmptyDOMElement();
		const focused = control();
		focused.focus();
		expect(focused).toHaveFocus();
		jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { drive: false }, features: {} }
		});
		await tick();
		expect(original).not.toBeInTheDocument();
		expectDenied();
		expect(heading()).toBe(title);
		expect(title).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it('mounts only an unavailable snapshot, with no actions or fabricated results', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		await openPage();
		expect(renderPanel).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ summary: null }));
		expect(within(panel()).getByRole('status')).toHaveTextContent('Sparkline limits and external reference checks are unavailable.');
		expect(panel().querySelector('button, form, dl, ul, meter')).toBeNull();
		expect(screen.getByRole('link', { name: 'Back to Drive' })).toHaveAttribute('href', '/drive');
	});

	it.each([
		['missing capabilities', undefined],
		['unrelated grant', { apps: { mail: true }, features: {} }],
		['non-boolean grant', { apps: { drive: 'true' }, features: {} }],
		['inherited grant', { apps: Object.create({ drive: true }), features: {} }],
		['array grant', { apps: Object.assign([], { drive: true }), features: {} }]
	] as const)('denies a direct visit with %s', async (_, effectiveCapabilities) => {
		await renderAsUser(Page, {}, member, { effectiveCapabilities });
		expectDenied();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['unknown account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['missing discovery', () => jmapSession.set(null)],
		['impersonation', () => impersonating.set(true)]
	] as const)('withdraws the panel on %s', async (_, revoke) => {
		await openPage();
		control().focus();
		revoke();
		await tick();
		expectDenied();
		expect(heading()).toHaveFocus();
	});

	it('withholds content during authentication without taking outside focus', async () => {
		const { container } = await openPage();
		const outside = document.createElement('button');
		container.append(outside);
		outside.focus();
		authInitializing.set(true);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(outside).toHaveFocus();
		authInitializing.set(false);
		await tick();
		expect(panel()).toBeVisible();
		expect(outside).toHaveFocus();
	});

	it('retires the panel and abort listener on each owner change and unmount', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await openPage();
		function lifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(n => n + 1),
			() => jmapSession.update(s => s && { ...s })
		]) {
			const original = panel();
			const listener = lifetime();
			expect(listener?.aborted).toBe(false);
			control().focus();
			change();
			await tick();
			expect(listener?.aborted).toBe(true);
			expect(original).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
			expect(heading()).toHaveFocus();
		}
		const listener = lifetime();
		expect(listener?.aborted).toBe(false);
		unmount();
		expect(listener?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and closes on current logout until a fresh login', async () => {
		const old = new AbortController();
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		signal.mockReturnValue(active.signal);
		authGeneration.update(n => n + 1);
		await tick();
		const replacement = panel();
		const focused = control();
		focused.focus();
		old.abort();
		await tick();
		expect(panel()).toBe(replacement);
		expect(focused).toHaveFocus();
		active.abort();
		await tick();
		expectDenied();
		expect(heading()).toHaveFocus();
		jmapSession.update(s => s && { ...s });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(heading()).toHaveFocus();
	});

	it.each([
		['en', 'Excel sparkline limits', 'Sparkline limits',
			'Sparkline limits and external reference checks are unavailable.', 'You'],
		['zh', 'Excel 迷你图限制', '迷你图限制',
			'暂时无法检查迷你图限制和外部引用。', '您'],
		['de', 'Grenzwerte für Sparklines in Excel', 'Grenzwerte für Sparklines',
			'Grenzwerte für Sparklines und externe Verweise können derzeit nicht geprüft werden.', 'Sie']
	] as const)('localizes the page in %s without remounting or moving focus', async (language, title, name, unavailable, formal) => {
		await openPage();
		const original = panel();
		const focused = control();
		focused.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading()).toHaveAccessibleName(title);
		expect(heading().closest('[lang]')).toHaveAttribute('lang', language);
		expect(i18n.t('shell.page.office_excel_sparkline_budget')).toBe(title);
		expect(pageTitle(path)).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(original).toHaveAttribute('lang', language);
		expect(within(original).getByRole('status')).toHaveTextContent(unavailable);
		expect(focused).toHaveAccessibleName(i18n.t('shell.back_to_drive'));
		expect(focused).toHaveFocus();

		impersonating.set(true);
		await tick();
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		expect(heading()).toHaveFocus();
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(i18n.t('shell.checking_access'));
		expect(screen.queryByRole('link')).toBeNull();
	});

	it('isolates the heading and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) => key === 'shell.page.office_excel_sparkline_budget'
			? 'A\u0000\u0085\u200b\u202e\u2067\u2028\u2029\ufeffB' : translate(key, params));
		await openPage();
		expect(heading().querySelector('bdi[dir="auto"]')?.textContent).toBe('AB');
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
		expect(style('.sparkline-budget-page')).toMatchObject({ minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)' });
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible'
		});
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-1)'
		});
		expect(style('a:hover')?.borderColor).toBe('var(--text-primary)');
		const forced = '(forced-colors: active)';
		expect(style('a', forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		expect(style('a:hover', forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('p[role="alert"]', forced)?.color).toMatch(/^CanvasText$/i);
		for (const focus of ['h1:focus-visible', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
