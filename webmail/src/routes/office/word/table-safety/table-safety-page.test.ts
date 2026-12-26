import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/office/DocxTableSafetyPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/office/word/table-safety';
const titleKey = 'shell.page.office_word_table_safety';
const heading = () => screen.getByRole('heading', { level: 1 });

function openPage(overrides: Record<string, unknown> = {}) {
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member' }, {
		effectiveCapabilities: { apps: { drive: true }, features: {} },
		...overrides
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(heading()).toHaveAccessibleDescription(i18n.t('shell.page_access_denied'));
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
	expect(screen.queryByRole('link')).toBeNull();
}

async function replaceFocusedView(change: () => void) {
	const link = screen.getByRole('link');
	const target = heading();
	link.focus();
	expect(link).toHaveFocus();
	const blur = vi.fn(() => link.isConnected);
	link.addEventListener('blur', blur, { once: true });
	change();
	await tick();
	expect(blur).toHaveReturnedWith(true);
	expect(link).not.toBeInTheDocument();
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
		expect(title).toHaveAccessibleName('Table checks in Word');
		expect(title).toHaveAccessibleDescription('Checking access…');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title.parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('Table checks in Word · Setjoin');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(status.closest('[aria-busy="true"]')).toBeNull();
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
		expect(mount).not.toHaveBeenCalled();

		sessionResolved.set(true);
		await tick();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(status).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-busy="false"]')).toContainElement(screen.getByRole('link'));
		expect(alert).toBeEmptyDOMElement();
		expect(mount).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ report: null }));
		expect(mount.mock.calls[0][1].onRecheck).toBeUndefined();
		const panel = screen.getByRole('region', { name: 'Word table safety' });
		expect(within(panel).getByRole('alert')).toHaveTextContent('Table safety report unavailable. Keep the document read-only.');
		expect(within(panel).getByRole('status')).toBeEmptyDOMElement();
		expect(panel.querySelector('button, dl, ul, table')).toBeNull();
		expect(screen.getByRole('link', { name: i18n.t('shell.back_to_drive') })).toHaveAttribute('href', '/drive');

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
		['missing app', { calendar: true }],
		['disabled app', { drive: false }],
		['non-boolean grant', { drive: 'true' }],
		['inherited grant', Object.create({ drive: true })],
		['array grant', Object.assign([], { drive: true })]
	] as const)('rejects a direct visit with %s', async (_, apps) => {
		const mount = vi.spyOn(panelModule, 'default');
		await openPage({ effectiveCapabilities: apps && { apps, features: {} } });
		expectDenied();
		expect(mount).not.toHaveBeenCalled();
	});

	it('rejects a malformed guest flag', async () => {
		await openPage({ isGuest: 'false' });
		expectDenied();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['inherited capabilities', () => jmapSession.update(s => s && Object.create(s))],
		['inherited apps', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: Object.create({ apps: s.effectiveCapabilities?.apps })
		})],
		['revoked drive grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { drive: false }, features: {} }
		})]
	] as const)('withdraws the panel and moves focus before disconnection on %s', async (_, revoke) => {
		await openPage();
		expect(screen.getByRole('region')).toBeVisible();
		await replaceFocusedView(revoke);
		expectDenied();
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
		const link = screen.getByRole('link');
		link.focus();
		old.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
		expect(link).toHaveFocus();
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
		['en', 'Table checks in Word', 'Table safety report unavailable. Keep the document read-only.', 'You'],
		['zh', 'Word 表格检查', '表格安全报告暂不可用。请您以只读方式查看文档。', '您'],
		['de', 'Tabellenprüfung in Word', 'Der Prüfbericht ist nicht verfügbar. Öffnen Sie das Dokument nur schreibgeschützt.', 'Sie']
	] as const)('switches to %s without replacing focused content', async (language, title, message, formal) => {
		await openPage();
		const panel = screen.getByRole('region');
		const link = screen.getByRole('link');
		link.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading().parentElement).toHaveAttribute('lang', language);
		expect(heading()).toHaveAccessibleName(title);
		expect(i18n.t(titleKey)).toBe(title);
		expect(pageTitle(path)).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region')).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(within(panel).getByRole('alert')).toHaveTextContent(message);
		expect(link).toHaveAccessibleName(i18n.t('shell.back_to_drive'));
		expect(link).toHaveFocus();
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
		const layout = style('.table-safety-page');
		expect(layout?.minWidth).toMatch(/^0(?:px)?$/);
		expect(layout?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible'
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
		const button = '.table-safety-page :global(button.sj-btn)';
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)' });
		const disabled = '.table-safety-page :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')?.cursor).toBe('wait');
		for (const suffix of [')', ':hover)', ':active)']) {
			expect(style(disabled + suffix, normal)).toMatchObject({
				opacity: '', background: 'var(--surface-disabled)',
				borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled + suffix, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled + suffix, forced)?.opacity).toBe('1');
		}
		for (const focus of ['h1:focus', 'a:focus-visible', '.table-safety-page :global(h2:focus)']) {
			expect(style(focus, normal)?.outline).toBe('none');
			expect(style(focus, normal)?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
