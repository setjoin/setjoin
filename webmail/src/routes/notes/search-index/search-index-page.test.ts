import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/notes/NotesSearchIndexPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

function openPage() {
	const email = 'member@example.test';
	return renderAsUser(Page, {}, { userId: 1, email, accountType: 'member' }, {
		username: email, effectiveCapabilities: { apps: { notes: true }, features: {} }
	});
}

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
	authGeneration.set(0);
	sessionResolved.set(false);
	impersonating.set(false);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe('/notes/search-index', () => {
	it('keeps the heading and live regions through discovery, reauthentication and denial', async () => {
		sessionResolved.set(false);
		const mount = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		const heading = screen.getByRole('heading', { level: 1, name: 'Notes search index' });
		expect(heading).toHaveClass('sr-only');
		expect(heading).toHaveAttribute('tabindex', '-1');
		expect(pageTitle('/notes/search-index')).toBe('Notes search index · Setjoin');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		expect(mount).not.toHaveBeenCalled();
		sessionResolved.set(true);
		await tick();
		expect(mount).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ status: null }));
		expect(status).toBeEmptyDOMElement();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		const panel = screen.getByRole('region', { name: 'Notes search index' });
		expect(within(panel).getByRole('status')).toHaveTextContent('Search index status is unavailable.');
		expect(panel.querySelector('button, form, dl, ul')).toBeNull();
		const back = screen.getByRole('link');
		expect(back).toHaveAttribute('href', '/notes');
		back.focus();
		authInitializing.set(true);
		await tick();
		expect(heading).toHaveFocus();
		expect(panel).not.toBeInTheDocument();
		expect(status).toHaveTextContent('Checking access…');

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest session', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['mismatched discovery', () => jmapSession.update(s => s && { ...s, username: 'other@example.test' })],
		['missing capabilities', () => jmapSession.update(s => s && { ...s, effectiveCapabilities: undefined })],
		['unrelated grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { tasks: true }, features: {} }
		})],
		['revoked notes grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { notes: false }, features: {} }
		})]
	] as const)('withdraws the panel on %s', async (_, revoke) => {
		await openPage();
		expect(screen.getByRole('region')).toBeVisible();
		screen.getByRole('link').focus();
		revoke();
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
	});

	it('remounts for each new owner without stealing focus outside the page', async () => {
		const { authUser } = await openPage();
		const outside = document.body.appendChild(document.createElement('button'));
		try {
			outside.focus();
			for (const change of [
				() => user.set({ ...authUser, userId: 2 }),
				() => authGeneration.update(n => n + 1),
				() => jmapSession.update(s => s && { ...s })
			]) {
				const original = screen.getByRole('region');
				change();
				await tick();
				expect(original).not.toBeInTheDocument();
				expect(screen.getByRole('region')).toBeVisible();
				expect(outside).toHaveFocus();
			}
		} finally {
			outside.remove();
		}
	});

	it('rejects an already ended login', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and closes immediately on the current abort until a fresh login', async () => {
		const old = new AbortController();
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		const heading = screen.getByRole('heading', { level: 1 });
		screen.getByRole('link').focus();
		signal.mockReturnValue(active.signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(heading).toHaveFocus();
		const replacement = screen.getByRole('region');
		const back = screen.getByRole('link');
		back.focus();
		old.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
		expect(back).toHaveFocus();
		active.abort();
		await tick();
		expectDenied();
		expect(heading).toHaveFocus();
		jmapSession.update(s => s && { ...s });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.getByRole('region')).toBeVisible();
	});

	it.each([
		['zh', '笔记搜索索引', '您'],
		['de', 'Suchindex für Notizen', 'Sie']
	] as const)('switches to %s in place and retains focus', async (language, title, formal) => {
		await openPage();
		const panel = screen.getByRole('region');
		const back = screen.getByRole('link');
		back.focus();
		i18n.setLocale(language);
		await tick();
		const heading = screen.getByRole('heading', { level: 1, name: title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(i18n.t('shell.page.notes_search_index')).toBe(title);
		expect(pageTitle('/notes/search-index')).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region')).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(back).toHaveAccessibleName(i18n.t('shell.error_go_to_notes'));
		expect(back).toHaveFocus();
		user.set(null);
		await tick();
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		expect(heading).toHaveFocus();
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(i18n.t('shell.checking_access'));
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) =>
			key === 'shell.page.notes_search_index' ? 'A\u0000\u0085\u202e\u2066\u2028\u2029B' : translate(key, params));
		await openPage();
		const title = screen.getByRole('heading', { level: 1 }).querySelector('bdi');
		expect(title).toHaveAttribute('dir', 'auto');
		expect(title?.textContent).toBe('AB');
	});

	it('unclips the focused heading and preserves the link target and contrast', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		expect(style('h1')).toBeUndefined();
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible',
			margin: '0 0 var(--space-3)', fontSize: 'var(--text-xl)'
		});
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-1)', paddingBlock: 'var(--space-1)'
		});
		expect(style('a')?.border).toContain('var(--border-default)');
		expect(style('a:hover')?.borderColor).toBe('var(--text-caption)');
		const forced = '(forced-colors: active)';
		expect(style('p[role="alert"]', forced)?.color.toLowerCase()).toBe('canvastext');
		expect(style('a', forced)?.borderColor.toLowerCase()).toBe('buttonborder');
		expect(style('a:hover', forced)?.borderColor.toLowerCase()).toBe('highlight');
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});
