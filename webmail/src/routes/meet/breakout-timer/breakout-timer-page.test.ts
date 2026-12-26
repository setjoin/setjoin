import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/meet/breakout-timer';
const member = { userId: 1, accountType: 'member' } as const;
const panel = () => screen.getByRole('region', { name: 'Breakout rooms' });
const heading = () => screen.getByRole('heading', { level: 1 });

function openPage() {
	return renderAsUser(Page, {}, member, {
		effectiveCapabilities: { apps: { meet: true }, features: {} }
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('You can’t view the breakout room timer with this account.');
	expect(screen.queryByRole('link')).toBeNull();
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	stubFetchRoutes([]);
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
	it('shows an unavailable timer without inventing a clock, rooms or host controls', async () => {
		await openPage();
		expect(heading()).toHaveTextContent('Breakout room timer');
		expect(heading().parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('Breakout room timer · Setjoin');
		expect(within(panel()).getByText('Breakout timer unavailable')).toHaveAttribute('role', 'status');
		expect(within(panel()).queryByRole('timer')).toBeNull();
		expect(panel().querySelector('ul, button, input, textarea, dialog')).toBeNull();
		expect(screen.getByRole('link', { name: 'Back to Meet' })).toHaveAttribute('href', '/meet');
	});

	it('keeps the heading and live regions through discovery, reauthentication and sign-out', async () => {
		sessionResolved.set(false);
		const { container } = await openPage();
		const title = heading();
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveTextContent('Checking access…');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(panel()).toBeVisible();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(alert).toBeEmptyDOMElement();
		screen.getByRole('link').focus();
		authInitializing.set(true);
		await tick();
		expect(title).toHaveFocus();
		expect(status).toHaveTextContent('Checking access…');
		expect(screen.queryByRole('region')).toBeNull();

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(heading()).toBe(title);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(actor => actor && { ...actor, accountType: undefined })],
		['guest account', () => user.update(actor => actor && { ...actor, accountType: 'guest' })],
		['guest session', () => jmapSession.update(session => session && { ...session, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['meet revocation', () => jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { meet: false }, features: {} }
		})]
	] as const)('withdraws the panel and restores focus on %s', async (_, revoke) => {
		await openPage();
		screen.getByRole('link').focus();
		revoke();
		await tick();
		expectDenied();
		expect(heading()).toHaveFocus();
	});

	it.each([
		['missing capabilities', { effectiveCapabilities: undefined }],
		['another app', { effectiveCapabilities: { apps: { mail: true }, features: {} } }],
		['non-boolean grant', { effectiveCapabilities: { apps: { meet: 'true' }, features: {} } }]
	] as const)('denies a direct visit with %s', async (_, session) => {
		await renderAsUser(Page, {}, member, session);
		expectDenied();
	});

	it('remounts for each owner and retires the old abort listener without stealing outside focus', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await openPage();
		function lifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(n => n + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const previous = panel();
			const signal = lifetime();
			expect(signal?.aborted).toBe(false);
			change();
			await tick();
			expect(signal?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
			expect(heading()).not.toHaveFocus();
		}
		const signal = lifetime();
		unmount();
		expect(signal?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and requires a fresh login after the current one ends', async () => {
		const old = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		screen.getByRole('link').focus();
		signal.mockReturnValue(current.signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(heading()).toHaveFocus();
		const next = panel();
		old.abort();
		await tick();
		expect(panel()).toBe(next);
		current.abort();
		await tick();
		expectDenied();
		jmapSession.update(session => session && { ...session });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(panel()).toBeVisible();
	});

	it.each([
		['zh', '分组讨论室计时器', '分组讨论室', '分组计时器不可用', '返回会议',
			'您无法使用此账户查看分组讨论室计时器。'],
		['de', 'Timer für Gruppenräume', 'Gruppenräume', 'Timer für Gruppenräume nicht verfügbar', 'Zurück zu Meet',
			'Sie können den Timer für Gruppenräume mit diesem Konto nicht anzeigen.']
	] as const)('switches to %s in place and localizes denial', async (language, title, name, message, link, denied) => {
		await openPage();
		const original = panel();
		const focused = screen.getByRole('link');
		focused.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading().parentElement).toHaveAttribute('lang', language);
		expect(heading()).toHaveTextContent(title);
		expect(pageTitle(path)).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(original).toHaveTextContent(message);
		expect(focused).toHaveFocus();
		expect(focused).toHaveAccessibleName(link);
		impersonating.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		expect(heading()).toHaveFocus();
	});

	it('isolates the translated heading and removes control, bidi and line separator characters', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) => key === 'shell.page.meet_breakout_timer'
			? 'A\u0000\u0085\u202e\u2067\u2028\u2029B' : translate(key, params));
		await openPage();
		expect(heading().querySelector('bdi[dir="auto"]')).toHaveTextContent(/^AB$/);
	});

	it('keeps touch targets, wrapping and focus outlines in normal and forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const styles = rules.filter(rule => rule instanceof CSSStyleRule);
		const media = rules.filter(rule => rule instanceof CSSMediaRule);
		expect(styles.find(rule => rule.selectorText === 'h1:focus')?.style.overflow).toBe('visible');
		expect(styles.find(rule => rule.selectorText === 'a')?.style).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', padding: 'var(--space-1) var(--space-3)'
		});
		const normal = media.find(rule => rule.conditionText === '(forced-colors: none)');
		expect(normal?.cssText).toMatch(/h1:focus-visible, a:focus-visible\s*\{[^}]*box-shadow: var\(--focus-ring\)/);
		const forced = media.find(rule => rule.conditionText === '(forced-colors: active)');
		expect(forced?.cssText).toMatch(/a\s*\{[^}]*solid ButtonBorder/i);
		expect(forced?.cssText).toMatch(/h1:focus-visible, a:focus-visible\s*\{[^}]*solid Highlight[^}]*box-shadow: none/i);
	});
});
