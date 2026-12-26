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

const path = '/admin/transport-dlp';
const member = { userId: 1, accountType: 'member', isAdmin: true, email: 'reviewer@example.test' } as const;
const panel = () => screen.getByRole('region', { name: 'Transport rule DLP hits' });
const heading = () => screen.getByRole('heading', { level: 1 });

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

function openPage() {
	return renderAsUser(Page, {}, member, {
		username: member.email,
		capabilities: capabilities(['mail'], ['mail.security'])
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('You can’t view the DLP report in this session.');
	expect(screen.getByRole('link', { name: 'Back to apps' })).toHaveAttribute('href', '/apps');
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
	it('shows an unavailable report without claiming zero hits or offering quarantine review', async () => {
		await openPage();
		expect(heading()).toHaveTextContent('Transport rule DLP report');
		expect(heading().parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('Transport rule DLP report · Admin · Setjoin');
		expect(heading()).toHaveClass('sr-only');
		expect(within(panel()).getByRole('alert')).toHaveTextContent('The DLP report is unavailable.');
		expect(panel()).not.toHaveTextContent('No DLP policies matched.');
		expect(panel().querySelector('dl, ul, button, a')).toBeNull();
		expect(screen.getByText(/This view is read-only/)).toHaveAttribute('role', 'status');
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
		within(panel()).getByRole('heading', { level: 2 }).focus();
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
		['admin revocation', () => user.update(actor => actor && { ...actor, isAdmin: false })],
		['blank username', () => jmapSession.update(session => session && { ...session, username: '' })],
		['another identity', () => jmapSession.update(session => session && { ...session, username: 'other@example.test' })],
		['permission loss', () => jmapSession.update(session => session && { ...session, capabilities: capabilities(['mail'], []) })]
	] as const)('withdraws the panel and restores focus on %s', async (_, revoke) => {
		await openPage();
		within(panel()).getByRole('heading', { level: 2 }).focus();
		revoke();
		await tick();
		expectDenied();
		expect(heading()).toHaveFocus();
	});

	it.each([
		['missing username', { capabilities: capabilities(['mail'], ['mail.security']) }],
		['missing console', { username: member.email, capabilities: capabilities(['system'], ['mail.security']) }],
		['transport permission alone', { username: member.email, capabilities: capabilities(['mail'], ['mail.pipeline']) }],
		['missing permissions', { username: member.email }]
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
		within(panel()).getByRole('heading', { level: 2 }).focus();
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
		screen.getByRole('link').focus();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(heading()).toHaveFocus();
	});

	it.each([
		['zh', '邮件传输规则 DLP 报告', '邮件传输规则 DLP 命中记录', 'DLP 报告暂不可用。', '返回应用列表',
			'您在当前会话中无权查看 DLP 报告。'],
		['de', 'DLP-Bericht zu Transportregeln', 'DLP-Treffer bei Transportregeln', 'Der DLP-Bericht ist nicht verfügbar.', 'Zurück zu den Apps',
			'Sie können den DLP-Bericht in dieser Sitzung nicht einsehen.']
	] as const)('switches to %s in place and localizes denial', async (language, title, name, message, link, denied) => {
		await openPage();
		const original = panel();
		const focused = within(panel()).getByRole('heading', { level: 2 });
		focused.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading().parentElement).toHaveAttribute('lang', language);
		expect(heading()).toHaveTextContent(title);
		expect(pageTitle(path)).toBe(title + ' · ' + i18n.t('app.admin') + ' · Setjoin');
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(original).toHaveTextContent(message);
		expect(focused).toHaveFocus();
		impersonating.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		expect(heading()).toHaveFocus();
		const back = screen.getByRole('link', { name: link });
		back.focus();
		i18n.setLocale('en');
		await tick();
		expect(back).toHaveFocus();
		expect(back).toHaveAccessibleName('Back to apps');
	});

	it('isolates the translated heading and removes control, bidi and line separator characters', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) => key === 'shell.page.admin_transport_dlp'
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
