import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

function capabilities(consoles: string[], permissions: string[]) {
	return { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } };
}

function openPage() {
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member', isAdmin: true, email: 'admin@example.test' }, {
		username: 'admin@example.test',
		capabilities: capabilities(['access'], ['federation.manage']),
		effectiveCapabilities: { apps: { chat: true }, features: {} }
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
	expect(screen.getByRole('link')).toHaveAttribute('href', '/apps');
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

describe('/admin/federation-policy', () => {
	it('keeps the heading and live regions through discovery, reauthentication and denial', async () => {
		sessionResolved.set(false);
		const { container } = await openPage();
		const heading = screen.getByRole('heading', { level: 1, name: 'Chat federation policy' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(status).toBeEmptyDOMElement();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		const panel = screen.getByRole('region', { name: 'Chat federation' });
		expect(within(panel).getByRole('status')).toHaveTextContent('Federation policy unavailable. You cannot make changes.');
		expect(panel.querySelector('button, form, dl, ul')).toBeNull();
		expect(source).toContain('<ChatFederationPolicyPanel policy={null} />');
		const back = screen.getByRole('link');
		expect(back).toHaveAttribute('href', '/apps');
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
		['missing capabilities', () => jmapSession.update(s => s && { ...s, effectiveCapabilities: undefined })],
		['unrelated grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { mail: true }, features: {} }
		})],
		['lost admin role', () => user.update(u => u && { ...u, isAdmin: false })],
		['missing username', () => jmapSession.update(s => s && { ...s, username: '' })],
		['different actor', () => jmapSession.update(s => s && { ...s, username: 'other@example.test' })],
		['wrong console', () => jmapSession.update(s => s && {
			...s, capabilities: capabilities(['mail'], ['federation.manage'])
		})],
		['wrong permission', () => jmapSession.update(s => s && {
			...s, capabilities: capabilities(['access'], ['chat.compliance_manage'])
		})],
		['revoked chat grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { chat: false }, features: {} }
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
		['zh', '聊天联合策略', '您'],
		['de', 'Richtlinie für die Chatföderation', 'Sie']
	] as const)('switches to %s in place and retains focus', async (language, title, formal) => {
		await openPage();
		const panel = screen.getByRole('region');
		const back = screen.getByRole('link');
		back.focus();
		i18n.setLocale(language);
		await tick();
		const heading = screen.getByRole('heading', { level: 1, name: title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(pageTitle('/admin/federation-policy')).toContain(title);
		expect(screen.getByRole('region')).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(back).toHaveAccessibleName(i18n.t('shell.error_go_to_apps'));
		expect(back).toHaveFocus();
		user.set(null);
		await tick();
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		expect(heading).toHaveFocus();
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) =>
			key === 'shell.page.admin_federation_policy' ? 'A\u0000\u0085\u202e\u2066\u2028\u2029B' : translate(key, params));
		await openPage();
		const title = screen.getByRole('heading', { level: 1 }).querySelector('bdi');
		expect(title).toHaveAttribute('dir', 'auto');
		expect(title?.textContent).toBe('AB');
	});

	it('keeps touch targets and focus indicators visible in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const styles = rules.filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === 'h1')?.style.margin).toBeFalsy();
		expect(styles.find(rule => rule.selectorText === 'h1:focus')?.style).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible',
			margin: '0 0 var(--space-3)', fontSize: 'var(--text-xl)'
		});
		expect(styles.find(rule => rule.selectorText === 'a')?.style).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-2)'
		});
		const media = rules.filter(rule => rule instanceof CSSMediaRule);
		const normal = media.find(rule => rule.conditionText === '(forced-colors: none)');
		const forced = media.find(rule => rule.conditionText === '(forced-colors: active)');
		expect(normal?.cssText).toMatch(/h1:focus-visible,\s*a:focus-visible\s*\{[^}]*var\(--focus-ring\)/);
		expect(forced?.cssText).toMatch(/h1:focus-visible,\s*a:focus-visible\s*\{[^}]*solid Highlight[^}]*box-shadow: none/i);
		expect(forced?.cssText).toMatch(/border-color: ButtonBorder/i);
	});
});
