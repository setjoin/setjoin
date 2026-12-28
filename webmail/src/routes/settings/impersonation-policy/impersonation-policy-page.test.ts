import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';
import GrantReview from './GrantReview.svelte';
import type { ImpersonationPolicy } from './grantPolicy';

const member = { userId: 1, accountType: 'member', email: 'member@example.test' } as const;
const panel = () => screen.getByRole('region', { name: 'ApplicationImpersonation scopes' });

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.getByRole('alert')).toHaveTextContent('You cannot access these settings with this account.');
	const status = screen.getByRole('status');
	expect(status).not.toHaveAttribute('aria-busy');
	expect(status).toBeEmptyDOMElement();
}

beforeEach(() => {
	resetStores();
	impersonating.set(false);
	sessionResolved.set(true);
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	resetStores();
	impersonating.set(false);
	sessionResolved.set(false);
	authGeneration.set(0);
	setLocale('en');
});

describe('/settings/impersonation-policy', () => {
	it('keeps the heading and live regions mounted through discovery and Mail withdrawal', async () => {
		sessionResolved.set(false);
		const { container } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1 });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(heading).toHaveTextContent('Exchange impersonation policy');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toHaveTextContent('Loading...');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const previous = panel();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toBeEmptyDOMElement();
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('.sj-skeleton')).toBeNull();

		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { mail: false }, features: {} }
		});
		await tick();
		expect(previous).not.toBeInTheDocument();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it.each(['signed out', 'guest account', 'guest session', 'missing capabilities'])(
		'withholds the panel and settings link when discovery resolves for %s', async mode => {
			sessionResolved.set(false);
			await renderAsUser(Page, {}, {
				...member, accountType: mode === 'guest account' ? 'guest' : 'member'
			}, mode === 'missing capabilities' ? { effectiveCapabilities: undefined } : {
				isGuest: mode === 'guest session'
			});
			const alert = screen.getByRole('alert');
			if (mode === 'signed out') user.set(null);
			sessionResolved.set(true);
			await tick();
			expectDenied();
			expect(screen.getByRole('alert')).toBe(alert);
			expect(globalThis.fetch).not.toHaveBeenCalled();
		}
	);

	it('shows unavailable scopes without fetching data or offering revocation', async () => {
		const { container } = await renderAsUser(Page, {}, member);
		expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/settings');
		expect(within(panel()).getByRole('alert')).toHaveTextContent('Impersonation scopes are unavailable.');
		expect(container.querySelector('button, input, select, textarea, form, ul')).toBeNull();
		expect(container).not.toHaveTextContent('No impersonation scopes are configured.');
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('keeps grants blocked for an admin with FullAccess and no explicit policy', async () => {
		const { container } = await renderAsUser(Page, {}, {
			...member, isAdmin: true,
			delegates: [{ id: 2, email: 'delegate@example.test', permission: 'FullAccess' }]
		});
		expect(screen.getByText('Impersonation requests are blocked.')).toBeVisible();
		expect(container).toHaveTextContent('target mailbox in the same tenant');
		expect(container).toHaveTextContent('Each request needs an audit reason.');
		expect(container).toHaveTextContent('FullAccess and administrator roles do not grant impersonation.');
		expect(container.querySelector('button, input, select, textarea, form')).toBeNull();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('retires the policy for nested impersonation, lost authentication or unknown account type', async () => {
		const { authUser } = await renderAsUser(Page, {}, member);
		const original = panel();
		impersonating.set(true);
		await tick();
		expectDenied();
		expect(screen.queryByText(/FullAccess/)).toBeNull();
		impersonating.set(false);
		await tick();
		expect(panel()).not.toBe(original);
		authenticated.set(false);
		await tick();
		expectDenied();
		user.set({ ...authUser, accountType: undefined });
		authenticated.set(true);
		await tick();
		expectDenied();
	});

	it('keeps the settings link focus visible in forced colors and expands its touch target', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string) {
			const rules = condition
				? Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
					rule instanceof CSSMediaRule && rule.conditionText === condition)?.cssRules
				: sheet.cssRules;
			return Array.from(rules ?? []).find((rule): rule is CSSStyleRule =>
				rule instanceof CSSStyleRule && rule.selectorText === selector)?.style;
		}
		expect(style('a')?.display).toBe('inline-flex');
		expect(style('a:focus-visible')).toMatchObject({
			outline: 'var(--space-0-5) solid var(--accent)', outlineOffset: 'var(--space-0-5)'
		});
		expect(style('a', '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('a:focus-visible', '(forced-colors: active)')?.outlineColor).toBe('highlight');
	});

	it('retires the login listener on each owner change and on unmount', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await renderAsUser(Page, {}, member);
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
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const lifetime = listenerLifetime();
		expect(lifetime?.aborted).toBe(false);
		unmount();
		expect(lifetime?.aborted).toBe(true);
	});

	it('ignores the previous login ending and revokes the current login before discovery updates', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		sessionResolved.set(false);
		const { authUser } = await renderAsUser(Page, {}, member);
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		sessionResolved.set(true);
		await tick();
		const first = panel();
		signal.mockReturnValue(current.signal);
		user.set({ ...authUser, userId: 2 });
		await tick();
		const active = panel();
		expect(active).not.toBe(first);
		previous.abort();
		await tick();
		expect(panel()).toBe(active);
		current.abort();
		await tick();
		expect(active).not.toBeInTheDocument();
		expectDenied();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it('rejects an already aborted login and recovers with a fresh owner', async () => {
		const expired = new AbortController();
		expired.abort();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(expired.signal);
		await renderAsUser(Page, {}, member);
		expectDenied();
		const alert = screen.getByRole('alert');
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();
	});

	it('translates the policy and both alerts in place', async () => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		const unavailable = within(original).getByRole('alert');
		for (const [language, title, settings, message] of [
			['zh', 'Exchange 模拟访问策略', '设置', '无法获取模拟访问作用域。'],
			['de', 'Exchange-Richtlinie für den Identitätswechsel', 'Einstellungen', 'Die Geltungsbereiche sind nicht verfügbar.']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
			expect(screen.getByRole('link', { name: settings })).toHaveAttribute('href', '/settings');
			expect(screen.getByRole('region')).toBe(original);
			expect(within(original).getByRole('alert')).toBe(unavailable);
			expect(unavailable).toHaveTextContent(message);
			expect(screen.getByText(language === 'zh' ? /审计原因/ : /Begründung für das Audit/)).toBeVisible();
		}
		user.set(null);
		await tick();
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Sie können mit diesem Konto nicht auf diese Einstellungen zugreifen.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('alert')).toBe(alert);
		expect(alert).toHaveTextContent('您无法使用此账户访问这些设置。');
	});
});

describe('impersonation grant review', () => {
	function policyFor(actorId: number, mailboxId: number): ImpersonationPolicy {
		return {
			actorTenantId: 10,
			target: { tenantId: 10, mailboxId, ownerId: 3, adminOnly: false },
			allowlist: [{ permission: 'ApplicationImpersonation', actorId, tenantId: 10, mailboxId, status: 'active' }]
		};
	}

	it('requires an explicit reason for the current match and never claims a grant', async () => {
		const policy = policyFor(1, 21);
		const { rerender } = render(GrantReview, { actorId: 1, policy });
		const reason = () => screen.getByRole('textbox', { name: 'Audit reason' });
		expect(screen.getByText('Tenant ID 10 · Mailbox ID 21')).toBeVisible();
		expect(reason()).toBeRequired();
		expect(reason()).toHaveValue('');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		await fireEvent.input(reason(), { target: { value: '   ' } });
		expect(reason()).toBeInvalid();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		await fireEvent.input(reason(), { target: { value: 'Check delivery' } });
		expect(screen.getByRole('status')).toHaveTextContent('Ready for review. No access has been granted.');
		await fireEvent.input(reason(), { target: { value: '' } });
		expect(screen.getByRole('status')).toBeEmptyDOMElement();

		for (const next of [
			{ actorId: 1, policy: policyFor(1, 22) },
			{ actorId: 2, policy: policyFor(2, 22) }
		]) {
			await fireEvent.input(reason(), { target: { value: 'Check delivery' } });
			await rerender(next);
			expect(reason()).toHaveValue('');
			expect(screen.getByRole('status')).toBeEmptyDOMElement();
		}
		await fireEvent.input(reason(), { target: { value: 'Check delivery' } });
		await rerender({ actorId: 2, policy: { ...policyFor(2, 22), allowlist: [] } });
		expect(screen.getByText('Impersonation requests are blocked.')).toBeVisible();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});
});
