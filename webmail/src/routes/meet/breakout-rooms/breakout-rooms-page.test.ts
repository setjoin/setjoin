import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import type { AuthUser } from '$lib/stores/auth';
import Page from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		authenticated: writable(true),
		authInitializing: writable(false),
		user: writable<AuthUser | null>(null),
		authGeneration: writable(1),
		discoveryRevision: writable(1),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['meet'] })
	};
});
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);

const member: AuthUser = { email: 'member@example.test', hasMailbox: true, isAdmin: false };
const panel = () => screen.getByRole('region', { name: 'Breakout rooms' });

function expectClosed() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(screen.queryByRole('list')).toBeNull();
}

beforeEach(() => {
	stores.authenticated.set(true);
	stores.authInitializing.set(false);
	stores.user.set(member);
	stores.authGeneration.set(1);
	stores.discoveryRevision.set(1);
	stores.sessionResolved.set(true);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['meet'] });
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('/meet/breakout-rooms', () => {
	it('waits for discovery, then shows only the unavailable panel and a way back', async () => {
		stores.sessionResolved.set(false);
		const signal = vi.spyOn(login, 'mailLoginSignal');
		const { container } = render(Page);
		const heading = screen.getByRole('heading', { level: 1 });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(heading).toHaveClass('sr-only');
		expect(status).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(container.querySelector('.sj-skeleton')).toBeInTheDocument();
		expect(alert).toBeEmptyDOMElement();
		expectClosed();
		expect(signal).not.toHaveBeenCalled();

		stores.sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(status).toHaveAttribute('aria-busy', 'false');
		expect(status).toHaveTextContent('Open a meeting in Meet');
		expect(alert).toBeEmptyDOMElement();
		expect(within(panel()).getByRole('status')).toHaveTextContent('Breakout rooms unavailable');
		expect(container.querySelector('button, input, ul, [role="timer"]')).toBeNull();
		expect(container).not.toHaveTextContent(member.email);
		expect(screen.getByRole('link', { name: 'Back to Meet' })).toHaveAttribute('href', '/meet');
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('withdraws controls while rechecking authentication with discovery still cached', async () => {
		render(Page);
		const original = panel();
		stores.authInitializing.set(true);
		await tick();
		expectClosed();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		stores.authInitializing.set(false);
		await tick();
		expect(panel()).not.toBe(original);
	});

	it.each([
		['signed out with cached user', () => stores.authenticated.set(false)],
		['missing user', () => stores.user.set(null)],
		['guest account', () => stores.user.set({ ...member, accountType: 'guest' })],
		['guest session', () => stores.isGuestSession.set(true)],
		['Meet disabled', () => stores.effectiveCaps.set({ enabledApps: ['mail'] })],
		['no enabled apps', () => stores.effectiveCaps.set({ enabledApps: [] })]
	] as const)('denies access both initially and after revocation for %s', async (_, deny) => {
		deny();
		const signal = vi.spyOn(login, 'mailLoginSignal');
		render(Page);
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expectClosed();
		expect(signal).not.toHaveBeenCalled();
		expect(alert).toHaveTextContent('Breakout rooms unavailable');

		stores.authenticated.set(true);
		stores.user.set({ ...member, accountType: 'member' });
		stores.isGuestSession.set(false);
		stores.effectiveCaps.set({ enabledApps: ['meet'] });
		await tick();
		expect(panel()).toBeVisible();
		expect(alert).toBeEmptyDOMElement();
		deny();
		await tick();
		expectClosed();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
		expect(screen.getByRole('alert')).toBe(alert);
		expect(alert).toHaveTextContent('Breakout rooms unavailable');
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('rejects a login that already ended', () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		render(Page);
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Breakout rooms unavailable');
	});

	it('withdraws the panel on login abort until a new owner is established', async () => {
		render(Page);
		const original = panel();
		const alert = screen.getByRole('alert');
		login.rotateLoginActivity()(2);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toBe(alert);
		expect(alert).toHaveTextContent('Breakout rooms unavailable');
		stores.authGeneration.set(2);
		await tick();
		expect(panel()).not.toBe(original);
		expect(alert).toBeEmptyDOMElement();
	});

	it('announces logout even when it also resets discovery in the same update', async () => {
		render(Page);
		const alert = screen.getByRole('alert');
		const finishLogout = login.rotateLoginActivity();
		stores.sessionResolved.set(false);
		finishLogout(2);
		await tick();
		expectClosed();
		expect(alert).toHaveTextContent('Breakout rooms unavailable');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		stores.sessionResolved.set(true);
		await tick();
		expect(panel()).toBeVisible();
		expect(alert).toBeEmptyDOMElement();
	});

	it.each([
		['account', () => stores.user.set({ ...member, email: 'other@example.test' })],
		['authentication', () => stores.authGeneration.set(2)],
		['discovery', () => stores.discoveryRevision.set(2)]
	] as const)('remounts on %s replacement and ignores a delayed previous logout', async (_, replace) => {
		render(Page);
		const original = panel();
		const finishPreviousLogin = login.rotateLoginActivity();
		replace();
		await tick();
		const current = panel();
		expect(original).not.toBeInTheDocument();
		finishPreviousLogin(3);
		await tick();
		expect(panel()).toBe(current);
		login.rotateLoginActivity()(4);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Breakout rooms unavailable');
	});

	it('detaches the login listener on discovery reset and unmount', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		function listenerSignal() {
			const options = listen.mock.calls.at(-1)?.[2];
			if (!options || typeof options === 'boolean' || !options.signal) {
				throw new Error('Missing listener lifetime');
			}
			expect(options.signal.aborted).toBe(false);
			return options.signal;
		}
		const { unmount } = render(Page);
		const first = listenerSignal();
		stores.sessionResolved.set(false);
		await tick();
		expect(first.aborted).toBe(true);
		expectClosed();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		stores.sessionResolved.set(true);
		await tick();
		const next = listenerSignal();
		unmount();
		expect(next.aborted).toBe(true);
	});

	it('localizes the heading, panel, link and revocation without remounting on locale changes', async () => {
		render(Page);
		const original = panel();
		const translations = [
			['en', 'Breakout rooms', 'Breakout rooms unavailable', 'Back to Meet'],
			['zh', '分组讨论室', '分组讨论室不可用', '返回会议'],
			['de', 'Gruppenräume', 'Gruppenräume nicht verfügbar', 'Zurück zu Meet']
		] as const;
		for (const [language, title, unavailable, back] of translations) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
			expect(screen.getByRole('region', { name: title })).toBe(original);
			expect(within(original).getByRole('status')).toHaveTextContent(unavailable);
			expect(screen.getByRole('link', { name: back })).toHaveAttribute('href', '/meet');
		}
		stores.isGuestSession.set(true);
		for (const [language, , unavailable] of translations) {
			setLocale(language);
			await tick();
			expectClosed();
			expect(screen.getByRole('alert')).toHaveTextContent(unavailable);
		}
	});
});
