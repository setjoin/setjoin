import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authGeneration, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';

const member = { userId: 1, accountType: 'member', email: 'member@example.test' } as const;
const panel = () => screen.getByRole('region', { name: 'Automatic replies' });

function expectDenied() {
	expect(screen.getByRole('alert')).toHaveTextContent('These settings are unavailable for this account.');
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	const status = screen.getByRole('status');
	expect(status).toHaveAttribute('aria-busy', 'false');
	expect(status).toBeEmptyDOMElement();
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	authGeneration.set(0);
	setLocale('en');
});

describe('/settings/oof-schedule', () => {
	it('keeps the heading and live regions mounted through discovery, panel display and Mail withdrawal', async () => {
		sessionResolved.set(false);
		const { container } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1 });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(heading).toHaveClass('sr-only');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveAttribute('aria-busy', 'true');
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
		expect(screen.getAllByRole('status')).toContain(status);
		expect(status).toHaveAttribute('aria-busy', 'false');
		expect(status).toBeEmptyDOMElement();
		expect(screen.getByRole('alert')).toBe(alert);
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
		'keeps the panel closed for %s', async mode => {
			sessionResolved.set(false);
			await renderAsUser(Page, {}, {
				...member, accountType: mode === 'guest account' ? 'guest' : 'member'
			}, mode === 'missing capabilities' ? { effectiveCapabilities: undefined } : {
				isGuest: mode === 'guest session'
			});
			const status = screen.getByRole('status');
			const alert = screen.getByRole('alert');
			if (mode === 'signed out') user.set(null);
			sessionResolved.set(true);
			await tick();
			expectDenied();
			expect(screen.getByRole('status')).toBe(status);
			expect(screen.getByRole('alert')).toBe(alert);
			expect(globalThis.fetch).not.toHaveBeenCalled();
		}
	);

	it('shows the unavailable schedule without requesting or inventing a reply', async () => {
		const { container } = await renderAsUser(Page, {}, member);
		expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/settings');
		expect(screen.getByRole('link', { name: 'Manage automatic replies by calendar date' }))
			.toHaveAttribute('href', '/settings/automatic-replies');
		expect(within(panel()).getByText(/prevent reply loops/i)).toBeVisible();
		expect(within(panel()).getByRole('status')).toHaveTextContent('Automatic reply settings are unavailable.');
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		expect(container.querySelector('button, input, select, textarea, form')).toBeNull();
		expect(container).not.toHaveTextContent(/example\.test|saved|scheduled|off\b/i);
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('retires the listener and remounts on account, authentication and discovery changes', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { unmount, authUser } = await renderAsUser(Page, {}, member);
		function currentSignal() {
			const options = listen.mock.calls.at(-1)?.[2];
			if (!options || typeof options === 'boolean' || !options.signal) {
				throw new Error('Missing owner abort signal');
			}
			expect(options.signal.aborted).toBe(false);
			return options.signal;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(value => value + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const previous = panel();
			const signal = currentSignal();
			change();
			await tick();
			expect(signal.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const signal = currentSignal();
		unmount();
		expect(signal.aborted).toBe(true);
	});

	it('ignores a previous logout and closes immediately when the current login ends', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		const { authUser } = await renderAsUser(Page, {}, member);
		signal.mockReturnValue(current.signal);
		user.set({ ...authUser, userId: 2 });
		await tick();
		const active = panel();
		const status = screen.getAllByRole('status').find(node => node.hasAttribute('aria-busy'));
		const alert = screen.getByRole('alert');
		expect(status).toBeEmptyDOMElement();
		expect(alert).toBeEmptyDOMElement();
		previous.abort();
		await tick();
		expect(panel()).toBe(active);
		current.abort();
		await tick();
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
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
	});

	it('translates the schedule, settings link and status without replacing the panel', async () => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		const status = within(original).getByRole('status');
		for (const [language, title, settings, message] of [
			['en', 'Automatic reply schedule', 'Settings', 'Automatic reply settings are unavailable.'],
			['zh', '自动回复时间安排', '设置', '自动回复设置暂不可用。'],
			['de', 'Zeitplan für automatische Antworten', 'Einstellungen', 'Die Einstellungen für automatische Antworten sind nicht verfügbar.']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
			expect(screen.getByRole('link', { name: settings })).toHaveAttribute('href', '/settings');
			expect(screen.getByRole('region')).toBe(original);
			expect(within(original).getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(message);
		}
	});

	it('translates the access alert in place', async () => {
		await renderAsUser(Page, {}, member, { isGuest: true });
		expectDenied();
		const denied = screen.getByRole('alert');
		setLocale('zh');
		await tick();
		expect(denied).toHaveTextContent('此账户无法使用这些设置。');
		setLocale('de');
		await tick();
		expect(screen.getByRole('alert')).toBe(denied);
		expect(denied).toHaveTextContent('Diese Einstellungen sind für dieses Konto nicht verfügbar.');
	});
});
