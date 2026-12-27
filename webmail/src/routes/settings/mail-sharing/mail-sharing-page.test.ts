import { cleanup, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authGeneration, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';

const member = { userId: 1, accountType: 'member', email: 'member@example.test' } as const;
const panel = () => screen.getByRole('region', { name: 'Mailbox sharing' });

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

describe('/settings/mail-sharing', () => {
	it('waits for discovery and removes the panel when Mail is withdrawn', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, member);
		expect(screen.getByRole('heading', { level: 1 })).toHaveClass('sr-only');
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const previous = panel();
		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { mail: false }, features: {} }
		});
		await tick();
		expect(previous).not.toBeInTheDocument();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable for this account');
		expect(screen.queryByRole('link')).toBeNull();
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
			if (mode === 'signed out') user.set(null);
			sessionResolved.set(true);
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent('unavailable for this account');
			expect(screen.queryByRole('region')).toBeNull();
			expect(screen.queryByRole('link')).toBeNull();
			expect(globalThis.fetch).not.toHaveBeenCalled();
		}
	);

	it('shows the unavailable panel without inferring mailbox settings from the user', async () => {
		const { container } = await renderAsUser(Page, {}, {
			...member, delegates: [{ id: 2, email: 'delegate@example.test', permission: 'full_access' }]
		});
		expect(panel()).toBeVisible();
		expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/settings');
		expect(screen.getByRole('alert')).toHaveTextContent('Mailbox sharing settings are unavailable.');
		expect(container).not.toHaveTextContent(/example\.test|saved|no delegate permissions/i);
		expect(container.querySelector('button, input, select, form, table')).toBeNull();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('aborts each prior listener and replaces the panel across account, auth and discovery changes', async () => {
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

	it('ignores a late logout from the previous account and honors the current logout immediately', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		const { authUser } = await renderAsUser(Page, {}, member);
		signal.mockReturnValue(current.signal);
		user.set({ ...authUser, userId: 2 });
		await tick();
		previous.abort();
		await tick();
		expect(panel()).toBeVisible();
		current.abort();
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable for this account');
	});

	it('updates the heading and unavailable message in place in all three languages', async () => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		for (const [language, title, message] of [
			['en', 'Mailbox sharing settings', 'Mailbox sharing settings are unavailable.'],
			['zh', '邮箱共享设置', '无法获取邮箱共享设置。'],
			['de', 'Einstellungen zur Postfachfreigabe', 'Die Einstellungen zur Postfachfreigabe sind nicht verfügbar.']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
			expect(screen.getByRole('region')).toBe(original);
			expect(screen.getByRole('alert')).toHaveTextContent(message);
		}
	});
});
