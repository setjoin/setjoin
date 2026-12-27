import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, render, waitFor } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { tick } from 'svelte';
import { beforeNavigate, goto } from '$app/navigation';
import { composeStore } from '$lib/stores/compose';
import { page } from '$app/state';
import { setLocale } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui/toasts.svelte';
import { beginMailTeardown, endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';
import type { WipeDeps } from '$lib/offline/wipe';
import { RemindersStore } from '$lib/stores/reminders.svelte';

const mockLogout = vi.fn<() => Promise<void>>();
const watchWipe = vi.hoisted(() => vi.fn((_deps: WipeDeps) => vi.fn()));

vi.mock('$lib/offline/wipe', async original => ({
	...await original<typeof import('$lib/offline/wipe')>(),
	installWipeHandler: watchWipe
}));

vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return {
		...actual,
		logout: () => mockLogout(),
	};
});

import { authenticated, user, authInitializing, authResolution, impersonating } from '$lib/stores/auth';
import Layout from './+layout.svelte';

const mockPage = page as { url: { pathname: string; searchParams: URLSearchParams; hash: string } };

describe('Layout doLogout error feedback (#693)', () => {
	beforeEach(() => {
		clearToasts();
		mockLogout.mockReset();
		setLocale('en');
		mockPage.url.pathname = '/inbox';
		mockPage.url.searchParams = new URLSearchParams();
		mockPage.url.hash = '';
		const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
	});

	afterEach(() => {
		clearToasts();
		setLocale('en');
	});

	it('protects minimized drafts on a mailbox switch and allows navigation once they are closed', async () => {
		render(Layout);
		await tick();
		const guard = vi.mocked(beforeNavigate).mock.calls.at(-1)![0];
		const cancel = vi.fn();
		const target = { route: { id: '/inbox' as const }, params: {}, scroll: null };
		const navigation: Parameters<typeof guard>[0] = {
			type: 'goto', willUnload: false, complete: Promise.resolve(),
			from: { ...target, url: new URL('https://example.test/inbox') },
			to: { ...target, url: new URL('https://example.test/inbox?mbx=42') },
			cancel
		};
		const pending = composeStore.open()!;
		composeStore.registerSnapshotReader(pending, () => null);
		const id = composeStore.open({ subject: 'Keep this draft' })!;
		composeStore.minimize(id);
		try {
			guard(navigation);
			expect(cancel).toHaveBeenCalledOnce();
			expect(get(composeStore).sessions[1]).toMatchObject({ id, minimized: false });
			expect(composeStore.collectLiveSnapshots()[0].subject).toBe('Keep this draft');
		} finally {
			composeStore.close(id);
			composeStore.close(pending);
		}
		guard(navigation);
		expect(cancel).toHaveBeenCalledOnce();
	});

	it('compares every live draft with the destination after visiting Calendar, treating empty mbx as personal', async () => {
		render(Layout);
		await tick();
		const guard = vi.mocked(beforeNavigate).mock.calls.at(-1)![0];
		const cancel = vi.fn();
		const target = { params: {}, scroll: null };
		const navigate = (query: string) => guard({
			type: 'goto', willUnload: false, complete: Promise.resolve(), cancel,
			from: { ...target, route: { id: '/calendar' }, url: new URL('https://example.test/calendar') },
			to: { ...target, route: { id: '/inbox' }, url: new URL('https://example.test/inbox' + query) }
		});
		const personal = composeStore.open()!;
		const other = composeStore.open()!;
		composeStore.minimize(other);
		const draft = composeStore.collectLiveSnapshots()[1];
		const unregister = composeStore.registerSnapshotReader(other, () => ({ ...draft, accountId: '42' }));
		try {
			navigate('');
			expect(cancel).toHaveBeenCalledOnce();
			expect(get(composeStore).sessions.find(row => !row.minimized)?.id).toBe(other);
			navigate('?mbx=');
			expect(cancel).toHaveBeenCalledTimes(2);
			composeStore.close(other);
			navigate('?mbx=');
			expect(cancel).toHaveBeenCalledTimes(2);
		} finally {
			unregister();
			composeStore.close(other);
			composeStore.close(personal);
		}
	});

	it('announces sign-out in a live region that survives removal of the shell', async () => {
		const view = render(Layout);
		await tick();
		authenticated.set(false);
		user.set(null);
		const status = await view.findByText('Signed out. Mail cleared from this view.');
		expect(status).toHaveAttribute('role', 'status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
	});

	it('surfaces a visible localized danger toast when sign-out fails', async () => {
		mockLogout.mockRejectedValueOnce(new Error('network error'));
		const { getByLabelText, findByRole } = render(Layout);

		await fireEvent.click(getByLabelText('Sign out'));

		const alert = await findByRole('alert');
		expect(alert).toHaveTextContent('Could not sign out. Please try again.');
		expect(toasts.some((item) => item.variant === 'danger')).toBe(true);
	});

	it('localizes the logout failure toast in zh', async () => {
		setLocale('zh');
		mockLogout.mockRejectedValueOnce(new Error('network error'));
		const { getByLabelText, findByRole } = render(Layout);

		await fireEvent.click(getByLabelText('退出登录'));

		await waitFor(async () => {
			const alert = await findByRole('alert');
			expect(alert).toHaveTextContent('无法退出登录。请重试。');
		});
	});
});

// #756. A matched cleanup can finish after teardown, but the old UI must
// never navigate or clear impersonation for the authenticated successor.
describe('Layout logout callback ownership', () => {
	function signIn(id: number, acting: boolean) {
		const account = {
			userId: id, email: 'member-' + id + '@example.test', accountType: 'member' as const,
			isAdmin: false, hasMailbox: true
		};
		updateMailIdentity(account, true, acting);
		authResolution.set({ state: 'authenticated', attempt: id, user: account });
		user.set(account);
		authenticated.set(true);
		impersonating.set(acting);
		authInitializing.set(false);
	}

	beforeEach(() => {
		clearToasts();
		setLocale('en');
		mockLogout.mockReset();
		watchWipe.mockClear();
		vi.mocked(goto).mockClear();
		vi.spyOn(RemindersStore.prototype, 'load').mockResolvedValue(undefined);
		mockPage.url.pathname = '/inbox';
		mockPage.url.searchParams = new URLSearchParams();
		mockPage.url.hash = '';
	});

	afterEach(() => {
		endMailLogin();
		authenticated.set(false);
		user.set(null);
		impersonating.set(false);
		authResolution.set({ state: 'anonymous', attempt: 3, status: 401 });
		clearToasts();
		vi.restoreAllMocks();
	});

	it.each([
		['sign out', 'current'], ['sign out', 'replaced'], ['sign out', 'late error'],
		['device wipe', 'current'], ['device wipe', 'replaced'],
		['impersonation exit', 'current'], ['impersonation exit', 'replaced']
	] as const)('handles %s for a %s owner', async (entry, outcome) => {
		const acting = entry === 'impersonation exit';
		signIn(17, acting);
		const response = Promise.withResolvers<void>();
		mockLogout.mockImplementationOnce(() => {
			const leaving = beginMailTeardown();
			return response.promise.finally(leaving.release);
		});
		const view = render(Layout);
		await tick();
		if (entry === 'device wipe') {
			expect(watchWipe).toHaveBeenCalledOnce();
			const { logout } = watchWipe.mock.calls[0][0];
			// The security-lane owner has already matched its target and retired
			// the old access by the time it calls the layout's logout callback.
			endMailLogin();
			await tick();
			logout();
		} else if (acting) {
			await fireEvent.click(view.getByRole('button', { name: 'Exit' }));
		} else {
			await fireEvent.click(view.getByLabelText('Sign out'));
		}
		expect(mockLogout).toHaveBeenCalledOnce();
		const pending = mockLogout.mock.results[0].value as Promise<void>;
		if (outcome !== 'current') signIn(18, acting);
		await tick();
		expect(goto).not.toHaveBeenCalled();
		if (outcome === 'late error') response.reject(new Error('sign out unavailable'));
		else response.resolve();
		await pending.catch(() => undefined);
		await tick();

		if (outcome === 'current') {
			const destination = entry === 'device wipe' ? '/security-event?reason=remote-wipe' : '/';
			expect(goto).toHaveBeenCalledExactlyOnceWith(destination);
			expect(get(impersonating)).toBe(false);
		} else {
			expect(goto).not.toHaveBeenCalled();
			expect(get(user)?.userId).toBe(18);
			expect(get(impersonating)).toBe(acting);
			if (acting) expect(view.getByRole('button', { name: 'Exit' })).toBeVisible();
		}
		expect(toasts.some(item => item.variant === 'danger')).toBe(false);
		expect(view.queryByText('Could not sign out. Please try again.')).toBeNull();
	});
});
