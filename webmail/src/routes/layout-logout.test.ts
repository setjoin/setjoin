import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, render, waitFor } from '@testing-library/svelte/svelte5';
import { page } from '$app/state';
import { setLocale } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui/toasts.svelte';

const mockLogout = vi.fn<() => Promise<void>>();

vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return {
		...actual,
		logout: () => mockLogout(),
	};
});

import { authenticated, user, authInitializing, authResolution } from '$lib/stores/auth';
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
