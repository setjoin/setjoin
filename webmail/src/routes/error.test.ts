import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { page } from '$app/state';
import { invalidateAll } from '$app/navigation';
import { authenticated, user } from '$lib/stores/auth';
import { setLocale } from '$lib/i18n';
import ErrorPage from './+error.svelte';

const mockPage = page as {
	url: { pathname: string; searchParams: URLSearchParams; hash: string };
	status: number;
	error: (App.Error & { requestId?: string; status?: number; code?: string }) | null;
};

const writeTextMock = vi.fn().mockResolvedValue(undefined);

beforeEach(() => {
	setLocale('en');
	authenticated.set(true);
	user.set({ email: 'alice@test.local', isAdmin: false, hasMailbox: true });
	mockPage.url.pathname = '/unknown-page';
	mockPage.status = 404;
	mockPage.error = { message: 'Not Found' };
	vi.mocked(invalidateAll).mockReset().mockResolvedValue(undefined);
	writeTextMock.mockClear();
	Object.defineProperty(navigator, 'clipboard', {
		value: { writeText: writeTextMock },
		configurable: true,
	});
});

afterEach(() => {
	setLocale('en');
	mockPage.url.pathname = '/inbox';
	mockPage.status = 200;
	mockPage.error = null;
});

describe('+error.svelte', () => {
	it('renders localized 404 page with Go to Inbox link when authenticated and Retry', async () => {
		render(ErrorPage);

		expect(screen.getByText('Page not found')).toBeInTheDocument();
		expect(screen.getByText('404')).toBeInTheDocument();
		const link = screen.getByRole('link', { name: 'Go to Inbox' });
		expect(link).toHaveAttribute('href', '/inbox');

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(invalidateAll).toHaveBeenCalledTimes(1);
	});

	it('links to "/" when unauthenticated', () => {
		authenticated.set(false);
		user.set(null);

		render(ErrorPage);

		const link = screen.getByRole('link', { name: 'Back to sign in' });
		expect(link).toHaveAttribute('href', '/');
		expect(screen.queryByRole('link', { name: 'Go to Inbox' })).toBeNull();
	});

	it('renders fatal route error with copyable x-request-id when present', async () => {
		mockPage.url.pathname = '/inbox';
		mockPage.status = 500;
		mockPage.error = {
			message: 'SELECT * FROM sensitive_table',
			requestId: 'req-fatal-500',
		};

		const { container } = render(ErrorPage);

		expect(screen.getByText('Unable to load this page')).toBeInTheDocument();
		expect(screen.getByText('500')).toBeInTheDocument();
		expect(container.textContent).not.toContain('SELECT * FROM');

		await fireEvent.click(screen.getByText('Error details'));
		expect(container.textContent).toContain('req-fatal-500');

		await fireEvent.click(screen.getByRole('button', { name: 'Copy error details' }));
		expect(writeTextMock).toHaveBeenCalledWith('x-request-id: req-fatal-500');
	});

	it('includes status and BZ* code in details only on admin routes and localizes in zh/de', async () => {
		mockPage.url.pathname = '/admin/users';
		mockPage.status = 503;
		mockPage.error = {
			message: 'Downstream unavailable',
			requestId: 'req-adm-503',
			status: 503,
			code: 'BZ080',
		};

		setLocale('zh');
		const { container, unmount } = render(ErrorPage);
		expect(screen.getByText('无法加载此页面')).toBeInTheDocument();
		await fireEvent.click(screen.getByText('错误详情'));
		expect(container.textContent).toContain('req-adm-503');
		expect(container.textContent).toContain('503');
		expect(container.textContent).toContain('BZ080');
		unmount();

		setLocale('de');
		render(ErrorPage);
		expect(screen.getByText('Diese Seite konnte nicht geladen werden')).toBeInTheDocument();
	});
});
