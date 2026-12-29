import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { page } from '$app/state';
import { invalidateAll } from '$app/navigation';
import { authenticated, user } from '$lib/stores/auth';
import { setLocale } from '$lib/i18n';
import ErrorPage from './+error.svelte';
import { jmapSession } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';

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
	jmapSession.set(null);
	setLocale('en');
	mockPage.url.pathname = '/inbox';
	mockPage.status = 200;
	mockPage.error = null;
});

describe('+error.svelte', () => {
	it('renders localized 404 page with Go to Inbox link when authenticated and Retry', async () => {
		setEnabledApps({ mail: true });
		render(ErrorPage);

		expect(screen.getByRole('heading', { level: 1, name: 'Page not found' })).toBeInTheDocument();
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

		await fireEvent.click(await screen.findByText('Error details'));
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
		await fireEvent.click(await screen.findByText('错误详情'));
		expect(container.textContent).toContain('req-adm-503');
		expect(container.textContent).toContain('503');
		expect(container.textContent).toContain('BZ080');
		unmount();

		setLocale('de');
		render(ErrorPage);
		expect(screen.getByText('Diese Seite konnte nicht geladen werden')).toBeInTheDocument();
	});

	type SessionApps = NonNullable<NonNullable<JmapSession['effectiveCapabilities']>['apps']>;

	function setEnabledApps(apps: SessionApps, isGuest = false) {
		const session: JmapSession = {
			username: 'page.fixture@example.test', state: 'test', accounts: {}, primaryAccounts: {}, capabilities: {},
			apiUrl: '/jmap', downloadUrl: '/download', uploadUrl: '/upload', eventSourceUrl: '/events',
			isGuest,
			effectiveCapabilities: { apps, features: {}, guest: {} },
		};
		jmapSession.set(session);
	}

	it('returns a guest with only Meet enabled to Meet with a matching label', () => {
		authenticated.set(true);
		user.set({ email: 'guest-meet@example.test', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		setEnabledApps({ meet: true }, true);
		try {
			render(ErrorPage);
			const link = screen.getByRole('link', { name: /meet/i });
			expect(link).toHaveAttribute('href', '/meet');
			expect(link).not.toHaveAccessibleName(/inbox|mail/i);
			expect(screen.queryByRole('link', { name: /inbox|mail/i })).toBeNull();
		} finally {
			jmapSession.set(null);
		}
	});

	it('returns a member without Inbox to Calendar with a matching label', () => {
		user.set({ email: 'calendar-member@example.test', isAdmin: false, hasMailbox: false });
		setEnabledApps({ calendar: true });
		try {
			const expectedHref = '/calendar';
			render(ErrorPage);
			const link = screen.getByRole('link', { name: /calendar/i });
			expect(link).toHaveAttribute('href', expectedHref);
			expect(link).not.toHaveAttribute('href', '/inbox');
			expect(link).not.toHaveAccessibleName(/inbox|mail/i);
		} finally {
			jmapSession.set(null);
		}
	});

	it('returns a member with no entitled apps to the app launcher with a matching label', () => {
		user.set({ email: 'no-apps-member@example.test', isAdmin: false, hasMailbox: false });
		setEnabledApps({});
		try {
			render(ErrorPage);
			const link = screen.getByRole('link', { name: /app/i });
			expect(link).toHaveAttribute('href', '/apps');
			expect(link).not.toHaveAttribute('href', '/inbox');
			expect(link).not.toHaveAccessibleName(/inbox|mail/i);
		} finally {
			jmapSession.set(null);
		}
	});

	it('returns a guest without loaded capabilities to Chat, matching the guest route fallback', () => {
		authenticated.set(true);
		user.set({ email: 'guest-unknown@example.test', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		jmapSession.set(null);
		render(ErrorPage);
		const link = screen.getByRole('link', { name: 'Go to Chat' });
		expect(link).toHaveAttribute('href', '/chat');
		expect(screen.queryByRole('link', { name: /inbox|mail/i })).toBeNull();
	});

	it('returns a guest whose capabilities enable no app to the app launcher', () => {
		authenticated.set(true);
		user.set({ email: 'guest-no-apps@example.test', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		setEnabledApps({}, true);
		try {
			render(ErrorPage);
			const link = screen.getByRole('link', { name: 'Go to app launcher' });
			expect(link).toHaveAttribute('href', '/apps');
			expect(screen.queryByRole('link', { name: /inbox|mail/i })).toBeNull();
		} finally {
			jmapSession.set(null);
		}
	});

	it.each([
		['en', 'Go to Calendar'],
		['zh', '转到日历'],
		['de', 'Zum Kalender'],
	] as const)('localizes the member return link name for its actual destination in %s', (lang, label) => {
		user.set({ email: 'calendar-member@example.test', isAdmin: false, hasMailbox: false });
		setEnabledApps({ calendar: true });
		setLocale(lang);
		try {
			const view = render(ErrorPage);
			const link = screen.getByRole('link', { name: label });
			expect(link).toHaveAttribute('href', '/calendar');
			expect(link).not.toHaveAccessibleName(/inbox|mail/i);
			view.unmount();
		} finally {
			jmapSession.set(null);
		}
	});

	it.each([
		['en', 'Go to Meet'],
		['zh', '转到会议'],
		['de', 'Zu Meet'],
	] as const)('localizes the guest return link name for its actual destination in %s', (lang, label) => {
		authenticated.set(true);
		user.set({ email: 'guest-meet@example.test', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		setEnabledApps({ meet: true }, true);
		setLocale(lang);
		try {
			const view = render(ErrorPage);
			const link = screen.getByRole('link', { name: label });
			expect(link).toHaveAttribute('href', '/meet');
			expect(link).not.toHaveAccessibleName(/inbox|mail/i);
			view.unmount();
		} finally {
			jmapSession.set(null);
		}
	});

	it('shows corrective return guidance on 404 and keeps a working Retry for temporary failures', async () => {
		user.set({ email: 'calendar-error@example.test', isAdmin: false, hasMailbox: false });
		setEnabledApps({ calendar: true });
		const expectedHref = '/calendar';
		try {
			mockPage.status = 404;
			mockPage.error = { message: 'Not Found' };
			const notFound = render(ErrorPage);
			expect(screen.getByRole('heading', { level: 1, name: 'Page not found' })).toBeInTheDocument();
			const notFoundLink = screen.getByRole('link', { name: /calendar/i });
			expect(notFoundLink).toHaveAttribute('href', expectedHref);
			expect(notFoundLink).not.toHaveAttribute('href', '/inbox');
			notFound.unmount();

			mockPage.status = 503;
			mockPage.error = { message: 'Temporarily unavailable' };
			render(ErrorPage);
			expect(screen.getByText('Unable to load this page')).toBeInTheDocument();
			const failureLink = screen.getByRole('link', { name: /calendar/i });
			expect(failureLink).toHaveAttribute('href', expectedHref);
			const retry = screen.getByRole('button', { name: 'Retry' });
			expect(retry).toBeEnabled();
			await fireEvent.click(retry);
			expect(invalidateAll).toHaveBeenCalledTimes(1);
		} finally {
			jmapSession.set(null);
		}
	});

	it('focuses the mounted main after Retry invalidation updates rendered content', async () => {
		setEnabledApps({ mail: true });
		mockPage.status = 503;
		const main = document.createElement('main');
		main.id = 'main-content';
		main.tabIndex = -1;
		document.body.append(main);

		let finishInvalidation: () => void = () => {};
		vi.mocked(invalidateAll).mockImplementationOnce(
			() =>
				new Promise<void>((resolve) => {
					finishInvalidation = () => {
						authenticated.set(false);
						user.set(null);
						resolve();
					};
				})
		);

		const { unmount } = render(ErrorPage, { target: main });
		try {
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			expect(invalidateAll).toHaveBeenCalledTimes(1);
			expect(screen.getByRole('link', { name: 'Go to Inbox' })).toBeInTheDocument();
			expect(main).not.toHaveFocus();

			finishInvalidation();
			expect(main).not.toHaveFocus();

			expect(await screen.findByRole('link', { name: 'Back to sign in' })).toHaveAttribute('href', '/');
			await waitFor(() => expect(main).toHaveFocus());
		} finally {
			unmount();
			main.remove();
		}
	});

	it('focuses a replacement main after Retry invalidation as the route content changes', async () => {
		setEnabledApps({ mail: true });
		mockPage.status = 503;
		const original = document.createElement('main');
		original.id = 'main-content';
		original.tabIndex = -1;
		original.textContent = 'Original route content';
		document.body.append(original);

		const replacement = document.createElement('main');
		replacement.id = 'main-content';
		replacement.tabIndex = -1;
		replacement.textContent = 'Updated route content';

		let finishInvalidation: () => void = () => {};
		vi.mocked(invalidateAll).mockImplementationOnce(
			() =>
				new Promise<void>((resolve) => {
					finishInvalidation = () => {
						original.replaceWith(replacement);
						resolve();
					};
				})
		);

		const { unmount } = render(ErrorPage, { target: original });
		try {
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			expect(invalidateAll).toHaveBeenCalledTimes(1);
			expect(document.getElementById('main-content')).toBe(original);
			expect(original).not.toHaveFocus();

			finishInvalidation();
			expect(document.getElementById('main-content')).toBe(replacement);
			expect(replacement).toHaveTextContent('Updated route content');
			expect(replacement).not.toHaveFocus();

			await waitFor(() => expect(replacement).toHaveFocus());
		} finally {
			unmount();
			original.remove();
			replacement.remove();
		}
	});

	it('adds tabindex="-1" to an unfocusable recovered main before moving focus after Retry', async () => {
		setEnabledApps({ mail: true });
		mockPage.status = 503;
		const main = document.createElement('main');
		main.textContent = 'Recovered route content';
		document.body.append(main);

		const { unmount } = render(ErrorPage);
		try {
			expect(main).not.toHaveAttribute('tabindex');
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(main).toHaveFocus());
			expect(main).toHaveAttribute('tabindex', '-1');
		} finally {
			unmount();
			main.remove();
		}
	});

	it('reloads the current page when Retry invalidation fails and allows another retry', async () => {
		setEnabledApps({ mail: true });
		mockPage.status = 503;
		const reload = vi.fn();
		vi.stubGlobal('location', { reload });
		vi.mocked(invalidateAll).mockRejectedValueOnce(new Error('invalidation failed'));

		const { unmount } = render(ErrorPage);
		try {
			const retry = screen.getByRole('button', { name: 'Retry' });
			await fireEvent.click(retry);
			await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
			expect(invalidateAll).toHaveBeenCalledTimes(1);

			// The failed attempt must not consume the route's retry affordance.
			expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(invalidateAll).toHaveBeenCalledTimes(2));
			expect(reload).toHaveBeenCalledTimes(1);
		} finally {
			unmount();
			vi.unstubAllGlobals();
		}
	});
});
