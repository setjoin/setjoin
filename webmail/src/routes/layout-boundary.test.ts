import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createRawSnippet } from 'svelte';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import * as authStore from '$lib/stores/auth';
const { authenticated, user, authInitializing, authResolution } = authStore;
import { jmapSession } from '$lib/stores/session';
import { composeStore } from '$lib/stores/compose';
import { page } from '$app/state';
import { setLocale } from '$lib/i18n';

const composeCrashState = vi.hoisted(() => ({
	crashId: null as number | null,
}));

vi.mock('$lib/components/ComposeScreen.svelte', () => ({
	default: (_anchor: unknown, props: { session?: { id: number; minimized?: boolean } }) => {
		const id = props?.session?.id ?? -1;
		if (composeCrashState.crashId === id) {
			throw new Error(`Compose render crash for ${id}`);
		}
		const el = document.createElement('div');
		el.setAttribute('data-testid', `mock-compose-${id}`);
		el.textContent = `Compose ${id}`;
		if (_anchor && (_anchor as Node).parentNode) {
			(_anchor as Node).parentNode!.insertBefore(el, _anchor as Node);
		}
		return {};
	},
}));

import Layout from './+layout.svelte';

const mockPage = page as { url: { pathname: string; searchParams: URLSearchParams; hash: string } };

function makeSession(apps: Record<string, boolean>) {
	return {
		apiUrl: '/jmap',
		downloadUrl: '/blobs/{blobId}',
		uploadUrl: '/upload',
		eventSourceUrl: '/events',
		state: 's1',
		accounts: {},
		primaryAccounts: {},
		username: 'alice@test.local',
		capabilities: {},
		effectiveCapabilities: {
			apps,
			features: {},
		},
	} as never;
}

beforeEach(() => {
	setLocale('en');
	composeCrashState.crashId = null;
	mockPage.url.pathname = '/inbox';
	mockPage.url.searchParams = new URLSearchParams();
	mockPage.url.hash = '';
	jmapSession.set(null);
	composeStore.reset();
	authenticated.set(true);
	const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
	user.set(nextUser);
	authInitializing.set(false);
	authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
});

afterEach(() => {
	setLocale('en');
	composeStore.reset();
	composeCrashState.crashId = null;
	vi.unstubAllGlobals();
});

describe('+layout.svelte <svelte:boundary>', () => {
	it('contains a route render error inside main outlet, keeps shell intact, and recovers on Retry', async () => {
		let shouldThrow = true;
		const children = createRawSnippet(() => {
			if (shouldThrow) {
				throw Object.assign(new Error('SELECT * FROM secret\n    at route.ts:1:1'), {
					requestId: 'req-layout-1',
				});
			}
			return {
				render: () => '<div data-testid="recovered-route">Recovered Route</div>',
			};
		});

		const { container } = render(Layout, { children });

		expect(screen.getByText('Something went wrong in this view')).toBeInTheDocument();
		expect(container.querySelector('.sj-rail')).not.toBeNull();
		expect(container.querySelector('.sj-topbar')).not.toBeNull();
		expect(container.textContent).not.toContain('SELECT * FROM');

		shouldThrow = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(screen.getByTestId('recovered-route')).toBeInTheDocument();
	});

	it('moves focus from the authenticated main-pane boundary Retry button to #main-content after reset', async () => {
		let shouldThrow = true;
		const children = createRawSnippet(() => {
			if (shouldThrow) {
				throw new Error('Authenticated route crash');
			}
			return {
				render: () => '<section data-testid="recovered-inbox"><h1>Recovered inbox</h1></section>',
			};
		});

		render(Layout, { children });
		const retry = screen.getByRole('button', { name: 'Retry' });
		retry.focus();
		expect(retry).toHaveFocus();

		shouldThrow = false;
		await fireEvent.click(retry);

		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		expect(screen.getByTestId('recovered-inbox')).toBeInTheDocument();
		const main = document.getElementById('main-content');
		expect(main).not.toBeNull();
		expect(main).toHaveAttribute('tabindex', '-1');
		await waitFor(() => expect(main).toHaveFocus());
	});

	it('contains an unauthenticated route render error and offers Back to sign in', async () => {
		mockPage.url.pathname = '/setup';
		authenticated.set(false);
		user.set(null);
		authInitializing.set(false);
		authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });

		const children = createRawSnippet(() => {
			throw new Error('Public route crash');
		});

		render(Layout, { children });

		expect(screen.getByText('Something went wrong in this view')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Back to sign in' })).toHaveAttribute('href', '/');
	});

	it('renders a localized task-specific title when the booking receipt boundary fails on /book/confirm', async () => {
		mockPage.url.pathname = '/book/confirm';
		authenticated.set(false);
		user.set(null);
		authInitializing.set(false);
		authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });
		document.title = '';

		const children = createRawSnippet(() => {
			throw new Error('Receipt render crash');
		});

		render(Layout, { children });

		expect(screen.getByText('Something went wrong in this view')).toBeInTheDocument();
		await waitFor(() => expect(document.title).toBe('Confirm appointment · Setjoin'));

		setLocale('zh');
		await waitFor(() => expect(document.title).toBe('确认预约 · Setjoin'));
	});

	it.each(['/blocked', '/security-event'])(
		'uses the capability-aware recovery link for an authenticated user on %s when the public boundary fails',
		async (path) => {
			mockPage.url.pathname = path;
			jmapSession.set(makeSession({ calendar: true }));
			const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
			authenticated.set(true);
			user.set(nextUser);
			authInitializing.set(false);
			authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });

			const children = createRawSnippet(() => {
				throw new Error('Public route crash');
			});

			render(Layout, { children });

			expect(screen.getByText('Something went wrong in this view')).toBeInTheDocument();
			expect(screen.getByRole('link', { name: 'Go to Calendar' })).toHaveAttribute('href', '/calendar');
			expect(screen.queryByRole('link', { name: 'Back to sign in' })).toBeNull();

			setLocale('zh');
			await waitFor(() => {
				expect(screen.getByRole('link', { name: '转到日历' })).toHaveAttribute('href', '/calendar');
			});
		}
	);

	it.each(['/blocked', '/security-event'])(
		'keeps the sign-in recovery link for an unauthenticated user on %s when the public boundary fails',
		(path) => {
			mockPage.url.pathname = path;
			jmapSession.set(makeSession({ calendar: true }));
			authenticated.set(false);
			user.set(null);
			authInitializing.set(false);
			authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });

			const children = createRawSnippet(() => {
				throw new Error('Public route crash');
			});

			render(Layout, { children });

			expect(screen.getByText('Something went wrong in this view')).toBeInTheDocument();
			expect(screen.getByRole('link', { name: 'Back to sign in' })).toHaveAttribute('href', '/');
		}
	);

	it('moves focus from the public boundary Retry button to the replacement main after reset', async () => {
		mockPage.url.pathname = '/setup';
		authenticated.set(false);
		user.set(null);
		authInitializing.set(false);
		authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });

		let shouldThrow = true;
		const children = createRawSnippet(() => {
			if (shouldThrow) {
				throw new Error('Public route crash');
			}
			return {
				render: () => '<section data-testid="recovered-public"><h1>Recovered public route</h1></section>',
			};
		});

		render(Layout, { children });
		const retry = screen.getByRole('button', { name: 'Retry' });
		retry.focus();
		expect(retry).toHaveFocus();

		shouldThrow = false;
		await fireEvent.click(retry);

		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		expect(screen.getByTestId('recovered-public')).toBeInTheDocument();
		const main = screen.getByRole('main');
		expect(main).toHaveClass('sj-unauthenticated-content');
		await waitFor(() => expect(main).toHaveFocus());
	});

	it('isolates a crashed ComposeScreen session while keeping shell and other compose sessions intact', async () => {
		const id1 = composeStore.open({ subject: 'First draft', to: 'bob@test.local' })!;
		const id2 = composeStore.open({ subject: 'Broken draft', to: '' })!;
		composeCrashState.crashId = id2;

		const children = createRawSnippet(() => ({
			render: () => '<div data-testid="inbox-outlet">Inbox Outlet</div>',
		}));

		const { container } = render(Layout, { children });

		await waitFor(() => {
			expect(screen.getByText('Unable to display composer')).toBeInTheDocument();
		});
		// Outer shell and route outlet remain intact
		expect(container.querySelector('.sj-rail')).not.toBeNull();
		expect(screen.getByTestId('inbox-outlet')).toBeInTheDocument();
		// Other open compose session remains intact
		expect(screen.getByTestId(`mock-compose-${id1}`)).toBeInTheDocument();

		// Retry recovers session id2
		composeCrashState.crashId = null;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId(`mock-compose-${id2}`)).toBeInTheDocument();
		});
	});

	it('moves focus from auth-unavailable Retry button to recovered #main-content after checkAuth succeeds', async () => {
		authenticated.set(false);
		authResolution.set({ state: 'unavailable', attempt: 1, cause: 'offline' });
		const checkAuthSpy = vi.spyOn(authStore, 'checkAuth').mockImplementation(async () => {
			authenticated.set(true);
			authResolution.set({ state: 'authenticated', attempt: 2, user: { email: 'alice@test.local', isAdmin: false, hasMailbox: true } });
			return true;
		});
		const children = createRawSnippet(() => ({
			render: () => '<div data-testid="recovered-auth">Recovered</div>',
		}));
		try {
			render(Layout, { children });
			const retry = screen.getByRole('button', { name: 'Retry' });
			retry.focus();
			await fireEvent.click(retry);
			expect(checkAuthSpy).toHaveBeenCalledTimes(1);
			await waitFor(() => expect(screen.getByTestId('recovered-auth')).toBeInTheDocument());
			const main = document.getElementById('main-content');
			await waitFor(() => expect(main).toHaveFocus());
		} finally {
			checkAuthSpy.mockRestore();
		}
	});
});
