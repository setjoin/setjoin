/**
 * layout.test.ts — Task 7: Post-login redirect + SPA route guards
 *
 * Tests the $effect blocks in +layout.svelte:
 * 1. Post-login redirect from '/' → firstEnabledApp
 * 2. Auth guard: unauthenticated → redirect to '/'
 * 3. Auth guard: public setup bypasses the guard, deleted mail requires a session
 * 4. App route guard: blocked app → redirect to firstEnabledApp
 *
 * Strategy: render the Layout component with controlled store state and
 * a mocked `goto`, then assert it fires with the right arguments.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, render, waitFor, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { createRawSnippet, tick } from 'svelte';
import { authenticated, user, authInitializing, authResolution, impersonating } from '$lib/stores/auth';
import { jmapSession, effectiveCaps, firstEnabledApp, sessionResolved } from '$lib/stores/session';
import { composeStore } from '$lib/stores/compose';
import { registerShortcut } from '$lib/hooks/useKeyboard.svelte';
import * as deferredViews from '$lib/components/deferredViews';
import * as shellOverlays from '$lib/components/shellOverlays';
import * as riskDialog from '$lib/components/RiskRemediation.svelte';
import { DRAFT_RECOVERY_STORAGE_KEY } from '$lib/stores/draftRecovery';
import { touRemediation } from '$lib/stores/touRemediation';
import { riskRemediation } from '$lib/stores/riskRemediation';
import { requestTour, tourRequest } from '$lib/onboarding/request.svelte';
import { hasSeenTour, markTourSeen, seenKey } from '$lib/onboarding/tour.svelte';
import { Toast, showToast, clearToasts } from '$lib/components/ui';
import { goto } from '$app/navigation';
import { page } from '$app/state';
import { bootstrapLocale, locale, setLocale, t } from '$lib/i18n';
import { applyTheme } from '$lib/theme/apply';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Import the layout under test
import Layout from './+layout.svelte';
import ToastHostFixture from './ToastHostFixture.svelte';

// Mutable page ref provided by the mock in vitest.setup.ts
const mockPage = page as {
	url: { pathname: string; searchParams: URLSearchParams; hash: string };
	error: { message: string } | null;
	status: number;
};
const mockGoto = goto as ReturnType<typeof vi.fn>;

function setPathname(pathname: string) {
	mockPage.url.pathname = pathname;
}

function setSearch(search = '') {
	mockPage.url.searchParams = new URLSearchParams(search);
}

function setHash(hash = '') {
	mockPage.url.hash = hash;
}
function setPageError(error: { message: string } | null = null, status = 200) {
	mockPage.error = error;
	mockPage.status = status;
}

function resetStores() {
	authenticated.set(false);
	user.set(null);
	impersonating.set(false);
	authInitializing.set(true);
	authResolution.set({ state: 'probing', attempt: 0 });
	jmapSession.set(null);
	sessionResolved.set(false);
	setLocale('en');
	localStorage.removeItem('locale');
}

function setAuthenticated(isAdmin = false) {
	authenticated.set(true);
	const nextUser = { email: 'alice@test.local', isAdmin, hasMailbox: true };
	user.set(nextUser);
	authInitializing.set(false);
	authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
}

function setUnauthenticated() {
	authenticated.set(false);
	user.set(null);
	authInitializing.set(false);
	authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });
}

// P14/P11c (C-6): a guest session — accountType drives the fail-closed route
// allowlist below, independent of $jmapSession/$effectiveCaps entirely.
function setGuestAuthenticated() {
	authenticated.set(true);
	const nextUser = { email: 'pat@partner.example', isAdmin: false, hasMailbox: false, accountType: 'guest' as const };
	user.set(nextUser);
	authInitializing.set(false);
	authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
}

beforeEach(() => {
	resetStores();
	sessionStorage.clear();
	clearToasts();
	localStorage.removeItem('locale');
	localStorage.removeItem('sj-theme');
	localStorage.removeItem('theme-mode');
	delete document.documentElement.dataset.theme;
	mockGoto.mockClear();
	// Default: unauthenticated, on inbox
	setPathname('/inbox');
	setSearch();
	setHash();
});

afterEach(() => {
	vi.unstubAllGlobals();
	sessionStorage.clear();
	clearToasts();
	// Restore pathname to default
	setPathname('/inbox');
	setSearch();
	setHash();
});

// ── Post-login redirect ──────────────────────────────────────────────────────

describe('Post-login redirect', () => {
	it('restores the persisted locale on a hard-refresh mount', async () => {
		localStorage.setItem('locale', 'zh');
		setPathname('/');
		setUnauthenticated();

		await bootstrapLocale();
		render(Layout);

		await waitFor(() => expect(get(locale)).toBe('zh'));
		expect(document.documentElement.lang).toBe('zh');
	});

	it('redirects to /inbox when authenticated and pathname is "/" with mail as first enabled app', async () => {
		setPathname('/');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@test.local',
			capabilities: {},
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		});
		expect(get(firstEnabledApp)).toBe('/inbox');

		setAuthenticated();
		render(Layout);

		// Allow effects to flush
		await vi.runAllTimersAsync().catch(() => {});
		// Effect fires synchronously in Svelte 5 runes on first render
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
	});

	it('redirects to /apps when authenticated on "/" with resolved session and no caps (strict fail-closed)', async () => {
		setPathname('/');
		sessionResolved.set(true);
		expect(get(firstEnabledApp)).toBe('/apps');

		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/apps', { replaceState: true });
	});

	it('redirects to /tasks when authenticated and pathname is "/" and only tasks is enabled', async () => {
		setPathname('/');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@test.local',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: true, approvals: false, drive: false, chat: false },
				features: {}
			}
		});

		expect(get(firstEnabledApp)).toBe('/tasks');
		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/tasks', { replaceState: true });
	});

	it('resumes the exact OIDC OP completion route after login', async () => {
		setPathname('/');
		setSearch('continue=%2Fauth%2Foidc%2Fop%2Fcomplete%3Fid%3Drequest-1');
		const assign = vi.fn();
		Object.defineProperty(window, 'location', {
			value: { ...window.location, assign },
			writable: true,
		});
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(assign).toHaveBeenCalledWith(
			'/auth/oidc/op/complete?id=request-1',
		);
		expect(mockGoto).not.toHaveBeenCalled();
	});

	it('rejects an unrelated post-login continuation', async () => {
		setPathname('/');
		setSearch('continue=https%3A%2F%2Fevil.example%2F');
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
	});

	it('resumes a safe agent confirmation return target after login', async () => {
		const actionId = '11111111-1111-4111-8111-111111111111';
		setPathname('/');
		setSearch('returnTo=' + encodeURIComponent(`/agent/confirm/${actionId}`));
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith(`/agent/confirm/${actionId}`, {
			replaceState: true,
		});
	});

	it('resumes a safe agent OAuth authorization return target with its query after login', async () => {
		const search =
			'client_id=test-mcp-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4199%2Fcallback&response_type=code&scope=mail%3Aread&state=st-1';
		const target = `/agent/oauth/authorize?${search}`;
		setPathname('/');
		setSearch('returnTo=' + encodeURIComponent(target));
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith(target, { replaceState: true });
	});

	it('rejects an external or unrelated returnTo after login instead of navigating to it', async () => {
		setPathname('/');
		setSearch('returnTo=' + encodeURIComponent('https://evil.example/agent/confirm/x'));
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith('https://evil.example/agent/confirm/x', expect.anything());
	});

	it('consumes a remembered safe agent task after an external SSO round-trip', async () => {
		const expected = '/agent/oauth/authorize?client_id=test-mcp-cli&state=st-sso';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: expected, expiresAt: Date.now() + 60_000 }),
		);
		setPathname('/apps');
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith(expected, { replaceState: true });
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('ignores an unsafe remembered SSO return target', async () => {
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({
				returnTo: 'https://evil.example/agent/confirm/x',
				expiresAt: Date.now() + 60_000,
			}),
		);
		setPathname('/apps');
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalledWith('https://evil.example/agent/confirm/x', expect.anything());
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('prefers an OIDC OP continuation over a stale SSO pending returnTo and clears it', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		setPathname('/');
		setSearch('continue=' + encodeURIComponent('/auth/oidc/op/complete?id=request-sso-priority'));
		const assign = vi.fn();
		Object.defineProperty(window, 'location', {
			value: { ...window.location, assign },
			writable: true,
		});
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(assign).toHaveBeenCalledWith('/auth/oidc/op/complete?id=request-sso-priority');
		expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('prefers an explicit returnTo over a stale SSO pending returnTo and clears it', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		const explicit = '/agent/confirm/11111111-1111-4111-8111-111111111111';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		setPathname('/');
		setSearch('returnTo=' + encodeURIComponent(explicit));
		setAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith(explicit, { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('does not fall back to a stale SSO pending returnTo when an explicit returnTo is unsafe', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		setPathname('/');
		setSearch('returnTo=' + encodeURIComponent('https://evil.example/agent/confirm/x'));
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		const { container } = render(Layout);

		await waitFor(() => {
			expect(container.querySelector('.sj-toast')?.textContent).toContain(
				t('login.return_to_invalid'),
			);
		});
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('clears a stale SSO pending returnTo and surfaces login.return_to_invalid on /?returnInvalid=1', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		setPathname('/');
		setSearch('returnInvalid=1');
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		const { container } = render(Layout);

		await waitFor(() => {
			expect(container.querySelector('.sj-toast')?.textContent).toContain(
				t('login.return_to_invalid'),
			);
		});
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('emits login.return_to_invalid only once when session resolution follows authentication on /?returnInvalid=1', async () => {
		setPathname('/');
		setSearch('returnInvalid=1');
		jmapSession.set(null);
		sessionResolved.set(false);
		setAuthenticated();

		const { container } = render(Layout);

		await waitFor(() => {
			expect(container.querySelectorAll('.sj-toast')).toHaveLength(1);
		});
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		sessionResolved.set(true);
		await waitFor(() => {
			expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
		});
		expect(container.querySelectorAll('.sj-toast')).toHaveLength(1);
	});

	it('does not follow a stale SSO pending returnTo for a guest session and clears it', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		setPathname('/chat');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'guest',
			accounts: {},
			primaryAccounts: {},
			username: 'pat@partner.example',
			capabilities: {},
			isGuest: true,
			effectiveCapabilities: {
				apps: { chat: true, meet: false },
				features: {},
			},
		} as never);
		setGuestAuthenticated();

		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it.each(['/blocked', '/security-event'])(
		'does not follow a stale SSO pending returnTo on %s and clears it',
		async (pathname) => {
			const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
			sessionStorage.setItem(
				'setjoin.login.returnTo',
				JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
			);
			setPathname(pathname);
			setAuthenticated();

			render(Layout);

			await vi.runAllTimersAsync().catch(() => {});
			expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
			expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		},
	);

	it.each([
		['continue', 'continue=' + encodeURIComponent('/auth/oidc/op/complete?id=request-nonroot')],
		['returnTo', 'returnTo=' + encodeURIComponent('/agent/confirm/11111111-1111-4111-8111-111111111111')],
	])(
		'does not consume a stale SSO pending returnTo on a route carrying %s and clears it',
		async (_param, search) => {
			const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
			sessionStorage.setItem(
				'setjoin.login.returnTo',
				JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
			);
			setPathname('/apps');
			setSearch(search);
			setAuthenticated();

			render(Layout);

			await vi.runAllTimersAsync().catch(() => {});
			expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
			expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		},
	);

	it.each([
		[
			'an expired pending SSO target',
			JSON.stringify({
				returnTo: '/agent/confirm/22222222-2222-4222-8222-222222222222',
				expiresAt: Date.now() - 1000,
			}),
		],
		['malformed pending SSO JSON', '{broken'],
		[
			'a pending SSO target with an unsafe returnTo',
			JSON.stringify({
				returnTo: 'https://evil.example/agent/confirm/x',
				expiresAt: Date.now() + 60_000,
			}),
		],
	])('surfaces login.return_to_invalid when consuming %s on /', async (_label, raw) => {
		sessionStorage.setItem('setjoin.login.returnTo', raw);
		setPathname('/');
		jmapSession.set({
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		} as never);
		setAuthenticated();

		const { container } = render(Layout);

		await waitFor(() => {
			expect(container.querySelector('.sj-toast')?.textContent).toContain(
				t('login.return_to_invalid'),
			);
		});
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it('surfaces login.return_to_invalid for an expired pending SSO target on /apps', async () => {
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({
				returnTo: '/agent/confirm/22222222-2222-4222-8222-222222222222',
				expiresAt: Date.now() - 1000,
			}),
		);
		setPathname('/apps');
		setAuthenticated();

		const { container } = render(Layout);

		await waitFor(() => {
			expect(container.querySelector('.sj-toast')?.textContent).toContain(
				t('login.return_to_invalid'),
			);
		});
		expect(mockGoto).not.toHaveBeenCalledWith(
			'/agent/confirm/22222222-2222-4222-8222-222222222222',
			expect.anything(),
		);
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});

	it.each([
		[
			'/agent/confirm/11111111-1111-4111-8111-111111111111',
			'',
			'/agent/oauth/authorize?client_id=stale&state=stale',
		],
		[
			'/agent/oauth/authorize',
			'client_id=new-client&state=new-state',
			'/agent/confirm/22222222-2222-4222-8222-222222222222',
		],
	])(
		'stays on newly opened %s with a stale pending SSO target and clears it',
		async (pathname, search, stale) => {
			sessionStorage.setItem(
				'setjoin.login.returnTo',
				JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
			);
			setPathname(pathname);
			setSearch(search);
			setAuthenticated();

			render(Layout);

			await vi.runAllTimersAsync().catch(() => {});
			expect(mockGoto).not.toHaveBeenCalled();
			expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		},
	);

	it.each(['/settings', '/calendar'])(
		'does not hijack unrelated deep link %s with a stale pending SSO target and clears it',
		async (pathname) => {
			const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
			sessionStorage.setItem(
				'setjoin.login.returnTo',
				JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
			);
			setPathname(pathname);
			setAuthenticated();

			render(Layout);

			await vi.runAllTimersAsync().catch(() => {});
			expect(mockGoto).not.toHaveBeenCalledWith(stale, expect.anything());
			expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		},
	);
});

// ── Auth guard ───────────────────────────────────────────────────────────────

describe('Auth guard', () => {
	it('renders a public route while the auth probe is still pending', () => {
		setPathname('/');
		authenticated.set(false);
		authInitializing.set(true);
		authResolution.set({ state: 'probing', attempt: 1 });

		const { container } = render(Layout);

		expect(container.querySelector('.sj-unauthenticated-content')).not.toBeNull();
		expect(container.querySelector('.sj-shell-loading')).toBeNull();
	});

	it('shows an actionable retry state without redirecting when auth is unavailable', async () => {
		setPathname('/inbox');
		authenticated.set(false);
		authInitializing.set(false);
		authResolution.set({ state: 'unavailable', attempt: 2, cause: 'server' });

		render(Layout);

		expect(document.querySelector('.sj-auth-unavailable')).not.toBeNull();
		expect(document.querySelector('.sj-unauthenticated-content')).toBeNull();
		expect(document.querySelector('.sj-auth-unavailable button')).not.toBeNull();
		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalled();
	});

	it('redirects to "/" when unauthenticated and on /inbox', async () => {
		setPathname('/inbox');
		setUnauthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/');
	});

	it('preserves an anonymous agent confirmation task in the sign-in returnTo', async () => {
		const actionId = '11111111-1111-4111-8111-111111111111';
		setPathname(`/agent/confirm/${actionId}`);
		setUnauthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith(
			'/?returnTo=' + encodeURIComponent(`/agent/confirm/${actionId}`),
			{ replaceState: true },
		);
	});

	it('preserves the complete anonymous agent OAuth authorization query in the sign-in returnTo', async () => {
		const search =
			'client_id=test-mcp-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4199%2Fcallback&response_type=code&resource=https%3A%2F%2Fmail.example%2Fmcp&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&scope=mail%3Aread&state=st-ui-1';
		setPathname('/agent/oauth/authorize');
		setSearch(search);
		setUnauthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith(
			'/?returnTo=' + encodeURIComponent(`/agent/oauth/authorize?${search}`),
			{ replaceState: true },
		);
	});

	it.each([
		['an oversized confirmation id', `/agent/confirm/${'a'.repeat(129)}`, ''],
		['an oversized OAuth query', '/agent/oauth/authorize', `client_id=test&state=${'a'.repeat(5000)}`],
		['an encoded path traversal', '/agent/confirm/%2e%2e', ''],
	])(
		'redirects %s to the login page with an invalid-return notice instead of silently dropping it',
		async (_label, pathname, search) => {
			setPathname(pathname);
			setSearch(search);
			setUnauthenticated();
			render(Layout);

			await vi.runAllTimersAsync().catch(() => {});
			expect(mockGoto).toHaveBeenCalledWith('/?returnInvalid=1');
			expect(mockGoto).not.toHaveBeenCalledWith('/');
		},
	);

	it('does NOT redirect when unauthenticated and pathname is "/setup"', async () => {
		setPathname('/setup');
		setUnauthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		// goto('/') must not have been called for the setup route
		const callsToRoot = mockGoto.mock.calls.filter(
			(args: unknown[]) => args[0] === '/' && (args[1] == null || (args[1] as { replaceState?: boolean }).replaceState !== true)
		);
		expect(callsToRoot).toHaveLength(0);
	});

	it('waits for authentication before routing a cold deleted-mail visit', async () => {
		setPathname('/recover');
		authResolution.set({ state: 'probing', attempt: 1 });
		const { container } = render(Layout);
		expect(container.querySelector('.sj-shell-loading')).not.toBeNull();
		expect(container.querySelector('.sj-unauthenticated-content')).toBeNull();
		expect(mockGoto).not.toHaveBeenCalled();

		setAuthenticated();
		await waitFor(() => expect(container.querySelector('.sj-shell-loading')).toBeNull());
		expect(mockGoto).not.toHaveBeenCalled();
	});

	it('keeps authentication retry available on a deleted-mail deep link', () => {
		setPathname('/recover');
		authInitializing.set(false);
		authResolution.set({ state: 'unavailable', attempt: 1, cause: 'server' });
		const { container } = render(Layout);
		expect(container.querySelector('.sj-auth-unavailable button')).not.toBeNull();
		expect(mockGoto).not.toHaveBeenCalled();
	});

	it('redirects anonymous deleted-mail visits to sign in', async () => {
		setPathname('/recover');
		setUnauthenticated();
		render(Layout);

		await waitFor(() => expect(mockGoto).toHaveBeenCalledWith('/'));
	});

	it('does NOT redirect when unauthenticated and pathname is "/security-event" (post-wipe landing)', async () => {
		setPathname('/security-event');
		setUnauthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		const callsToRoot = mockGoto.mock.calls.filter(
			(args: unknown[]) => args[0] === '/' && (args[1] == null || (args[1] as { replaceState?: boolean }).replaceState !== true)
		);
		expect(callsToRoot).toHaveLength(0);
	});

	it('does NOT redirect the unauthenticated guest invitation acceptance route', async () => {
		setPathname('/guest-invite/accept');
		setUnauthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		const callsToRoot = mockGoto.mock.calls.filter(
			(args: unknown[]) => args[0] === '/' && (args[1] == null || (args[1] as { replaceState?: boolean }).replaceState !== true)
		);
		expect(callsToRoot).toHaveLength(0);
	});
});

// ── App route guard ──────────────────────────────────────────────────────────

describe('App route guard', () => {
	it('redirects to firstEnabledApp when navigating to a blocked app route', async () => {
		// Disable calendar — user is on /calendar
		setPathname('/calendar');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@test.local',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: true, calendar: false, contacts: false, tasks: false, approvals: false, drive: false, chat: false, meet: false },
				features: {}
			}
		});

		expect(get(effectiveCaps).enabledApps).toEqual(['mail']);
		expect(get(firstEnabledApp)).toBe('/inbox');

		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		// Guard should redirect to /inbox (first enabled app) since calendar is disabled
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
	});

	it('does NOT redirect while session is unresolved and effectiveCapabilities is absent', async () => {
		setPathname('/calendar');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@test.local',
			capabilities: {}
		});

		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalled();
	});

	it('redirects to /apps when sessionResolved is true and effectiveCapabilities is absent (fail closed)', async () => {
		setPathname('/calendar');
		sessionResolved.set(true);
		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/apps', { replaceState: true });
	});

	it('guards Approvals from the same catalog as every other capability app', async () => {
		setPathname('/approvals/request-1');
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
			state: 'abc', accounts: {}, primaryAccounts: {}, username: 'alice@test.local', capabilities: {},
			effectiveCapabilities: {
				apps: { mail: true, approvals: false },
				features: {},
			},
		});
		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/inbox', { replaceState: true });
	});

	it('does not classify a near-prefix route as a capability app', async () => {
		setPathname('/chatty');
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
			state: 'abc', accounts: {}, primaryAccounts: {}, username: 'alice@test.local', capabilities: {},
			effectiveCapabilities: {
				apps: { mail: true, chat: false },
				features: {},
			},
		});
		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalledWith('/inbox', { replaceState: true });
	});

	it('redirects to /apps with replacement and discards source query/hash when no app is enabled', async () => {
		setPathname('/calendar');
		setSearch('from=stale');
		setHash('#stale');
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
			state: 'abc', accounts: {}, primaryAccounts: {}, username: 'alice@test.local', capabilities: {},
			effectiveCapabilities: {
				apps: Object.fromEntries(
					['mail', 'calendar', 'contacts', 'tasks', 'approvals', 'drive', 'chat', 'meet'].map((app) => [app, false]),
				) as never,
				features: {},
			},
		});
		expect(get(firstEnabledApp)).toBe('/apps');
		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/apps', { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith(expect.stringContaining('?'));
		expect(mockGoto).not.toHaveBeenCalledWith(expect.stringContaining('#'));
	});
});

// ── Guest route allowlist (P14/P11c, codex C-6) ─────────────────────────────
// Only the guest allowlist is relevant. Chat stays the fallback when caps are
// missing. A pending /meet link waits without mounting a privileged child.

describe('Guest route allowlist (P11c / C-6)', () => {
	function guestMeetingSession(allowed: boolean) {
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
			state: 'guest', accounts: {}, primaryAccounts: {}, username: get(user)?.email, capabilities: {}, isGuest: true,
			effectiveCapabilities: {
				apps: { chat: true, meet: allowed },
				features: {},
				guest: { allowMeetCreate: false, allowMeetHost: false },
			},
		} as never);
	}

	function openGuestMeeting() {
		setPathname('/meet');
		setSearch('slug=sample');
		setGuestAuthenticated();
		const content = vi.fn(() => '<p>Meeting content</p>');
		const children = createRawSnippet(() => ({ render: content }));
		return { content, ...render(Layout, { children }) };
	}

	it('keeps an authorized guest meeting link pending without mounting the app before discovery (#897)', async () => {
		const view = openGuestMeeting();
		await tick();
		expect(mockGoto).not.toHaveBeenCalled();
		expect(view.queryByLabelText('Meet')).toBeNull();
		expect(view.content).not.toHaveBeenCalled();

		guestMeetingSession(true);
		sessionResolved.set(true);
		expect(await view.findByText('Meeting content')).toBeVisible();
		expect(view.getByLabelText('Meet')).toBeVisible();
		expect(mockPage.url.searchParams.get('slug')).toBe('sample');
		expect(mockGoto).not.toHaveBeenCalled();
		expect(get(effectiveCaps).allowMeetCreate).toBe(false);

		guestMeetingSession(false);
		await waitFor(() => expect(mockGoto).toHaveBeenCalledWith('/chat', { replaceState: true }));
		expect(view.queryByText('Meeting content')).toBeNull();
		expect(view.queryByLabelText('Meet')).toBeNull();
	});

	it.each(['denied', 'unavailable'])('does not mount a guest meeting when discovery is %s (#897)', async (outcome) => {
		const view = openGuestMeeting();
		if (outcome === 'denied') guestMeetingSession(false);
		sessionResolved.set(true);
		await waitFor(() => expect(mockGoto).toHaveBeenCalledWith('/chat', { replaceState: true }));
		expect(view.content).not.toHaveBeenCalled();
		expect(view.queryByLabelText('Meet')).toBeNull();
	});

	it('a G3 guest with successful capabilities sees entitled Chat and Meet rail apps', async () => {
		setPathname('/chat');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'guest',
			accounts: {},
			primaryAccounts: {},
			username: 'pat@partner.example',
			capabilities: {},
			isGuest: true,
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: false, approvals: false, drive: false, chat: true, meet: true },
				features: {},
			},
		} as never);
		setGuestAuthenticated();
		const { queryByLabelText, getByLabelText } = render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(getByLabelText('Chat')).toBeTruthy();
		expect(queryByLabelText('Drive')).toBeNull();
		expect(getByLabelText('Meet')).toBeTruthy();
	});

	it('allows an entitled guest to remain on /meet', async () => {
		setPathname('/meet');
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
			state: 'guest', accounts: {}, primaryAccounts: {}, username: 'pat@partner.example', capabilities: {}, isGuest: true,
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: false, approvals: false, drive: false, chat: true, meet: true },
				features: {},
			},
		} as never);
		setGuestAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalledWith('/chat', { replaceState: true });
	});

	it('redirects a guest from disabled /meet to the first entitled guest app', async () => {
		setPathname('/meet');
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
			state: 'guest', accounts: {}, primaryAccounts: {}, username: 'pat@partner.example', capabilities: {}, isGuest: true,
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: false, approvals: false, drive: false, chat: true, meet: false },
				features: {},
			},
		} as never);
		setGuestAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/chat', { replaceState: true });
	});

	it('a guest at /inbox with caps ABSENT is redirected to /chat, never re-redirected to /inbox (the FALLBACK_CAPS loop)', async () => {
		setPathname('/inbox');
		setGuestAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/chat', { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith('/inbox', { replaceState: true });
	});

	it('a guest at /chat with caps absent sees no member shell or command-palette actions', async ({ onTestFinished }) => {
		setPathname('/chat');
		setGuestAuthenticated();
		const load = vi.spyOn(deferredViews, 'loadShellOverlays').mockResolvedValue(shellOverlays);
		onTestFinished(() => load.mockRestore());
		const { getByLabelText, queryByLabelText, findByRole } = render(Layout);
		await tick();
		expect(load).toHaveBeenCalledOnce();
		expect(getByLabelText('Chat')).toBeTruthy();
		expect(queryByLabelText('Mail')).toBeNull();
		expect(queryByLabelText('Settings')).toBeNull();
		await fireEvent.keyDown(document, { key: 'k', metaKey: true });
		const palette = await findByRole('dialog', { name: 'Command palette' });
		expect(within(palette).getByText('Chat')).toBeTruthy();
		expect(within(palette).queryByText('Compose')).toBeNull();
		expect(within(palette).queryByText('Settings')).toBeNull();
		expect(within(palette).queryByText('Show welcome tour')).toBeNull();
	});

	it('a guest at /approvals (a route the member prefix map omits entirely) is still redirected to /chat', async () => {
		setPathname('/approvals');
		setGuestAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).toHaveBeenCalledWith('/chat', { replaceState: true });
	});

	it('a guest at /chat/5 is left alone (allowlisted, no bounce loop)', async () => {
		setPathname('/chat/5');
		setGuestAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalledWith('/chat', { replaceState: true });
	});

	it('a member at /inbox with caps absent is unaffected (member branch byte-identical)', async () => {
		setPathname('/inbox');
		setAuthenticated();
		render(Layout);

		await vi.runAllTimersAsync().catch(() => {});
		expect(mockGoto).not.toHaveBeenCalledWith('/inbox', { replaceState: true });
		expect(mockGoto).not.toHaveBeenCalledWith('/chat', { replaceState: true });
	});
});

// ── ToU remediation mount ────────────────────────────────────────────────────

describe('ToU remediation', () => {
	beforeEach(() => {
		touRemediation.set({ pending: false });
	});

	afterEach(() => {
		touRemediation.set({ pending: false });
	});

	it('mounts TermsAcceptance when touRemediation becomes pending', async () => {
		// Stub fetch: /terms/pending returns one ToU; other calls return the default stub.
		vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
			if (typeof url === 'string' && url.includes('/terms/pending')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: async () => [{ id: 1, name: 'AUP', version: 1, body_md: '# AUP', require_scroll: true }],
					text: async () => '',
					clone: function() { return this; },
				});
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '', clone: function() { return this; } });
		}));

		setPathname('/inbox');
		setAuthenticated();
		touRemediation.set({ pending: true, touId: 1 });

		const { findByTestId } = render(Layout);

		// findByTestId waits (async) for the element to appear after effects + fetch settle.
		const body = await findByTestId('tou-body');
		expect(body).toBeTruthy();
	});
});

// ── Topbar title (UX #5 — meet/drive mislabels) ──────────────────────────────

describe('appTitle / activeApp topbar label', () => {
	it('shows "Meet" on /meet routes', async () => {
		setPathname('/meet');
		setAuthenticated();
		const { container } = render(Layout);
		await waitFor(() => {
			expect(container.querySelector('.sj-topbar-title')?.textContent).toBe('Meet');
		});
	});

	it('shows "Drive" on /drive routes', async () => {
		setPathname('/drive');
		setAuthenticated();
		const { container } = render(Layout);
		await waitFor(() => {
			expect(container.querySelector('.sj-topbar-title')?.textContent).toBe('Drive');
		});
	});

	it('localizes the Admin topbar title in zh and en (#693)', async () => {
		setPathname('/admin');
		setLocale('zh');
		setAuthenticated(true);
		const { container } = render(Layout);
		await waitFor(() => {
			expect(container.querySelector('.sj-topbar-title')?.textContent).toBe('管理');
		});
	});
	it.each([
		{ route: '/apps', page: 'app launcher' },
		{ route: '/directory', page: 'directory' },
		{ route: '/agent/confirm/synthetic-action-893', page: 'agent confirmation' },
		{ route: '/agent/oauth/authorize', page: 'grant preview' },
	])('does not use the mailbox title or mark Mail current on the $page page', async ({ route }) => {
		setPathname(route);
		setAuthenticated();
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload',
			eventSourceUrl: '/events', state: 'fixture', accounts: {}, primaryAccounts: {},
			username: 'alice@test.local', capabilities: {},
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		});
		const { container, getByLabelText } = render(Layout);
		const mailLink = getByLabelText('Mail');

		await waitFor(() => {
			const title = container.querySelector('.sj-topbar-title')?.textContent?.trim() ?? '';
			expect(title).not.toBe('');
			expect(title).not.toBe('Mail');
		});
		expect(mailLink.getAttribute('aria-current')).toBeNull();
	});

	it('uses a neutral topbar title and does not mark Mail current on an unknown route', async () => {
		setPathname('/unknown-route-893.test');
		setAuthenticated();
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload',
			eventSourceUrl: '/events', state: 'fixture', accounts: {}, primaryAccounts: {},
			username: 'alice@test.local', capabilities: {},
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		});
		const { container, getByLabelText } = render(Layout);
		const mailLink = getByLabelText('Mail');

		await waitFor(() => {
			const title = container.querySelector('.sj-topbar-title')?.textContent?.trim() ?? '';
			expect(title).not.toBe('');
			expect(['Mail', 'Calendar', 'Contacts', 'Tasks', 'Approvals', 'Chat', 'Meet', 'Drive', 'Settings', 'Admin']).not.toContain(title);
		});
		expect(mailLink.getAttribute('aria-current')).toBeNull();
	});

	it('gives each route a meaningful member title and responds to locale changes without exposing message data', async () => {
		document.title = '';
		setPathname('/inbox');
		setSearch('subject=synthetic-mail-content-893&from=synthetic-person-name-893');
		setHash('#synthetic-mail-fragment-893');
		setAuthenticated();

		const current = render(Layout);

		await waitFor(() => {
			expect(document.title).toContain('Mail');
		});
		expect(document.title).not.toContain('synthetic-mail-content-893');
		expect(document.title).not.toContain('synthetic-person-name-893');
		expect(document.title).not.toContain('synthetic-mail-fragment-893');

		current.unmount();
		setPathname('/calendar');
		setSearch('summary=synthetic-event-summary-893');
		setHash('#synthetic-event-fragment-893');
		render(Layout);

		await waitFor(() => {
			expect(document.title).toContain('Calendar');
		});
		expect(document.title).not.toContain('synthetic-event-summary-893');
		expect(document.title).not.toContain('synthetic-event-fragment-893');

		setLocale('zh');

		await waitFor(() => {
			expect(document.title.trim()).not.toBe('');
			expect(document.title).not.toContain('Calendar');
		});
		expect(document.title).not.toContain('synthetic-event-summary-893');
		expect(document.title).not.toContain('synthetic-event-fragment-893');
	});

	it.each(['/book/confirm', '/book/confirm/'])('preserves the booking receipt title on %s', (path) => {
		setPathname(path);
		setUnauthenticated();
		document.title = 'Confirming booking · setjoin';
		const layout = render(Layout);
		try {
			expect(document.title).toBe('Confirming booking · setjoin');
		} finally {
			layout.unmount();
			document.title = '';
		}
	});

	it('gives distinct safe public titles for public route changes without leaking parameters, query or hash', async () => {
		document.title = '';
		setPathname('/book/synthetic-private-booking-893');
		setSearch('name=synthetic-person-name-893&note=synthetic-private-note-893');
		setHash('#synthetic-booking-fragment-893');
		setUnauthenticated();

		const current = render(Layout);

		let bookingTitle = '';
		await waitFor(() => {
			bookingTitle = document.title.trim();
			expect(bookingTitle).not.toBe('');
		});
		expect(bookingTitle).not.toContain('synthetic-private-booking-893');
		expect(bookingTitle).not.toContain('synthetic-person-name-893');
		expect(bookingTitle).not.toContain('synthetic-private-note-893');
		expect(bookingTitle).not.toContain('synthetic-booking-fragment-893');

		current.unmount();
		setPathname('/recover');
		setSearch('contact=synthetic-person-name-893');
		setHash('#synthetic-recovery-fragment-893');
		render(Layout);

		await waitFor(() => {
			const recoveryTitle = document.title.trim();
			expect(recoveryTitle).not.toBe('');
			expect(recoveryTitle).not.toBe(bookingTitle);
		});
		expect(document.title).not.toContain('synthetic-person-name-893');
		expect(document.title).not.toContain('synthetic-recovery-fragment-893');
	});

	it('localizes and updates the admin document title without exposing admin query or hash', async () => {
		document.title = '';
		setPathname('/admin');
		setSearch('query=synthetic-admin-query-893');
		setHash('#synthetic-admin-fragment-893');
		setAuthenticated(true);

		const current = render(Layout);

		await waitFor(() => {
			expect(document.title).toContain('Admin');
		});
		expect(document.title).not.toContain('synthetic-admin-query-893');
		expect(document.title).not.toContain('synthetic-admin-fragment-893');

		setLocale('zh');

		await waitFor(() => {
			expect(document.title).toContain('管理');
		});
		expect(document.title).not.toContain('Admin');
		expect(document.title).not.toContain('synthetic-admin-query-893');
		expect(document.title).not.toContain('synthetic-admin-fragment-893');

		current.unmount();
		setPathname('/inbox');
		setSearch('subject=synthetic-mail-content-893');
		setHash('#synthetic-member-fragment-893');
		render(Layout);

		await waitFor(() => {
			const memberTitle = document.title.trim();
			expect(memberTitle).not.toBe('');
			expect(memberTitle).not.toContain('管理');
		});
		expect(document.title).not.toContain('synthetic-admin-query-893');
		expect(document.title).not.toContain('synthetic-admin-fragment-893');
		expect(document.title).not.toContain('synthetic-mail-content-893');
		expect(document.title).not.toContain('synthetic-member-fragment-893');
	});
});
// ── Main landmark ownership (#893) ──────────────────────────────────────────
describe('main landmark ownership (#893)', () => {
	beforeEach(() => {
		setPageError(null, 200);
	});

	afterEach(() => {
		setPageError(null, 200);
	});

	const sessions = [
		{ label: 'plain public', apply: setUnauthenticated },
		{ label: 'signed-in', apply: () => setAuthenticated() },
		{ label: 'guest', apply: setGuestAuthenticated },
	];
	const pageOwnedMainRoutes = ['/blocked', '/blocked/', '/security-event', '/security-event/'] as const;
	const layoutOwnedMainRoutes = ['/blocked-help', '/blockedness', '/security-event-log', '/security-events'] as const;
	const allMainRoutes = [...pageOwnedMainRoutes, ...layoutOwnedMainRoutes] as const;

	function renderWithChild(markup: string) {
		return render(Layout, {
			props: {
				children: createRawSnippet(() => ({ render: () => markup })),
			},
		});
	}

	it.each(pageOwnedMainRoutes)(
		'leaves %s main ownership to the route page for public, signed-in and guest sessions',
		(path) => {
			for (const session of sessions) {
				setPathname(path);
				session.apply();
				const view = renderWithChild('<main data-testid="route-main">Route page</main>');
				try {
					const mains = view.container.querySelectorAll('main');
					expect(mains).toHaveLength(1);
					expect(mains[0].getAttribute('data-testid')).toBe('route-main');
					expect(view.container.querySelector('main.sj-main-content')).toBeNull();
					expect(view.container.querySelector('main.sj-unauthenticated-content')).toBeNull();
				} finally {
					view.unmount();
				}
			}
		}
	);

	it.each(layoutOwnedMainRoutes)(
		'keeps a single layout-owned main on similarly-prefixed route %s',
		(path) => {
			for (const session of sessions) {
				setPathname(path);
				session.apply();
				const view = renderWithChild('<div data-testid="route-content">Route page</div>');
				try {
					const mains = view.container.querySelectorAll('main');
					expect(mains).toHaveLength(1);
					const main = mains[0];
					const ownerClass = session.label === 'plain public' ? 'sj-unauthenticated-content' : 'sj-main-content';
					expect(main.classList.contains(ownerClass)).toBe(true);
					expect(main.getAttribute('tabindex')).toBe('-1');
					expect(main.querySelector('[data-testid="route-content"]')).not.toBeNull();
				} finally {
					view.unmount();
				}
			}
		}
	);

	it.each(allMainRoutes)(
		'keeps one focusable layout-owned main for a full page.error on %s',
		(path) => {
			setPageError({ message: 'Synthetic route error' }, 500);
			for (const session of sessions) {
				setPathname(path);
				session.apply();
				const view = renderWithChild('<div data-testid="full-page-error">Route error</div>');
				try {
					const mains = view.container.querySelectorAll('main');
					expect(mains).toHaveLength(1);
					const main = mains[0];
					expect(main.getAttribute('tabindex')).toBe('-1');
					expect(main.querySelector('[data-testid="full-page-error"]')).not.toBeNull();
					main.focus();
					expect(document.activeElement).toBe(main);
				} finally {
					view.unmount();
				}
			}
		}
	);
});

describe('Signed-in shell overlays', () => {
	afterEach(() => {
		touRemediation.set({ pending: false });
		riskRemediation.set({ pending: false });
		localStorage.removeItem(seenKey('alice@test.local'));
		vi.restoreAllMocks();
	});

	it('leaves the overlay bundle unloaded at login, then starts it once when the shell mounts', async () => {
		const load = vi.spyOn(deferredViews, 'loadShellOverlays');
		setPathname('/');
		setUnauthenticated();
		const { queryByRole, getByRole } = render(Layout);
		await tick();
		expect(load).not.toHaveBeenCalled();
		expect(queryByRole('button', { name: 'Menu' })).toBeNull();

		setAuthenticated();
		await tick();
		expect(getByRole('button', { name: 'Menu' })).toBeInTheDocument();
		expect(load).toHaveBeenCalledOnce();
		await load.mock.results[0].value;
		await tick();
		expect(load).toHaveBeenCalledOnce();
		expect(queryByRole('dialog')).toBeNull();
	});

	function delayOverlays(fail = false) {
		const waiting = Promise.withResolvers<typeof shellOverlays>();
		const load = vi.spyOn(deferredViews, 'loadShellOverlays')
			.mockReturnValueOnce(waiting.promise)
			.mockResolvedValue(shellOverlays);
		return async () => {
			// A guest remount can finish before the original member request.
			if (load.mock.calls.length > 1) {
				await load.mock.results.at(-1)?.value;
				await tick();
			}
			if (fail) {
				waiting.reject(new Error('untrusted chunk URL'));
				await expect(waiting.promise).rejects.toThrow('untrusted chunk URL');
			} else {
				waiting.resolve(shellOverlays);
				await waiting.promise;
			}
			await tick();
		};
	}

	it('replaces pending help with one palette and returns focus to the original trigger', async () => {
		const release = delayOverlays();
		setAuthenticated();
		const { getByRole, findByRole, queryByRole } = render(Layout);
		const trigger = getByRole('button', { name: 'Menu' });
		try {
			trigger.focus();
			await fireEvent.keyDown(trigger, { key: '?' });
			const pending = await findByRole('dialog', { name: t('common.loading') });
			await fireEvent.keyDown(pending, { key: 'k', ctrlKey: true });
			expect(pending).toHaveFocus();
		} finally {
			await release();
		}
		const palette = await findByRole('dialog', { name: 'Command palette' });
		expect(getByRole('dialog')).toBe(palette);
		const input = within(palette).getByRole('combobox');
		await waitFor(() => expect(input).toHaveFocus());
		await fireEvent.keyDown(input, { key: 'Escape' });
		expect(queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
	});

	it('ignores IME, handled and repeating shortcuts before and during loading', async () => {
		const release = delayOverlays();
		setAuthenticated();
		const { getByRole, findByRole, queryByRole } = render(Layout);
		const trigger = getByRole('button', { name: 'Menu' });
		async function ignoredKeys(target: HTMLElement) {
			const expected = target === trigger ? null : target;
			for (const shortcut of [{ key: '?' }, { key: 'k', metaKey: true }]) {
				for (const ignored of [{ isComposing: true }, { keyCode: 229 }, { repeat: true }]) {
					await fireEvent.keyDown(target, { ...shortcut, ...ignored });
					expect(queryByRole('dialog')).toBe(expected);
				}
				target.addEventListener('keydown', event => event.preventDefault(), { once: true });
				await fireEvent.keyDown(target, shortcut);
				expect(queryByRole('dialog')).toBe(expected);
			}
		}
		try {
			await ignoredKeys(trigger);
			await fireEvent.keyDown(trigger, { key: '?' });
			const pending = getByRole('dialog', { name: t('common.loading') });
			await ignoredKeys(pending);
		} finally {
			await release();
		}
		expect(await findByRole('dialog', { name: 'Keyboard shortcuts' })).toHaveFocus();
	});

	it.each([
		['risk', false], ['risk', true], ['terms', false], ['terms', true],
	] as const)('keeps %s in charge of focus when a pending import settles (failure=%s)', async (kind, fail) => {
		const release = delayOverlays(fail);
		vi.spyOn(deferredViews, 'loadRiskRemediation').mockResolvedValue(riskDialog);
		setAuthenticated();
		const { getByRole, findByRole, queryByRole } = render(Layout);
		const title = kind === 'risk' ? t('risk_rem.title') : 'AUP';
		try {
			await fireEvent.keyDown(document, { key: 'k', ctrlKey: true });
			expect(getByRole('dialog', { name: t('common.loading') })).toHaveFocus();
			if (kind === 'risk') {
				riskRemediation.set({ pending: true });
			} else {
				vi.stubGlobal('fetch', vi.fn(async (url: string) => Response.json(
					url.includes('/terms/pending')
						? [{ id: 1, name: title, version: 1, body_md: 'Terms', require_scroll: true }]
						: {}
				)));
				touRemediation.set({ pending: true, touId: 1 });
			}
			const mandatory = await findByRole('dialog', { name: title });
			expect(mandatory.contains(document.activeElement)).toBe(true);
		} finally {
			await release();
		}
		const mandatory = getByRole('dialog', { name: title });
		expect(getByRole('dialog')).toBe(mandatory);
		for (const key of [{ key: '?' }, { key: 'k', ctrlKey: true }, { key: 'Escape' }]) {
			await fireEvent.keyDown(document.activeElement!, key);
			expect(getByRole('dialog')).toBe(mandatory);
			expect(mandatory.contains(document.activeElement)).toBe(true);
		}
		riskRemediation.set({ pending: false });
		touRemediation.set({ pending: false });
		await tick();
		expect(queryByRole('dialog')).toBeNull();
	});

	function renderTourInbox() {
		const load = vi.spyOn(deferredViews, 'loadShellOverlays').mockResolvedValue(shellOverlays);
		const clock = vi.spyOn(performance, 'now').mockReturnValue(0);
		vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(10, 10, 100, 40));
		const view = render(Layout, {
			props: {
				children: createRawSnippet(() => ({
					render: () => '<div><button data-tour="compose">Write</button><input data-tour="search"></div>'
				})),
			},
		});
		async function settleTour() {
			await tick();
			const request = load.mock.results.at(-1);
			if (request?.type !== 'return') throw new Error('Missing tour view request');
			await request.value;
			await tick();
			// Let the host measure the first anchor set, then cross the real
			// three-second fallback for an Inbox with unresolved readiness.
			await new Promise<void>(resolve => requestAnimationFrame(() => resolve()));
			clock.mockReturnValue(3001);
			return view.findByRole('region', { name: 'Switch between your apps' });
		}
		return { ...view, settleTour };
	}

	it('keeps auto-start silent but offers retry for an explicit replay, even when already seen', async () => {
		const load = vi.spyOn(deferredViews, 'loadShellOverlays')
			.mockRejectedValueOnce(new Error('untrusted chunk URL'));
		setAuthenticated();
		markTourSeen('alice@test.local');
		const { getByRole, queryByRole, findByRole, settleTour } = renderTourInbox();
		await tick();
		expect(queryByRole('dialog')).toBeNull();
		const trigger = getByRole('button', { name: 'Menu' });
		trigger.focus();
		requestTour(true);
		const retry = await findByRole('button', { name: 'Retry' });
		expect(getByRole('dialog')).toHaveFocus();
		await fireEvent.click(retry);
		const tour = await settleTour();
		expect(load).toHaveBeenCalledTimes(2);
		expect(queryByRole('dialog')).toBeNull();
		const next = within(tour).getByRole('button', { name: 'Next' });
		await waitFor(() => expect(next).toHaveFocus());
		await fireEvent.keyDown(next, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('cancels pending replay on Escape and drops a later replay on shell exit', async () => {
		const release = delayOverlays();
		setAuthenticated();
		const { getByRole, findByRole, queryByRole } = render(Layout);
		try {
			const trigger = getByRole('button', { name: 'Menu' });
			trigger.focus();
			requestTour(true);
			const pending = await findByRole('dialog', { name: t('common.loading') });
			await fireEvent.keyDown(pending, { key: 'Escape' });
			expect(trigger).toHaveFocus();
			expect(tourRequest.pending).toBe(false);
			requestTour(true);
			await tick();
			expect(getByRole('dialog')).toHaveFocus();
			setUnauthenticated();
			await tick();
			expect(tourRequest).toMatchObject({ pending: false, force: false, trigger: null });
			setGuestAuthenticated();
			await tick();
		} finally {
			await release();
		}
		expect(queryByRole('dialog')).toBeNull();
		expect(tourRequest.pending).toBe(false);
	});

	it('gives the quick command drawer Escape ahead of an active welcome tour', async () => {
		setAuthenticated();
		const member = { email: 'alice@test.local', isAdmin: false, hasMailbox: true, userId: 7 };
		user.set(member);
		authResolution.set({ state: 'authenticated', attempt: 1, user: member });
		jmapSession.set({
			username: member.email, apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: 's1',
			accounts: { '42': { name: member.email, isPersonal: true, accountCapabilities: {} } },
			primaryAccounts: { 'urn:ietf:params:jmap:mail': '42' }, capabilities: {},
			effectiveCapabilities: { apps: { mail: true }, features: {} },
		});
		const { getByRole, queryByRole, findByRole, settleTour } = renderTourInbox();
		const tour = await settleTour();
		const trigger = getByRole('button', { name: 'Customize quick commands' });
		trigger.focus();
		await fireEvent.click(trigger);
		const drawer = getByRole('dialog', { name: 'Customize quick commands' });
		expect(drawer).toHaveFocus();
		expect(tour).not.toBeInTheDocument();
		await fireEvent.keyDown(drawer, { key: 'k', ctrlKey: true });
		expect(getByRole('dialog')).toBe(drawer);
		await fireEvent.keyDown(drawer, { key: 'Escape' });
		expect(queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(hasSeenTour(member.email)).toBe(false);
		const resumed = await findByRole('region', { name: 'Write a new message' });
		await fireEvent.keyDown(trigger, { key: 'Escape' });
		expect(resumed).not.toBeInTheDocument();
		expect(hasSeenTour(member.email)).toBe(true);
	});

	it('keeps first-use focus, dismisses pending work and opens only the latest request', async () => {
		const release = delayOverlays();
		setAuthenticated();
		const { getByRole, findByRole, queryByRole } = render(Layout);
		const menu = getByRole('button', { name: 'Menu' });
		const archive = vi.fn();
		const stopArchive = registerShortcut('e', archive);
		try {
			await fireEvent.click(menu);
			const pending = await findByRole('dialog', { name: t('common.loading') });
			expect(pending).toHaveFocus();
			await fireEvent.keyDown(within(pending).getByRole('button', { name: 'Close' }), { key: 'e' });
			expect(archive).not.toHaveBeenCalled();
			await fireEvent.keyDown(pending, { key: 'Escape' });
			expect(menu).toHaveFocus();
			expect(queryByRole('dialog')).toBeNull();
			await fireEvent.keyDown(menu, { key: 'e' });
			expect(archive).toHaveBeenCalledOnce();
			await fireEvent.keyDown(menu, { key: 'k', ctrlKey: true });
			const loadingPalette = getByRole('dialog', { name: t('common.loading') });
			expect(loadingPalette).toHaveFocus();
			await fireEvent.keyDown(loadingPalette, { key: 'e' });
			expect(archive).toHaveBeenCalledOnce();
		} finally {
			stopArchive();
			await release();
		}

		const palette = await findByRole('dialog', { name: 'Command palette' });
		expect(queryByRole('dialog', { name: 'Navigation menu' })).toBeNull();
		const input = within(palette).getByRole('combobox');
		await waitFor(() => expect(input).toHaveFocus());
		await fireEvent.keyDown(input, { key: 'Escape' });
		expect(menu).toHaveFocus();
	});

	it('drops a pending shortcut request when its shell disappears', async () => {
		const release = delayOverlays();
		setAuthenticated();
		const { findByRole, queryByRole } = render(Layout);
		try {
			await fireEvent.keyDown(document, { key: '?' });
			expect(await findByRole('dialog', { name: t('common.loading') })).toHaveFocus();
			setUnauthenticated();
			await tick();
			expect(queryByRole('dialog')).toBeNull();
			setGuestAuthenticated();
			await tick();
		} finally {
			await release();
		}
		expect(queryByRole('dialog')).toBeNull();
		await fireEvent.keyDown(document, { key: '?' });
		const dialog = await findByRole('dialog', { name: 'Keyboard shortcuts' });
		expect(within(dialog).queryByRole('heading', { name: 'Mail' })).toBeNull();
	});

	it('offers a local retry after an import failure without losing the drawer trigger', async () => {
		const load = vi.spyOn(deferredViews, 'loadShellOverlays')
			.mockRejectedValueOnce(new Error('untrusted chunk URL'));
		setAuthenticated();
		const { getByRole, findByRole, container } = render(Layout);
		const trigger = getByRole('button', { name: 'Menu' });
		await fireEvent.click(trigger);
		const retry = await findByRole('button', { name: 'Retry' });
		expect(container.textContent).not.toContain('untrusted chunk URL');
		expect(load).toHaveBeenCalledOnce();
		await fireEvent.click(retry);
		const drawer = await findByRole('dialog', { name: 'Navigation menu' });
		expect(load).toHaveBeenCalledTimes(2);
		expect(drawer).toHaveFocus();
		await fireEvent.keyDown(drawer, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});
});

// ── Theme toggle persistence & sync (#693) ───────────────────────────────────

describe('global navigation focus and theme persistence', () => {
	it('toggling from AppRail persists sj-theme, never writes theme-mode, and updates dataset.theme', async () => {
		setPathname('/inbox');
		setAuthenticated();
		const { getByLabelText } = render(Layout);

		const darkBtn = getByLabelText('Dark mode');
		await fireEvent.click(darkBtn);

		expect(document.documentElement.dataset.theme).toBe('dark');
		expect(localStorage.getItem('sj-theme')).toBe('dark');
		expect(localStorage.getItem('theme-mode')).toBeNull();

		const lightBtn = getByLabelText('Light mode');
		await fireEvent.click(lightBtn);

		expect(document.documentElement.dataset.theme).toBeUndefined();
		expect(localStorage.getItem('sj-theme')).toBe('light');
		expect(localStorage.getItem('theme-mode')).toBeNull();
	});

	it('restores the global menu trigger when a tap did not focus it', async () => {
		setPathname('/inbox');
		setAuthenticated();
		const { getByRole, findByRole } = render(Layout);
		const trigger = getByRole('button', { name: 'Menu' });
		await fireEvent.click(trigger);
		const drawer = await findByRole('dialog', { name: 'Navigation menu' });
		expect(drawer).toHaveFocus();
		await fireEvent.keyDown(drawer, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('toggling from GlobalDrawer persists sj-theme and stays in sync with rail', async () => {
		setPathname('/inbox');
		setAuthenticated();
		const { getByLabelText, findByRole } = render(Layout);

		await fireEvent.click(getByLabelText('Menu'));
		const drawer = await findByRole('dialog', { name: 'Navigation menu' });
		const drawerThemeBtn = within(drawer).getByRole('button', { name: 'Dark mode' });
		await fireEvent.click(drawerThemeBtn);

		expect(document.documentElement.dataset.theme).toBe('dark');
		expect(localStorage.getItem('sj-theme')).toBe('dark');
		expect(localStorage.getItem('theme-mode')).toBeNull();
		expect(getByLabelText('Light mode')).toBeTruthy();
	});

	it('syncs rail theme state when applyTheme() is called externally (e.g. from Appearance settings)', async () => {
		setPathname('/inbox');
		setAuthenticated();
		const { getByLabelText } = render(Layout);

		expect(getByLabelText('Dark mode')).toBeTruthy();
		applyTheme('dark');

		await waitFor(() => {
			expect(getByLabelText('Light mode')).toBeTruthy();
		});
	});
});

describe('shell styling contracts (#693)', () => {
	const layoutSrc = readFileSync(
		join(dirname(fileURLToPath(import.meta.url)), '+layout.svelte'),
		'utf-8'
	);

	it('.sj-impersonation-exit:hover uses --warning-fg-on-solid over --warning-solid', () => {
		expect(layoutSrc).toMatch(
			/\.sj-impersonation-exit:hover\s*\{[^}]*background:\s*var\(--warning-solid\);[^}]*color:\s*var\(--warning-fg-on-solid\);/s
		);
	});

	it('.sj-shell uses 100dvh and env(safe-area-inset-bottom, 0)', () => {
		expect(layoutSrc).toMatch(
			/\.sj-shell\s*\{[^}]*height:\s*100dvh;[^}]*padding-bottom:\s*env\(safe-area-inset-bottom,\s*0\);/s
		);
	});

	it('.sj-skip-link is visually hidden until focused', () => {
		expect(layoutSrc).toMatch(/\.sj-skip-link\s*\{[^}]*position:\s*absolute;/s);
		expect(layoutSrc).toMatch(/\.sj-skip-link:focus[^{]*\{[^}]*box-shadow:\s*var\(--focus-ring\);/s);
	});
});

describe('skip-to-main-content link (#693)', () => {
	it('is the first focusable control in the authenticated shell even when impersonating', () => {
		setPathname('/inbox');
		impersonating.set(true);
		setAuthenticated();
		const { container } = render(Layout);

		const focusables = container.querySelectorAll<HTMLElement>(
			'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
		);
		expect(focusables.length).toBeGreaterThan(0);
		const first = focusables[0];
		expect(first.tagName).toBe('A');
		expect(first.classList.contains('sj-skip-link')).toBe(true);
		expect(first.getAttribute('href')).toBe('#main-content');
		expect(first.textContent?.trim()).toBe('Skip to content');
	});

	it('moves focus to #main-content (tabindex="-1") when activated', async () => {
		setPathname('/inbox');
		setAuthenticated();
		const { container } = render(Layout);

		const skipLink = container.querySelector('a.sj-skip-link') as HTMLAnchorElement;
		const main = container.querySelector('main#main-content') as HTMLElement;
		expect(skipLink).toBeTruthy();
		expect(main).toBeTruthy();
		expect(main.getAttribute('tabindex')).toBe('-1');

		await fireEvent.click(skipLink);
		expect(document.activeElement).toBe(main);
	});

	it('localizes skip link text across zh and de', () => {
		setPathname('/inbox');
		setAuthenticated();

		setLocale('zh');
		const zhRender = render(Layout);
		expect(zhRender.container.querySelector('a.sj-skip-link')?.textContent?.trim()).toBe('跳到内容');
		zhRender.unmount();

		setLocale('de');
		const deRender = render(Layout);
		expect(deRender.container.querySelector('a.sj-skip-link')?.textContent?.trim()).toBe('Zum Inhalt springen');
	});

	it('moves focus into the admin content region when the console renders one', async () => {
		setPathname('/admin');
		setAuthenticated(true);
		const view = render(Layout, {
			props: {
				children: createRawSnippet(() => ({
					render: () => '<div class="admin-content" tabindex="-1">Admin console</div>',
				})),
			},
		});
		const skipLink = view.container.querySelector('a.sj-skip-link') as HTMLAnchorElement;
		const adminContent = view.container.querySelector('.admin-content') as HTMLElement;
		const main = view.container.querySelector('main#main-content') as HTMLElement;
		expect(adminContent).toBeTruthy();
		expect(main.contains(adminContent)).toBe(true);

		await fireEvent.click(skipLink);
		expect(document.activeElement).toBe(adminContent);
	});
});

// ── Root Toast mount & shell inset (A2 #694) ────────────────────────────────

describe('Root Toast mount', () => {
	beforeEach(() => {
		clearToasts();
	});

	afterEach(() => {
		clearToasts();
	});

	it('renders a route-level toast host once inside Layout without duplicating the root toast', async () => {
		setPathname('/inbox');
		setAuthenticated();

		const onAction = vi.fn();
		const message = 'Synthetic route toast archived';
		const { getAllByText, getAllByRole, queryByText, unmount } = render(ToastHostFixture);

		showToast(message, { actionLabel: 'Undo', onAction, durationMs: 0 });

		await waitFor(() => {
			expect(getAllByText(message).length).toBeGreaterThan(0);
		});

		expect(getAllByText(message)).toHaveLength(1);
		const announcements = getAllByRole('status').filter((node) => node.textContent?.includes(message) === true);
		expect(announcements).toHaveLength(1);
		const undoButtons = getAllByRole('button', { name: 'Undo' });
		expect(undoButtons).toHaveLength(1);

		await fireEvent.click(undoButtons[0]);
		expect(onAction).toHaveBeenCalledTimes(1);
		await waitFor(() => {
			expect(queryByText(message)).toBeNull();
		});
		unmount();
	});

	it('keeps a standalone toast host rendering one notification and one live announcement', async () => {
		const onAction = vi.fn();
		const message = 'Synthetic standalone toast archived';
		const { getAllByText, getAllByRole, queryByText, unmount } = render(Toast);

		showToast(message, { actionLabel: 'Undo', onAction, durationMs: 0 });

		await waitFor(() => {
			expect(getAllByText(message).length).toBeGreaterThan(0);
		});

		expect(getAllByText(message)).toHaveLength(1);
		const announcements = getAllByRole('status').filter((node) => node.textContent?.includes(message) === true);
		expect(announcements).toHaveLength(1);
		const undoButtons = getAllByRole('button', { name: 'Undo' });
		expect(undoButtons).toHaveLength(1);

		await fireEvent.click(undoButtons[0]);
		expect(onAction).toHaveBeenCalledTimes(1);
		await waitFor(() => {
			expect(queryByText(message)).toBeNull();
		});
		unmount();
	});
	it('mounts Toast with live regions on public unauthenticated routes without shell rail inset', async () => {
		setPathname('/book/alice');
		setUnauthenticated();
		const { container } = render(Layout);
		expect(container.querySelector('.sj-toast-stack')).toBeTruthy();
		expect(container.querySelector('[aria-live="polite"]')).toBeTruthy();
		expect(container.querySelector('[aria-live="assertive"]')).toBeTruthy();
		expect(container.querySelector('.sj-layout-root--shell')).toBeNull();

		showToast('Booking confirmed');
		await waitFor(() => {
			expect(container.querySelector('.sj-toast')?.textContent).toContain('Booking confirmed');
		});
	});

	it('applies the shell rail-inset class when the authenticated shell is mounted', () => {
		setPathname('/inbox');
		setAuthenticated();
		const { container } = render(Layout);
		expect(container.querySelector('.sj-toast-stack')).toBeTruthy();
		expect(container.querySelector('.sj-layout-root--shell')).toBeTruthy();
	});
});

describe('401 draft recovery banner in authenticated shell (A5 #697)', () => {
	function seedSnapshot(
		ownerIdentity = 'email:alice@test.local',
		drafts: Array<Record<string, unknown>> = [{ to: 'bob@test.local', subject: 'Recovered A', body: '<p>Draft A</p>' }],
		expiresAt = Date.now() + 30 * 60 * 1000
	) {
		sessionStorage.setItem(
			DRAFT_RECOVERY_STORAGE_KEY,
			JSON.stringify({ version: 1, ownerIdentity, expiresAt, drafts })
		);
	}

	beforeEach(() => {
		sessionStorage.clear();
		composeStore.reset();
		clearToasts();
	});

	afterEach(() => {
		composeStore.reset();
		sessionStorage.clear();
		clearToasts();
	});

	it('surfaces Restore banner for same-user sign-in in authenticated shell (not /blocked or /security-event)', () => {
		seedSnapshot();
		setAuthenticated();

		setPathname('/blocked');
		const rBlocked = render(Layout);
		expect(rBlocked.queryByTestId('draft-recovery-banner')).toBeNull();
		rBlocked.unmount();

		setPathname('/security-event');
		const rSec = render(Layout);
		expect(rSec.queryByTestId('draft-recovery-banner')).toBeNull();
		rSec.unmount();

		setPathname('/inbox');
		const rInbox = render(Layout);
		const banner = rInbox.getByTestId('draft-recovery-banner');
		expect(banner).toHaveTextContent('You have 1 unsent draft from your previous session.');
	});

	it('clicking Restore opens recovered drafts with isRecoveredSnapshot and purges snapshot', async () => {
		seedSnapshot('email:alice@test.local', [
			{ to: 'bob@test.local', subject: 'Draft 1', body: '<p>Body 1</p>' },
			{ to: 'carol@test.local', subject: 'Draft 2', body: '<p>Body 2</p>' }
		]);
		setPathname('/inbox');
		setAuthenticated();
		const { getByTestId, queryByTestId } = render(Layout);

		const banner = getByTestId('draft-recovery-banner');
		await fireEvent.click(within(banner).getByRole('button', { name: 'Restore' }));

		const sessions = get(composeStore).sessions;
		expect(sessions).toHaveLength(2);
		expect(sessions[0].opts.isRecoveredSnapshot).toBe(true);
		expect(sessions[0].opts.restored).toBe(true);
		expect(sessions[0].opts.subject).toBe('Draft 1');
		expect(sessions[1].opts.subject).toBe('Draft 2');
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		expect(queryByTestId('draft-recovery-banner')).toBeNull();
	});

	it('clicking Dismiss purges snapshot and hides banner without opening compose', async () => {
		seedSnapshot();
		setPathname('/inbox');
		setAuthenticated();
		const { getByTestId, queryByTestId } = render(Layout);

		const banner = getByTestId('draft-recovery-banner');
		await fireEvent.click(within(banner).getByRole('button', { name: 'Dismiss' }));

		expect(get(composeStore).sessions).toHaveLength(0);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		expect(queryByTestId('draft-recovery-banner')).toBeNull();
	});

	it('MAX_COMPOSE_SESSIONS slot collision restores what fits and preserves remaining drafts with warning', async () => {
		composeStore.open({ subject: 'Existing 1' });
		composeStore.open({ subject: 'Existing 2' });
		seedSnapshot('email:alice@test.local', [
			{ to: 'bob@test.local', subject: 'Recovered 1', body: '<p>One</p>' },
			{ to: 'carol@test.local', subject: 'Recovered 2', body: '<p>Two</p>' }
		]);
		setPathname('/inbox');
		setAuthenticated();
		const { getByTestId, container } = render(Layout);

		const banner = getByTestId('draft-recovery-banner');
		await fireEvent.click(within(banner).getByRole('button', { name: 'Restore' }));

		// Only 1 slot was available (2 + 1 = 3)
		const sessions = get(composeStore).sessions;
		expect(sessions).toHaveLength(3);
		expect(sessions[2].opts.subject).toBe('Recovered 1');

		// Remaining draft stays in sessionStorage & banner, and warning toast appears
		const stored = JSON.parse(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)!);
		expect(stored.drafts).toHaveLength(1);
		expect(stored.drafts[0].subject).toBe('Recovered 2');
		expect(getByTestId('draft-recovery-banner')).toBeInTheDocument();
		await waitFor(() => {
			expect(container.querySelector('.sj-toast')?.textContent).toContain('Maximum of 3 open compose windows reached');
		});
	});

	it('immediately purges snapshot on different-user sign-in, expired TTL, malformed JSON, and guest session', () => {
		// 1. Different user
		seedSnapshot('email:other@test.local');
		setPathname('/inbox');
		setAuthenticated();
		const r1 = render(Layout);
		expect(r1.queryByTestId('draft-recovery-banner')).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		r1.unmount();

		// 2. Expired TTL (> 30 min)
		seedSnapshot('email:alice@test.local', [{ subject: 'Old' }], Date.now() - 1000);
		const r2 = render(Layout);
		expect(r2.queryByTestId('draft-recovery-banner')).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		r2.unmount();

		// 3. Malformed JSON
		sessionStorage.setItem(DRAFT_RECOVERY_STORAGE_KEY, '{broken');
		const r3 = render(Layout);
		expect(r3.queryByTestId('draft-recovery-banner')).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		r3.unmount();

		// 4. Guest accountType
		seedSnapshot('email:pat@partner.example');
		setGuestAuthenticated();
		setPathname('/chat');
		const r4 = render(Layout);
		expect(r4.queryByTestId('draft-recovery-banner')).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		r4.unmount();

		// 5. Guest via jmapSession.isGuest
		resetStores();
		setAuthenticated();
		jmapSession.set({ isGuest: true } as never);
		seedSnapshot('email:alice@test.local');
		setPathname('/inbox');
		const r5 = render(Layout);
		expect(r5.queryByTestId('draft-recovery-banner')).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		r5.unmount();
	});
});

// ── Command Palette topbar trigger, Ctrl/Cmd+K toggle & ? Shortcuts (A7 #699) ─

describe('Command Palette & Keyboard Shortcuts integration (#699)', () => {
	it('opens Command Palette when clicking the topbar trigger pill and toggles closed via Ctrl/Cmd+K while input is focused', async () => {
		setPathname('/inbox');
		setAuthenticated();
		const { getByRole, findByRole, queryByRole } = render(Layout);

		const trigger = getByRole('button', { name: /Open command palette/i });
		await fireEvent.click(trigger);

		const palette = await findByRole('dialog', { name: 'Command palette' });
		const input = within(palette).getByRole('combobox');
		input.focus();

		await fireEvent.keyDown(input, { key: 'k', ctrlKey: true });
		await waitFor(() => {
			expect(queryByRole('dialog', { name: 'Command palette' })).toBeNull();
		});
	});

	it('opens Keyboard Shortcuts dialog on ? outside text inputs and ignores ? inside inputs', async () => {
		setPathname('/inbox');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@test.local',
			capabilities: {},
			effectiveCapabilities: {
				apps: {
					mail: true,
					calendar: false,
					contacts: false,
					tasks: false,
					approvals: false,
					drive: false,
					chat: false,
					meet: true,
				},
				features: {},
			},
		} as never);
		setAuthenticated();
		const { findByRole, queryByRole } = render(Layout);

		const input = document.createElement('input');
		document.body.appendChild(input);
		input.focus();
		await fireEvent.keyDown(input, { key: '?', shiftKey: true });
		expect(queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
		input.remove();

		await fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
		const shortcutsDialog = await findByRole('dialog', { name: 'Keyboard shortcuts' });
		expect(within(shortcutsDialog).getByRole('heading', { name: 'Global' })).toBeInTheDocument();
		expect(within(shortcutsDialog).getByRole('heading', { name: 'Mail' })).toBeInTheDocument();
		expect(within(shortcutsDialog).getByRole('heading', { name: 'Meet' })).toBeInTheDocument();
	});

	it('opens Keyboard Shortcuts dialog from Command Palette and wires permitted admin consoles', async () => {
		setPathname('/inbox');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@test.local',
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['mail', 'logs'], permissions: ['queue.read', 'audit.read'] },
				},
			},
			effectiveCapabilities: {
				apps: {
					mail: true,
					calendar: false,
					contacts: false,
					tasks: false,
					approvals: true,
					drive: true,
					chat: false,
					meet: true,
				},
				features: {},
			},
		} as never);
		setAuthenticated(true);

		const { getByRole, findByRole, queryByRole } = render(Layout);
		await fireEvent.click(getByRole('button', { name: /Open command palette/i }));

		const palette = await findByRole('dialog', { name: 'Command palette' });
		expect(within(palette).getByText('Approvals')).toBeInTheDocument();
		expect(within(palette).getByText('Drive')).toBeInTheDocument();
		expect(within(palette).getByText('Meet')).toBeInTheDocument();
		expect(within(palette).getByText('Mail admin')).toBeInTheDocument();
		expect(within(palette).getByText('Logs & threats')).toBeInTheDocument();
		expect(within(palette).queryByText('Calendar')).toBeNull();
		expect(within(palette).queryByText('System')).toBeNull();

		await fireEvent.click(within(palette).getByText('Keyboard shortcuts'));
		await waitFor(() => {
			expect(queryByRole('dialog', { name: 'Command palette' })).toBeNull();
		});
		expect(await findByRole('dialog', { name: 'Keyboard shortcuts' })).toBeInTheDocument();
	});

	it('keeps Guest Keyboard Shortcuts dialog fail-closed (no Mail section)', async () => {
		setPathname('/meet');
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'guest',
			accounts: {},
			primaryAccounts: {},
			username: 'pat@partner.example',
			capabilities: {},
			isGuest: true,
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: false, approvals: false, drive: false, chat: true, meet: true },
				features: {},
			},
		} as never);
		setGuestAuthenticated();

		const { findByRole } = render(Layout);
		await fireEvent.keyDown(document.body, { key: '?', shiftKey: true });

		const dialog = await findByRole('dialog', { name: 'Keyboard shortcuts' });
		expect(within(dialog).getByRole('heading', { name: 'Global' })).toBeInTheDocument();
		expect(within(dialog).getByRole('heading', { name: 'Meet' })).toBeInTheDocument();
		expect(within(dialog).queryByRole('heading', { name: 'Mail' })).toBeNull();
	});
});
