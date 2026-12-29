import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import type { AuthUser } from '$lib/stores/auth';
import { clearToasts } from '$lib/components/ui';
import { setLocale } from '$lib/i18n';

// The page + the shared MfaReauthHandoff component import these from the auth
// store; the writable user store is required at render time ($user), so the
// mock supplies it together with the identity helper.
const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		goto: vi.fn(),
		setupTOTP: vi.fn(),
		confirmTOTP: vi.fn(),
		beginTOTPRemoval: vi.fn(),
		removeTOTP: vi.fn(),
		beginMFAReauth: vi.fn(),
		possessionTOTPProof: vi.fn(),
		provePossessionWebAuthn: vi.fn(),
		fetchPasskeyCredentials: vi.fn().mockResolvedValue([]),
		generateBackupCodes: vi.fn(),
		user: writable<AuthUser | null>({ email: 'alice@example.com', isAdmin: false, hasMailbox: true }),
		authGeneration: writable(0),
		authIdentity: (v: Pick<AuthUser, 'email' | 'userId'>): string =>
			v.userId != null ? `user:${v.userId}` : `email:${v.email.toLowerCase()}`
	};
});

// vi.mock factories are hoisted above top-level declarations, so the class
// the factory exports must itself be hoisted (same pattern as the mocks bag).
const ReauthRequiredError = vi.hoisted(
	() =>
		class ReauthRequiredError extends Error {
			challengePath = '/auth/mfa/reauth';
			constructor() {
				super('reauth_required');
				this.name = 'ReauthRequiredError';
			}
		}
);

vi.mock('$app/navigation', () => ({ goto: mocks.goto }));
vi.mock('$lib/stores/auth', () => ({
	setupTOTP: mocks.setupTOTP,
	confirmTOTP: mocks.confirmTOTP,
	beginTOTPRemoval: mocks.beginTOTPRemoval,
	removeTOTP: mocks.removeTOTP,
	beginMFAReauth: mocks.beginMFAReauth,
	possessionTOTPProof: mocks.possessionTOTPProof,
	provePossessionWebAuthn: mocks.provePossessionWebAuthn,
	fetchPasskeyCredentials: mocks.fetchPasskeyCredentials,
	generateBackupCodes: mocks.generateBackupCodes,
	ReauthRequiredError,
	user: mocks.user,
	authGeneration: mocks.authGeneration,
	authIdentity: mocks.authIdentity
}));

import Page from './+page.svelte';

type Handler = (url: string, init?: RequestInit) => Promise<Response>;

function json(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

function installFetch(handler?: Handler) {
	const calls: Array<{ url: string; init?: RequestInit }> = [];
	const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = String(input);
		calls.push({ url, init });
		if (handler) {
			const response = await handler(url, init);
			if (response) return response;
		}
		if (url.includes('/api/user/devices')) return json({ devices: [] });
		if (url.includes('/api/user/security-score')) return json({ score: 100, checks: [
			{ name: 'TOTP enabled', pass: true, points: 20 },
			{ name: 'Backup codes', pass: true, points: 15 },
			{ name: 'No recent failed logins', pass: true, points: 10 },
			{ name: 'Device count <= 5', pass: true, points: 5 }
		] });
		if (url.includes('/api/user/login-history')) return json({
			items: [], total: 0, failed_distinct: { count: 0, locations: 0, since: '2026-05-01T10:00:00Z' }
		});
		if (url.includes('/api/user/sessions')) return json({ sessions: [] });
		if (url.includes('/api/user/cert-status')) return json({ status: 'none' });
		if (url.includes('/auth/me/smime/recipient-certs')) return json({ certs: [] });
		if (url.includes('/auth/me/smime/certs')) return json({ certs: [] });
		if (url.endsWith('/auth/me')) return json({ totp_enabled: false });
		// The authedBootstrap probe reads the session document — any JSON body
		// proves a freshly installed document and unlocks the protected loaders.
		if (url.includes('/.well-known/jmap')) return json({ capabilities: {} });
		return json({});
	});
	vi.stubGlobal('fetch', fetchMock);
	return { calls, fetchMock };
}

// The $lib/http seam always sends an explicit method (GET for reads); GET
// detection must accept both the seam's shape and the legacy init-less one.
const isGet = (init?: RequestInit): boolean => (init?.method ?? 'GET').toUpperCase() === 'GET';

describe('security settings — mutation workflows', () => {
	beforeEach(() => {
		mocks.user.set({ email: 'alice@example.com', isAdmin: false, hasMailbox: true });
		mocks.authGeneration.set(0);
		mocks.fetchPasskeyCredentials.mockReset().mockResolvedValue([]);
		mocks.goto.mockReset();
		mocks.setupTOTP.mockReset();
		mocks.confirmTOTP.mockReset();
		mocks.beginTOTPRemoval.mockReset();
		mocks.removeTOTP.mockReset();
		mocks.beginMFAReauth.mockReset();
		mocks.generateBackupCodes.mockReset();
	});

	afterEach(() => {
		clearToasts();
		setLocale('en');
		vi.unstubAllGlobals();
	});

	it('does not start protected reads or offer a bypass after an unproven bootstrap', async () => {
		const { calls } = installFetch(async (url) =>
			url.endsWith('/.well-known/jmap') ? json({}, 503) : undefined as never);
		render(Page);
		expect(await screen.findByText(/could not verify this session/i)).toBeVisible();
		expect(screen.queryByRole('tab')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		expect(calls.map(call => call.url)).toEqual(['/.well-known/jmap']);
		expect(mocks.fetchPasskeyCredentials).not.toHaveBeenCalled();
	});

	it('keeps a slow device read independent and discards its result on account replacement', async () => {
		const old = Promise.withResolvers<Response>();
		let devices = 0;
		const { calls } = installFetch(async (url) => {
			if (!url.endsWith('/api/user/devices')) return undefined as never;
			return ++devices === 1 ? old.promise : json({ devices: [{ device_name: 'New device' }] });
		});
		render(Page);
		expect(await screen.findByText('Security score')).toBeVisible();
		expect(screen.queryByText('No devices found.')).toBeNull();
		await fireEvent.click(screen.getByRole('tab', { name: 'Login history' }));
		expect(await screen.findByTestId('signins-empty')).toBeVisible();
		await fireEvent.click(screen.getByRole('tab', { name: 'Login devices' }));
		mocks.user.update((u) => u && { ...u, userId: 83 });
		expect(await screen.findByText('New device')).toBeVisible();
		old.resolve(json({ devices: [{ device_name: 'Old device' }] }));
		await old.promise;
		await waitFor(() => expect(screen.getByText('New device')).toBeVisible());
		expect(screen.queryByText('Old device')).toBeNull();
		expect(calls.filter(call => call.url.endsWith('/.well-known/jmap'))).toHaveLength(2);
	});

	it.each([0, 1])('rejects a login history page with no progress at offset %i and retries', async offset => {
		const offsets: string[] = [];
		installFetch(async url => {
			if (!url.includes('/api/user/login-history')) return undefined as never;
			offsets.push(url.split('offset=')[1]);
			const first = offset === 1 && offsets.length === 1;
			return json({
				items: first ? [{ id: 1, success: true }] : [],
				total: offsets.length > offset + 1 ? 0 : 2,
				failed_distinct: { count: 0, locations: 0, since: '2026-05-01T10:00:00Z' }
			});
		});
		render(Page, { props: { initialTab: 'history' } });
		if (offset) await fireEvent.click(await screen.findByTestId('signins-load-more'));
		const error = await screen.findByTestId('signins-error');
		expect(screen.queryByTestId('signins-empty')).toBeNull();
		expect(screen.queryByTestId('signins-load-more')).toBeNull();
		await fireEvent.click(within(error).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByTestId('signins-empty')).toBeVisible();
		expect(offsets).toEqual(offset ? ['0', '1', '0'] : ['0', '0']);
	});

	it('keeps the failed-only filter removable when the last failure expires', async () => {
		const filters: boolean[] = [];
		installFetch(async url => {
			if (!url.includes('/api/user/login-history')) return undefined as never;
			const filtered = url.includes('outcome=failed');
			filters.push(filtered);
			const count = filters.length === 1 ? 1 : 0;
			return json({
				items: filtered ? [] : [{ id: filters.length, success: count === 0 }],
				total: filtered ? 0 : 1,
				failed_distinct: { count, locations: count, since: '2026-05-01T10:00:00Z' }
			});
		});
		render(Page, { props: { initialTab: 'history' } });
		await fireEvent.click(await screen.findByTestId('failed-only-toggle'));
		await waitFor(() => expect(screen.queryByTestId('failed-summary')).toBeNull());
		expect(screen.getByTestId('failed-only-toggle')).toBeChecked();
		await fireEvent.click(screen.getByTestId('failed-only-toggle'));
		expect(await screen.findByTestId('signin-row-3')).toBeVisible();
		expect(filters).toEqual([false, true, false]);
	});

	it('rejects successful sign-ins in a failures-only response and retries with the filter intact', async () => {
		let filteredReads = 0;
		installFetch(async url => {
			if (!url.includes('/api/user/login-history')) return undefined as never;
			const mismatch = url.includes('outcome=failed') && ++filteredReads === 1;
			return json({
				items: [{ id: mismatch ? 2 : 1, success: mismatch }], total: 1,
				failed_distinct: { count: 1, locations: 1, since: '2026-05-01T10:00:00Z' }
			});
		});
		render(Page, { props: { initialTab: 'history' } });
		await fireEvent.click(await screen.findByTestId('failed-only-toggle'));
		const error = await screen.findByTestId('signins-error');
		expect(screen.queryByTestId('signin-row-2')).toBeNull();
		await fireEvent.click(within(error).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByTestId('signin-row-1')).toBeVisible();
		expect(filteredReads).toBe(2);
	});

	it('rejects malformed success envelopes and never substitutes an empty list or factor', async () => {
		installFetch(async (url) => {
			if (url.endsWith('/api/user/security-score')) return json(null);
			if (url.endsWith('/api/user/devices')) return json({});
			if (url.endsWith('/api/user/sessions')) return json({ sessions: [{ id: 'other' }] });
			if (url.includes('/api/user/login-history')) return json({ items: [], total: 0 });
			if (url.endsWith('/auth/me')) return json({});
			return undefined as never;
		});
		render(Page);
		expect(await screen.findByText(/could not load.*score/i)).toBeVisible();
		expect(await screen.findByText(/could not load.*devices/i)).toBeVisible();
		expect(screen.queryByText('No devices found.')).toBeNull();
		await fireEvent.click(screen.getByRole('tab', { name: 'Login history' }));
		expect(await screen.findByTestId('signins-error')).toBeVisible();
		expect(screen.queryByTestId('signins-empty')).toBeNull();
		expect(screen.queryByTestId('session-revoke-other')).toBeNull();
		await fireEvent.click(screen.getByTestId('secure-account-trigger'));
		expect(await screen.findByTestId('secure-list-error')).toBeVisible();
		await fireEvent.input(screen.getByTestId('secure-account-type'), { target: { value: 'SECURE' } });
		expect(screen.getByTestId('secure-account-confirm')).toBeDisabled();
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Authenticator' }));
		expect(await screen.findByText(/could not confirm.*authenticator/i)).toBeVisible();
		expect(screen.queryByText('Set up authenticator')).toBeNull();
		expect(screen.queryByLabelText('Account password')).toBeNull();
	});

	it('keeps a zero score, labels unknown checks and exposes long client text on request', async () => {
		const client = 'ExampleAgent'.repeat(24);
		installFetch(async (url) => {
			if (url.endsWith('/api/user/security-score')) {
				return json({ score: 0, checks: [{ name: 'New check', pass: false, points: 0 }] });
			}
			if (url.endsWith('/api/user/devices')) return json({ devices: [{ device_name: client }] });
			return undefined as never;
		});
		render(Page);
		expect(await screen.findByText(/^0\s*\/\s*100$/)).toBeVisible();
		expect(screen.getByText('New check')).toBeVisible();
		expect(screen.getByText('Needs attention')).toBeVisible();
		expect(screen.queryByRole('button', { name: /set up authenticator/i })).toBeNull();
		const full = await screen.findByText(client);
		expect(full).not.toBeVisible();
		await fireEvent.click(screen.getByText(/full client label/i));
		expect(full).toBeVisible();
		expect(full.closest('li')).toHaveTextContent(/unknown/i);
	});

	function securityReads(fail?: 'devices' | 'security-score' | 'sessions') {
		const attempts = { devices: 0, 'security-score': 0, sessions: 0 };
		const pending = Promise.withResolvers<void>();
		const data = {
			devices: { devices: [
				{ device_name: 'Office laptop', platform: '', trust_tier: 'trusted', last_seen: '2026-04-19T14:37:00Z' },
				{ device_name: 'Tablet', platform: 'Linux', trust_tier: 'trusted', last_seen: '2026-04-19T11:00:00Z' }
			] },
			'security-score': { score: 70, checks: [
				{ name: 'TOTP enabled', pass: false, points: 0, action: 'Enable two-factor authentication' },
				{ name: 'Backup codes', pass: true, points: 15, remaining: 3 },
				{ name: 'No recent failed logins', pass: false, points: 0, recent_fails: 1 },
				{ name: 'Device count <= 5', pass: true, points: 5, device_count: 2 }
			] },
			sessions: { sessions: [{ id: 'self', current: true, device: 'This browser' }] }
		};
		const { calls } = installFetch(async (url, init) => {
			const section = (['devices', 'security-score', 'sessions'] as const)
				.find((key) => url.endsWith('/api/user/' + key));
			if (section && isGet(init)) {
				attempts[section]++;
				if (section === fail && attempts[section] === 1) return json({}, 503);
				if (section === fail && attempts[section] === 2) await pending.promise;
				return json(data[section]);
			}
			return undefined as never;
		});
		return { attempts, calls, finishRetry: () => pending.resolve() };
	}

	it.each(['devices', 'security-score', 'sessions'] as const)(
		'retries only %s and leaves independent account tools accessible',
		async (failed) => {
			const { attempts, calls, finishRetry } = securityReads(failed);
			render(Page);
			const history = await screen.findByRole('tab', { name: 'Login history' });
			await waitFor(() => expect(attempts.sessions).toBe(1));
			if (failed === 'sessions') {
				await fireEvent.click(history);
				expect(await screen.findByText(/could not load active sessions/i)).toBeVisible();
				expect(screen.queryByTestId('sessions-only-current')).toBeNull();
				await fireEvent.click(screen.getByTestId('revoke-all-trigger'));
				const dialog = screen.getByRole('dialog');
				expect(dialog).not.toHaveTextContent(/\b0\b/);
				expect(dialog).toHaveTextContent(/including this one/i);
				await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
				expect(calls.some((call) => !isGet(call.init))).toBe(false);
			} else if (failed === 'devices') {
				expect(await screen.findByText(/could not load login devices/i)).toBeVisible();
				expect(screen.queryByText('No devices found.')).toBeNull();
				expect(await screen.findByText('Security score')).toBeVisible();
			} else {
				expect(await screen.findByText(/could not load the security score/i)).toBeVisible();
				expect(await screen.findByText('Office laptop')).toBeVisible();
			}
			expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
			await fireEvent.click(screen.getByRole('tab', { name: 'Authenticator' }));
			expect(await screen.findByRole('button', { name: 'Set up authenticator' })).toBeVisible();
			await fireEvent.click(screen.getByRole('tab', { name: failed === 'sessions' ? 'Login history' : 'Login devices' }));
			const retry = screen.getByRole('button', { name: 'Retry' });
			retry.click();
			retry.click();
			await waitFor(() => expect(retry).toBeDisabled());
			expect(retry.closest('[role="status"]')).toHaveTextContent(/loading/i);
			await waitFor(() => expect(attempts[failed]).toBe(2));
			finishRetry();
			await waitFor(() => expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull());
			expect(attempts).toEqual({ devices: 1, 'security-score': 1, sessions: 1, [failed]: 2 });
			if (failed === 'sessions') expect(screen.getByTestId('sessions-only-current')).toBeVisible();
			else {
				expect(screen.getByText('Security score')).toBeVisible();
				expect(screen.getByText(/^70\s*\/\s*100$/)).toBeVisible();
				expect(screen.getByText('Office laptop')).toBeVisible();
			}
		}
	);

	it('reports score and check outcomes in text and navigates to the corresponding action without changing it', async () => {
		securityReads();
		render(Page);
		await screen.findByText('Security score');
		expect(screen.getByText(/^70\s*\/\s*100$/)).toBeVisible();
		expect(screen.getAllByText('Passed')).toHaveLength(2);
		expect(screen.getAllByText('Needs attention')).toHaveLength(2);
		expect(screen.queryByText('TOTP enabled')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /set up authenticator/i }));
		expect(screen.getByRole('tab', { name: 'Authenticator' })).toHaveAttribute('aria-selected', 'true');
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
	});

	it('changes language without reloading and focuses the requested section without taking action', async () => {
		const { attempts, calls } = securityReads();
		render(Page);
		await screen.findByText('Office laptop');
		setLocale('zh');
		expect(await screen.findByText('安全评分')).toBeVisible();
		expect(screen.getAllByText('已通过')).toHaveLength(2);
		expect(screen.getAllByText('需处理')).toHaveLength(2);
		await fireEvent.click(screen.getByRole('button', { name: '查看登录历史' }));
		await waitFor(() => expect(screen.getByTestId('signins-empty').parentElement?.querySelector('h2')).toHaveFocus());
		setLocale('de');
		expect(await screen.findByRole('tab', { name: 'Anmeldeverlauf' })).toHaveAttribute('aria-selected', 'true');
		expect(attempts).toEqual({ devices: 1, 'security-score': 1, sessions: 1 });
		expect(calls.some(c => !isGet(c.init))).toBe(false);
	});

	it('separates failed passkey metadata from the existing password handoff', async () => {
		mocks.fetchPasskeyCredentials.mockRejectedValueOnce(new Error('offline'));
		const { calls } = installFetch();
		render(Page, { props: { initialTab: 'totp' } });
		expect(await screen.findByText(/could not load passkeys/i)).toBeVisible();
		const setup = await screen.findByRole('button', { name: 'Set up authenticator' });
		expect(setup).toBeDisabled();
		expect(screen.queryByLabelText('Account password')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(setup).toBeEnabled());
		expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2);
		expect(calls.filter(c => c.url.endsWith('/auth/me'))).toHaveLength(1);
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
		expect(mocks.beginMFAReauth).not.toHaveBeenCalled();
	});

	it('displays an explicit unknown platform beside the independent trust and time fields', async () => {
		securityReads();
		render(Page);
		const name = await screen.findByText('Office laptop');
		const device = name.closest('tr,li,article')!;
		expect(device).toHaveTextContent(/unknown/i);
		expect(device).toHaveTextContent(/trusted/i);
		expect(device).toHaveTextContent(/\d{1,2}:\d{2}/);
		expect(screen.getByText('Linux')).toBeVisible();
	});

	it('links the confirmation to both consequences, its instruction, and the current failure', async () => {
		const { calls } = installFetch(async (url) => {
			if (url.endsWith('/api/user/sign-ins/secure-account')) return json({}, 500);
			return undefined as never;
		});
		render(Page, { props: { initialTab: 'history', initialSignIns: [], initialSessions: [], initialLoading: false } as never });
		const trigger = screen.getByTestId('secure-account-trigger');
		await fireEvent.click(trigger);
		const field = screen.getByTestId('secure-account-type');
		expect(field).toHaveAccessibleDescription(/sign out all other active sessions/i);
		expect(field).toHaveAccessibleDescription(/require a password change/i);
		expect(field).toHaveAccessibleDescription(/SECURE/);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
		expect(calls.some((call) => !isGet(call.init))).toBe(false);
		await fireEvent.click(trigger);
		const confirmation = screen.getByTestId('secure-account-type');
		await fireEvent.input(confirmation, { target: { value: 'SECURE' } });
		await waitFor(() => expect(screen.getByTestId('secure-account-confirm')).toBeEnabled());
		await fireEvent.click(screen.getByTestId('secure-account-confirm'));
		await waitFor(() => expect(confirmation).toHaveAccessibleDescription(/account has not been changed/i));
		expect(confirmation).toHaveAccessibleDescription(/sign out all other active sessions/i);
		expect(confirmation).toHaveAccessibleDescription(/SECURE/);
		expect(calls.filter((call) => call.init?.method === 'POST')).toHaveLength(1);
	});

	it('revokes a remote session, announces it, and reloads the session list', async () => {
		let sessionReads = 0;
		const receipt = Promise.withResolvers<Response>();
		const { calls } = installFetch(async (url, init) => {
			if (url.endsWith('/api/user/sessions') && isGet(init)) {
				sessionReads += 1;
				return json({ sessions: sessionReads === 1 ? [{ id: 'remote', current: false, device: 'Firefox', location: 'Paris' }] : [] });
			}
			if (url.endsWith('/api/user/sessions/remote') && init?.method === 'DELETE') return receipt.promise;
			return undefined as never;
		});
		render(Page, { props: { initialTab: 'history', initialSignIns: [], initialLoading: false } as never });
		await waitFor(() => expect(screen.getByTestId('session-revoke-remote')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('session-revoke-remote'));
		await fireEvent.click(screen.getByText('Sign out', { selector: '[role="dialog"] button' }));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith('/sessions/remote') && call.init?.method === 'DELETE')).toBe(true));
		expect(screen.getByTestId('security-live').textContent).toBe('');
		expect(sessionReads).toBe(1);
		receipt.resolve(json({ status: 'revoked' }));
		await waitFor(() => expect(screen.getByTestId('security-live').textContent).toContain('Firefox'));
		await waitFor(() => expect(screen.queryByTestId('session-revoke-remote')).toBeNull());
		expect(sessionReads).toBe(2);
		expect(calls.filter(call => call.init?.method === 'DELETE')).toHaveLength(1);
		expect(mocks.goto).not.toHaveBeenCalled();
	});

	it.each(['current', 'all'])('reaches the sign-in page after a confirmed %s revocation', async (target) => {
		const receipt = Promise.withResolvers<Response>();
		const current = target === 'current';
		const endpoint = current ? '/api/user/sessions/current' : '/api/user/sessions/revoke-all';
		const method = current ? 'DELETE' : 'POST';
		const { calls } = installFetch(async (url, init) => {
			if (url.endsWith(endpoint) && init?.method === method) return receipt.promise;
			return undefined as never;
		});
		const replace = vi.fn();
		vi.stubGlobal('location', { ...window.location, replace });
		render(Page, { props: {
			initialTab: 'history', initialSignIns: [], initialLoading: false,
			initialSessions: [{ id: 'current', current: true, device: 'This browser' }],
		} as never });
		await fireEvent.click(screen.getByTestId(current ? 'session-revoke-current' : 'revoke-all-trigger'));
		expect(calls.some((call) => !isGet(call.init))).toBe(false);
		await waitFor(() => expect(current ? screen.getByText('Sign out', { selector: '[role="dialog"] button' })
			: screen.getByTestId('revoke-all-confirm')).toBeEnabled());
		await fireEvent.click(current ? screen.getByText('Sign out', { selector: '[role="dialog"] button' })
			: screen.getByTestId('revoke-all-confirm'));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith(endpoint) && call.init?.method === method)).toBe(true));
		expect(replace).not.toHaveBeenCalled();
		receipt.resolve(json({ status: current ? 'revoked' : 'revoked-all' }));
		await waitFor(() => expect(replace).toHaveBeenCalledExactlyOnceWith('/?reason=session_revoked'));
		expect(calls.filter((call) => !isGet(call.init))).toHaveLength(1);
	});

	it.each([{}, { status: 'revoked' }])('rejects an incomplete or wrong global revocation receipt', async (body) => {
		const replace = vi.fn();
		vi.stubGlobal('location', { ...window.location, replace });
		installFetch(async (url) => url.endsWith('/api/user/sessions/revoke-all') ? json(body) : undefined as never);
		render(Page, { props: { initialTab: 'history', initialSignIns: [], initialLoading: false, initialSessions: [] } as never });
		await fireEvent.click(screen.getByTestId('revoke-all-trigger'));
		await waitFor(() => expect(screen.getByTestId('revoke-all-confirm')).toBeEnabled());
		await fireEvent.click(screen.getByTestId('revoke-all-confirm'));
		expect(await screen.findByText(/could not sign out everywhere/i)).toBeVisible();
		expect(replace).not.toHaveBeenCalled();
		expect(mocks.goto).not.toHaveBeenCalled();
	});

	it('shows safe failure feedback when session mutation and secure-account calls fail', async () => {
		installFetch(async (url, init) => {
			if (url.includes('/api/user/sessions/fail') && init?.method === 'DELETE') return json({}, 500);
			if (url.endsWith('/api/user/sessions/revoke-all') && init?.method === 'POST') return json({}, 500);
			if (url.endsWith('/api/user/sign-ins/secure-account')) return json({}, 500);
			return undefined as never;
		});
		render(Page, { props: {
			initialTab: 'history', initialSignIns: [], initialLoading: false,
			initialSessions: [{ id: 'fail', device: 'Tablet' }],
		} as never });
		await fireEvent.click(screen.getByTestId('session-revoke-fail'));
		await waitFor(() => expect(screen.getByText('Sign out', { selector: '[role="dialog"] button' })).toBeEnabled());
		await fireEvent.click(screen.getByText('Sign out', { selector: '[role="dialog"] button' }));
		await waitFor(() => expect(screen.getByText(/could not sign out that session/i)).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('revoke-all-trigger'));
		await fireEvent.click(screen.getByTestId('revoke-all-confirm'));
		await waitFor(() => expect(screen.getByText(/could not sign out everywhere/i)).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('secure-account-trigger'));
		await fireEvent.input(screen.getByTestId('secure-account-type'), { target: { value: 'SECURE' } });
		await waitFor(() => expect(screen.getByTestId('secure-account-confirm')).not.toBeDisabled());
		await fireEvent.click(screen.getByTestId('secure-account-confirm'));
		await waitFor(() => expect(screen.getByText(/account has not been changed/i)).toBeInTheDocument());
		expect(mocks.goto).not.toHaveBeenCalled();
	});

	it('lists remote sessions before securing the account and accepts a 401 terminal response', async () => {
		installFetch(async (url, init) => {
			if (url.endsWith('/api/user/sessions') && isGet(init)) return json({ sessions: [
				{ id: 'self', current: true, device: 'Current' },
			{ id: 'other', current: false, device: 'Phone', last_used_at: '2026-07-20T10:00:00Z' },
			] });
			if (url.endsWith('/api/user/sign-ins/secure-account')) return json({}, 401);
			return undefined as never;
		});
		render(Page, { props: { initialTab: 'history', initialSignIns: [], initialLoading: false, initialSessions: [] } as never });
		await fireEvent.click(screen.getByTestId('secure-account-trigger'));
		await waitFor(() => expect(screen.getByText(/Phone/)).toBeInTheDocument());
		expect(screen.queryByText(/^Current/)).toBeNull();
		await fireEvent.input(screen.getByTestId('secure-account-type'), { target: { value: 'SECURE' } });
		await fireEvent.click(screen.getByTestId('secure-account-confirm'));
		await waitFor(() => expect(mocks.goto).toHaveBeenCalledWith('/?secured=1'));
	});

	it('covers TOTP setup, confirmation, step-up removal, and their recoverable errors', async () => {
		installFetch();
		mocks.setupTOTP.mockResolvedValueOnce({ secret: 'SECRET', provisioningUri: 'otpauth://setjoin' });
		mocks.confirmTOTP.mockRejectedValueOnce(new Error('bad code')).mockResolvedValueOnce(undefined);
		mocks.beginTOTPRemoval
			.mockRejectedValueOnce(new Error('network'))
			.mockResolvedValueOnce({ stepUpToken: 'tok-1', expiresIn: 300 });
		mocks.removeTOTP.mockResolvedValueOnce(undefined);
		render(Page, { props: { initialTab: 'totp', initialLoading: false, initialSignIns: [], initialSessions: [] } as never });
		// Let the authedBootstrap initial loads settle (the /auth/me read stages
		// totpEnabled) before driving the TOTP workflow — otherwise the mount
		// bootstrap can land mid-ceremony and flip the card state.
		await screen.findByText(/saved automatically when you receive signed mail/);
		await fireEvent.click(screen.getByText('Set up authenticator'));
		await waitFor(() => expect(screen.getByText('SECRET')).toBeInTheDocument());
		const code = screen.getByLabelText('Verification code');
		await fireEvent.input(code, { target: { value: '123456' } });
		await fireEvent.click(screen.getByText('Verify & enable'));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Invalid code'));
		await fireEvent.click(screen.getByText('Verify & enable'));
		await waitFor(() => expect(screen.getByText('Active')).toBeInTheDocument());
		const codes = Promise.withResolvers<string[]>();
		mocks.generateBackupCodes.mockReturnValueOnce(codes.promise);
		await fireEvent.click(screen.getByTestId('recovery-regenerate'));
		expect(screen.getByText('Disable').closest('button')).toBeDisabled();
		codes.resolve(['sample-code']);
		expect(await screen.findByTestId('recovery-codes')).toHaveTextContent('sample-code');
		await fireEvent.click(screen.getByText('Disable'));
		await waitFor(() => expect(screen.getByTestId('totp-remove-form')).toBeInTheDocument());
		expect(screen.getByTestId('recovery-regenerate')).toBeDisabled();
		// The confirm control stays disabled until password + code + typed REMOVE.
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'pw' } });
		await fireEvent.input(screen.getByLabelText('Authenticator or recovery code'), { target: { value: '123456' } });
		expect(screen.getByTestId('totp-remove-confirm')).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Type REMOVE to confirm'), { target: { value: 'remove' } });
		expect(screen.getByTestId('totp-remove-confirm')).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Type REMOVE to confirm'), { target: { value: 'REMOVE' } });
		await fireEvent.click(screen.getByTestId('totp-remove-confirm'));
		// Begin failure (e.g. wrong code): recoverable, form stays open.
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Failed to remove TOTP'));
		expect(screen.getByTestId('recovery-codes')).toHaveTextContent('sample-code');
		// Second attempt completes the step-up and the typed-confirmation removal.
		await fireEvent.input(screen.getByLabelText('Authenticator or recovery code'), { target: { value: '654321' } });
		await fireEvent.click(screen.getByTestId('totp-remove-confirm'));
		await waitFor(() => expect(mocks.removeTOTP).toHaveBeenCalledWith('tok-1'));
		await waitFor(() => expect(screen.getByText('Set up authenticator')).toBeInTheDocument());
		expect(screen.queryByTestId('recovery-codes')).toBeNull();
		expect(screen.getByTestId('recovery-regenerate')).toBeEnabled();
		expect(mocks.beginTOTPRemoval).toHaveBeenNthCalledWith(2, 'pw', '654321');
	});

	it.each([
		{ path: 'certs', certs: [null] },
		{ path: 'certs', certs: [{ id: 'one' }, { id: 'one' }] },
		{ path: 'recipient-certs', certs: [null] },
		{ path: 'recipient-certs', certs: [{ id: 7 }, { id: 7 }] }
	])('offers retry for invalid $path rows $certs', async ({ path, certs }) => {
		let reads = 0;
		installFetch(async url => {
			if (!url.endsWith('/auth/me/smime/' + path)) return undefined as never;
			return json({ certs: ++reads === 1 ? certs : [] });
		});
		render(Page);
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
		await fireEvent.click(retry);
		await waitFor(() => expect(reads).toBe(2));
		await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
	});

	it('uploads, defaults, and deletes an S/MIME identity certificate', async () => {
		let deleted = false;
		const { calls } = installFetch(async (url, init) => {
			if (url.endsWith('/auth/me/smime/certs') && isGet(init)) {
				return json({ certs: deleted ? [] : [{
					id: 'cert-1', label: 'Work', isDefault: false,
					issuedAt: '2025-01-01', expiresAt: '2025-02-01',
				}] });
			}
			if (url.endsWith('/auth/me/smime/certs/cert-1') && init?.method === 'DELETE') deleted = true;
			if (url.includes('/auth/me/smime/certs') && init?.method) return json({});
			return undefined as never;
		});
		const { container } = render(Page, { props: { initialLoading: false, initialSignIns: [], initialSessions: [] } as never });
		await waitFor(() => expect(screen.getByText('Work')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Set as default'));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith('/cert-1/default'))).toBe(true));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Delete' })).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		await fireEvent.click(screen.getByText('Delete', { selector: '[role="dialog"] button' }));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith('/cert-1') && call.init?.method === 'DELETE')).toBe(true));

		const label = screen.getByLabelText('Label');
		await fireEvent.input(label, { target: { value: ' Personal ' } });
		const files = container.querySelectorAll<HTMLInputElement>('.sj-smime-file-input');
		await fireEvent.change(files[0], { target: { files: [new File(['cert'], 'cert.pem')] } });
		await fireEvent.change(files[1], { target: { files: [new File(['key'], 'key.pem')] } });
		await fireEvent.click(screen.getByText('Upload'));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith('/smime/certs') && call.init?.method === 'POST')).toBe(true));
	});

	it('imports and deletes a contact certificate and renders the expiring-soon boundary', async () => {
		let deleted = false;
		const soon = new Date(Date.now() + 10 * 86400 * 1000).toISOString();
		const { calls } = installFetch(async (url, init) => {
			if (url.endsWith('/auth/me/smime/recipient-certs') && isGet(init)) {
				return json({ certs: deleted ? [] : [{
					id: 7, email: 'friend@example.test', label: 'Friend', source: 'imported',
					notBefore: '2026-01-01', notAfter: soon, fingerprint: 'abc', isEncryptCapable: true,
				}] });
			}
			if (url.endsWith('/auth/me/smime/recipient-certs/7') && init?.method === 'DELETE') deleted = true;
			if (url.includes('/auth/me/smime/recipient-certs') && init?.method) return json({});
			return undefined as never;
		});
		const { container } = render(Page, { props: { initialLoading: false, initialSignIns: [], initialSessions: [] } as never });
		await waitFor(() => expect(screen.getByText('Expiring soon')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		await fireEvent.click(screen.getByText('Delete', { selector: '[role="dialog"] button' }));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith('/recipient-certs/7') && call.init?.method === 'DELETE')).toBe(true));
		const contactFile = container.querySelectorAll<HTMLInputElement>('.sj-smime-file-input')[2];
		await fireEvent.change(contactFile, { target: { files: [new File(['cert'], 'friend.crt')] } });
		await fireEvent.click(screen.getByText('Import'));
		await waitFor(() => expect(calls.some((call) => call.url.endsWith('/recipient-certs') && call.init?.method === 'POST')).toBe(true));
	});
	it('ignores a second synchronous passkey retry while a retry read is pending', async () => {
		const retryRead = Promise.withResolvers<unknown[]>();
		mocks.fetchPasskeyCredentials
			.mockRejectedValueOnce(new Error('offline'))
			.mockImplementation(() => retryRead.promise);
		installFetch();
		render(Page, { props: { initialTab: 'totp' } });
		expect(await screen.findByText(/could not load passkeys/i)).toBeVisible();
		const setup = await screen.findByRole('button', { name: 'Set up authenticator' });
		expect(setup).toBeDisabled();
		const retry = screen.getByRole('button', { name: 'Retry' });
		retry.click();
		retry.click();
		const retryCalls = mocks.fetchPasskeyCredentials.mock.calls.length;
		retryRead.resolve([{ id: 'synthetic-passkey-retry', uv_capable: true }]);
		await waitFor(() => expect(screen.queryByText(/could not load passkeys/i)).toBeNull());
		expect(screen.getByRole('button', { name: 'Set up authenticator' })).toBeEnabled();
		expect(retryCalls).toBe(2);
		expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2);
	});
});
