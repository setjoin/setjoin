import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import type { AuthUser } from '$lib/stores/auth';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	const validSearch =
		'?client_id=test-mcp-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4199%2Fcallback&response_type=code&resource=https%3A%2F%2Fmail.example%2Fmcp&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&scope=mail%3Aread+calendar%3Aread&state=st-ui-1';
	const pageUrl = new URL(`https://mail.example/agent/oauth/authorize${validSearch}`);
	return {
		validSearch,
		httpRequest: vi.fn(),
		goto: vi.fn(),
		beginMFAReauth: vi.fn(),
		possessionTOTPProof: vi.fn(),
		provePossessionWebAuthn: vi.fn(),
		fetchPasskeyCredentials: vi.fn(),
		page: { url: pageUrl },
		user: writable<AuthUser | null>({
			userId: 101,
			email: 'alice@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: false,
		}),
		authenticated: writable(true),
		authInitializing: writable(false),
		authGeneration: writable(1),
		authIdentity: (v: Pick<AuthUser, 'email' | 'userId'>): string =>
			v.userId != null ? `user:${v.userId}` : `email:${v.email.toLowerCase()}`,
	};
});

vi.mock('$app/state', () => ({
	page: mocks.page,
}));

vi.mock('$app/navigation', () => ({
	goto: mocks.goto,
}));

vi.mock('$lib/http', () => ({
	httpRequest: mocks.httpRequest,
}));

vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return {
		...actual,
		user: mocks.user,
		authenticated: mocks.authenticated,
		authInitializing: mocks.authInitializing,
		authGeneration: mocks.authGeneration,
		authIdentity: mocks.authIdentity,
		beginMFAReauth: mocks.beginMFAReauth,
		possessionTOTPProof: mocks.possessionTOTPProof,
		provePossessionWebAuthn: mocks.provePossessionWebAuthn,
		fetchPasskeyCredentials: mocks.fetchPasskeyCredentials,
	};
});

import OAuthAuthorizePage from './+page.svelte';

const PREVIEW_OK = {
	clientId: 'test-mcp-cli',
	clientName: 'Test MCP CLI',
	redirectUri: 'http://127.0.0.1:4199/callback',
	resource: 'https://mail.example/mcp',
	scopes: ['mail:read', 'calendar:read'],
	state: 'st-ui-1',
	codeChallengeMethod: 'S256',
};

describe('/agent/oauth/authorize consent page', () => {
	let assignSpy: ReturnType<typeof vi.fn>;

	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		mocks.goto.mockReset();
		mocks.beginMFAReauth.mockReset();
		mocks.fetchPasskeyCredentials.mockReset().mockResolvedValue([]);
		mocks.authenticated.set(true);
		mocks.authInitializing.set(false);
		mocks.user.set({
			userId: 101,
			email: 'alice@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: false,
		});
		mocks.page.url = new URL(`https://mail.example/agent/oauth/authorize${mocks.validSearch}`);
		assignSpy = vi.fn();
		vi.stubGlobal('location', { ...window.location, assign: assignSpy });
		mocks.httpRequest.mockReset().mockImplementation(async (path: string, opts?: { method?: string }) => {
			if (path.startsWith('/api/v1/agent/oauth/authorize') && (!opts?.method || opts.method === 'GET')) {
				return new Response(JSON.stringify(PREVIEW_OK), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				});
			}
			throw new Error(`unexpected request: ${path}`);
		});
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it('renders preview, handles 403 reauth_required step-up, and redirects to loopback callback on approve', async () => {
		let authorizeAttempt = 0;
		mocks.httpRequest.mockImplementation(
			async (path: string, opts?: { method?: string; headers?: Record<string, string>; body?: string }) => {
				if (path.startsWith('/api/v1/agent/oauth/authorize') && (!opts?.method || opts.method === 'GET')) {
					return new Response(JSON.stringify(PREVIEW_OK), {
						status: 200,
						headers: { 'Content-Type': 'application/json' },
					});
				}
				if (path === '/api/v1/agent/oauth/authorize' && opts?.method === 'POST') {
					authorizeAttempt += 1;
					if (authorizeAttempt === 1) {
						return new Response(
							JSON.stringify({
								type: 'reauth_required',
								title: 'Fresh interactive step-up verification required',
								status: 403,
								detail: 'step_up_required',
							}),
							{ status: 403, headers: { 'Content-Type': 'application/problem+json' } },
						);
					}
					const reauthHeader =
						opts.headers?.['x-reauth-token'] ?? opts.headers?.['X-Reauth-Token'];
					expect(reauthHeader).toBe('reauth-tok-oauth');
					return new Response(
						JSON.stringify({
							code: 'sjc_test123',
							redirectUri: 'http://127.0.0.1:4199/callback',
							redirectTo: 'http://127.0.0.1:4199/callback?code=sjc_test123&state=st-ui-1',
							state: 'st-ui-1',
							scopes: ['mail:read', 'calendar:read'],
						}),
						{ status: 200, headers: { 'Content-Type': 'application/json' } },
					);
				}
				throw new Error(`unexpected request: ${path}`);
			},
		);
		mocks.beginMFAReauth.mockResolvedValue({ reauthToken: 'reauth-tok-oauth', expiresIn: 300 });

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-client-id')).toHaveTextContent('test-mcp-cli');
		});
		expect(screen.getByTestId('agent-oauth-scopes')).toHaveTextContent('mail:read');
		expect(screen.getByTestId('agent-oauth-scopes')).toHaveTextContent('calendar:read');

		await fireEvent.click(screen.getByTestId('agent-oauth-approve-btn'));

		const passwordInput = await waitFor(() => screen.getByTestId('mfa-reauth-password'));
		await fireEvent.input(passwordInput, { target: { value: 'SecretPass123!' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));

		await waitFor(() => {
			expect(assignSpy).toHaveBeenCalledWith(
				'http://127.0.0.1:4199/callback?code=sjc_test123&state=st-ui-1',
			);
		});
	});

	it('redirects with access_denied when user clicks Deny', async () => {
		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-deny-btn')).toBeInTheDocument();
		});
		await fireEvent.click(screen.getByTestId('agent-oauth-deny-btn'));

		expect(assignSpy).toHaveBeenCalledWith(
			'http://127.0.0.1:4199/callback?error=access_denied&state=st-ui-1',
		);
	});

	it('renders disabled state when feature.agent_access is OFF', async () => {
		mocks.httpRequest.mockImplementation(async () => {
			return new Response(
				JSON.stringify({
					error: 'access_denied',
					error_description: 'agent access is disabled',
				}),
				{ status: 403, headers: { 'Content-Type': 'application/json' } },
			);
		});

		render(OAuthAuthorizePage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-disabled')).toBeInTheDocument();
		});
	});

	it('renders invalid request state on missing required PKCE params and unauthenticated gate when signed out', async () => {
		mocks.page.url = new URL('https://mail.example/agent/oauth/authorize?client_id=test-mcp-cli');
		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-error')).toBeInTheDocument();
		});

		mocks.authenticated.set(false);
		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-auth-required')).toBeInTheDocument();
		});
	});
	it('shows client, localized read and modify scope groups, raw identifiers, and the complete destination', async () => {
		const clientId = 'consent-fixture-client-896.test';
		const clientName = 'Consent Fixture Client 896';
		const redirectUri =
			'https://consent-client-896.example.test/oauth/callback/complete?request=synthetic-consent-896&returnTo=%2Finbox%2Fdraft%3Fdraft%3Dlong-synthetic-value-896';
		const resource = 'https://mail.consent-fixture-896.example.test/mcp';
		const scopes = [
			'mail:read', 'calendar:read', 'drive:read', 'chat:read',
			'mail:write_local', 'calendar:write_local', 'drive:write_local',
			'mail:act', 'calendar:act', 'drive:act', 'chat:act'
		];
		const authorizeUrl = new URL(
			'https://mail.consent-fixture-896.example.test/agent/oauth/authorize',
		);
		authorizeUrl.searchParams.set('client_id', clientId);
		authorizeUrl.searchParams.set('redirect_uri', redirectUri);
		authorizeUrl.searchParams.set('response_type', 'code');
		authorizeUrl.searchParams.set('resource', resource);
		authorizeUrl.searchParams.set('code_challenge', 'synthetic-pkce-challenge-896');
		authorizeUrl.searchParams.set('code_challenge_method', 'S256');
		authorizeUrl.searchParams.set('scope', scopes.join(' '));
		authorizeUrl.searchParams.set('state', 'synthetic-state-896');
		mocks.page.url = authorizeUrl;

		mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string }) => {
			if (
				path.startsWith('/api/v1/agent/oauth/authorize') &&
				(!opts?.method || opts.method === 'GET')
			) {
				return new Response(
					JSON.stringify({
						clientId,
						clientName,
						redirectUri,
						resource,
						scopes,
						state: 'synthetic-state-896',
						codeChallengeMethod: 'S256',
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } },
				);
			}
			throw new Error(`unexpected request: ${path}`);
		});

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getAllByText(clientName)[0]).toBeVisible();
		});

		expect(screen.getByText(clientId)).toBeVisible();
		expect(screen.getByText(redirectUri)).toBeVisible();
		for (const rawScope of scopes) {
			expect(screen.getByText(rawScope)).toBeVisible();
		}

		expect(screen.getAllByText(/^read(?:ing|-only)?\b/i)[0]).toBeVisible();
		expect(screen.getByText(/send mail/i)).toBeVisible();
		expect(screen.getByText(/share.*files/i)).toBeVisible();
		expect(screen.getByText(/post.*messages/i)).toBeVisible();
		expect(
			screen.getAllByText(/^(?:modif(?:y|ying|ication)|write|writing)\b/i)[0],
		).toBeVisible();
	});
});
