import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import type { AuthUser } from '$lib/stores/auth';
import { setLocale } from '$lib/i18n';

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
		clearLocalAuthSession: vi.fn(),
		page: { url: pageUrl },
		user: writable<AuthUser | null>({
			userId: 101,
			email: 'alice@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: false,
		}),
		authenticated: writable(true),
		firstEnabledApp: writable('/inbox'),
		authInitializing: writable(false),
		authGeneration: writable(1),
		authIdentity: (v: Pick<AuthUser, 'email' | 'userId'>): string =>
			v.userId != null ? `user:${v.userId}` : `email:${v.email.toLowerCase()}`,
	};
});

vi.mock('$app/state', () => ({
	page: mocks.page,
}));

vi.mock('$lib/stores/session', async (original) => ({
	...await original<typeof import('$lib/stores/session')>(),
	firstEnabledApp: mocks.firstEnabledApp,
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
		clearLocalAuthSession: mocks.clearLocalAuthSession,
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

type RequestOptions = {
	method?: string;
	signal?: AbortSignal;
	allowStatuses?: number[];
	body?: string;
};
type HttpRequestMock = (path: string, opts?: RequestOptions) => Promise<Response>;

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function problem(status: number, detail: string): Response {
	return new Response(
		JSON.stringify({ type: 'about:blank', title: 'Request failed', status, detail }),
		{
			status,
			headers: { 'Content-Type': 'application/problem+json' },
		},
	);
}

function isGet(opts: RequestOptions | undefined): boolean {
	return !opts?.method || opts.method.toUpperCase() === 'GET';
}

/**
 * Mirrors `httpRequest`: a 401 is only returned as data when the caller allows
 * it; otherwise it is thrown as an auth failure.
 */
function edgeResponse(opts: RequestOptions | undefined, status: number, response: Response): Response {
	const allowed = opts?.allowStatuses ?? [];
	if (status === 401 && !allowed.includes(401)) {
		throw new Error('Unauthorized');
	}
	return response;
}

describe('/agent/oauth/authorize consent page', () => {
	let assignSpy: ReturnType<typeof vi.fn>;

	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		mocks.goto.mockReset();
		mocks.firstEnabledApp.set('/inbox');
		mocks.clearLocalAuthSession.mockReset();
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
		expect(screen.getByRole('status')).toHaveTextContent('Authorization granted');
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeDisabled();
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
		expect(screen.getByRole('status')).toHaveTextContent('Authorization denied');
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeDisabled();
	});

	it.each([
		'client_id', 'redirect_uri', 'response_type', 'resource',
		'code_challenge', 'code_challenge_method', 'scope', 'state',
	])('rejects repeated %s before loading consent', async (name) => {
		mocks.page.url.searchParams.append(name, 'second');
		render(OAuthAuthorizePage);
		expect(await screen.findByTestId('agent-oauth-error')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		expect(mocks.httpRequest).not.toHaveBeenCalled();
		expect(mocks.fetchPasskeyCredentials).not.toHaveBeenCalled();
	});

	it('preserves opaque state through the preview and denial callback', async () => {
		const state = ' +opaque &= value ';
		mocks.page.url.searchParams.set('state', state);
		mocks.httpRequest.mockImplementationOnce(async (path: string) =>
			json({ ...PREVIEW_OK, state: new URL(path, mocks.page.url).searchParams.get('state') }),
		);
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-deny-btn'));
		expect(assignSpy).toHaveBeenCalledTimes(1);
		expect(new URL(String(assignSpy.mock.calls[0][0])).searchParams.getAll('state')).toEqual([state]);
	});

	it.each([
		{ clientId: 'another-client' },
		{ redirectUri: 'https://other.example.test/callback' },
		{ resource: 'https://other.example.test/mcp' },
		{ codeChallengeMethod: 'plain' },
		{ state: 'another-request' },
		{ scopes: 'mail:read' },
		{ scopes: [null] },
		{ scopes: [] },
		{ scopes: ['mail:read'] },
	])('withholds decisions for a mismatched or malformed preview %j', async (change) => {
		mocks.httpRequest.mockResolvedValueOnce(json({ ...PREVIEW_OK, ...change }));
		render(OAuthAuthorizePage);
		expect(await screen.findByTestId('agent-oauth-error')).toBeVisible();
		expect(screen.queryByTestId('agent-oauth-approve-btn')).toBeNull();
		expect(screen.queryByTestId('agent-oauth-deny-btn')).toBeNull();
		expect(assignSpy).not.toHaveBeenCalled();
	});

	it.each([
		'https://other.example.test/callback?code=one&state=st-ui-1',
		`${PREVIEW_OK.redirectUri}?state=st-ui-1`,
		`${PREVIEW_OK.redirectUri}?code=one&code=two&state=st-ui-1`,
		`${PREVIEW_OK.redirectUri}?code=two&state=st-ui-1`,
		`${PREVIEW_OK.redirectUri}?code=one&state=other`,
		`${PREVIEW_OK.redirectUri}?code=one&state=st-ui-1&error=access_denied`,
	])('locks an ambiguous approval without navigating to %s', async (redirectTo) => {
		mocks.httpRequest.mockResolvedValueOnce(json(PREVIEW_OK))
			.mockResolvedValueOnce(json({ ...PREVIEW_OK, code: 'one', redirectTo }));
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-approve-btn'));
		expect(await screen.findByTestId('agent-oauth-outcome-unknown')).toBeVisible();
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-oauth-deny-btn')).toBeDisabled();
		expect(assignSpy).not.toHaveBeenCalled();
		expect(mocks.httpRequest).toHaveBeenCalledTimes(2);
	});

	it.each(['a+b', 'changed'])('checks the original callback query with label %s and no state', async (label) => {
		const redirectUri = 'https://client.example.test/callback?label=a%20b';
		const redirectTo = `https://client.example.test/callback?label=${label}&code=one&iss=https%3A%2F%2Fmail.example`;
		mocks.page.url.searchParams.set('redirect_uri', redirectUri);
		mocks.page.url.searchParams.delete('state');
		const preview = { ...PREVIEW_OK, redirectUri, state: null };
		mocks.httpRequest.mockResolvedValueOnce(json(preview))
			.mockResolvedValueOnce(json({ ...preview, code: 'one', redirectTo }));
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-approve-btn'));
		if (label === 'changed') {
			expect(await screen.findByTestId('agent-oauth-outcome-unknown')).toBeVisible();
			expect(assignSpy).not.toHaveBeenCalled();
		} else {
			await waitFor(() => expect(assignSpy).toHaveBeenCalledWith(redirectTo));
		}
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeDisabled();
	});

	it('reports cancellation of step-up without redirecting or granting consent', async () => {
		mocks.httpRequest.mockImplementation(async (_path: string, opts?: RequestOptions) =>
			isGet(opts) ? json(PREVIEW_OK) : json({ type: 'reauth_required' }, 403)
		);
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-approve-btn'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
		expect(screen.getByRole('status')).toHaveTextContent('Verification cancelled');
		expect(mocks.httpRequest).toHaveBeenCalledTimes(2);
		expect(assignSpy).not.toHaveBeenCalled();
	});

	it('returns to consent after dismissing a passkey-only prompt', async () => {
		mocks.fetchPasskeyCredentials.mockResolvedValueOnce([{ uv_capable: true }]);
		mocks.provePossessionWebAuthn.mockRejectedValueOnce(new Error('Dismissed'));
		mocks.httpRequest.mockResolvedValueOnce(json(PREVIEW_OK))
			.mockResolvedValueOnce(json({ type: 'reauth_required' }, 403));
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-approve-btn'));
		await fireEvent.click(await screen.findByTestId('mfa-reauth-passkey'));
		expect(await screen.findByText('Dismissed')).toBeVisible();
		expect(screen.getByTestId('agent-oauth-deny-btn')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByTestId('mfa-reauth-form')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Verification cancelled');
		expect(screen.getByTestId('agent-oauth-deny-btn')).toBeEnabled();
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeEnabled();
		expect(mocks.httpRequest).toHaveBeenCalledTimes(2);
		expect(assignSpy).not.toHaveBeenCalled();
	});

	it('requires reopening an oversized login continuation', async () => {
		mocks.page.url.searchParams.set('state', 's'.repeat(4096));
		mocks.authenticated.set(false);
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-sign-in-btn'));
		expect(mocks.goto).toHaveBeenCalledWith('/?returnInvalid=1');
		expect(mocks.httpRequest).not.toHaveBeenCalled();
	});

	it.each(['offline', 'timeout', 502, 504])('locks both decisions on %s during approval', async (reason) => {
		mocks.httpRequest.mockResolvedValueOnce(json(PREVIEW_OK));
		if (typeof reason === 'number') {
			mocks.httpRequest.mockResolvedValueOnce(problem(reason, 'Gateway failure'));
		} else {
			mocks.httpRequest.mockRejectedValueOnce(
				reason === 'timeout' ? new DOMException('timeout', 'AbortError') : new TypeError('offline'),
			);
		}
		render(OAuthAuthorizePage);
		await fireEvent.click(await screen.findByTestId('agent-oauth-approve-btn'));
		expect(await screen.findByTestId('agent-oauth-outcome-unknown')).toBeVisible();
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-oauth-deny-btn')).toBeDisabled();
		expect(assignSpy).not.toHaveBeenCalled();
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
		expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();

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

	it('keeps unknown scopes as raw identifiers only and localizes capacity differences in zh and de', async () => {
		const scopes = [
			'mail:read', 'calendar:read', 'drive:read', 'chat:read',
			'mail:write_local', 'calendar:write_local', 'drive:write_local',
			'mail:act', 'calendar:act', 'drive:act', 'chat:act',
			'zeta:unknown_cap',
		];
		mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string }) => {
			if (path.startsWith('/api/v1/agent/oauth/authorize') && (!opts?.method || opts.method === 'GET')) {
				return json({ ...PREVIEW_OK, scopes });
			}
			throw new Error(`unexpected request: ${path}`);
		});

		setLocale('zh');
		const zhRender = render(OAuthAuthorizePage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-unknown-scopes')).toBeVisible();
		});
		expect(screen.getByTestId('agent-oauth-unknown-scopes')).toHaveTextContent('zeta:unknown_cap');
		expect(screen.getByText(/创建或写入文件内容/)).toBeVisible();
		expect(screen.getByText(/共享或委派日历需要 calendar:act/)).toBeVisible();
		expect(screen.getByText(/请求共享空间或文件夹/)).toBeVisible();
		expect(screen.getByText(/请求发送邀请、更改共享或委派日历/)).toBeVisible();
		zhRender.unmount();

		setLocale('de');
		render(OAuthAuthorizePage);
		await waitFor(() => {
			expect(screen.getByText(/Dateiinhalte erstellen oder schreiben/)).toBeVisible();
		});
		expect(screen.getByText(/freigegebene oder delegierte Kalender erfordern calendar:act/)).toBeVisible();
		expect(screen.getByText(/Teilen von Bereichen oder Ordnern/)).toBeVisible();
		expect(screen.getByTestId('agent-oauth-unknown-scopes')).toHaveTextContent('zeta:unknown_cap');
		setLocale('en');
	});

	it('retries only the authorize preview from the load-error state without navigating away', async () => {
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (!isGet(opts)) throw new Error('unexpected POST');
			getCount += 1;
			if (getCount === 1) return problem(503, 'temporary authorize failure');
			return json(PREVIEW_OK);
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-error')).toBeInTheDocument();
		});
		expect(mocks.goto).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-client-id')).toHaveTextContent('test-mcp-cli');
		});
		expect(getCount).toBe(2);
		expect(mocks.goto).not.toHaveBeenCalled();
	});

	it('navigates away from the load-error state without refetching when Back to Inbox is chosen', async () => {
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (!isGet(opts)) throw new Error('unexpected POST');
			getCount += 1;
			return problem(503, 'temporary authorize failure');
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-error')).toBeInTheDocument();
		});
		expect(getCount).toBe(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Back to Inbox' }));

		expect(mocks.goto).toHaveBeenCalledWith('/inbox');
		expect(getCount).toBe(1);
	});

	it('shows the sign-in requirement for an unauthorized preview instead of a generic load failure', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			return edgeResponse(opts, 401, problem(401, 'sign in required'));
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-auth-required')).toBeInTheDocument();
		});
		expect(screen.queryByTestId('agent-oauth-error')).not.toBeInTheDocument();
	});

	it('offers a sign-in action that preserves the complete authorization request', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			return edgeResponse(opts, 401, problem(401, 'sign in required'));
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-auth-required')).toBeInTheDocument();
		});
		await fireEvent.click(screen.getByTestId('agent-oauth-sign-in-btn'));

		expect(mocks.clearLocalAuthSession).toHaveBeenCalledTimes(1);
		expect(mocks.clearLocalAuthSession.mock.invocationCallOrder[0]).toBeLessThan(
			mocks.goto.mock.invocationCallOrder[0],
		);
		expect(mocks.goto).toHaveBeenCalledWith(
			'/?returnTo=' +
				encodeURIComponent(`/agent/oauth/authorize${mocks.validSearch}`),
		);
	});

	it('aborts the old preview request on identity change and ignores its late response', async () => {
		const first = deferred<Response>();
		const second = deferred<Response>();
		const signals: Array<AbortSignal | undefined> = [];
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (!isGet(opts)) throw new Error('unexpected POST');
			getCount += 1;
			signals.push(opts?.signal);
			return getCount === 1 ? first.promise : second.promise;
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(getCount).toBe(1);
		});

		mocks.user.set({
			userId: 202,
			email: 'bob@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: false,
		});
		mocks.authGeneration.set(2);

		await waitFor(() => {
			expect(getCount).toBe(2);
		});
		expect(signals[0]?.aborted).toBe(true);

		second.resolve(json({ ...PREVIEW_OK, clientName: 'Bob Client' }));
		await waitFor(() => {
			expect(screen.getAllByText('Bob Client')[0]).toBeVisible();
		});

		first.resolve(json({ ...PREVIEW_OK, clientName: 'Alice Stale Client' }));
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(screen.getAllByText('Bob Client')[0]).toBeVisible();
		expect(screen.queryByText('Alice Stale Client')).not.toBeInTheDocument();
	});

	it('ignores an approval redirect that resolves after the signed-in identity changed', async () => {
		const post = deferred<Response>();
		let getCount = 0;
		let postCount = 0;
		let postSignal: AbortSignal | undefined;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) {
				getCount += 1;
				return json(
					getCount === 1
						? { ...PREVIEW_OK, clientName: 'Alice Client' }
						: { ...PREVIEW_OK, clientName: 'Bob Client' },
				);
			}
			postCount += 1;
			postSignal = opts?.signal;
			return post.promise;
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getAllByText('Alice Client')[0]).toBeVisible();
		});
		await fireEvent.click(screen.getByTestId('agent-oauth-approve-btn'));
		await waitFor(() => {
			expect(postCount).toBe(1);
		});

		mocks.user.set({
			userId: 202,
			email: 'bob@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: false,
		});
		mocks.authGeneration.set(2);

		await waitFor(() => {
			expect(getCount).toBe(2);
		});
		await waitFor(() => {
			expect(screen.getAllByText('Bob Client')[0]).toBeVisible();
		});
		expect(postSignal?.aborted).toBe(true);

		post.resolve(
			json({
				code: 'sjc_stale',
				redirectUri: 'http://127.0.0.1:4199/callback',
				redirectTo: 'http://127.0.0.1:4199/callback?code=sjc_stale&state=st-ui-1',
				state: 'st-ui-1',
				scopes: ['mail:read', 'calendar:read'],
			}),
		);
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(assignSpy).not.toHaveBeenCalled();
		expect(screen.getAllByText('Bob Client')[0]).toBeVisible();
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeEnabled();
	});

	it('returns an expired session during approval to the sign-in requirement instead of a generic approve error', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(PREVIEW_OK);
			return edgeResponse(opts, 401, problem(401, 'sign in required'));
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-oauth-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-auth-required')).toBeInTheDocument();
		});
		expect(screen.queryByTestId('agent-oauth-submit-error')).not.toBeInTheDocument();
		expect(assignSpy).not.toHaveBeenCalled();
	});

	it('renders a clear unknown-outcome receipt when approval returns 503 operation outcome unknown', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(PREVIEW_OK);
			return json({ error: 'server_error', error_description: 'operation outcome unknown' }, 503);
		};
		mocks.httpRequest.mockImplementation(http);

		render(OAuthAuthorizePage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-oauth-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-outcome-unknown')).toBeInTheDocument();
		});
		const receipt = screen.getByTestId('agent-oauth-outcome-unknown');
		expect(receipt).toHaveTextContent(/result unknown/i);
		expect(receipt).toHaveTextContent(/could not confirm/i);
		expect(receipt).toHaveTextContent(/connected agents|settings|reopen/i);
		expect(screen.getByTestId('agent-oauth-outcome-unknown-detail')).toHaveTextContent(
			'operation outcome unknown',
		);
		expect(screen.getByTestId('agent-oauth-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-oauth-deny-btn')).toBeDisabled();
		expect(screen.queryByTestId('agent-oauth-submit-error')).not.toBeInTheDocument();
		expect(assignSpy).not.toHaveBeenCalled();
	});
});
