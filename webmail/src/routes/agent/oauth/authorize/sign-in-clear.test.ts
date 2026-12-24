import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import type { AuthUser } from '$lib/stores/auth';

const mocks = await vi.hoisted(() => {
	const validSearch =
		'?client_id=test-mcp-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4199%2Fcallback&response_type=code&resource=https%3A%2F%2Fmail.example%2Fmcp&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&scope=mail%3Aread&state=st-signin';
	return {
		validSearch,
		httpRequest: vi.fn(),
		goto: vi.fn(),
		page: {
			url: new URL(`https://mail.example/agent/oauth/authorize${validSearch}`),
		},
	};
});

vi.mock('$app/state', () => ({
	page: mocks.page,
}));

vi.mock('$app/navigation', () => ({
	goto: mocks.goto,
}));

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return {
		...actual,
		httpRequest: mocks.httpRequest,
	};
});

import {
	authGeneration,
	authInitializing,
	authResolution,
	authenticated,
	reset,
	user,
} from '$lib/stores/auth';
import OAuthAuthorizePage from './+page.svelte';

const ALICE: AuthUser = {
	userId: 101,
	email: 'alice@example.test',
	isAdmin: false,
	hasMailbox: true,
	totp_enabled: false,
};

function problem(status: number, detail: string): Response {
	return new Response(
		JSON.stringify({ type: 'about:blank', title: 'Request failed', status, detail }),
		{
			status,
			headers: { 'Content-Type': 'application/problem+json' },
		},
	);
}

describe('OAuth authorize 401 -> Sign In clears stale local auth', () => {
	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		sessionStorage.clear();
		mocks.goto.mockReset();
		mocks.httpRequest.mockReset().mockImplementation(async (path: string) => {
			if (path.includes('/agent/oauth/authorize')) {
				return problem(401, 'sign in required');
			}
			if (path.includes('/auth/webauthn/credentials')) {
				return Response.json({ credentials: [] });
			}
			throw new Error(`unexpected request: ${path}`);
		});
		mocks.page.url = new URL(
			`https://mail.example/agent/oauth/authorize${mocks.validSearch}`,
		);
		reset();
		authenticated.set(true);
		user.set(ALICE);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: ALICE });
	});

	afterEach(() => {
		reset();
		sessionStorage.clear();
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it('marks the local session anonymous and bumps authGeneration before returning to sign-in', async () => {
		const generationBefore = get(authGeneration);
		render(OAuthAuthorizePage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-oauth-auth-required')).toBeInTheDocument();
		});
		const loginHref =
			'/?returnTo=' +
			encodeURIComponent(`/agent/oauth/authorize${mocks.validSearch}`);

		await fireEvent.click(screen.getByTestId('agent-oauth-sign-in-btn'));

		expect(mocks.goto).toHaveBeenCalledWith(loginHref);
		expect(get(authenticated)).toBe(false);
		expect(get(user)).toBeNull();
		expect(get(authResolution)).toMatchObject({ state: 'anonymous', status: 401 });
		expect(get(authGeneration)).toBeGreaterThan(generationBefore);
	});
});
