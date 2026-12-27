import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { tick } from 'svelte';
import type { AuthUser } from '$lib/stores/auth';

const mocks = await vi.hoisted(() => {
	const actionId = '11111111-1111-4111-8111-111111111111';
	return {
		actionId,
		httpRequest: vi.fn(),
		goto: vi.fn(),
		page: {
			params: { actionId },
			url: new URL(`https://mail.example/agent/confirm/${actionId}`),
		},
	};
});

vi.mock('$app/state', () => ({
	page: mocks.page,
}));

vi.mock('$app/navigation', () => ({
	beforeNavigate: vi.fn(),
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
import ConfirmPage from './+page.svelte';
import Layout from '../../../+layout.svelte';

const ALICE: AuthUser = {
	userId: 101,
	email: 'alice@example.test',
	isAdmin: false,
	hasMailbox: true,
	totp_enabled: false,
};

function unauthorizedProblem(): Response {
	return new Response(
		JSON.stringify({
			type: 'about:blank',
			title: 'Unauthorized',
			status: 401,
			detail: 'sign in required',
		}),
		{
			status: 401,
			headers: { 'Content-Type': 'application/problem+json' },
		},
	);
}

describe('401 -> Sign In escapes the expired-session redirect loop', () => {
	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		sessionStorage.clear();
		mocks.goto.mockReset();
		mocks.httpRequest.mockReset().mockResolvedValue(unauthorizedProblem());
		mocks.page.params = { actionId: mocks.actionId };
		mocks.page.url = new URL(`https://mail.example/agent/confirm/${mocks.actionId}`);
		reset();
		const resolution = { state: 'authenticated' as const, attempt: 1, user: ALICE };
		authenticated.set(true);
		user.set(ALICE);
		authInitializing.set(false);
		authResolution.set(resolution);
	});

	afterEach(() => {
		reset();
		sessionStorage.clear();
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it('clears local auth before Sign In so the full layout does not bounce back to returnTo', async () => {
		const generationBefore = get(authGeneration);
		const view = render(ConfirmPage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-auth-required')).toBeInTheDocument();
		});
		const loginHref =
			'/?returnTo=' + encodeURIComponent(`/agent/confirm/${mocks.actionId}`);

		await fireEvent.click(screen.getByTestId('agent-confirm-sign-in-btn'));

		expect(mocks.goto).toHaveBeenCalledWith(loginHref);
		expect(get(authenticated)).toBe(false);
		expect(get(user)).toBeNull();
		expect(get(authResolution)).toMatchObject({ state: 'anonymous', status: 401 });
		expect(get(authGeneration)).toBeGreaterThan(generationBefore);
		view.unmount();

		mocks.goto.mockClear();
		mocks.page.url = new URL(loginHref, 'https://mail.example');
		render(Layout);
		await tick();
		await vi.runAllTimersAsync().catch(() => {});

		expect(mocks.goto).not.toHaveBeenCalledWith(
			`/agent/confirm/${mocks.actionId}`,
			expect.anything(),
		);
		expect(mocks.goto).not.toHaveBeenCalledWith(loginHref, expect.anything());
	});
});
