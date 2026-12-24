import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';

const mocks = await vi.hoisted(() => {
	class ForcePasswordChangeError extends Error {}
	class MFARequiredError extends Error {
		mfaToken: string;
		constructor(message: string, mfaToken: string) {
			super(message);
			this.mfaToken = mfaToken;
		}
	}
	class MFAEnrollmentRequiredError extends Error {
		mfaToken: string;
		constructor(message: string, mfaToken: string) {
			super(message);
			this.mfaToken = mfaToken;
		}
	}
	class ThreatBlockedError extends Error {
		category = 'blocked';
		retryAfterSecs = 0;
		captchaToken = '';
		captchaPrompt = '';
	}
	class ReauthRequiredError extends Error {}
	return {
		goto: vi.fn(),
		login: vi.fn(),
		loginWithCaptcha: vi.fn(),
		changePassword: vi.fn(),
		startWebAuthnLogin: vi.fn(),
		verifyTOTP: vi.fn(),
		setupTOTPEnrollment: vi.fn(),
		confirmTOTPEnrollment: vi.fn(),
		provePossessionWebAuthn: vi.fn(),
		ForcePasswordChangeError,
		MFARequiredError,
		MFAEnrollmentRequiredError,
		ThreatBlockedError,
		ReauthRequiredError,
		page: { url: new URL('https://mail.example/') },
	};
});

vi.mock('$app/navigation', () => ({
	goto: mocks.goto,
}));

vi.mock('$app/state', () => ({
	page: mocks.page,
}));

vi.mock('$lib/stores/auth', () => ({
	login: mocks.login,
	loginWithCaptcha: mocks.loginWithCaptcha,
	changePassword: mocks.changePassword,
	startWebAuthnLogin: mocks.startWebAuthnLogin,
	verifyTOTP: mocks.verifyTOTP,
	setupTOTPEnrollment: mocks.setupTOTPEnrollment,
	confirmTOTPEnrollment: mocks.confirmTOTPEnrollment,
	provePossessionWebAuthn: mocks.provePossessionWebAuthn,
	ForcePasswordChangeError: mocks.ForcePasswordChangeError,
	MFARequiredError: mocks.MFARequiredError,
	MFAEnrollmentRequiredError: mocks.MFAEnrollmentRequiredError,
	ThreatBlockedError: mocks.ThreatBlockedError,
	ReauthRequiredError: mocks.ReauthRequiredError,
}));

import LoginPage from './+page.svelte';

const ACTION_URL = '/agent/confirm/11111111-1111-4111-8111-111111111111';

describe('Login page safe returnTo navigation', () => {
	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		sessionStorage.clear();
		mocks.goto.mockReset();
		mocks.login.mockReset().mockResolvedValue({});
		mocks.verifyTOTP.mockReset().mockResolvedValue({});
		mocks.page.url = new URL(
			`https://mail.example/?returnTo=${encodeURIComponent(ACTION_URL)}`,
		);
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => new Response(JSON.stringify({}), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			})),
		);
	});

	afterEach(() => {
		sessionStorage.clear();
		vi.unstubAllGlobals();
	});

	async function signInWithPassword() {
		render(LoginPage);
		await fireEvent.input(screen.getByLabelText('Email'), {
			target: { value: 'alice@example.test' },
		});
		await fireEvent.input(screen.getByLabelText('Password'), {
			target: { value: 'correct horse battery staple' },
		});
		await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));
	}

	it('returns to the safe agent confirmation task after password sign-in', async () => {
		await signInWithPassword();
		await waitFor(() => {
			expect(mocks.goto).toHaveBeenCalledWith(ACTION_URL, { replaceState: true });
		});
	});

	it('returns to the safe agent task after TOTP step-up sign-in', async () => {
		mocks.login.mockRejectedValueOnce(new mocks.MFARequiredError('MFA required', 'mfa-tok'));
		await signInWithPassword();

		const codeInput = await waitFor(() => screen.getByLabelText('000 000'));
		await fireEvent.input(codeInput, { target: { value: '123456' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(mocks.verifyTOTP).toHaveBeenCalledWith('123456', 'mfa-tok');
			expect(mocks.goto).toHaveBeenCalledWith(ACTION_URL, { replaceState: true });
		});
	});

	it('falls back to /apps when returnTo is unsafe and never navigates to it', async () => {
		mocks.page.url = new URL(
			`https://mail.example/?returnTo=${encodeURIComponent('https://evil.example/agent/confirm/x')}`,
		);
		await signInWithPassword();
		await waitFor(() => {
			expect(mocks.goto).toHaveBeenCalledWith('/apps');
		});
		expect(mocks.goto).not.toHaveBeenCalledWith(
			'https://evil.example/agent/confirm/x',
			expect.anything(),
		);
	});

	it('clears a stale SSO pending return target after non-SSO password sign-in', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		mocks.page.url = new URL('https://mail.example/');
		await signInWithPassword();
		await waitFor(() => {
			expect(mocks.goto).toHaveBeenCalledWith('/apps');
		});
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		expect(mocks.goto).not.toHaveBeenCalledWith(stale, expect.anything());
	});

	it('clears a stale SSO pending return target when an explicit returnTo resumes', async () => {
		const stale = '/agent/oauth/authorize?client_id=stale&state=stale';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		await signInWithPassword();
		await waitFor(() => {
			expect(mocks.goto).toHaveBeenCalledWith(ACTION_URL, { replaceState: true });
		});
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		expect(mocks.goto).not.toHaveBeenCalledWith(stale, expect.anything());
	});

	it('clears a stale SSO pending return target when resuming an OIDC OP continuation', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		mocks.page.url = new URL(
			'https://mail.example/?continue=' +
				encodeURIComponent('/auth/oidc/op/complete?id=req-login-sso'),
		);
		const assign = vi.fn();
		vi.stubGlobal('location', { ...window.location, assign });
		await signInWithPassword();
		await waitFor(() => {
			expect(assign).toHaveBeenCalledWith('/auth/oidc/op/complete?id=req-login-sso');
		});
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
		expect(mocks.goto).not.toHaveBeenCalledWith(stale, expect.anything());
	});

	it('clears a stale SSO pending return target when choosing SSO without an explicit returnTo', async () => {
		const stale = '/agent/confirm/22222222-2222-4222-8222-222222222222';
		sessionStorage.setItem(
			'setjoin.login.returnTo',
			JSON.stringify({ returnTo: stale, expiresAt: Date.now() + 60_000 }),
		);
		mocks.page.url = new URL('https://mail.example/');
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = input instanceof Request ? input.url : String(input);
				if (url.endsWith('/auth/oidc/providers')) {
					return Response.json({ providers: [{ name: 'okta' }] });
				}
				return Response.json({});
			}),
		);
		render(LoginPage);
		const link = await screen.findByRole('link', { name: 'OIDC' });
		link.addEventListener('click', (event) => event.preventDefault());
		await fireEvent.click(link);
		expect(sessionStorage.getItem('setjoin.login.returnTo')).toBeNull();
	});
});
