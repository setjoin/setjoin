import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { setLocale } from '$lib/i18n';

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
		setLocale('en');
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

	describe('SSO returnTo persistence failures', () => {
		async function renderSsoLinks(target: string) {
			mocks.page.url = new URL(
				`https://mail.example/?returnTo=${encodeURIComponent(target)}`,
			);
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
			const view = render(LoginPage);
			const saml = screen.getByRole('link', { name: 'SAML SSO' });
			const oidc = await screen.findByRole('link', { name: 'OIDC' });
			return { view, saml, oidc };
		}

		function failSessionStorageAccess() {
			const original = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
			Object.defineProperty(globalThis, 'sessionStorage', {
				configurable: true,
				get() {
					throw new DOMException('Storage disabled', 'SecurityError');
				},
			});
			return () => {
				if (original) {
					Object.defineProperty(globalThis, 'sessionStorage', original);
				} else {
					delete (globalThis as { sessionStorage?: Storage }).sessionStorage;
				}
			};
		}

		function failSessionStorageWrites() {
			const storage = sessionStorage;
			const original = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
			Object.defineProperty(globalThis, 'sessionStorage', {
				configurable: true,
				value: {
					getItem: (key: string) => storage.getItem(key),
					removeItem: (key: string) => storage.removeItem(key),
					setItem: () => {
						throw new DOMException('Storage full', 'QuotaExceededError');
					},
				},
			});
			return () => {
				if (original) {
					Object.defineProperty(globalThis, 'sessionStorage', original);
				} else {
					delete (globalThis as { sessionStorage?: Storage }).sessionStorage;
				}
			};
		}

		function observeSsoClicks() {
			const prevented: boolean[] = [];
			const observe = (event: Event) => {
				prevented.push(event.defaultPrevented);
				// Record the page handler's decision first, then stop jsdom's
				// unimplemented anchor navigation from masking an allowed click.
				if (!event.defaultPrevented) event.preventDefault();
			};
			document.addEventListener('click', observe);
			return {
				prevented,
				stop: () => document.removeEventListener('click', observe),
			};
		}

		it('warns on the first click and allows an oversized OIDC target on the second click when storage fails', async () => {
			const longTarget = `/agent/confirm/${'a'.repeat(128)}?state=${'b'.repeat(400)}`;
			expect(longTarget.length).toBeGreaterThan(512);
			const { oidc } = await renderSsoLinks(longTarget);
			const restoreStorage = failSessionStorageAccess();
			const observe = observeSsoClicks();
			try {
				await fireEvent.click(oidc);
				expect(observe.prevented).toEqual([true]);
				expect(screen.getByRole('alert')).toHaveTextContent(
					/browser storage is unavailable/i,
				);

				await fireEvent.click(oidc);
				expect(observe.prevented).toEqual([true, false]);
				expect(screen.getByRole('alert')).toHaveTextContent(
					/browser storage is unavailable/i,
				);
			} finally {
				observe.stop();
				restoreStorage();
			}
		});

		it('warns on the first click and allows SAML navigation on the second click when storage fails because there is no inline fallback', async () => {
			const target = '/agent/confirm/11111111-1111-4111-8111-111111111111';
			const { saml } = await renderSsoLinks(target);
			const restoreStorage = failSessionStorageAccess();
			const observe = observeSsoClicks();
			try {
				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true]);
				expect(screen.getByRole('alert')).toHaveTextContent(
					/browser storage is unavailable/i,
				);

				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true, false]);
			} finally {
				observe.stop();
				restoreStorage();
			}
		});

		it('requires a fresh confirmation for each provider and target pair', async () => {
			const longTarget = `/agent/confirm/${'a'.repeat(128)}?state=${'b'.repeat(400)}`;
			const { saml, oidc } = await renderSsoLinks(longTarget);
			const restoreStorage = failSessionStorageAccess();
			const observe = observeSsoClicks();
			try {
				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true]);
				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true, false]);

				// The earlier confirmation for SAML does not authorize another target.
				await fireEvent.click(oidc);
				expect(observe.prevented).toEqual([true, false, true]);
				await fireEvent.click(oidc);
				expect(observe.prevented).toEqual([true, false, true, false]);
			} finally {
				observe.stop();
				restoreStorage();
			}
		});

		it('re-arms the warning after a later SSO click can persist the target', async () => {
			const target = '/agent/confirm/11111111-1111-4111-8111-111111111111';
			const { saml } = await renderSsoLinks(target);
			const observe = observeSsoClicks();
			let restoreStorage = failSessionStorageAccess();
			try {
				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true]);
				expect(screen.getByRole('alert')).toHaveTextContent(
					/browser storage is unavailable/i,
				);
			} finally {
				restoreStorage();
			}
			try {
				// Storage works again: this click persists the target and clears the warning.
				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true, false]);
				expect(screen.queryByRole('alert')).toBeNull();
			} finally {
				restoreStorage = failSessionStorageAccess();
			}
			try {
				// Storage failing again must require the warning click anew.
				await fireEvent.click(saml);
				expect(observe.prevented).toEqual([true, false, true]);
				expect(screen.getByRole('alert')).toHaveTextContent(
					/browser storage is unavailable/i,
				);
			} finally {
				observe.stop();
				restoreStorage();
			}
		});

		it('warns instead of silently dropping a long OIDC target when a storage write throws', async () => {
			const longTarget = `/agent/confirm/${'a'.repeat(128)}?state=${'b'.repeat(400)}`;
			const { oidc } = await renderSsoLinks(longTarget);
			const restoreStorage = failSessionStorageWrites();
			try {
				await fireEvent.click(oidc);
				expect(screen.getByRole('alert')).toHaveTextContent(
					/browser storage is unavailable/i,
				);
			} finally {
				restoreStorage();
			}
		});

		it('keeps a short OIDC target inline without warning when storage fails', async () => {
			const target = '/agent/confirm/11111111-1111-4111-8111-111111111111';
			const { oidc } = await renderSsoLinks(target);
			const href = new URL(oidc.getAttribute('href')!, 'https://mail.example');
			expect(href.searchParams.get('return_to')).toBe(target);
			const restoreStorage = failSessionStorageAccess();
			try {
				oidc.addEventListener('click', (event) => event.preventDefault());
				await fireEvent.click(oidc);
				expect(screen.queryByRole('alert')).toBeNull();
				expect(screen.queryByText(/browser storage is unavailable/i)).toBeNull();
			} finally {
				restoreStorage();
			}
		});

		it('localizes the SSO storage warning in German and Chinese', async () => {
			const longTarget = `/agent/confirm/${'a'.repeat(128)}?state=${'b'.repeat(400)}`;
			for (const [locale, expected] of [
				['de', /Browserspeicher ist nicht verfügbar/i],
				['zh', /浏览器存储不可用/],
			] as const) {
				setLocale(locale);
				const { view, saml } = await renderSsoLinks(longTarget);
				const restoreStorage = failSessionStorageAccess();
				try {
					await fireEvent.click(saml);
					expect(screen.getByRole('alert')).toHaveTextContent(expected);
				} finally {
					restoreStorage();
				}
				view.unmount();
			}
		});
	});
});
