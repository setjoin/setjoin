import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { page } from '$app/state';
import { setLocale } from '$lib/i18n';
import { parseOIDCOPContinuation } from '$lib/auth/oidcContinue';
import LoginPage from './+page.svelte';

const mockPage = page as { url: { pathname: string; searchParams: URLSearchParams; hash: string } };

describe('Login Page — Task 3 step-1 (password)', () => {
	let savedLocation: PropertyDescriptor | undefined;
	beforeEach(() => {
		savedLocation = Object.getOwnPropertyDescriptor(window, 'location');
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({}), text: async () => '' }));
		// Mock window.location.hostname for footer
		Object.defineProperty(window, 'location', {
			value: { hostname: 'mail.acme.com' },
			writable: true
		});
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		if (savedLocation) Object.defineProperty(window, 'location', savedLocation);
	});

	describe('server discovery', () => {
		beforeEach(() => {
			vi.useFakeTimers();
		});

		afterEach(() => {
			vi.useRealTimers();
		});

		function discoveries() {
			return vi.mocked(fetch).mock.calls.map(([request]) =>
				request instanceof Request ? request.url : String(request)
			).filter(url => url.includes('/api/discover?'));
		}

		it('looks up only the current domain while editing', async () => {
			render(LoginPage);
			const input = screen.getByLabelText('Email');
			await fireEvent.input(input, { target: { value: 'reader@old.test' } });
			await fireEvent.input(input, { target: { value: 'reader@team.test' } });
			await vi.advanceTimersByTimeAsync(500);
			expect(discoveries()).toEqual([expect.stringMatching(/\/api\/discover\?domain=team\.test$/)]);
		});

		it('keeps the current site and a single editable identity when discovery suggests another login mode', async () => {
			const site = new URL('https://current.example.test:8443');
			Object.defineProperty(window, 'location', { value: site, writable: true });
			vi.mocked(fetch).mockImplementation(async (request) => {
				const path = request instanceof Request ? request.url : String(request);
				return Response.json(path.includes('/api/discover?')
					? { url: 'https://suggested.example.test', login_field: 'upn', login_domain_hint: 'Directory' }
					: {});
			});
			render(LoginPage);
			const email = screen.getByLabelText('Email');
			await fireEvent.input(email, { target: { value: 'reader@example.test' } });
			await vi.advanceTimersByTimeAsync(500);
			expect(discoveries()).toHaveLength(1);
			const manual = screen.queryByRole('button', { name: 'Manual setup' });
			if (manual) await fireEvent.click(manual);
			expect(screen.getAllByRole('textbox')).toEqual([email]);
			expect(email).toHaveValue('reader@example.test');
			expect(screen.getByText(/current\.example\.test:8443/)).toBeVisible();
			expect(document.querySelector('input[type="url"]:not([readonly])')).toBeNull();
		});

		it.each(['edit', 'leave'])('retires in-flight discovery on %s', async action => {
			const view = render(LoginPage);
			const input = screen.getByLabelText('Email');
			let pending: AbortSignal | undefined;
			vi.mocked(fetch).mockImplementation(async (request, init) => {
				if (String(request).includes('/api/discover?')) {
					pending = init?.signal ?? undefined;
					return new Promise<Response>((_, reject) => {
						pending?.addEventListener('abort', () => reject(new DOMException('Cancelled', 'AbortError')));
					});
				}
				return Response.json({});
			});
			await fireEvent.input(input, { target: { value: 'reader@team.test' } });
			await vi.advanceTimersByTimeAsync(500);
			expect(pending?.aborted).toBe(false);
			if (action === 'edit') {
				await fireEvent.input(input, { target: { value: 'reader' } });
			} else {
				view.unmount();
			}
			expect(pending?.aborted).toBe(true);
		});

		it.each(['submit', 'leave'])('cancels pending discovery on %s', async action => {
			// Let the asynchronous sign-in settle against this case's fetch
			// fixture before the next case starts counting its own submissions.
			vi.mocked(fetch).mockImplementation(async (request, init) => {
				const path = request instanceof Request ? request.url : String(request);
				return path.endsWith('/auth/login') && init?.method === 'POST'
					? Response.json({ detail: 'Synthetic sign-in declined' }, { status: 400 })
					: Response.json({});
			});
			const view = render(LoginPage);
			const email = screen.getByLabelText('Email');
			await fireEvent.input(email, { target: { value: 'reader@team.test' } });
			if (action === 'submit') {
				await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'example' } });
				await fireEvent.submit(email.closest('form')!);
			} else {
				view.unmount();
			}
			await vi.advanceTimersByTimeAsync(500);
			expect(discoveries()).toEqual([]);
			if (action === 'submit') {
				await vi.waitFor(() => expect(screen.getByText('Synthetic sign-in declined')).toBeVisible());
				expect(discoveries()).toEqual([]);
			}
		});
	});

	// ── Layout & branding ──

	describe('temporary sign-in limits (#895)', () => {
		// Control the displayed deadline only. A real login request can settle
		// asynchronously before the first countdown tick.
		beforeEach(() => { vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] }); });
		afterEach(() => { vi.useRealTimers(); });

		async function showLimit(category: string, retryAfter?: number) {
			const attempt = vi.fn(() => Response.json(
				{ error: category, retry_after: retryAfter }, { status: 429 }
			));
			vi.mocked(fetch).mockImplementation(async (request, init) => {
				const path = request instanceof Request ? request.url : String(request);
				return path.endsWith('/auth/login') && init?.method === 'POST' ? attempt() : Response.json({});
			});
			const view = render(LoginPage);
			await fireEvent.input(screen.getByLabelText('Email'), { target: { value: 'reader@example.test' } });
			await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'sample' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
			expect(await screen.findByText(/Too many attempts/)).toBeVisible();
			return { ...view, attempt };
		}

		it.each(['rate_limited', 'tarpit_applied'])(
			'restores the email only after the %s wait and never submits automatically',
			async (category) => {
				const { attempt } = await showLimit(category, 3);
				expect(screen.getByText('Try again in 3s')).toBeVisible();
				await vi.advanceTimersByTimeAsync(2999);
				expect(screen.getByText('Try again in 1s')).toBeVisible();
				expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull();
				expect(attempt).toHaveBeenCalledTimes(1);

				await vi.advanceTimersByTimeAsync(1);
				expect(screen.getByLabelText('Email')).toHaveValue('reader@example.test');
				expect(screen.getByRole('status')).toHaveTextContent(/try again/i);
				expect(attempt).toHaveBeenCalledTimes(1);

				await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'sample' } });
				await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
				expect(await screen.findByText('Try again in 3s')).toBeVisible();
				expect(attempt).toHaveBeenCalledTimes(2);
				await vi.advanceTimersByTimeAsync(3000);
				expect(screen.getByLabelText('Email')).toHaveValue('reader@example.test');
				expect(attempt).toHaveBeenCalledTimes(2);
			}
		);

		it.each([0, undefined])('offers a manual return for a wait of %s seconds', async (seconds) => {
			const { attempt } = await showLimit('rate_limited', seconds);
			expect(screen.queryByText(/Try again in/)).toBeNull();
			await fireEvent.click(screen.getByRole('button', { name: 'Back to sign in' }));
			expect(screen.getByLabelText('Email')).toHaveValue('reader@example.test');
			expect(attempt).toHaveBeenCalledTimes(1);
		});

		it('catches up after a background pause and cancels its timer on unmount', async () => {
			const { attempt, unmount } = await showLimit('rate_limited', 30);
			vi.setSystemTime(Date.now() + 35_000);
			await vi.advanceTimersByTimeAsync(1000);
			expect(screen.getByLabelText('Email')).toHaveValue('reader@example.test');
			await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'sample' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
			expect(await screen.findByText('Try again in 30s')).toBeVisible();
			unmount();
			await vi.advanceTimersByTimeAsync(31_000);
			expect(attempt).toHaveBeenCalledTimes(2);
			expect(vi.getTimerCount()).toBe(0);
		});
	});

	it('renders wordmark <img> with setjoin alt text', () => {
		render(LoginPage);
		const img = screen.getByAltText('setjoin');
		expect(img).toBeTruthy();
		expect(img.tagName).toBe('IMG');
	});

	it('renders a card with sj-login-card class (border via setjoin token)', () => {
		render(LoginPage);
		const card = document.querySelector('.sj-login-card');
		expect(card).toBeTruthy();
		// The card uses `border: 1px solid var(--border-default)` — verify
		// the element exists with the correct class (token resolution is
		// environment-dependent).
		expect(card!.classList.contains('sj-login-card')).toBe(true);
	});

	// ── Form fields — M1 primitives ──

	it('renders Input with label "Email" and type email', () => {
		render(LoginPage);
		const emailInput = screen.getByLabelText('Email') as HTMLInputElement;
		expect(emailInput).toBeTruthy();
		expect(emailInput.type).toBe('email');
	});

	it('renders Input with label "Password" and type password', () => {
		render(LoginPage);
		const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
		expect(passwordInput).toBeTruthy();
		expect(passwordInput.type).toBe('password');
	});

	it('renders Checkbox with "Remember this device" label', () => {
		render(LoginPage);
		expect(screen.getByText(/Remember this device for 30 days/)).toBeTruthy();
	});

	// ── Submit button ──

	it('renders Button with "Continue" label', () => {
		render(LoginPage);
		expect(screen.getByRole('button', { name: /Continue/ })).toBeTruthy();
	});

	it('submit button is an M1 button with primary variant and lg size', () => {
		render(LoginPage);
		const btn = screen.getByRole('button', { name: /Continue/ });
		expect(btn.classList.contains('sj-btn--primary')).toBe(true);
		expect(btn.classList.contains('sj-btn--lg')).toBe(true);
	});

	it('submit button is disabled when email and password are empty', () => {
		render(LoginPage);
		const btn = screen.getByRole('button', { name: /Continue/ }) as HTMLButtonElement;
		expect(btn.disabled).toBe(true);
	});

	it('submit button is enabled when email and password are filled', async () => {
		render(LoginPage);
		const emailInput = screen.getByLabelText('Email');
		const passwordInput = screen.getByLabelText('Password');
		await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
		await fireEvent.input(passwordInput, { target: { value: 'password123' } });
		const btn = screen.getByRole('button', { name: /Continue/ }) as HTMLButtonElement;
		expect(btn.disabled).toBe(false);
	});

	// ── Forgot password link ──

	it('renders "Forgot password?" link', () => {
		render(LoginPage);
		expect(screen.getByText(/Forgot password\?/)).toBeTruthy();
	});

	it('opens password help on this page without submitting a recovery request or leaving the form', async () => {
		render(LoginPage);
		const email = screen.getByLabelText('Email');
		await fireEvent.input(email, { target: { value: 'reader' } });
		const help = screen.getByRole('button', { name: 'Forgot password?' });
		await fireEvent.click(help);
		expect(help).toHaveAttribute('aria-expanded', 'true');
		expect(screen.getByText(/contact.*administrator/i)).toBeVisible();
		expect(document.querySelector('a[href*="forgot-password"], a[href="/recover"]')).toBeNull();
		await fireEvent.click(help);
		expect(help).toHaveAttribute('aria-expanded', 'false');
		expect(email).toHaveValue('reader');
		const paths = vi.mocked(fetch).mock.calls.map(([r]) => r instanceof Request ? r.url : String(r));
		expect(paths.some((path) => path.includes('forgot-password'))).toBe(false);
	});

	// ── Footer ──

	it('renders footer with hostname and self-hosted copy', () => {
		render(LoginPage);
		const hostnameEls = screen.getAllByText(/mail\.acme\.com/);
		expect(hostnameEls.length).toBeGreaterThanOrEqual(1);
		expect(screen.getByText(/self-hosted with setjoin/)).toBeTruthy();
	});

	it('renders footer data-local line', () => {
		render(LoginPage);
		expect(screen.getByText(/All data stays on your hardware/)).toBeTruthy();
	});

	// ── No Liquid Glass ──

	it('does not render any glass-pane class', () => {
		render(LoginPage);
		const glassPanes = document.querySelectorAll('.glass-pane');
		expect(glassPanes.length).toBe(0);
	});

	it('does not render any glass-modal class', () => {
		render(LoginPage);
		const glassModals = document.querySelectorAll('.glass-modal');
		expect(glassModals.length).toBe(0);
	});

	// ── i18n heading ──

	it('shows "Sign In" heading', () => {
		render(LoginPage);
		expect(screen.getByRole('heading', { name: /sign in/i })).toBeTruthy();
	});

	// ── Task 4 & 5: TOTP MFA + Threat state verification ──

	describe('Login Page — Tasks 4+5 (TOTP MFA + threat states)', () => {
		it('MFARequiredError is importable from auth store', async () => {
			const { MFARequiredError } = await import('$lib/stores/auth');
			expect(MFARequiredError).toBeDefined();
			const err = new MFARequiredError('MFA needed', 'token-xyz');
			expect(err).toBeInstanceOf(Error);
			expect(err.mfaToken).toBe('token-xyz');
		});

		it('verifyTOTP is importable from auth store', async () => {
			const { verifyTOTP } = await import('$lib/stores/auth');
			expect(verifyTOTP).toBeInstanceOf(Function);
		});

		it('ThreatBlockedError is importable and has correct shape', async () => {
			const { ThreatBlockedError } = await import('$lib/stores/auth');
			const err = new ThreatBlockedError('captcha', 'What is 3+7?', 'tok', 30);
			expect(err.category).toBe('captcha');
			expect(err.captchaPrompt).toBe('What is 3+7?');
			expect(err.captchaToken).toBe('tok');
			expect(err.retryAfterSecs).toBe(30);
		});

		it('loginWithCaptcha is importable from auth store', async () => {
			const { loginWithCaptcha } = await import('$lib/stores/auth');
			expect(loginWithCaptcha).toBeInstanceOf(Function);
		});

		it('startWebAuthnLogin is importable from auth store', async () => {
			const { startWebAuthnLogin } = await import('$lib/stores/auth');
			expect(startWebAuthnLogin).toBeInstanceOf(Function);
		});

		it('TOTP i18n keys exist', async () => {
			const mod = await import('$lib/i18n/en');
			const en = mod.default as Record<string, string>;
			expect(en['mfa.totp_title']).toBe('Two-step verification');
			expect(en['mfa.totp_subtitle']).toBe('Enter the 6-digit code from your authenticator app.');
			expect(en['mfa.totp_placeholder']).toBe('000 000');
			expect(en['mfa.sign_in']).toBe('Sign in');
		});

		it('threat i18n keys exist', async () => {
			const mod = await import('$lib/i18n/en');
			const en = mod.default as Record<string, string>;
			expect(en['login.threat.captcha_title']).toBe('Security check');
			expect(en['login.threat.rate_limited']).toBe('Too many attempts. Wait a moment and try again.');
			expect(en['login.threat.blocked']).toBe('Access is blocked from this location.');
		});

		it('login page renders without errors', () => {
			// Smoke test: the component mounts and renders the login form
			const { container } = render(LoginPage);
			expect(container.querySelector('.sj-login-page')).toBeTruthy();
			expect(container.querySelector('.sj-login-card')).toBeTruthy();
		});

		// ── Task 4: TOTP MFA step-2 rendering ──

		describe('Login Page — Task 4 TOTP MFA step-2 UI', () => {
			beforeEach(() => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 202,
							ok: true,
							json: async () => ({ status: 'mfa_required', mfa_token: 'test-mfa-token' }),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));
				Object.defineProperty(window, 'location', {
					value: { hostname: 'mail.acme.com' },
					writable: true
				});
			});

			afterEach(() => {
				vi.unstubAllGlobals();
			});

			async function triggerMFAState() {
				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'password123' } });
				const btn = screen.getByRole('button', { name: /Continue/ });
				await fireEvent.click(btn);
			}

			it('renders title "Two-step verification" after MFA is triggered', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Two-step verification/ })).toBeTruthy();
				});
			});

			it('renders subtitle with 6-digit code instructions', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByText(/Enter the 6-digit code from your authenticator app/)).toBeTruthy();
				});
			});

			it('renders mono Input with numeric inputMode and placeholder "000 000"', async () => {
				await triggerMFAState();
				await waitFor(() => {
					const totpInput = document.querySelector('.sj-input--mono') as HTMLInputElement;
					expect(totpInput).toBeTruthy();
					expect(totpInput.inputMode).toBe('numeric');
				});
				const totpInput = document.querySelector('.sj-input--mono') as HTMLInputElement;
				expect(totpInput.placeholder).toBe('000 000');
			});

			it('TOTP code input is centered (text-align: center)', async () => {
				await triggerMFAState();
				await waitFor(() => {
					const totpInput = document.querySelector('.sj-input--mono') as HTMLInputElement;
					expect(totpInput).toBeTruthy();
				});
				const totpInput = document.querySelector('.sj-input--mono') as HTMLInputElement;
				expect(totpInput.style.textAlign).toBe('center');
			});

			it('renders "Sign in" Button disabled when fewer than 6 digits', async () => {
				await triggerMFAState();
				await waitFor(() => {
					const signInBtn = screen.getByRole('button', { name: /Sign in/ }) as HTMLButtonElement;
					expect(signInBtn).toBeTruthy();
					expect(signInBtn.disabled).toBe(true);
				});
			});

			it('"Sign in" Button becomes enabled when 6 digits entered', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByRole('button', { name: /Sign in/ })).toBeTruthy();
				});
				const totpInput = document.querySelector('.sj-input--mono') as HTMLInputElement;
				await fireEvent.input(totpInput, { target: { value: '123456' } });
				const signInBtn = screen.getByRole('button', { name: /Sign in/ }) as HTMLButtonElement;
				expect(signInBtn.disabled).toBe(false);
			});

			it('renders "Use a passkey instead" text button', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByText(/Use a passkey instead/)).toBeTruthy();
				});
			});

			it('renders "Back to sign in" text button', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByText(/Back to sign in/)).toBeTruthy();
				});
			});

			it('does NOT render email input when in TOTP step', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Two-step verification/ })).toBeTruthy();
				});
				expect(screen.queryByLabelText('Email')).toBeNull();
			});

			it('does NOT render password input when in TOTP step', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Two-step verification/ })).toBeTruthy();
				});
				expect(screen.queryByLabelText('Password')).toBeNull();
			});

			it('does NOT render the "Continue" button (step-1) when in TOTP step', async () => {
				await triggerMFAState();
				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Two-step verification/ })).toBeTruthy();
				});
				expect(screen.queryByRole('button', { name: /Continue/ })).toBeNull();
			});

			// ── Task 4: TOTP submit actually verifies (regression: handleMFAVerify wiring) ──

			it('clicking "Sign in" in the TOTP step calls /auth/totp/verify (not a second /auth/login)', async () => {
				const calls: { url: string; method: string }[] = [];
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					const method = init?.method ?? 'GET';
					calls.push({ url: urlStr, method });
					if (urlStr.includes('/auth/login') && method === 'POST') {
						return {
							status: 202,
							ok: true,
							json: async () => ({ status: 'mfa_required', mfa_token: 'test-mfa-token' }),
							text: async () => ''
						};
					}
					if (urlStr.includes('/auth/totp/verify') && method === 'POST') {
						return { status: 200, ok: true, json: async () => ({}), text: async () => '' };
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				await fireEvent.input(screen.getByLabelText('Email'), { target: { value: 'user@acme.com' } });
				await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Two-step verification/ })).toBeTruthy();
				});

				const totpInput = document.querySelector('.sj-input--mono') as HTMLInputElement;
				await fireEvent.input(totpInput, { target: { value: '123456' } });
				await fireEvent.click(screen.getByRole('button', { name: /Sign in/ }));

				await waitFor(() => {
					const verifyCalls = calls.filter((c) => c.url.includes('/auth/totp/verify') && c.method === 'POST');
					expect(verifyCalls.length).toBeGreaterThanOrEqual(1);
				});

				// Exactly one /auth/login POST should have happened (the first step) —
				// submitting the TOTP step must NOT re-run the password flow.
				const loginPosts = calls.filter((c) => c.url.includes('/auth/login') && c.method === 'POST');
				expect(loginPosts.length).toBe(1);
			});

			it('turns mandatory first-login MFA into an actionable authenticator enrollment step', async () => {
				const calls: string[] = [];
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
					const urlStr = String(url);
					calls.push(urlStr);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 403,
							ok: false,
							json: async () => ({ status: 'mfa_enrollment_required', mfa_token: 'enroll-token' }),
							text: async () => ''
						};
					}
					if (urlStr.includes('/auth/totp/enroll/setup') && init?.method === 'POST') {
						return {
							status: 200,
							ok: true,
							json: async () => ({ provisioning_uri: 'otpauth://totp/SetJoin:user?secret=JBSWY3DPEHPK3PXP&issuer=SetJoin' }),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				await fireEvent.input(screen.getByLabelText('Email'), { target: { value: 'user@acme.com' } });
				await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Set up your authenticator/ })).toBeTruthy();
					expect(screen.getByLabelText('Manual setup key').textContent).toContain('JBSWY3DPEHPK3PXP');
				});
				expect(screen.getByRole('button', { name: /Enable and sign in/ })).toBeTruthy();
				expect(calls.some((url) => url.includes('/auth/totp/enroll/setup'))).toBe(true);
			});

		// ── Task 5: Login threat states ──

		describe('Login Page — Task 5 threat states', () => {
			afterEach(() => {
				vi.unstubAllGlobals();
			});

			it('shows CAPTCHA UI when server returns 403 captcha', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 403,
							ok: false,
							json: async () => ({
								error: 'captcha',
								captcha_prompt: 'What is 3 + 7?',
								captcha_token: 'tok-abc-123'
							}),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByRole('heading', { name: /Security check/ })).toBeTruthy();
				});
				expect(screen.getByText('What is 3 + 7?')).toBeTruthy();
				expect(screen.getByLabelText('Answer')).toBeTruthy();
				expect(screen.getByRole('button', { name: /Submit answer/ })).toBeTruthy();
			});

			it('shows rate-limited message when server returns 429', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 429,
							ok: false,
							json: async () => ({
								error: 'rate_limited',
								retry_after: 30
							}),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByText(/Too many attempts/)).toBeTruthy();
				});
			});

			it('shows countdown when rate-limited has retryAfterSecs', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 429,
							ok: false,
							json: async () => ({
								error: 'rate_limited',
								retry_after: 30
							}),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByText(/Try again in/)).toBeTruthy();
				});
			});

			it('shows blocked message when server returns 403 blocked', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 403,
							ok: false,
							json: async () => ({ error: 'blocked' }),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByText(/Access is blocked from this location/)).toBeTruthy();
				});
			});

			it('shows blocked message for geo_blocked category', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 403,
							ok: false,
							json: async () => ({ error: 'geo_blocked' }),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'password123' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByText(/Access is blocked from this location/)).toBeTruthy();
				});
			});

			it('shows factual error copy for invalid credentials (not "Login failed")', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = typeof input === 'string' ? input :
						input instanceof URL ? input.href :
						(input as Request).url;
					const urlStr = String(url);
					if (urlStr.includes('/auth/login') && init?.method === 'POST') {
						return {
							status: 401,
							ok: false,
							json: async () => ({ detail: 'Wrong password.' }),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));

				render(LoginPage);
				const emailInput = screen.getByLabelText('Email');
				const passwordInput = screen.getByLabelText('Password');
				await fireEvent.input(emailInput, { target: { value: 'user@acme.com' } });
				await fireEvent.input(passwordInput, { target: { value: 'wrongpass' } });
				await fireEvent.click(screen.getByRole('button', { name: /Continue/ }));

				await waitFor(() => {
					expect(screen.getByText('Wrong password.')).toBeTruthy();
				});
				expect(screen.queryByText('Login failed')).toBeNull();
			});
		});

		describe('Login Page — #331 OIDC SSO provider discovery', () => {
			it('omits bare /auth/oidc/login link when no OIDC providers are configured', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
					const url = typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
					if (String(url).includes('/auth/oidc/providers')) {
						return { ok: true, status: 200, json: async () => ({ providers: [] }), text: async () => '' };
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));
				render(LoginPage);
				await waitFor(() => {
					expect(document.querySelector('a[href^="/auth/saml/"]')).toBeTruthy();
				});
				expect(document.querySelector('a[href^="/auth/oidc/login"]')).toBeNull();
			});

			it('offers only named providers and preserves the chosen name as a single query value', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
					const url = input instanceof Request ? input.url : String(input);
					if (url.endsWith('/auth/oidc/providers')) {
						return Response.json({ providers: [null, {}, { name: 17 }, { name: ' ' }, { name: 'R&D + Asia' }] });
					}
					return Response.json({});
				}));
				render(LoginPage);
				const link = await screen.findByRole('link', { name: 'OIDC' });
				const href = new URL(link.getAttribute('href')!, 'https://mail.example.test');
				expect(href.pathname).toBe('/auth/oidc/login');
				expect([...href.searchParams.entries()]).toEqual([['provider', 'R&D + Asia']]);
				expect(screen.getByLabelText('Password')).toBeEnabled();
			});

			it('renders provider-qualified OIDC link for a single configured provider', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
					const url = typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
					if (String(url).includes('/auth/oidc/providers')) {
						return { ok: true, status: 200, json: async () => ({ providers: [{ name: 'okta' }] }), text: async () => '' };
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));
				render(LoginPage);
				await waitFor(() => {
					const link = document.querySelector('a[href="/auth/oidc/login?provider=okta"]');
					expect(link).toBeTruthy();
					expect(link?.textContent?.trim()).toBe('OIDC');
				});
			});

			it('renders one labeled button per configured OIDC provider when multiple exist', async () => {
				vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
					const url = typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
					if (String(url).includes('/auth/oidc/providers')) {
						return {
							ok: true,
							status: 200,
							json: async () => ({ providers: [{ name: 'google' }, { name: 'okta corp' }] }),
							text: async () => ''
						};
					}
					return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
				}));
				render(LoginPage);
				await waitFor(() => {
					const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('a[href^="/auth/oidc/login?"]'));
					expect(links.length).toBe(2);
					expect(links[0].getAttribute('href')).toBe('/auth/oidc/login?provider=google');
					expect(links[0].textContent?.trim()).toContain('google');
					expect(links[1].getAttribute('href')).toBe('/auth/oidc/login?provider=okta+corp');
					expect(links[1].textContent?.trim()).toContain('okta corp');
				});
			});
		});


		});
	});
});

describe('Login Page — 401 session_expired notice & OIDC continuation guard (A5 #697)', () => {
	beforeEach(() => {
		setLocale('en');
		mockPage.url.pathname = '/';
		mockPage.url.searchParams = new URLSearchParams();
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({}), text: async () => '' }));
		Object.defineProperty(window, 'location', {
			value: { hostname: 'mail.acme.com' },
			writable: true
		});
	});

	afterEach(() => {
		setLocale('en');
		mockPage.url.searchParams = new URLSearchParams();
		vi.unstubAllGlobals();
	});

	it('renders calm localized role="status" notice when reason=session_expired in en, zh, de', () => {
		mockPage.url.searchParams = new URLSearchParams('reason=session_expired');
		const { unmount } = render(LoginPage);
		const notice = screen.getByRole('status');
		expect(notice).toHaveTextContent('Your session expired. Sign in again to continue.');
		unmount();

		setLocale('zh');
		const rZh = render(LoginPage);
		expect(screen.getByRole('status')).toHaveTextContent('您的会话已过期，请重新登录以继续。');
		rZh.unmount();

		setLocale('de');
		render(LoginPage);
		expect(screen.getByRole('status')).toHaveTextContent('Ihre Sitzung ist abgelaufen. Melden Sie sich erneut an, um fortzufahren.');
	});

	it('identifies a confirmed session revocation separately from expiration', () => {
		mockPage.url.searchParams = new URLSearchParams('reason=session_revoked');
		render(LoginPage);
		expect(screen.getByRole('status')).toHaveTextContent(/signed out/i);
		expect(screen.getByLabelText('Email')).toBeEnabled();
		expect(screen.queryByText(/session expired/i)).toBeNull();
	});

	it('ignores non-matching reason values without rendering or interpolating them', () => {
		mockPage.url.searchParams = new URLSearchParams('reason=evil_banner_<script>');
		render(LoginPage);
		expect(screen.queryByRole('status')).toBeNull();
		expect(document.body.textContent).not.toContain('evil_banner');
	});

	it('preserves strict parseOIDCOPContinuation open-redirect guards alongside reason=session_expired', async () => {
		expect(parseOIDCOPContinuation('//evil.com')).toBeNull();
		expect(parseOIDCOPContinuation('/inbox')).toBeNull();

		mockPage.url.searchParams = new URLSearchParams(
			'reason=session_expired&continue=' + encodeURIComponent('//evil.com')
		);
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
			if (String(url).includes('/auth/oidc/providers')) {
				return { ok: true, status: 200, json: async () => ({ providers: [{ name: 'okta' }] }), text: async () => '' };
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		const rBad = render(LoginPage);
		expect(screen.getByRole('status')).toHaveTextContent('Your session expired.');
		await waitFor(() => {
			const link = document.querySelector('a[href="/auth/oidc/login?provider=okta"]');
			expect(link).toBeTruthy();
		});
		rBad.unmount();

		mockPage.url.searchParams = new URLSearchParams(
			'reason=session_expired&continue=' + encodeURIComponent('/auth/oidc/op/complete?id=req-42')
		);
		render(LoginPage);
		await waitFor(() => {
			const link = document.querySelector('a[href^="/auth/oidc/login?provider=okta"]');
			expect(link?.getAttribute('href')).toContain('return_to=%2Fauth%2Foidc%2Fop%2Fcomplete%3Fid%3Dreq-42');
		});
	});

	it('explains how to reopen the original link when returnTo is unsafe instead of trusting it', () => {
		mockPage.url.searchParams = new URLSearchParams(
			'returnTo=' + encodeURIComponent('https://evil.example/agent/confirm/x'),
		);
		render(LoginPage);

		const notice = screen.getByTestId('login-return-to-invalid');
		expect(notice).toHaveTextContent(/reopen the original link/i);
		expect(document.body.textContent).not.toContain('evil.example');
	});

	it('explains how to reopen the original link when the layout sends returnInvalid=1', () => {
		mockPage.url.searchParams = new URLSearchParams('returnInvalid=1');
		const { unmount } = render(LoginPage);
		expect(screen.getByTestId('login-return-to-invalid')).toHaveTextContent(
			/reopen the original link/i,
		);
		unmount();

		setLocale('de');
		const deView = render(LoginPage);
		expect(screen.getByTestId('login-return-to-invalid')).toHaveTextContent(
			/ursprünglichen Link/i,
		);
		deView.unmount();

		setLocale('zh');
		render(LoginPage);
		expect(screen.getByTestId('login-return-to-invalid')).toHaveTextContent(
			/重新打开代理提供的原始链接/,
		);
	});

	it('keeps the OIDC return_to continuation bounded when a safe agent returnTo is present', async () => {
		mockPage.url.searchParams = new URLSearchParams(
			'returnTo=' + encodeURIComponent('/agent/confirm/11111111-1111-4111-8111-111111111111'),
		);
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
			if (String(url).includes('/auth/oidc/providers')) {
				return { ok: true, status: 200, json: async () => ({ providers: [{ name: 'okta' }] }), text: async () => '' };
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		render(LoginPage);
		await waitFor(() => {
			const link = document.querySelector('a[href^="/auth/oidc/login?provider=okta"]');
			expect(link?.getAttribute('href')).toContain(
				'return_to=%2Fagent%2Fconfirm%2F11111111-1111-4111-8111-111111111111',
			);
		});
		expect(screen.queryByTestId('login-return-to-invalid')).toBeNull();
	});
});
