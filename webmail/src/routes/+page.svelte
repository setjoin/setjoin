<svelte:options runes={true} />

<script lang="ts">
	import { login, loginWithCaptcha, changePassword, startWebAuthnLogin, ForcePasswordChangeError, MFARequiredError, MFAEnrollmentRequiredError, ThreatBlockedError, verifyTOTP, setupTOTPEnrollment, confirmTOTPEnrollment, provePossessionWebAuthn, ReauthRequiredError } from '$lib/stores/auth';
	import { Button, Input, Checkbox } from '$lib/components/ui';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount, onDestroy, tick } from 'svelte';
	import { t } from '$lib/i18n';
	import { typedFetch } from '$lib/http';
	import { createEdgeClient } from '$lib/edge/client';
	import { parseOIDCOPContinuation } from '$lib/auth/oidcContinue';
	import {
		clearPendingLoginReturnTo,
		oidcReturnToParam,
		parseLoginReturnTo,
		rememberPendingLoginReturnTo,
	} from '$lib/auth/returnTo';

	// D-I.3: show a flash when redirected here after secure-account
	const securedFlash = $derived(page.url.searchParams.get('secured') === '1' ? t('security.secured_relogin') : '');
	const sessionNotice = $derived.by(() => {
		const reason = page.url.searchParams.get('reason');
		if (reason === 'session_expired') return t('login.session_expired_notice');
		if (reason === 'session_revoked') return t('login.session_revoked_notice');
		return '';
	});
	const oidcOPContinuation = $derived(
		parseOIDCOPContinuation(page.url.searchParams.get('continue'))
	);
	const loginReturnToRaw = $derived(page.url.searchParams.get('returnTo'));
	const loginReturnTo = $derived(parseLoginReturnTo(loginReturnToRaw));
	const unsafeReturnToNotice = $derived(
		(loginReturnToRaw !== null && loginReturnTo === null) ||
			page.url.searchParams.get('returnInvalid') === '1'
	);

	let email = $state('');
	let password = $state('');
	let error = $state('');
	let loading = $state(false);
	let rememberDevice = $state(true);
	let ssoReturnWarning = $state('');
	let ssoWarningShownFor = $state<string | null>(null);

	$effect(() => {
		// A new pending return target re-arms the warn-then-proceed confirmation.
		void loginReturnTo;
		ssoWarningShownFor = null;
		ssoReturnWarning = '';
	});

	let hostname = $derived(typeof window !== 'undefined' ? window.location.hostname : '');
	const signInSite = typeof window !== 'undefined' ? window.location.origin || window.location.hostname : '';
	const emailId = $props.id();
	let passwordHelp = $state(false);
	let retryReady = $state(false);

	// Discovery can suggest a name format. Sign-in always stays on this site.
	let directoryHint = $state(false);
	let discoverTimeout: ReturnType<typeof setTimeout> | null = null;

	let discovery: AbortController | null = null;

	function cancelDiscovery() {
		if (discoverTimeout !== null) clearTimeout(discoverTimeout);
		discoverTimeout = null;
		discovery?.abort();
		discovery = null;
	}

	async function discoverServer(mail: string) {
		discoverTimeout = null;
		const domain = mail.split('@')[1];
		if (!domain) return;
		const request = new AbortController();
		discovery = request;
		try {
			const data = await typedFetch<{ login_field?: 'email' | 'upn' }>(
				`/api/discover?domain=${encodeURIComponent(domain)}`,
				{ loginRedirect: null, signal: request.signal }
			);
			if (request.signal.aborted) return;
			directoryHint = data.login_field === 'upn';
		} catch { /* The same-site form is usable without a hint. */ }
		finally {
			if (discovery === request) discovery = null;
		}
	}

	function onEmailInput(value: string) {
		email = value;
		directoryHint = false;
		retryReady = false;
		cancelDiscovery();
		if (value.includes('@')) {
			discoverTimeout = setTimeout(() => discoverServer(value), 500);
		}
	}

	// CA-3b: cert-hint for failed-cert login banner (non-blocking, fail-open).
	let certStatus = $state<'' | 'expired' | 'untrusted' | 'no_match'>('');

	// #331: configured OIDC providers for SSO buttons (fail-open to empty list).
	let oidcProviders = $state<Array<{ name: string }>>([]);

	function oidcLoginHref(name: string): string {
		const params = new URLSearchParams({ provider: name });
		const continuation = oidcOPContinuation ?? oidcReturnToParam(loginReturnTo);
		if (continuation) {
			params.set('return_to', continuation);
		}
		return `/auth/oidc/login?${params.toString()}`;
	}

	function prepareReturnToForSso(provider: 'saml' | 'oidc'): boolean {
		if (oidcOPContinuation || !loginReturnTo) {
			clearPendingLoginReturnTo();
			ssoReturnWarning = '';
			return true;
		}
		if (rememberPendingLoginReturnTo(loginReturnTo)) {
			ssoReturnWarning = '';
			return true;
		}
		clearPendingLoginReturnTo();
		// OIDC can still carry a short target inline through the server's
		// bounded return_to cookie; SAML has no inline fallback.
		if (provider === 'oidc' && oidcReturnToParam(loginReturnTo) !== null) {
			ssoReturnWarning = '';
			return true;
		}
		ssoReturnWarning = t('login.sso_return_unavailable');
		return false;
	}

	function handleSsoClick(event: MouseEvent, provider: 'saml' | 'oidc'): void {
		const targetKey = `${provider}:${(event.currentTarget as HTMLAnchorElement | null)?.getAttribute('href') ?? ''}`;
		if (prepareReturnToForSso(provider)) {
			ssoWarningShownFor = null;
			return;
		}
		if (ssoWarningShownFor !== targetKey) {
			ssoWarningShownFor = targetKey;
			event.preventDefault();
		}
	}

	onMount(async () => {
		// Branding fetch only — wordmark theme sync is CSS-driven
		try {
			await typedFetch<{ branding?: { name?: string; logoUrl?: string } }>('/jmap/session', {
				loginRedirect: null
			});
		} catch { /* use defaults */ }

		// CA-3b: check if a client cert was presented but rejected; show a non-blocking
		// informational banner above the password form. Fail-open: any error is ignored.
		try {
			const cd = await typedFetch<{ cert_status?: string }>('/api/cert-hint', { loginRedirect: null });
			const s = cd.cert_status ?? '';
			if (s === 'expired' || s === 'untrusted' || s === 'no_match') certStatus = s;
		} catch { /* not critical — omit banner */ }

		// #331: discover configured OIDC providers so each SSO button targets ?provider=<name>.
		try {
			const discoveryClient = createEdgeClient({ loginRedirect: null });
			const { data } = await discoveryClient.GET('/auth/oidc/providers');
			if (Array.isArray(data?.providers)) {
				oidcProviders = data.providers
					.filter((p) => typeof p?.name === 'string' && p.name.trim().length > 0)
					.map((p) => ({ name: p.name }));
			}
		} catch { /* fail-open — omit OIDC buttons when unavailable */ }
	});

	let forceChange = $state(false);
	let newPassword = $state('');
	let confirmPassword = $state('');

	let mfaRequired = $state(false);
	let mfaEnrollmentRequired = $state(false);
	let mfaToken = $state('');
	let totpCode = $state('');
	let totpEnrollmentSecret = $state('');
	// v7 §1.6: the setup-issued binding id the confirm arm must present.
	let totpEnrollmentId = $state('');

	// ── Possession scheme v7 §1.5.1: C1 passkey-holder bootstrap handoff ──
	// The enrollment_required login returns the SAME mfa_token for both
	// cohorts, but a passkey-holder gets NO password bootstrap grant: the bare
	// enroll/setup refuses with the typed 403 reauth_required, and the pending
	// grant is minted only by the webauthn_uv management ceremony (Mode B —
	// the mfa_token itself is the admission and the finish response is
	// {"granted": true}). bootstrapUvRequired shows the passkey step; after
	// the proof, setup is retried with the UNCHANGED token.
	let bootstrapUvRequired = $state(false);
	let bootstrapUvBusy = $state(false);

	// Auth-generation fencing (§3.1): a new login attempt or the back link
	// retires every in-flight bootstrap response — a late setup/ceremony
	// result for a superseded attempt never lands. UX fence only; the
	// server's mfa_pending JTI binding is the enforcement.
	let enrollGeneration = 0;
	let authAttempt = 0;
	function retireBootstrap(): void {
		enrollGeneration += 1;
		bootstrapUvRequired = false;
		bootstrapUvBusy = false;
		totpEnrollmentId = '';
		totpEnrollmentSecret = '';
	}

	let alive = true;
	let threatState = $state<ThreatBlockedError | null>(null);
	let captchaAnswer = $state('');
	let countdown = $state(0);
	let countdownTimer: ReturnType<typeof setInterval> | null = null;
	const temporaryLimit = $derived(threatState?.category === 'rate_limited' || threatState?.category === 'tarpit_applied');
	const codeDigits = $derived(totpCode.replaceAll(' ', ''));
	const validCode = $derived(/^\d{6}$/.test(codeDigits));

	function stopCountdown() {
		if (countdownTimer !== null) clearInterval(countdownTimer);
		countdownTimer = null;
		countdown = 0;
	}

	async function returnToSignIn(ready = false) {
		stopCountdown();
		threatState = null;
		captchaAnswer = '';
		retryReady = ready;
		error = '';
		await tick();
		if (alive) document.getElementById(emailId)?.focus();
	}

	function showChallenge(notice: ThreatBlockedError) {
		stopCountdown();
		captchaAnswer = '';
		threatState = notice;
		const seconds = notice.retryAfterSecs;
		if (!temporaryLimit || !seconds || !Number.isFinite(seconds) || seconds <= 0) return;
		const deadline = Date.now() + seconds * 1000;
		if (!Number.isFinite(deadline)) return;
		countdown = Math.ceil(seconds);
		countdownTimer = setInterval(() => {
			countdown = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
			if (!countdown) void returnToSignIn(true);
		}, 1000);
	}

	onDestroy(() => {
		alive = false;
		retireBootstrap();
		cancelDiscovery();
		stopCountdown();
	});

	function sanitizeTotpCode(e: Event & { currentTarget: EventTarget & HTMLInputElement }) {
		totpCode = e.currentTarget.value.replace(/[^\d ]/g, '').slice(0, 7);
		error = '';
	}

	function validateCodeKey(e: KeyboardEvent) {
		if (e.key === 'Enter' && !e.isComposing && !validCode && !loading) {
			e.preventDefault();
			error = t('mfa.enter_six_digits');
		}
	}

	async function finishLoginNavigation() {
		if (!alive) return;
		// A foreground password/TOTP/passkey sign-in is not an SSO continuation:
		// drop any task remembered for a previous SSO round-trip.
		clearPendingLoginReturnTo();
		if (oidcOPContinuation) {
			window.location.assign(oidcOPContinuation);
			return;
		}
		if (loginReturnTo) {
			await goto(loginReturnTo, { replaceState: true });
			return;
		}
		await goto('/apps');
	}

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		if (loading || bootstrapUvBusy || bootstrapUvRequired || countdown > 0) return;
		cancelDiscovery();
		if (mfaEnrollmentRequired || mfaRequired) {
			if (!mfaToken || (mfaEnrollmentRequired && !totpEnrollmentSecret)) return;
			if (!validCode) {
				error = t('mfa.enter_six_digits');
				return;
			}
			await submitCode();
			return;
		}
		// A blocked or incomplete challenge must never fall through to ordinary sign-in.
		const challenge = threatState?.category === 'captcha' ? threatState.captchaToken : undefined;
		if (threatState && (!challenge || !captchaAnswer.trim())) return;
		error = '';
		retryReady = false;
		const attempt = ++authAttempt;
		loading = true;
		retireBootstrap();
		try {
			if (challenge) {
				await loginWithCaptcha(email, password, challenge, captchaAnswer.trim(), rememberDevice);
			} else if (forceChange) {
				if (newPassword.length < 8) {
					error = t('login.password_min_length', { min: '8' });
					return;
				}
				if (newPassword !== confirmPassword) {
					error = t('login.passwords_mismatch');
					return;
				}
				await changePassword(password, newPassword);
			} else {
				await login(email, password, rememberDevice);
			}
			await finishLoginNavigation();
		} catch (err) {
			if (!alive || attempt !== authAttempt) return;
			if (err instanceof ThreatBlockedError) {
				showChallenge(err);
			} else if (err instanceof ForcePasswordChangeError) {
				threatState = null;
				forceChange = true;
			} else if (err instanceof MFAEnrollmentRequiredError) {
				threatState = null;
				mfaEnrollmentRequired = true;
				mfaToken = err.mfaToken;
				await beginBootstrapEnrollment(err.mfaToken);
			} else if (err instanceof MFARequiredError) {
				threatState = null;
				mfaRequired = true;
				mfaToken = err.mfaToken;
			} else {
				error = (err as Error).message;
			}
		} finally {
			if (alive && attempt === authAttempt) loading = false;
		}
	}

	async function handlePasskeyLogin() {
		if (loading || threatState || bootstrapUvBusy) return;
		error = '';
		loading = true;
		try {
			await startWebAuthnLogin(email);
			await finishLoginNavigation();
		} catch (err) {
			if (err instanceof MFARequiredError) {
				mfaRequired = true;
				mfaToken = err.mfaToken;
				error = '';
			} else {
				error = (err as Error).message;
			}
		} finally {
			loading = false;
		}
	}

	async function submitCode() {
		error = '';
		loading = true;
		try {
			if (mfaEnrollmentRequired) {
				await confirmTOTPEnrollment(codeDigits, mfaToken, totpEnrollmentId || undefined);
			} else {
				await verifyTOTP(codeDigits, mfaToken);
			}
			await finishLoginNavigation();
		} catch (err) {
			if (!alive) return;
			error = (err as Error).message;
		} finally {
			if (alive) loading = false;
		}
	}

	// Bootstrap enrollment setup: runs with the pending token alone. A C2/C3
	// account succeeds here (its password grant committed at login); a C1
	// passkey-holder hits the typed reauth_required refusal and is routed to
	// the UV ceremony below (v7 §1.5.1 step 5).
	async function beginBootstrapEnrollment(token: string) {
		const gen = ++enrollGeneration;
		bootstrapUvRequired = false;
		bootstrapUvBusy = false;
		totpEnrollmentSecret = '';
		totpEnrollmentId = '';
		try {
			const setup = await setupTOTPEnrollment(token);
			if (gen !== enrollGeneration) return;
			totpEnrollmentSecret = setup.secret;
			totpEnrollmentId = setup.enrollmentId ?? '';
		} catch (setupErr) {
			if (gen !== enrollGeneration) return;
			if (setupErr instanceof ReauthRequiredError) {
				// The passkey-holder path: offer the WebAuthn-UV proof. The
				// pending token itself stays valid and unchanged.
				bootstrapUvRequired = true;
				return;
			}
			mfaEnrollmentRequired = false;
			error = (setupErr as Error).message;
		}
	}

	// The webauthn_uv management ceremony (Mode B admission): begin + UV
	// assertion + finish with the SAME mfa_token mints the pending grant
	// ({"granted": true}); the setup arm is then retried with that token.
	async function handleBootstrapUvProof() {
		if (bootstrapUvBusy) return;
		const gen = enrollGeneration;
		bootstrapUvBusy = true;
		error = '';
		try {
			const proof = await provePossessionWebAuthn('bootstrap.totp.enroll', { mfaToken });
			if (gen !== enrollGeneration) return;
			if (proof.scope !== 'mfa_pending') {
				error = t('mfa.enroll_uv_error');
				return;
			}
		} catch (proofErr) {
			if (gen !== enrollGeneration) return;
			error = proofErr instanceof Error && proofErr.message ? proofErr.message : t('mfa.enroll_uv_error');
			bootstrapUvBusy = false;
			return;
		}
		bootstrapUvBusy = false;
		await beginBootstrapEnrollment(mfaToken);
	}
</script>

{#snippet verificationCode()}
	<div aria-live="polite">
		<Input
			size="lg"
			mono
			aria-label={t('mfa.totp_placeholder')}
			inputmode="numeric"
			placeholder={t('mfa.totp_placeholder')}
			bind:value={totpCode}
			oninput={sanitizeTotpCode}
			onkeydown={validateCodeKey}
			autocomplete="one-time-code"
			maxlength={7}
			disabled={loading || (mfaEnrollmentRequired && !totpEnrollmentSecret)}
			{error}
			style="text-align:center"
		/>
	</div>
{/snippet}

<div class="sj-login-page">
	<div class="sj-login-col">
		<!-- Wordmark -->
		<img class="sj-wordmark" src="/brand/logo-wordmark.svg" width="146" height="34" alt="setjoin" />

		<!-- Card -->
		<div class="sj-login-card">
			<!-- D-I.3: secured-relogin flash — shown when redirected here after secure-account -->
			{#if securedFlash}
				<div class="sj-secured-flash" role="status" aria-live="polite">{securedFlash}</div>
			{/if}

			{#if sessionNotice}
				<div class="sj-session-expired-banner" role="status" aria-live="polite">{sessionNotice}</div>
			{/if}

			{#if ssoReturnWarning}
				<div
					class="sj-session-expired-banner"
					role="alert"
					data-testid="login-sso-return-warning"
				>{ssoReturnWarning}</div>
			{/if}

			{#if unsafeReturnToNotice}
				<div
					class="sj-session-expired-banner"
					role="alert"
					data-testid="login-return-to-invalid"
				>{t('login.return_to_invalid')}</div>
			{/if}

			<!-- CA-3b: failed-cert info banner (non-blocking; shown when the browser
			     presented a client cert that the gateway couldn't verify). -->
			{#if certStatus}
				{@const certReasonKey = certStatus === 'expired' ? 'login.cert_reason_expired' :
				                        certStatus === 'no_match' ? 'login.cert_reason_no_match' :
				                        'login.cert_reason_untrusted'}
				<div class="sj-cert-banner" role="status" aria-live="polite">
					{t('login.cert_failed', { reason: t(certReasonKey) })}
				</div>
			{/if}

			<!-- Step 1: Password (also handles force-change within the same card) -->
			<form class="sj-login-form" onsubmit={handleSubmit}>
				{#if mfaEnrollmentRequired || mfaRequired || threatState}
					<p class="sj-login-subtitle">{t('login.identity', { email, site: signInSite })}</p>
				{/if}
				{#if mfaEnrollmentRequired}
					<h1 class="sj-login-title">{t('mfa.enroll_title')}</h1>
					<p class="sj-login-subtitle">{t('mfa.enroll_subtitle')}</p>

					{#if bootstrapUvRequired}
						<!-- v7 §1.5.1: C1 passkey-holder bootstrap — the pending grant
						     is minted by the webauthn_uv management ceremony (Mode B,
						     same mfa_token) before the setup arm accepts it. -->
						<p class="sj-login-subtitle" role="status">{t('mfa.enroll_uv_prompt')}</p>
						{#if error}
							<p class="sj-login-error" role="alert">{error}</p>
						{/if}
						<Button size="lg" variant="primary" disabled={bootstrapUvBusy || loading} type="button" onclick={handleBootstrapUvProof}>
							{bootstrapUvBusy ? t('mfa.enroll_uv_waiting') : t('mfa.enroll_uv_confirm')}
						</Button>
					{:else}
						{#if totpEnrollmentSecret}
							<div class="sj-enrollment-secret">
								<span>{t('mfa.enroll_secret')}</span>
								<pre aria-label={t('mfa.enroll_secret')}>{totpEnrollmentSecret}</pre>
							</div>
						{:else}
							<p class="sj-login-subtitle" role="status">{t('mfa.enroll_setting_up')}</p>
						{/if}

						{@render verificationCode()}

						<Button size="lg" variant="primary" disabled={!totpEnrollmentSecret || !validCode || loading} type="submit">
							{loading ? t('mfa.verifying') : t('mfa.enroll_confirm')}
						</Button>
					{/if}

					<button type="button" class="sj-login-link" disabled={loading && !!totpEnrollmentSecret} onclick={() => { authAttempt += 1; retireBootstrap(); mfaEnrollmentRequired = false; mfaToken = ''; totpCode = ''; error = ''; loading = false; }}>
						{t('mfa.back')}
					</button>

				{:else if mfaRequired}
					<h1 class="sj-login-title">{t('mfa.totp_title')}</h1>
					<p class="sj-login-subtitle">{t('mfa.totp_subtitle')}</p>

					{@render verificationCode()}

					<Button size="lg" variant="primary" disabled={!validCode || loading} type="submit">
						{loading ? t('mfa.verifying') : t('mfa.sign_in')}
					</Button>

					<button type="button" class="sj-login-link" disabled={loading} onclick={handlePasskeyLogin}>
						{t('login.passkey_instead')}
					</button>

					<button type="button" class="sj-login-link" disabled={loading} onclick={() => { mfaRequired = false; mfaToken = ''; totpCode = ''; error = ''; }}>
						{t('mfa.back')}
					</button>

				{:else if threatState?.category === 'captcha'}
					<h1 class="sj-login-title">{t('login.threat.captcha_title')}</h1>
					<p class="sj-login-subtitle">{threatState.captchaPrompt || t('login.threat.support')}</p>

					<Input label={t('login.captcha_answer')} size="lg" type="text" inputmode="numeric" bind:value={captchaAnswer} disabled={loading} />

					<Button type="submit" size="lg" variant="primary" disabled={!threatState.captchaToken || !captchaAnswer.trim() || loading}>
						{loading ? t('login.checking') : t('login.captcha_submit')}
					</Button>

					{#if error}
						<p class="sj-login-error" role="alert">{error}</p>
					{/if}

					<button type="button" class="sj-login-link" disabled={loading} onclick={() => returnToSignIn()}>
						{t('mfa.back')}
					</button>

				{:else if temporaryLimit}
					<p class="sj-login-error" role="alert">{t('login.threat.rate_limited')}</p>
					{#if countdown > 0}
						<p class="sj-login-subtitle">{t('login.threat.retry_countdown', { secs: String(countdown) })}</p>
					{:else}
						<button type="button" class="sj-login-link" onclick={() => returnToSignIn()}>
							{t('mfa.back')}
						</button>
					{/if}

				{:else if threatState}
					<p class="sj-login-error" role="alert">
						{t(threatState.category === 'geo_blocked' || threatState.category === 'blocked' ? 'login.threat.blocked' : 'login.threat.restricted')}
					</p>
					<p class="sj-login-subtitle">{t('login.threat.support')}</p>

				{:else}
					<h1 class="sj-login-title">{forceChange ? t('login.change_password') : t('login.title')}</h1>
					{#if signInSite}
						<p class="sj-login-subtitle">{t('login.subtitle', { host: signInSite })}</p>
					{/if}
					{#if retryReady}
						<p class="sj-login-subtitle" role="status">{t('login.threat.retry_ready')}</p>
					{/if}

					<Input
						id={emailId}
						label={t('login.email')}
						size="lg"
						type="email"
						value={email}
						oninput={(e) => onEmailInput((e.currentTarget as HTMLInputElement).value)}
						autocomplete="username"
						required
						disabled={forceChange || loading}
					/>

					{#if directoryHint}
						<div class="sj-discovery-badge">{t('login.directory_hint')}</div>
					{/if}

					<Input
						label={forceChange ? t('login.current_password') : t('login.password')}
						size="lg"
						type="password"
						bind:value={password}
						autocomplete="current-password"
						required
					/>

					{#if forceChange}
						<Input
							label={t('login.new_password')}
							size="lg"
							type="password"
							bind:value={newPassword}
							autocomplete="new-password"
							required
							minlength={8}
						/>
						<Input
							label={t('login.confirm_password')}
							size="lg"
							type="password"
							bind:value={confirmPassword}
							autocomplete="new-password"
							required
							minlength={8}
						/>
					{/if}

					{#if !forceChange}
						<Checkbox bind:checked={rememberDevice} label={t('login.remember_device')} />
					{/if}

					{#if error}
						<p class="sj-login-error" role="alert">{error}</p>
					{/if}

					<Button size="lg" variant="primary" disabled={(!email || !password) && !forceChange || loading} type="submit">
						{loading ? (forceChange ? t('login.updating') : t('login.checking')) : (forceChange ? t('login.update_password') : t('login.continue'))}
					</Button>

					{#if !forceChange}
						<button type="button" class="sj-login-link" aria-expanded={passwordHelp}
							onclick={() => passwordHelp = !passwordHelp}>{t('login.forgot_password')}</button>
						{#if passwordHelp}
							<p class="sj-login-subtitle">{t('login.password_help')}</p>
						{/if}

						<button type="button" class="sj-login-link" disabled={loading} onclick={handlePasskeyLogin}>
							{t('login.passkey_instead')}
						</button>

						<div class="sj-login-sso">
							<div class="sj-login-sso-divider"><span>{t('login.sso_divider')}</span></div>
							<div class="sj-login-sso-buttons">
								<a
									class="sj-login-sso-btn"
									href="/auth/saml/default/login"
									onclick={(event) => handleSsoClick(event, 'saml')}
								>{t('login.sso_saml')}</a>
								{#each oidcProviders as provider (provider.name)}
									<a
										class="sj-login-sso-btn"
										href={oidcLoginHref(provider.name)}
										onclick={(event) => handleSsoClick(event, 'oidc')}
									>
										{oidcProviders.length === 1 ? t('login.sso_oidc') : `${t('login.sso_oidc')} · ${provider.name}`}
									</a>
								{/each}
							</div>
						</div>
					{/if}

					{#if forceChange}
						<button type="button" class="sj-login-link" onclick={() => { forceChange = false; newPassword = ''; confirmPassword = ''; error = ''; }}>
							{t('mfa.back')}
						</button>
					{/if}
				{/if}
			</form>
		</div>

		<!-- Footer -->
		<p class="sj-login-footer">
			{hostname} &middot; {t('login.footer_self_hosted')}<br />
			{t('login.footer_data_local')}
		</p>
	</div>
</div>

<style>
	/* ── Page ── */
	.sj-login-page {
		min-height: 100vh;
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 24px;
		background: var(--surface-page);
	}

	.sj-login-col {
		width: min(360px, 100%);
		min-width: 0;
		overflow-wrap: anywhere;
		display: flex;
		flex-direction: column;
		gap: 20px;
	}

	.sj-enrollment-secret {
		display: grid;
		gap: 8px;
		color: var(--text-secondary);
		font-size: 13px;
	}

	.sj-enrollment-secret pre {
		margin: 0;
		padding: 12px;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-raised);
		color: var(--text-primary);
		font-family: var(--font-mono);
		font-size: 13px;
		line-height: 1.4;
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}

	/* ── Wordmark ── */
	.sj-wordmark {
		display: block;
		margin: 0 auto;
	}

	:global([data-theme="dark"]) .sj-wordmark {
		content: url('/brand/logo-wordmark-dark.svg');
	}

	/* ── Card ── */
	.sj-login-card {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-sm);
		padding: 24px;
	}

	.sj-login-form {
		display: flex;
		flex-direction: column;
		gap: 14px;
	}

	/* ── Typography ── */
	.sj-login-title {
		font-size: var(--text-xl);
		font-weight: 600;
		letter-spacing: -0.01em;
		margin: 0;
		color: var(--text-primary);
	}

	.sj-login-subtitle {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 2px 0 0;
		line-height: 1.4;
	}

	/* ── Error ── */
	.sj-login-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: 0;
	}

	/* ── Links ── */
	.sj-login-link {
		border: none;
		background: none;
		font-size: var(--text-sm);
		color: var(--text-accent);
		text-decoration: none;
		text-align: center;
		display: block;
		cursor: pointer;
		padding: 0;
		font-family: inherit;
	}

	.sj-login-link:hover {
		text-decoration: underline;
	}

	.sj-login-link:focus-visible,
	.sj-login-sso-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		.sj-login-link:focus-visible,
		.sj-login-sso-btn:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}

	/* ── SSO ── */
	.sj-login-sso {
		display: flex;
		flex-direction: column;
		gap: 12px;
	}

	.sj-login-sso-divider {
		display: flex;
		align-items: center;
		text-align: center;
		color: var(--text-caption);
		font-size: var(--text-sm);
	}

	.sj-login-sso-divider::before,
	.sj-login-sso-divider::after {
		content: '';
		flex: 1;
		height: 1px;
		background: var(--border-default);
	}

	.sj-login-sso-divider span {
		padding: 0 12px;
	}

	.sj-login-sso-buttons {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.sj-login-sso-btn {
		display: flex;
		align-items: center;
		justify-content: center;
		min-height: var(--control-height);
		padding: 0 var(--space-3);
		border-radius: var(--radius-sm);
		border: 1px solid var(--border-default);
		background: var(--surface-card);
		font-size: var(--text-sm);
		font-weight: 500;
		color: var(--text-primary);
		text-decoration: none;
		cursor: pointer;
		font-family: inherit;
	}

	.sj-login-sso-btn:hover {
		background: var(--surface-hover);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sj-login-link,
		.sj-login-sso-btn,
		.sj-login-form :global(.sj-btn),
		.sj-login-form :global(.sj-input),
		.sj-login-form :global(.sj-check) {
			min-height: var(--row-height);
		}
	}

	/* ── Discovery ── */
	.sj-discovery-badge {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		padding: var(--space-1) 0;
	}

	/* ── Footer ── */
	.sj-login-footer {
		font-size: var(--text-xs);
		color: var(--text-caption);
		text-align: center;
		line-height: 1.5;
		margin: 0;
	}

	/* D-I.3: secured-relogin flash — shown after secure-account redirect */
	.sj-secured-flash {
		background: var(--info-bg);
		border: 1px solid var(--info-solid, var(--info-fg));
		border-radius: var(--radius-sm);
		padding: 10px 12px;
		font-size: var(--text-sm);
		color: var(--info-fg);
		line-height: 1.5;
		margin-bottom: 4px;
	}

	/* CA-3b: failed-cert login banner — informational, non-blocking */
	.sj-cert-banner,
	.sj-session-expired-banner {
		background: var(--info-bg);
		border: 1px solid var(--info-solid, var(--info-fg));
		border-radius: var(--radius-sm);
		padding: 10px 12px;
		font-size: var(--text-sm);
		color: var(--info-fg);
		line-height: 1.5;
		margin-bottom: 4px;
	}
</style>
