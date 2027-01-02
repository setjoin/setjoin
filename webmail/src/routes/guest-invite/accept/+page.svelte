<svelte:options runes={true} />

<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { Button, Checkbox, Input, Spinner } from '$lib/components/ui';
	import { createEdgeClient, EDGE_DEFAULT_ALLOW_STATUSES } from '$lib/edge/client';
	import { locale, localeCode, t } from '$lib/i18n';

	interface GuestInviteDisclosure {
		org_name: string;
		invited_email: string;
		channels: string[];
		disclosure_text: string;
		disclosure_version: string;
		expires_at: string;
	}

	interface PasswordPolicy {
		minLength: number;
		maxBytes: number;
		requireUppercase: boolean;
		requireLowercase: boolean;
		requireDigit: boolean;
		requireSpecial: boolean;
	}

	type State = 'loading' | 'ready' | 'submitting' | 'success' | 'error' | 'unknown';

	let viewState = $state<State>('loading');
	let disclosure: GuestInviteDisclosure | null = $state(null);
	let passwordPolicy = $state<PasswordPolicy | null>(null);
	let token = $state('');
	let password = $state('');
	let confirmPassword = $state('');
	let accepted = $state(false);
	let error = $state('');
	let errorRetryable = $state(false);

	const terminalInviteError = 'guest-invite-terminal';

	let passwordsMatch = $derived(password === confirmPassword);
	const requirements = $derived(passwordPolicy ? passwordRequirements(password, passwordPolicy) : []);
	const passwordError = $derived(password ? requirements.find((rule) => !rule.met)?.error ?? '' : '');
	let canActivate = $derived(
		viewState === 'ready' &&
		!!passwordPolicy && !!token && accepted &&
		password.length > 0 &&
		passwordError === '' &&
		confirmPassword.length > 0 &&
		passwordsMatch
	);

	function parsePasswordPolicy(raw: unknown): PasswordPolicy {
		if (!raw || typeof raw !== 'object') throw new Error('invalid password policy');
		const value = raw as Partial<PasswordPolicy>;
		if (
			typeof value.minLength !== 'number' || !Number.isInteger(value.minLength) || value.minLength < 1 ||
			typeof value.maxBytes !== 'number' || !Number.isInteger(value.maxBytes) ||
			// Each character takes at least one UTF-8 byte within the shared 72-byte ceiling.
			value.maxBytes < value.minLength || value.maxBytes > 72 ||
			typeof value.requireUppercase !== 'boolean' ||
			typeof value.requireLowercase !== 'boolean' ||
			typeof value.requireDigit !== 'boolean' ||
			typeof value.requireSpecial !== 'boolean'
		) {
			throw new Error('invalid password policy');
		}
		return value as PasswordPolicy;
	}

	// Keep the displayed requirements and the submission guard on one policy.
	// validate_password checks ASCII letter, digit and punctuation ranges.
	function passwordRequirements(value: string, policy: PasswordPolicy) {
		const max = String(policy.maxBytes);
		const min = String(policy.minLength);
		const rules = [
			{
				label: t('guest_accept.maximum_bytes', { max }),
				met: new TextEncoder().encode(value).length <= policy.maxBytes,
				error: t('guest_accept.password_too_long', { max })
			},
			{
				label: t('guest_accept.minimum_characters', { min }),
				met: [...value].length >= policy.minLength,
				error: t('guest_accept.password_too_short', { min })
			}
		];
		if (policy.requireUppercase) rules.push({
			label: t('guest_accept.uppercase'), met: /[A-Z]/.test(value), error: t('guest_accept.password_needs_uppercase')
		});
		if (policy.requireLowercase) rules.push({
			label: t('guest_accept.lowercase'), met: /[a-z]/.test(value), error: t('guest_accept.password_needs_lowercase')
		});
		if (policy.requireDigit) rules.push({
			label: t('guest_accept.digit'), met: /[0-9]/.test(value), error: t('guest_accept.password_needs_digit')
		});
		if (policy.requireSpecial) rules.push({
			label: t('guest_accept.punctuation'),
			met: /[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(value),
			error: t('guest_accept.password_needs_special')
		});
		return rules;
	}

	const expiry = $derived.by(() => {
		void $locale;
		const instant = Date.parse(disclosure?.expires_at ?? '');
		if (!Number.isFinite(instant)) return t('guest_accept.expiry_unavailable');
		const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
		const local = new Intl.DateTimeFormat(localeCode(), {
			timeZone: zone, dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(instant);
		return `${local} (${zone})`;
	});

	const guestAcceptEdge = createEdgeClient({
		loginRedirect: null,
		unauthorizedMessage: terminalInviteError,
		allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 403]
	});

	function clearInvitation() {
		token = '';
		password = '';
		confirmPassword = '';
		accepted = false;
		disclosure = null;
		passwordPolicy = null;
	}

	onMount(() => {
		const tokens = page.url.searchParams.getAll('token');
		// Scrub even ambiguous links where the first value is empty.
		if (tokens.length) {
			history.replaceState(history.state, '', page.url.pathname);
		}
		if (tokens.length !== 1 || !tokens[0]?.trim()) {
			viewState = 'error';
			error = t('guest_accept.invalid');
			errorRetryable = false;
			return;
		}
		token = tokens[0];
		void loadInvite();
	});

	async function loadInvite() {
		viewState = 'loading';
		error = '';
		errorRetryable = false;
		try {
			const { data: disclosureData, error: disclosureError, response: disclosureRes } =
				await guestAcceptEdge.GET('/auth/guest-invite/accept', {
					params: { query: { token } }
				});
			if (!disclosureRes.ok || disclosureError !== undefined || !disclosureData ||
				typeof disclosureData.disclosure_text !== 'string' || !disclosureData.disclosure_text.trim() ||
				typeof disclosureData.org_name !== 'string' || !disclosureData.org_name.trim() ||
				typeof disclosureData.invited_email !== 'string' || !disclosureData.invited_email.trim() ||
				!Array.isArray(disclosureData.channels) ||
				disclosureData.channels.some((channel) => typeof channel !== 'string')) {
				throw new Error('Incomplete invitation disclosure');
			}
			disclosure = disclosureData;
			const { data: policyData, error: policyError, response: policyRes } =
				await guestAcceptEdge.GET('/auth/password-policy');
			if (!policyRes.ok || policyError !== undefined || policyData === undefined) {
				throw new Error(t('guest_accept.load_failed'));
			}
			passwordPolicy = parsePasswordPolicy(policyData);
			viewState = 'ready';
		} catch (caught) {
			viewState = 'error';
			if (caught instanceof Error && caught.message === terminalInviteError) {
				clearInvitation();
				error = t('guest_accept.invalid');
				errorRetryable = false;
			} else {
				error = t('guest_accept.load_failed');
				errorRetryable = true;
			}
		}
	}

	async function activate(event: SubmitEvent) {
		event.preventDefault();
		if (!canActivate || !disclosure) return;
		viewState = 'submitting';
		error = '';
		try {
			const { data, error: acceptError, response } = await guestAcceptEdge.POST(
				'/auth/guest-invite/accept',
				{ body: { token, disclosure_accepted: true, new_password: password } }
			);
			if (response.status >= 400 && response.status < 500 && response.status !== 408) {
				viewState = 'ready';
				error = t('guest_accept.activate_failed');
				return;
			}
			if (response.status !== 200 || acceptError !== undefined || !data || data.invited_email !== disclosure.invited_email ||
				typeof data.message !== 'string' || !data.message.trim()) {
				throw new Error('Unconfirmed activation');
			}
			clearInvitation();
			viewState = 'success';
		} catch (caught) {
			clearInvitation();
			errorRetryable = false;
			if (caught instanceof Error && caught.message === terminalInviteError) {
				viewState = 'error';
				error = t('guest_accept.invalid');
			} else {
				viewState = 'unknown';
				error = t('guest_accept.activation_unknown');
			}
		}
	}
</script>

<svelte:head>
	<meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="guest-accept-page">
	<div class="guest-accept-column">
		<img class="wordmark" src="/brand/logo-wordmark.svg" width="146" height="34" alt="setjoin" />

		<section class="guest-accept-card" aria-labelledby="guest-accept-title">
			{#if viewState === 'loading'}
				<div class="loading" role="status" aria-live="polite">
					<Spinner size={28} label={t('guest_accept.loading')} />
					<h1 id="guest-accept-title">{t('guest_accept.loading')}</h1>
				</div>
			{:else if viewState === 'error' || viewState === 'unknown'}
				<div class="terminal-state">
					<div class="status-dot status-dot--danger" aria-hidden="true"></div>
					<h1 id="guest-accept-title">
						{t(viewState === 'unknown' ? 'guest_accept.activation_unknown_title'
							: errorRetryable ? 'guest_accept.load_error_title' : 'guest_accept.invalid_title')}
					</h1>
					<p role="alert">{error}</p>
					{#if errorRetryable}
						<Button size="lg" onclick={loadInvite}>
							{t('guest_accept.retry')}
						</Button>
					{/if}
					<Button variant="secondary" size="lg" onclick={() => goto('/')}>
						{t('guest_accept.back_to_sign_in')}
					</Button>
				</div>
			{:else if viewState === 'success'}
				<div class="terminal-state">
					<div class="status-dot status-dot--success" aria-hidden="true"></div>
					<h1 id="guest-accept-title">{t('guest_accept.success_title')}</h1>
					<p>{t('guest_accept.success_body')}</p>
					<Button size="lg" onclick={() => goto('/')}>
						{t('guest_accept.sign_in')}
					</Button>
				</div>
			{:else if disclosure}
				<header class="invite-header">
					<div class="external-badge">
						<span class="status-dot status-dot--warning" aria-hidden="true"></span>
						{t('guest_accept.external_badge')}
					</div>
					<h1 id="guest-accept-title">{t('guest_accept.title', { org: disclosure.org_name })}</h1>
					<p>{t('guest_accept.invited_as', { email: disclosure.invited_email })}</p>
				</header>

				<div class="invite-facts" aria-label={t('guest_accept.invitation_details')}>
					<div>
						<span>{t('guest_accept.organization')}</span>
						<strong>{disclosure.org_name}</strong>
					</div>
					<div>
						<span>{t('guest_accept.expires')}</span>
						<strong>{expiry}</strong>
					</div>
					{#if disclosure.channels.length > 0}
						<div>
							<span>{t('guest_accept.channels')}</span>
							<strong>{disclosure.channels.join(', ')}</strong>
						</div>
					{/if}
				</div>

				<div class="disclosure" aria-labelledby="guest-disclosure-title">
					<h2 id="guest-disclosure-title">{t('guest_accept.disclosure_title')}</h2>
					<p>{disclosure.disclosure_text}</p>
				</div>

				<form onsubmit={activate}>
					<div class="password-rules">
						<h2 id="guest-requirements-title">{t('guest_accept.requirements')}</h2>
						<ul id="guest-requirements" aria-labelledby="guest-requirements-title">
							{#each requirements as rule (rule.label)}
								<li>
									<span>{rule.label}</span>
									{#if password}
										<strong class:met={rule.met}>{t(rule.met ? 'guest_accept.met' : 'guest_accept.needed')}</strong>
									{/if}
								</li>
							{/each}
						</ul>
					</div>
					<Input
						id="guest-password"
						label={t('guest_accept.password')}
						aria-details="guest-requirements"
						error={passwordError || undefined}
						type="password"
						autocomplete="new-password"
						required
						minlength={passwordPolicy?.minLength ?? 8}
						maxlength={128}
						size="lg"
						bind:value={password}
						disabled={viewState === 'submitting'}
					/>
					<Input
						id="guest-password-confirm"
						label={t('guest_accept.confirm_password')}
						error={confirmPassword && !passwordsMatch ? t('guest_accept.password_mismatch') : undefined}
						type="password"
						autocomplete="new-password"
						required
						minlength={passwordPolicy?.minLength ?? 8}
						maxlength={128}
						size="lg"
						bind:value={confirmPassword}
						disabled={viewState === 'submitting'}
					/>
					<Checkbox
						id="guest-disclosure-accept"
						bind:checked={accepted}
						label={t('guest_accept.accept_disclosure')}
						disabled={viewState === 'submitting'}
					/>

					{#if error}
						<div class="form-error" role="alert">{error}</div>
					{/if}

					<Button type="submit" size="lg" disabled={!canActivate || viewState === 'submitting'}>
						{viewState === 'submitting' ? t('guest_accept.activating') : t('guest_accept.activate')}
					</Button>
				</form>
			{/if}
		</section>

		<p class="privacy-note">{t('guest_accept.private_installation')}</p>
	</div>
</div>

<style>
	.guest-accept-page {
		min-height: 100vh;
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-6);
		background: var(--surface-page);
	}

	.guest-accept-column {
		width: 100%;
		min-width: 0;
		max-width: var(--dialog-width-wide);
		overflow-wrap: anywhere;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-5);
	}

	.wordmark {
		display: block;
	}

	:global([data-theme='dark']) .wordmark {
		content: url('/brand/logo-wordmark-dark.svg');
	}

	.guest-accept-card {
		width: 100%;
		padding: var(--space-8);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-xs);
	}

	.invite-header {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin-bottom: var(--space-5);
	}

	.invite-header h1,
	.terminal-state h1 {
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
		margin: 0;
	}

	.invite-header p,
	.terminal-state p,
	.loading h1,
	.privacy-note {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}

	.external-badge {
		display: inline-flex;
		align-items: center;
		align-self: flex-start;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-2);
		color: var(--warning-fg);
		background: var(--warning-bg);
		border-radius: var(--radius-full);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
	}

	.status-dot {
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		flex: none;
	}

	.status-dot--warning {
		background: var(--warning-solid);
	}

	.status-dot--danger {
		background: var(--danger-solid);
	}

	.status-dot--success {
		background: var(--success-solid);
	}

	.invite-facts {
		display: grid;
		gap: var(--space-3);
		padding: var(--space-4);
		margin-bottom: var(--space-4);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
	}

	.invite-facts div {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2fr);
		gap: var(--space-3);
	}

	.invite-facts span {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}

	.invite-facts strong {
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		overflow-wrap: anywhere;
	}

	.disclosure {
		padding: var(--space-4);
		margin-bottom: var(--space-5);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		background: var(--info-bg);
	}

	.disclosure h2 {
		margin: 0 0 var(--space-2);
		color: var(--info-fg);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	.disclosure p {
		color: var(--info-fg);
		font-size: var(--text-sm);
		line-height: var(--leading-relaxed);
		white-space: pre-wrap;
	}

	.password-rules h2 {
		margin: 0 0 var(--space-2);
		font-size: var(--text-md);
		color: var(--text-primary);
	}
	.password-rules ul {
		margin: 0;
		padding: 0;
		list-style: none;
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
		gap: var(--space-1) var(--space-4);
	}
	.password-rules li {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.password-rules strong {
		color: var(--danger-fg);
		font-weight: var(--weight-medium);
	}
	.password-rules .met {
		color: var(--success-fg);
	}
	.guest-accept-card :global(.sj-check) {
		min-height: var(--touch-target-min);
		width: 100%;
	}
	.guest-accept-card :global(.sj-check__box) {
		flex-shrink: 0;
	}
	.guest-accept-card :global(.sj-field),
	.guest-accept-card :global(.sj-input) {
		min-width: 0;
		max-width: 100%;
	}

	form {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}

	.form-error {
		padding: var(--space-3);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border: 1px solid var(--danger-solid);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
	}

	.loading,
	.terminal-state {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: var(--space-4);
		text-align: center;
	}

	.privacy-note {
		text-align: center;
	}

	@media (max-width: 640px) {
		.guest-accept-page {
			padding: var(--space-3);
			align-items: flex-start;
		}

		.guest-accept-card {
			padding: var(--space-5);
		}

		.invite-facts div {
			grid-template-columns: minmax(0, 1fr);
			gap: var(--space-1);
		}
	}

	@media (forced-colors: active) {
		.guest-accept-card, .disclosure, .invite-facts { border-color: ButtonBorder; }
	}
</style>
