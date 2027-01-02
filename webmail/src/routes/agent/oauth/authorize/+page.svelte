<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { SvelteURL } from 'svelte/reactivity';
	import { firstEnabledApp } from '$lib/stores/session';
	import { homeLabelFor } from '$lib/nav/pageTitle';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import {
		createEdgeClient,
		EDGE_DEFAULT_ALLOW_STATUSES,
		toEdgeProblemError,
		type components,
	} from '$lib/edge/client';
	import { buildLoginHrefWithReturnTo } from '$lib/auth/returnTo';
	import {
		AGENT_SCOPE_GROUPS,
		AGENT_SCOPE_LABEL_KEYS,
		isAgentScope,
	} from '$lib/agent/scopes';
	import {
		authenticated,
		authGeneration,
		authIdentity,
		authInitializing,
		clearLocalAuthSession,
		fetchPasskeyCredentials,
		user,
	} from '$lib/stores/auth';
	import MfaReauthHandoff, { type ReauthProofMethod } from '$lib/components/MfaReauthHandoff.svelte';
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Card, Checkbox, EmptyState, Spinner } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	type OAuthPreview = components['schemas']['Agent.AgentOAuthAuthorizePreviewResponse'];

	const oauthEdge = createEdgeClient({
		loginRedirect: null,
		// Handle an expired session as page data (sign-in requirement) instead of
		// letting the transport turn it into a generic validation failure.
		allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 401, 403],
	});

	let loading = $state(true);
	let errorState = $state<'none' | 'disabled' | 'invalid' | 'auth_required' | 'error'>('none');
	let errorMessage = $state('');
	let preview = $state<OAuthPreview | null>(null);
	let allowDelegatedMailboxes = $state(false);
	let submitting = $state<'approve' | 'deny' | null>(null);
	let submitError = $state('');
	let outcomeUnknown = $state(false);
	let outcomeUnknownDetail = $state('');
	let uvPasskeyEnrolled = $state(false);
	let receipt = $state<'approved' | 'denied' | 'cancelled' | null>(null);
	let reauthOpen = $state(false);
	let lastIdentityKey = '';
	let lastLoadedKey = '';
	let reauthGeneration = 0;
	let viewGeneration = 0;
	let activeAbort: AbortController | null = null;
	let submitAbort: AbortController | null = null;

	const accountIdentity = $derived($user ? authIdentity($user) : null);
	const identityKey = $derived(`${$authGeneration}:${accountIdentity ?? ''}`);

	const reauthMethods = $derived.by((): ReauthProofMethod[] => {
		const methods: ReauthProofMethod[] = [];
		if (uvPasskeyEnrolled) methods.push('webauthn_uv');
		if ($user?.totp_enabled) methods.push('totp');
		if (methods.length === 0) methods.push('password');
		return methods;
	});
	const consentScopeGroups = $derived.by(() => {
		const requestedScopes = preview?.scopes ?? [];
		return AGENT_SCOPE_GROUPS.map((group) => ({
			id: group.id,
			titleKey: group.titleKey,
			scopes: group.scopes.filter((scope) => requestedScopes.includes(scope)),
		})).filter((group) => group.scopes.length > 0);
	});

	const unclassifiedScopes = $derived.by(() =>
		(preview?.scopes ?? []).filter((scope) => !isAgentScope(scope)),
	);

	function readOAuthParams() {
		const sp = page.url.searchParams;
		const scope = sp.get('scope')?.trim() || undefined;
		// OAuth state is opaque and must round-trip exactly (RFC 6749 §4.1.2).
		const state = sp.get('state') || undefined;
		return {
			client_id: sp.get('client_id') ?? '',
			redirect_uri: sp.get('redirect_uri') ?? '',
			response_type: sp.get('response_type') ?? '',
			resource: sp.get('resource') ?? '',
			code_challenge: sp.get('code_challenge') ?? '',
			code_challenge_method: sp.get('code_challenge_method') ?? '',
			scope,
			state,
		};
	}

	function matchesApprovalRedirect(
		{ redirectTo, code }: { redirectTo?: unknown; code?: unknown },
		consent: OAuthPreview
	): boolean {
		if (typeof redirectTo !== 'string') return false;
		const target = new SvelteURL(redirectTo);
		const expected = new SvelteURL(consent.redirectUri);
		const codes = target.searchParams.getAll('code');
		const states = target.searchParams.getAll('state');
		if (codes.length !== 1 || !codes[0] || target.searchParams.has('error')) return false;
		if (code !== undefined && code !== codes[0]) return false;
		if (consent.state ? states.length !== 1 || states[0] !== consent.state : states.length !== 0) {
			return false;
		}
		// Keep the registered query intact while allowing OAuth response extensions.
		for (const name of expected.searchParams.keys()) {
			const original = expected.searchParams.getAll(name);
			const returned = target.searchParams.getAll(name);
			if (original.length !== returned.length || original.some((value, i) => value !== returned[i])) {
				return false;
			}
		}
		target.search = '';
		expected.search = '';
		return target.href === expected.href;
	}

	function isUnknownOutcomeProblem(
		response: Response,
		problem: Record<string, unknown> | undefined
	): boolean {
		// A gateway can lose the response after the upstream decision commits.
		if (response.status === 502 || response.status === 504) return true;
		if (response.status !== 503) return false;
		if (problem?.error_description === 'operation outcome unknown') return true;
		const detail = typeof problem?.detail === 'string' ? problem.detail : '';
		const title = typeof problem?.title === 'string' ? problem.title : '';
		const code = typeof problem?.code === 'string' ? problem.code : '';
		const type = typeof problem?.type === 'string' ? problem.type : '';
		if (/outcome unknown/i.test(detail) || /outcome unknown/i.test(title)) return true;
		if (/unknown[_-]?(?:outcome|effect|execution)/i.test(`${code} ${type}`)) return true;
		return Boolean(response.headers.get('x-operation-id'));
	}

	const returnLabel = $derived(
		$firstEnabledApp === '/inbox' ? t('agent.confirm.back_to_inbox') : homeLabelFor($firstEnabledApp)
	);

	function signInHref(): string {
		const url = page.url;
		const rawSearch = (url as { search?: unknown }).search;
		const search =
			typeof rawSearch === 'string'
				? rawSearch
				: url.searchParams?.toString()
					? `?${url.searchParams.toString()}`
					: '';
		const hash = url.hash ?? '';
		return buildLoginHrefWithReturnTo(`${url.pathname}${search}${hash}`);
	}

	function goToSignIn() {
		clearLocalAuthSession();
		const href = signInHref();
		void goto(href === '/' ? '/?returnInvalid=1' : href);
	}

	onDestroy(() => {
		viewGeneration += 1;
		activeAbort?.abort();
		activeAbort = null;
		submitAbort?.abort();
		submitAbort = null;
	});

	async function loadConsentPreview(): Promise<void> {
		const generation = ++viewGeneration;
		activeAbort?.abort();
		submitAbort?.abort();
		submitAbort = null;
		const controller = new AbortController();
		activeAbort = controller;
		loading = true;
		receipt = null;
		submitting = null;
		allowDelegatedMailboxes = false;
		errorState = 'none';
		errorMessage = '';
		submitError = '';
		outcomeUnknown = false;
		outcomeUnknownDetail = '';
		reauthOpen = false;
		preview = null;

		const query = readOAuthParams();
		if (
			Object.keys(query).some((name) => page.url.searchParams.getAll(name).length > 1) ||
			!query.client_id ||
			!query.redirect_uri ||
			query.response_type !== 'code' ||
			!query.resource ||
			!query.code_challenge ||
			query.code_challenge_method !== 'S256'
		) {
			loading = false;
			errorState = 'invalid';
			errorMessage = t('agent.oauth.invalid_body');
			if (activeAbort === controller) activeAbort = null;
			return;
		}

		try {
			const [previewRes, passkeys] = await Promise.all([
				oauthEdge.GET('/api/v1/agent/oauth/authorize', {
					params: { query },
					signal: controller.signal,
				}),
				fetchPasskeyCredentials().catch(() => []),
			]);
			if (generation !== viewGeneration || controller.signal.aborted) return;

			uvPasskeyEnrolled = Array.isArray(passkeys)
				? passkeys.some((cred) => Boolean((cred as { uv_capable?: boolean }).uv_capable))
				: false;

			if (previewRes.data) {
				const data = previewRes.data;
				if (
					data.clientId !== query.client_id ||
					data.redirectUri !== query.redirect_uri ||
					data.resource !== query.resource ||
					data.codeChallengeMethod !== query.code_challenge_method ||
					(data.state || undefined) !== query.state ||
					!Array.isArray(data.scopes) ||
					!data.scopes.every((scope) => typeof scope === 'string' && scope.trim().length > 0) ||
					// Approval resubmits the requested scope, so every submitted scope must be visible.
					query.scope?.split(' ').some((scope) => !data.scopes.includes(scope))
				) {
					errorState = 'error';
					errorMessage = t('agent.oauth.load_error');
					return;
				}
				preview = data;
				return;
			}

			const status = previewRes.response.status;
			const errObj = previewRes.error as Record<string, unknown> | undefined;
			const oauthErr = typeof errObj?.error === 'string' ? errObj.error : '';
			const oauthDesc =
				typeof errObj?.error_description === 'string'
					? errObj.error_description
					: typeof errObj?.detail === 'string'
						? errObj.detail
						: '';

			if (status === 401) {
				errorState = 'auth_required';
			} else if (status === 403 && oauthErr === 'access_denied') {
				errorState = 'disabled';
			} else if (status === 400 || status === 403) {
				errorState = 'invalid';
				errorMessage = oauthDesc || t('agent.oauth.invalid_body');
			} else {
				errorState = 'error';
				errorMessage = oauthDesc || t('agent.oauth.load_error');
			}
		} catch {
			if (generation !== viewGeneration || controller.signal.aborted) {
				return;
			}
			errorState = 'error';
			errorMessage = t('agent.oauth.load_error');
		} finally {
			if (generation === viewGeneration) {
				loading = false;
				if (activeAbort === controller) activeAbort = null;
			}
		}
	}

	$effect(() => {
		const currentIdentity = identityKey;
		if (currentIdentity !== lastIdentityKey) {
			lastIdentityKey = currentIdentity;
			// A new account/session must never inherit an old consent preview,
			// in-flight authorization, or pending step-up from the previous identity.
			viewGeneration += 1;
			activeAbort?.abort();
			activeAbort = null;
			submitAbort?.abort();
			submitAbort = null;
			errorState = 'none';
			errorMessage = '';
			preview = null;
			reauthOpen = false;
			submitError = '';
			outcomeUnknown = false;
			outcomeUnknownDetail = '';
			submitting = null;
			allowDelegatedMailboxes = false;
			uvPasskeyEnrolled = false;
			reauthGeneration = 0;
			lastLoadedKey = '';
		}
		if ($authInitializing) return;
		if (!$authenticated) {
			viewGeneration += 1;
			activeAbort?.abort();
			activeAbort = null;
			submitAbort?.abort();
			submitAbort = null;
			loading = false;
			errorState = 'auth_required';
			preview = null;
			reauthOpen = false;
			submitError = '';
			submitting = null;
			lastLoadedKey = '';
			return;
		}
		const searchKey = page.url.search;
		const key = `${searchKey}|${currentIdentity}`;
		if (key !== lastLoadedKey) {
			lastLoadedKey = key;
			void loadConsentPreview();
		}
	});

	const decisionLocked = $derived(
		reauthOpen || submitting !== null || outcomeUnknown || receipt === 'approved' || receipt === 'denied'
	);

	async function submitApprove(reauthToken?: string): Promise<void> {
		if (!preview || decisionLocked) return;
		// Guard against a store update that has not flushed into the effect yet.
		if (lastLoadedKey !== `${page.url.search}|${identityKey}`) return;
		receipt = null;
		const submittedPreview = preview;
		const requestGeneration = viewGeneration;
		const requestIdentity = identityKey;
		const controller = new AbortController();
		submitAbort = controller;
		submitError = '';
		outcomeUnknown = false;
		outcomeUnknownDetail = '';
		reauthOpen = false;
		submitting = 'approve';
		const q = readOAuthParams();
		try {
			const { data, error, response } = await oauthEdge.POST('/api/v1/agent/oauth/authorize', {
				headers: reauthToken ? { 'X-Reauth-Token': reauthToken } : undefined,
				body: {
					clientId: submittedPreview.clientId,
					redirectUri: submittedPreview.redirectUri,
					responseType: 'code',
					resource: submittedPreview.resource,
					codeChallenge: q.code_challenge,
					codeChallengeMethod: 'S256',
					...(q.scope ? { scope: q.scope } : {}),
					...(submittedPreview.state ? { state: submittedPreview.state } : {}),
					allowDelegatedMailboxes,
				},
				signal: controller.signal,
			});

			// The account changed (or the page was left) while the authorization
			// was in flight: the old redirect must never run for the new identity.
			if (
				requestGeneration !== viewGeneration ||
				requestIdentity !== identityKey ||
				controller.signal.aborted
			) {
				return;
			}

			if (data?.redirectTo && matchesApprovalRedirect(data, submittedPreview)) {
				reauthOpen = false;
				window.location.assign(data.redirectTo);
				receipt = 'approved';
				return;
			}
			if (response.status === 401) {
				errorState = 'auth_required';
				preview = null;
				reauthOpen = false;
				return;
			}

			if (response.status === 403) {
				const problem = toEdgeProblemError(error, response);
				if (problem.type === 'reauth_required') {
					reauthOpen = true;
					reauthGeneration = requestGeneration;
					return;
				}
				const errObj = error as Record<string, unknown> | undefined;
				if (errObj?.error === 'access_denied' || problem.type === 'agent_access_disabled') {
					errorState = 'disabled';
					preview = null;
					return;
				}
				submitError = problem.detail || t('agent.oauth.approve_error');
				return;
			}

			const errObj = error as Record<string, unknown> | undefined;
			if (response.ok || isUnknownOutcomeProblem(response, errObj)) {
				outcomeUnknown = true;
				const detail = errObj?.error_description ?? errObj?.detail;
				outcomeUnknownDetail = typeof detail === 'string' ? detail : '';
				return;
			}
			submitError =
				typeof errObj?.error_description === 'string'
					? errObj.error_description
					: typeof errObj?.detail === 'string'
						? errObj.detail
						: t('agent.oauth.approve_error');
		} catch {
			if (
				requestGeneration !== viewGeneration ||
				requestIdentity !== identityKey ||
				controller.signal.aborted
			) {
				return;
			}
			outcomeUnknown = true;
		} finally {
			if (submitAbort === controller) submitAbort = null;
			if (requestGeneration === viewGeneration) submitting = null;
		}
	}

	async function handleReauthProof(proof: {
		method: ReauthProofMethod;
		token: string;
	}): Promise<void> {
		if (reauthGeneration !== viewGeneration || identityKey !== lastIdentityKey) {
			reauthOpen = false;
			return;
		}
		reauthOpen = false;
		await submitApprove(proof.token);
	}

	function handleDeny(): void {
		if (!preview || decisionLocked || lastLoadedKey !== `${page.url.search}|${identityKey}`) return;
		submitting = 'deny';
		receipt = null;
		reauthOpen = false;
		submitError = '';
		try {
			const target = new URL(preview.redirectUri);
			target.searchParams.set('error', 'access_denied');
			if (preview.state) {
				target.searchParams.set('state', preview.state);
			}
			window.location.assign(target.toString());
			receipt = 'denied';
			submitting = null;
		} catch {
			submitError = t('agent.oauth.invalid_body');
			submitting = null;
		}
	}
</script>

<div class="oauth-page" data-testid="agent-oauth-page">
	<div class="oauth-shell">
		{#if loading}
			<Card>
				<div class="oauth-loading" data-testid="agent-oauth-loading">
					<Spinner />
				</div>
			</Card>
		{:else if errorState === 'auth_required'}
			<Card>
				<div data-testid="agent-oauth-auth-required">
					<EmptyState
						title={t('agent.oauth.title')}
						description={t('agent.oauth.auth_required')}
						icon="Lock"
					>
						{#snippet action()}
							<Button
								variant="primary"
								onclick={goToSignIn}
								data-testid="agent-oauth-sign-in-btn"
							>
								{t('agent.sign_in')}
							</Button>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if errorState === 'disabled'}
			<Card>
				<div data-testid="agent-oauth-disabled">
					<EmptyState
						title={t('agent.oauth.disabled_title')}
						description={t('agent.oauth.disabled_body')}
						icon="Shield"
					>
						{#snippet action()}
							<Button variant="secondary" onclick={() => goto($firstEnabledApp)}>
								{returnLabel}
							</Button>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if errorState === 'invalid' || errorState === 'error'}
			<Card>
				<div data-testid="agent-oauth-error">
					<EmptyState
						title={errorState === 'invalid'
							? t('agent.oauth.invalid_title')
							: t('agent.oauth.load_error')}
						description={errorMessage || t('agent.oauth.load_error')}
						icon="AlertTriangle"
					>
						{#snippet action()}
							<div class="oauth-error-actions">
								{#if errorState === 'error'}
									<Button variant="primary" onclick={() => loadConsentPreview()}>
										{t('common.retry')}
									</Button>
								{/if}
								<Button variant="secondary" onclick={() => goto($firstEnabledApp)}>
									{returnLabel}
								</Button>
							</div>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if preview}
			<header class="oauth-header">
				<div>
					<h1>{t('agent.oauth.title')}</h1>
					<p class="oauth-subtitle">{t('agent.oauth.subtitle')}</p>
				</div>
				<Badge variant="info" label="PKCE {preview.codeChallengeMethod}" />
			</header>

			{#if submitError}
				<div class="oauth-alert oauth-alert--danger" role="alert" data-testid="agent-oauth-submit-error">
					<Icon name="AlertTriangle" size={16} strokeWidth={1.75} />
					<span>{submitError}</span>
				</div>
			{/if}

			<Card title={preview.clientName}>
				<dl class="oauth-meta" data-testid="agent-oauth-meta">
					<div class="oauth-meta__row">
						<dt>{t('agent.oauth.client_name')}</dt>
						<dd>{preview.clientName}</dd>
					</div>
					<div class="oauth-meta__row">
						<dt>{t('agent.oauth.client_id')}</dt>
						<dd class="mono" data-testid="agent-oauth-client-id">{preview.clientId}</dd>
					</div>
					<div class="oauth-meta__row">
						<dt>{t('agent.oauth.resource')}</dt>
						<dd class="mono" data-testid="agent-oauth-resource">{preview.resource}</dd>
					</div>
					<div class="oauth-meta__row">
						<dt>{t('agent.oauth.redirect_uri')}</dt>
						<dd class="mono" data-testid="agent-oauth-redirect-uri">{preview.redirectUri}</dd>
					</div>
					<div class="oauth-meta__row">
						<dt>{t('agent.oauth.pkce_method')}</dt>
						<dd class="mono">{preview.codeChallengeMethod}</dd>
					</div>
				</dl>

				<div class="oauth-scopes-block">
					<span class="oauth-scopes-label">{t('agent.oauth.scopes_label')}</span>
					<div class="oauth-scopes-list oauth-scopes-list--grouped" data-testid="agent-oauth-scopes">
						{#each consentScopeGroups as group (group.id)}
							<section class="oauth-scope-group" aria-labelledby={`oauth-scope-group-${group.id}`}>
								<h3 class="oauth-scope-group__title" id={`oauth-scope-group-${group.id}`}>
									{t(group.titleKey)}
								</h3>
								<ul class="oauth-scope-list">
									{#each group.scopes as scope (scope)}
										<li class="oauth-scope-item">
											<span class="oauth-scope-term">{t(AGENT_SCOPE_LABEL_KEYS[scope])}</span>
											<Badge variant="neutral" label={scope} />
										</li>
									{/each}
								</ul>
							</section>
						{/each}
						{#if unclassifiedScopes.length > 0}
							<div class="oauth-scopes-list" data-testid="agent-oauth-unknown-scopes">
								{#each unclassifiedScopes as scope, idx (scope + "-" + idx)}
									<span class="oauth-scope-unknown">
										<Badge variant="neutral" label={scope} />
									</span>
								{/each}
							</div>
						{/if}
					</div>
				</div>

				<div class="oauth-delegated" data-testid="agent-oauth-delegated">
					<Checkbox
						id="agent-oauth-delegated-toggle"
						label={t('agent.oauth.delegated_label')}
						bind:checked={allowDelegatedMailboxes}
						disabled={decisionLocked}
					/>
				</div>
			</Card>

			<Card>
				<div class="oauth-actions">
					<p class="oauth-hint">{t('agent.oauth.stepup_hint')}</p>

					{#if receipt}
						<p role="status">{t(`agent.oauth.${receipt}`)}</p>
					{/if}
					{#if outcomeUnknown}
						<div
							class="oauth-alert oauth-alert--warning"
							role="alert"
							data-testid="agent-oauth-outcome-unknown"
						>
							<Icon name="AlertTriangle" size={16} strokeWidth={1.75} />
							<div class="oauth-alert__body">
								<p class="oauth-alert__title">{t('agent.oauth.outcome_unknown_title')}</p>
								<p class="oauth-alert__text">{t('agent.oauth.outcome_unknown_body')}</p>
								{#if outcomeUnknownDetail}
									<p
										class="oauth-alert__detail mono"
										data-testid="agent-oauth-outcome-unknown-detail"
									>
										{outcomeUnknownDetail}
									</p>
								{/if}
							</div>
						</div>
					{/if}

					{#if reauthOpen}
						<MfaReauthHandoff
							operation="agent.grant.create"
							methods={reauthMethods}
							onproof={handleReauthProof}
							oncancel={() => {
								receipt = 'cancelled';
								reauthOpen = false;
							}}
						/>
					{/if}

					<div class="oauth-actions__buttons">
						<Button
							variant="primary"
							disabled={decisionLocked}
							onclick={() => void submitApprove()}
							data-testid="agent-oauth-approve-btn"
						>
							{submitting === 'approve' ? t('agent.oauth.approving') : t('agent.oauth.approve')}
						</Button>
						<Button
							variant="danger"
							disabled={decisionLocked}
							onclick={handleDeny}
							data-testid="agent-oauth-deny-btn"
						>
							{submitting === 'deny' ? t('agent.oauth.denying') : t('agent.oauth.deny')}
						</Button>
						<Button variant="ghost" onclick={() => goto($firstEnabledApp)}>
							{returnLabel}
						</Button>
					</div>
				</div>
			</Card>
		{/if}
	</div>
</div>

<style>
	.oauth-page {
		min-height: 100%;
		overflow-wrap: anywhere;
		padding: var(--space-6) var(--space-4);
		background: var(--surface-page);
	}
	.oauth-shell {
		max-width: 680px;
		margin: 0 auto;
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.oauth-header {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-3);
	}
	.oauth-subtitle {
		margin-top: var(--space-1);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.oauth-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-8);
	}
	.oauth-error-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: center;
		gap: var(--space-3);
	}
	.oauth-alert {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		border: 1px solid var(--border-default);
	}
	.oauth-alert--danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	.oauth-alert--warning {
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	.oauth-alert__body {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
	}
	.oauth-alert__title {
		margin: 0;
		font-weight: var(--weight-semibold);
	}
	.oauth-alert__text {
		margin: 0;
	}
	.oauth-alert__detail {
		margin: var(--space-2) 0 0;
		font-size: var(--text-xs);
		overflow-wrap: anywhere;
	}
	.oauth-meta {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin: 0;
	}
	.oauth-meta__row {
		display: grid;
		grid-template-columns: 160px 1fr;
		gap: var(--space-3);
		font-size: var(--text-sm);
	}
	.oauth-meta__row dt {
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}
	.oauth-meta__row dd {
		margin: 0;
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.oauth-scopes-block {
		margin-top: var(--space-4);
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.oauth-scopes-label {
		font-size: var(--text-xs);
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}
	.oauth-scopes-list {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.oauth-scopes-list--grouped {
		min-width: 0;
		flex-direction: column;
		align-items: stretch;
		gap: var(--space-3);
	}
	.oauth-scope-group {
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.oauth-scope-group__title {
		margin: 0;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.oauth-scope-list {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.oauth-scope-item {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
	}
	.oauth-scope-term {
		min-width: 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.oauth-scope-unknown {
		max-width: 100%;
		min-width: 0;
	}
	.oauth-page :global(.badge) {
		height: auto;
		min-height: var(--space-5);
		max-width: 100%;
		padding: var(--space-1) var(--badge-padding-x);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.oauth-delegated {
		margin-top: var(--space-4);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-subtle);
	}
	.oauth-actions {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.oauth-hint {
		margin: 0;
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.oauth-actions__buttons {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}
	.mono {
		font-family: var(--font-mono);
	}

	@media (max-width: 480px) {
		.oauth-page {
			padding: var(--space-4) var(--space-3);
		}
		.oauth-header {
			flex-direction: column;
		}
		.oauth-meta__row {
			grid-template-columns: minmax(0, 1fr);
			gap: var(--space-1);
		}
		.oauth-actions__buttons > :global(button),
		.oauth-error-actions > :global(button) {
			flex: 1 1 auto;
			max-width: 100%;
			height: auto;
			min-height: var(--control-height);
			padding-block: var(--space-2);
			white-space: normal;
		}
	}
</style>
