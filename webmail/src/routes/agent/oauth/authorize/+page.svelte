<svelte:options runes={true} />

<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import {
		createEdgeClient,
		EDGE_DEFAULT_ALLOW_STATUSES,
		toEdgeProblemError,
		type components,
	} from '$lib/edge/client';
	import {
		authenticated,
		authGeneration,
		authIdentity,
		authInitializing,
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
		allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 403],
	});

	let loading = $state(true);
	let errorState = $state<'none' | 'disabled' | 'invalid' | 'auth_required' | 'error'>('none');
	let errorMessage = $state('');
	let preview = $state<OAuthPreview | null>(null);
	let allowDelegatedMailboxes = $state(false);
	let submitting = $state<'approve' | 'deny' | null>(null);
	let submitError = $state('');
	let uvPasskeyEnrolled = $state(false);
	let reauthOpen = $state(false);
	let lastLoadedSearch = '';

	const accountIdentity = $derived($user ? authIdentity($user) : null);

	const reauthMethods = $derived.by((): ReauthProofMethod[] => {
		const methods: ReauthProofMethod[] = [];
		if (uvPasskeyEnrolled) methods.push('webauthn_uv');
		if ($user?.totp_enabled) methods.push('totp');
		if (methods.length === 0) methods.push('password');
		return methods;
	});
	const CONSENT_SCOPE_ORDER = [
		'mail:read',
		'calendar:read',
		'drive:read',
		'chat:read',
		'mail:write_local',
		'calendar:write_local',
		'drive:write_local',
		'mail:act',
		'calendar:act',
		'drive:act',
		'chat:act',
	] as const;

	type ConsentScope = (typeof CONSENT_SCOPE_ORDER)[number];

	const CONSENT_SCOPE_LABEL_KEYS: Record<ConsentScope, string> = {
		'mail:read': 'agent.consent_review.scope_mail_read',
		'calendar:read': 'agent.consent_review.scope_calendar_read',
		'drive:read': 'agent.consent_review.scope_drive_read',
		'chat:read': 'agent.consent_review.scope_chat_read',
		'mail:write_local': 'agent.consent_review.scope_mail_write_local',
		'calendar:write_local': 'agent.consent_review.scope_calendar_write_local',
		'drive:write_local': 'agent.consent_review.scope_drive_write_local',
		'mail:act': 'agent.consent_review.scope_mail_act',
		'calendar:act': 'agent.consent_review.scope_calendar_act',
		'drive:act': 'agent.consent_review.scope_drive_act',
		'chat:act': 'agent.consent_review.scope_chat_act',
	};

	type ConsentScopeGroupDef = {
		id: 'read' | 'write_local' | 'act';
		titleKey: string;
		scopes: readonly ConsentScope[];
	};

	const CONSENT_SCOPE_GROUP_DEFS: readonly ConsentScopeGroupDef[] = [
		{
			id: 'read',
			titleKey: 'agent.consent_review.group_read',
			scopes: ['mail:read', 'calendar:read', 'drive:read', 'chat:read'],
		},
		{
			id: 'write_local',
			titleKey: 'agent.consent_review.group_write_local',
			scopes: ['mail:write_local', 'calendar:write_local', 'drive:write_local'],
		},
		{
			id: 'act',
			titleKey: 'agent.consent_review.group_act',
			scopes: ['mail:act', 'calendar:act', 'drive:act', 'chat:act'],
		},
	];

	function isConsentScope(scope: string): scope is ConsentScope {
		return CONSENT_SCOPE_ORDER.some((supported) => supported === scope);
	}

	const consentScopeGroups = $derived.by(() => {
		const requestedScopes = preview?.scopes ?? [];
		return CONSENT_SCOPE_GROUP_DEFS.map((group) => ({
			id: group.id,
			titleKey: group.titleKey,
			scopes: group.scopes.filter((scope) => requestedScopes.includes(scope)),
		})).filter((group) => group.scopes.length > 0);
	});

	const unclassifiedScopes = $derived.by(() =>
		(preview?.scopes ?? []).filter((scope) => !isConsentScope(scope)),
	);

	function readOAuthParams() {
		const sp = page.url.searchParams;
		const scope = sp.get('scope')?.trim() || undefined;
		const state = sp.get('state')?.trim() || undefined;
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

	// Auth-generation fencing: clear in-flight reauth state when account changes.
	$effect(() => {
		void accountIdentity;
		void $authGeneration;
		reauthOpen = false;
		submitError = '';
		lastLoadedSearch = '';
	});

	async function loadConsentPreview(searchKey: string): Promise<void> {
		loading = true;
		errorState = 'none';
		errorMessage = '';
		submitError = '';
		reauthOpen = false;
		preview = null;

		const query = readOAuthParams();
		if (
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
			return;
		}

		try {
			const [previewRes, passkeys] = await Promise.all([
				oauthEdge.GET('/api/v1/agent/oauth/authorize', {
					params: { query },
				}),
				fetchPasskeyCredentials().catch(() => []),
			]);

			uvPasskeyEnrolled = Array.isArray(passkeys)
				? passkeys.some((cred) => Boolean((cred as { uv_capable?: boolean }).uv_capable))
				: false;

			if (previewRes.data) {
				preview = previewRes.data;
				lastLoadedSearch = searchKey;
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
			} else if (status === 400 || status === 401 || status === 403) {
				errorState = 'invalid';
				errorMessage = oauthDesc || t('agent.oauth.invalid_body');
			} else {
				errorState = 'error';
				errorMessage = oauthDesc || t('agent.oauth.load_error');
			}
		} catch {
			errorState = 'error';
			errorMessage = t('agent.oauth.load_error');
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		if ($authInitializing) return;
		if (!$authenticated) {
			loading = false;
			errorState = 'auth_required';
			return;
		}
		const searchKey = page.url.search;
		if (searchKey !== lastLoadedSearch) {
			lastLoadedSearch = searchKey;
			void loadConsentPreview(searchKey);
		}
	});

	async function submitApprove(reauthToken?: string): Promise<void> {
		if (!preview || submitting !== null) return;
		submitError = '';
		submitting = 'approve';
		const q = readOAuthParams();
		try {
			const { data, error, response } = await oauthEdge.POST('/api/v1/agent/oauth/authorize', {
				headers: reauthToken ? { 'X-Reauth-Token': reauthToken } : undefined,
				body: {
					clientId: preview.clientId,
					redirectUri: preview.redirectUri,
					responseType: 'code',
					resource: preview.resource,
					codeChallenge: q.code_challenge,
					codeChallengeMethod: 'S256',
					...(q.scope ? { scope: q.scope } : {}),
					...(preview.state ? { state: preview.state } : {}),
					allowDelegatedMailboxes,
				},
			});

			if (data?.redirectTo) {
				reauthOpen = false;
				window.location.assign(data.redirectTo);
				return;
			}

			if (response.status === 403) {
				const problem = toEdgeProblemError(error, response);
				if (problem.type === 'reauth_required') {
					reauthOpen = true;
					return;
				}
				const errObj = error as Record<string, unknown> | undefined;
				if (errObj?.error === 'access_denied' || problem.type === 'agent_access_disabled') {
					errorState = 'disabled';
					return;
				}
				submitError = problem.detail || t('agent.oauth.approve_error');
				return;
			}

			const errObj = error as Record<string, unknown> | undefined;
			submitError =
				typeof errObj?.error_description === 'string'
					? errObj.error_description
					: typeof errObj?.detail === 'string'
						? errObj.detail
						: t('agent.oauth.approve_error');
		} catch {
			submitError = t('agent.oauth.approve_error');
		} finally {
			submitting = null;
		}
	}

	async function handleReauthProof(proof: {
		method: ReauthProofMethod;
		token: string;
	}): Promise<void> {
		reauthOpen = false;
		await submitApprove(proof.token);
	}

	function handleDeny(): void {
		if (!preview || submitting !== null) return;
		submitting = 'deny';
		try {
			const target = new URL(preview.redirectUri);
			target.searchParams.set('error', 'access_denied');
			if (preview.state) {
				target.searchParams.set('state', preview.state);
			}
			window.location.assign(target.toString());
		} catch {
			submitError = t('agent.oauth.invalid_body');
			submitting = null;
		}
	}
</script>

<main class="oauth-page" data-testid="agent-oauth-page">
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
							<Button variant="primary" onclick={() => goto('/')}>
								{t('agent.confirm.back_to_inbox')}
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
							<Button variant="secondary" onclick={() => goto('/')}>
								{t('agent.confirm.back_to_inbox')}
							</Button>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if errorState === 'invalid' || errorState === 'error'}
			<Card>
				<div data-testid="agent-oauth-error">
					<EmptyState
						title={t('agent.oauth.invalid_title')}
						description={errorMessage || t('agent.oauth.load_error')}
						icon="AlertTriangle"
					>
						{#snippet action()}
							<Button variant="secondary" onclick={() => goto('/')}>
								{t('agent.confirm.back_to_inbox')}
							</Button>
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
											<span class="oauth-scope-term">{t(CONSENT_SCOPE_LABEL_KEYS[scope])}</span>
											<Badge variant="neutral" label={scope} />
										</li>
									{/each}
								</ul>
							</section>
						{/each}
						{#if unclassifiedScopes.length > 0}
							<div class="oauth-scopes-list">
								{#each unclassifiedScopes as scope, idx (scope + "-" + idx)}
									<Badge variant="neutral" label={scope} />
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
						disabled={submitting !== null}
					/>
				</div>
			</Card>

			<Card>
				<div class="oauth-actions">
					<p class="oauth-hint">{t('agent.oauth.stepup_hint')}</p>

					{#if reauthOpen}
						<MfaReauthHandoff
							operation="agent.grant.create"
							methods={reauthMethods}
							onproof={handleReauthProof}
							oncancel={() => {
								reauthOpen = false;
							}}
						/>
					{/if}

					<div class="oauth-actions__buttons">
						<Button
							variant="primary"
							disabled={submitting !== null}
							onclick={() => void submitApprove()}
							data-testid="agent-oauth-approve-btn"
						>
							{submitting === 'approve' ? t('agent.oauth.approving') : t('agent.oauth.approve')}
						</Button>
						<Button
							variant="danger"
							disabled={submitting !== null}
							onclick={handleDeny}
							data-testid="agent-oauth-deny-btn"
						>
							{submitting === 'deny' ? t('agent.oauth.denying') : t('agent.oauth.deny')}
						</Button>
						<Button variant="ghost" onclick={() => goto('/')}>
							{t('agent.confirm.back_to_inbox')}
						</Button>
					</div>
				</div>
			</Card>
		{/if}
	</div>
</main>

<style>
	.oauth-page {
		min-height: 100%;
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
</style>
