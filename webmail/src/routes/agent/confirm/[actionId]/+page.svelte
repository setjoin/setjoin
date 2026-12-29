<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { page } from '$app/state';
	import { firstEnabledApp } from '$lib/stores/session';
	import { homeLabelFor } from '$lib/nav/pageTitle';
	import { goto } from '$app/navigation';
	import { createEdgeClient, EDGE_DEFAULT_ALLOW_STATUSES } from '$lib/edge/client';
	import { buildLoginHrefWithReturnTo } from '$lib/auth/returnTo';
	import {
		authenticated,
		authGeneration,
		authIdentity,
		authInitializing,
		clearLocalAuthSession,
		user
	} from '$lib/stores/auth';
	import { Badge, Button, Card, EmptyState, Input, Spinner } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { validate, maxLength, normalize } from '$lib/validation';
	import type { components } from '$lib/edge/schema';

	const confirmEdge = createEdgeClient({
		loginRedirect: null,
		// Handle an expired session as page data (sign-in requirement) instead of
		// letting the transport turn it into an unreadable generic failure.
		allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 401, 403]
	});

	type PendingAction = components['schemas']['Agent.AgentPendingActionResponse'];
	type ConfirmDecision = components['schemas']['Agent.AgentConfirmDecisionResponse'];
	type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info' | 'accent';

	let actionId = $derived(page.params.actionId?.toLowerCase() ?? '');
	let loading = $state(true);
	let errorState = $state<'none' | 'disabled' | 'not_found' | 'auth_required' | 'error'>('none');
	let errorMessage = $state('');
	let preview = $state<PendingAction | null>(null);
	let decisionResult = $state<ConfirmDecision | null>(null);
	let rejectReason = $state('');
	let rejectReasonError = $state('');
	let deciding = $state<'approve' | 'reject' | null>(null);
	let submitError = $state('');
	// The server may have committed the decision even when the response was lost
	// (503 unknown outcome / transport failure). Keep that outcome distinct from
	// a definite rejection and require a fresh status read before deciding again.
	let outcomeUnknown = $state(false);
	let outcomeUnknownDetail = $state('');
	let nowMs = $state(Date.now());
	let lastLoadedKey = '';
	let lastIdentityKey = '';
	let viewGeneration = 0;
	let activeAbort: AbortController | null = null;
	let submitAbort: AbortController | null = null;

	const accountIdentity = $derived($user ? authIdentity($user) : null);
	const identityKey = $derived(`${$authGeneration}:${accountIdentity ?? ''}`);

	onMount(() => {
		const timer = setInterval(() => {
			nowMs = Date.now();
		}, 1000);
		return () => clearInterval(timer);
	});

	let expiresAtMs = $derived(preview ? Date.parse(preview.expiresAt) : Number.NaN);
	let remainingSeconds = $derived(
		Number.isFinite(expiresAtMs) ? Math.max(0, Math.ceil((expiresAtMs - nowMs) / 1000)) : 0
	);
	let isExpiredClient = $derived(
		preview?.status === 'pending' && remainingSeconds <= 0
	);
	let effectiveStatus = $derived.by(() => {
		if (outcomeUnknown) return 'unknown';
		if (decisionResult) return decisionResult.status;
		if (!preview) return '';
		return isExpiredClient ? 'expired' : preview.status;
	});
	const supportedTool = $derived(preview !== null && [
		'mail_send', 'mail_trash', 'calendar_propose_mutate', 'drive_share', 'drive_delete', 'chat_post_message'
	].includes(preview.toolName));
	let canDecide = $derived(
		preview !== null &&
			preview.agentAccessEnabled !== false &&
			effectiveStatus === 'pending' &&
			!preview.grantRevoked &&
			!outcomeUnknown &&
			deciding === null
	);

	function formatCountdown(secs: number): string {
		const mins = Math.floor(secs / 60);
		const rem = secs % 60;
		return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
	}

	function statusBadgeVariant(status: string): BadgeVariant {
		switch (status) {
			case 'executed':
				return 'success';
			case 'pending':
				return 'accent';
			case 'awaiting_org_approval':
			case 'executing':
				return 'info';
			case 'expired':
			case 'unknown':
				return 'warning';
			case 'rejected':
			case 'cancelled':
			case 'failed':
				return 'danger';
			default:
				return 'neutral';
		}
	}

	function statusLabel(status: string): string {
		const key = `agent.confirm.status.${status}`;
		const translated = t(key);
		return translated === key ? status : translated;
	}

	function formatAddressList(raw: unknown): string {
		if (!Array.isArray(raw)) return '';
		return raw
			.map((entry) => {
				if (typeof entry === 'string') return entry;
				if (entry && typeof entry === 'object') {
					const obj = entry as Record<string, unknown>;
					const email = typeof obj.email === 'string' ? obj.email : '';
					const name = typeof obj.name === 'string' ? obj.name : '';
					return name && email ? `${name} <${email}>` : email || name;
				}
				return '';
			})
			.filter(Boolean)
			.join(', ');
	}

	function formatTrashMessages(raw: unknown): Array<{ id: string; subject: string }> {
		if (!Array.isArray(raw)) return [];
		return raw
			.map((item) => {
				if (item && typeof item === 'object') {
					const obj = item as Record<string, unknown>;
					return {
						id: typeof obj.id === 'string' ? obj.id : String(obj.id ?? ''),
						subject: typeof obj.subject === 'string' ? obj.subject : '',
					};
				}
				return { id: String(item ?? ''), subject: '' };
			})
			.filter((m) => m.id.length > 0);
	}

	function formatMailAttachments(
		raw: unknown
	): Array<{ filename: string; contentType: string; sizeBytes: number; blobSha256: string }> {
		if (!Array.isArray(raw)) return [];
		return raw
			.filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
			.map((obj) => ({
				filename: typeof obj.filename === 'string' && obj.filename ? obj.filename : 'attachment',
				contentType: typeof obj.contentType === 'string' ? obj.contentType : '',
				sizeBytes: typeof obj.sizeBytes === 'number' ? obj.sizeBytes : 0,
				blobSha256: typeof obj.blobSha256 === 'string' ? obj.blobSha256 : '',
			}));
	}

	/**
	 * A 503 can mean the server committed the decision but could not confirm the
	 * result (`UnknownExecution` / `UnknownOutcome` in the agent adapter). Treat
	 * only the explicit unknown-outcome shapes as ambiguous, never every 503.
	 */
	function isUnknownOutcomeProblem(
		response: Response,
		problem: Record<string, unknown> | undefined
	): boolean {
		// A gateway can lose the response after the upstream decision commits.
		if (response.status === 502 || response.status === 504) return true;
		if (response.status !== 503) return false;
		const detail = typeof problem?.detail === 'string' ? problem.detail : '';
		const title = typeof problem?.title === 'string' ? problem.title : '';
		const code = typeof problem?.code === 'string' ? problem.code : '';
		const type = typeof problem?.type === 'string' ? problem.type : '';
		if (/outcome unknown/i.test(detail) || /outcome unknown/i.test(title)) return true;
		if (/unknown[_-]?(?:outcome|effect|execution)/i.test(`${code} ${type}`)) return true;
		return Boolean(response.headers.get('x-operation-id'));
	}

	function clearOutcomeUnknown() {
		outcomeUnknown = false;
		outcomeUnknownDetail = '';
	}

	const returnLabel = $derived(
		$firstEnabledApp === '/inbox' ? t('agent.confirm.back_to_inbox') : homeLabelFor($firstEnabledApp)
	);

	function signInHref(): string {
		const url = page.url;
		if (!url) return '/';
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

	async function loadPreview(id: string) {
		const generation = ++viewGeneration;
		activeAbort?.abort();
		submitAbort?.abort();
		submitAbort = null;
		deciding = null;
		const controller = new AbortController();
		activeAbort = controller;
		loading = true;
		errorState = 'none';
		errorMessage = '';
		submitError = '';
		clearOutcomeUnknown();
		decisionResult = null;
		preview = null;

		try {
			const { data, error, response } = await confirmEdge.GET(
				'/api/v1/agent/confirm/{actionId}',
				{
					params: { path: { actionId: id } },
					signal: controller.signal,
				}
			);
			if (generation !== viewGeneration || controller.signal.aborted) return;
			if (data) {
				if (data.actionId !== id) {
					errorState = 'not_found';
					return;
				}
				if (data.agentAccessEnabled === false) {
					errorState = 'disabled';
					return;
				}
				if (!data.payload || typeof data.payload !== 'object' || Array.isArray(data.payload)) {
					errorState = 'error';
					errorMessage = t('agent.confirm.load_error');
					return;
				}
				preview = data;
				return;
			}
			const problem = error as Record<string, unknown> | undefined;
			const problemType = typeof problem?.type === 'string' ? problem.type : '';
			const problemCode = typeof problem?.code === 'string' ? problem.code : '';
			const status = response.status;
			if (status === 401) {
				errorState = 'auth_required';
			} else if (
				status === 403 &&
				(problemType === 'agent_access_disabled' || problemCode === 'agent_access_disabled')
			) {
				errorState = 'disabled';
			} else if (status === 404) {
				errorState = 'not_found';
			} else {
				errorState = 'error';
				errorMessage =
					typeof problem?.detail === 'string' ? problem.detail : t('agent.confirm.load_error');
			}
		} catch {
			if (generation !== viewGeneration || controller.signal.aborted) {
				return;
			}
			errorState = 'error';
			errorMessage = t('agent.confirm.load_error');
		} finally {
			if (generation === viewGeneration) {
				loading = false;
				if (activeAbort === controller) activeAbort = null;
			}
		}
	}

	onDestroy(() => {
		viewGeneration += 1;
		activeAbort?.abort();
		activeAbort = null;
		submitAbort?.abort();
		submitAbort = null;
	});

	$effect(() => {
		const currentIdentity = identityKey;
		if (currentIdentity !== lastIdentityKey) {
			lastIdentityKey = currentIdentity;
			// A new account/session must never inherit an old preview, an
			// in-flight request, or a pending decision from the previous identity.
			viewGeneration += 1;
			activeAbort?.abort();
			activeAbort = null;
			submitAbort?.abort();
			submitAbort = null;
			errorState = 'none';
			errorMessage = '';
			preview = null;
			decisionResult = null;
			submitError = '';
			rejectReason = '';
			rejectReasonError = '';
			clearOutcomeUnknown();
			deciding = null;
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
			decisionResult = null;
			deciding = null;
			submitError = '';
			clearOutcomeUnknown();
			lastLoadedKey = '';
			return;
		}
		if (!actionId) {
			loading = false;
			errorState = 'not_found';
			return;
		}
		const key = `${actionId}|${currentIdentity}`;
		if (key !== lastLoadedKey) {
			lastLoadedKey = key;
			rejectReason = '';
			rejectReasonError = '';
			void loadPreview(actionId);
		}
	});

	function refreshStatus() {
		if (!preview || deciding !== null) return;
		void loadPreview(actionId);
	}

	function matchesDecision(
		receipt: ConfirmDecision,
		submittedId: string,
		decision: 'approve' | 'reject'
	): boolean {
		const { status, decidedAt, resultSummary, errorDetail } = receipt;
		return (
			receipt.actionId === submittedId &&
			(decision === 'reject'
				? status === 'rejected'
				: status === 'executed' || status === 'awaiting_org_approval' || status === 'failed') &&
			typeof decidedAt === 'string' && Number.isFinite(Date.parse(decidedAt)) &&
			(resultSummary === null || (typeof resultSummary === 'object' && !Array.isArray(resultSummary))) &&
			(errorDetail === null || typeof errorDetail === 'string')
		);
	}

	async function submitDecision(decision: 'approve' | 'reject') {
		if (!preview || !canDecide || preview.actionId !== actionId) return;
		if (decision === 'approve' && !supportedTool) return;
		nowMs = Date.now();
		if (isExpiredClient) return;
		// Guard against a store update that has not flushed into the effect yet.
		if (identityKey !== lastIdentityKey) return;

		rejectReasonError = '';
		submitError = '';
		clearOutcomeUnknown();
		const cleanReason = normalize(rejectReason);
		if (decision === 'reject') {
			const check = validate(
				{ reason: [maxLength(512)] },
				{ reason: cleanReason }
			);
			if (!check.valid) {
				rejectReasonError = check.errors.reason ?? '';
				return;
			}
		}
		const submittedPreview = preview;
		const requestGeneration = viewGeneration;
		const requestIdentity = identityKey;
		const controller = new AbortController();
		submitAbort = controller;
		deciding = decision;
		try {
			const body: { decision: 'approve' | 'reject'; reason?: string } = { decision };
			if (decision === 'reject' && cleanReason.length > 0) {
				body.reason = cleanReason;
			}
			const { data, error, response } = await confirmEdge.POST(
				'/api/v1/agent/confirm/{actionId}',
				{
					params: { path: { actionId: submittedPreview.actionId } },
					body,
					signal: controller.signal,
				}
			);
			// The account changed (or the page was left) while the decision was
			// in flight: the old response must not update the new identity's UI.
			if (
				requestGeneration !== viewGeneration ||
				requestIdentity !== identityKey ||
				controller.signal.aborted
			) {
				return;
			}
			if (response.ok) {
				if (!data || !matchesDecision(data, submittedPreview.actionId, decision)) {
					outcomeUnknown = true;
					return;
				}
				decisionResult = data;
				preview = {
					...submittedPreview,
					status: data.status,
					decidedAt: data.decidedAt,
					resultSummary: data.resultSummary,
					errorDetail: data.errorDetail,
				};
				return;
			}
			const problem = error as Record<string, unknown> | undefined;
			const problemType = typeof problem?.type === 'string' ? problem.type : '';
			const problemCode = typeof problem?.code === 'string' ? problem.code : '';
			const status = response.status;
			if (
				status === 403 &&
				(problemType === 'agent_access_disabled' || problemCode === 'agent_access_disabled')
			) {
				errorState = 'disabled';
				preview = null;
				decisionResult = null;
				return;
			}
			if (status === 401) {
				errorState = 'auth_required';
				preview = null;
				decisionResult = null;
				return;
			}
			if (status === 409 || status === 404) {
				// The action was decided/cancelled/removed elsewhere: re-read the
				// current server state instead of keeping a stale decision UI.
				deciding = null;
				await loadPreview(submittedPreview.actionId);
				return;
			}
			if (isUnknownOutcomeProblem(response, problem)) {
				outcomeUnknown = true;
				outcomeUnknownDetail = typeof problem?.detail === 'string' ? problem.detail : '';
				return;
			}
			submitError =
				typeof problem?.detail === 'string' ? problem.detail : t('agent.confirm.load_error');
		} catch {
			if (
				requestGeneration !== viewGeneration ||
				requestIdentity !== identityKey ||
				controller.signal.aborted
			) {
				return;
			}
			// A lost response cannot prove the decision was not committed.
			outcomeUnknown = true;
			outcomeUnknownDetail = '';
		} finally {
			if (submitAbort === controller) submitAbort = null;
			if (requestGeneration === viewGeneration) deciding = null;
		}
	}
</script>

<div class="confirm-page" data-testid="agent-confirm-page">
	<div class="confirm-shell">
		{#if loading}
			<Card>
				<div class="confirm-loading" data-testid="agent-confirm-loading">
					<Spinner />
				</div>
			</Card>
		{:else if errorState === 'disabled'}
			<Card>
				<div data-testid="agent-confirm-disabled">
					<EmptyState
						title={t('agent.confirm.disabled_title')}
						description={t('agent.confirm.disabled_body')}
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
		{:else if errorState === 'auth_required'}
			<Card>
				<div data-testid="agent-confirm-auth-required">
					<EmptyState
						title={t('agent.confirm.title')}
						description={t('agent.confirm.auth_required')}
						icon="Lock"
					>
						{#snippet action()}
							<Button
								variant="primary"
								onclick={goToSignIn}
								data-testid="agent-confirm-sign-in-btn"
							>
								{t('agent.sign_in')}
							</Button>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if errorState === 'not_found'}
			<Card>
				<div data-testid="agent-confirm-not-found">
					<EmptyState
						title={t('agent.confirm.not_found_title')}
						description={t('agent.confirm.not_found_body')}
						icon="AlertTriangle"
					>
						{#snippet action()}
							<Button variant="secondary" onclick={() => goto($firstEnabledApp)}>
								{returnLabel}
							</Button>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if errorState === 'error'}
			<Card>
				<div data-testid="agent-confirm-error">
					<EmptyState title={t('agent.confirm.load_error')} description={errorMessage} icon="AlertTriangle">
						{#snippet action()}
							<div class="confirm-error-actions">
								<Button variant="primary" onclick={() => loadPreview(actionId)}>
									{t('common.retry')}
								</Button>
								<Button variant="secondary" onclick={() => goto($firstEnabledApp)}>
									{returnLabel}
								</Button>
							</div>
						{/snippet}
					</EmptyState>
				</div>
			</Card>
		{:else if preview}
			<header class="confirm-header">
				<div>
					<h1>{t('agent.confirm.title')}</h1>
					<p class="confirm-subtitle">{t('agent.confirm.subtitle')}</p>
				</div>
				<div class="confirm-header-badges">
					<span data-testid="agent-confirm-status-badge">
						<Badge variant={statusBadgeVariant(effectiveStatus)} dot label={statusLabel(effectiveStatus)} />
					</span>
					<span class="confirm-countdown" data-testid="agent-confirm-countdown">
						{#if effectiveStatus === 'pending'}
							<Badge
								variant={remainingSeconds <= 60 ? 'warning' : 'neutral'}
								label={t('agent.confirm.expires_in', { countdown: formatCountdown(remainingSeconds) })}
							/>
						{:else if effectiveStatus === 'expired'}
							<Badge variant="warning" label={t('agent.confirm.expired_label')} />
						{/if}
					</span>
				</div>
			</header>

			{#if preview.grantRevoked}
				<div class="confirm-alert confirm-alert--danger" role="alert" data-testid="agent-confirm-revoked-alert">
					{t('agent.confirm.grant_revoked_notice')}
				</div>
			{/if}

			{#if outcomeUnknown}
				<div class="confirm-alert confirm-alert--warning" role="alert" data-testid="agent-confirm-outcome-unknown">
					<p class="confirm-alert__title">{t('agent.confirm.outcome_unknown_title')}</p>
					<p class="confirm-alert__text">{t('agent.confirm.outcome_unknown_body')}</p>
					{#if outcomeUnknownDetail}
						<p class="confirm-alert__detail mono" data-testid="agent-confirm-outcome-unknown-detail">
							{outcomeUnknownDetail}
						</p>
					{/if}
				</div>
			{/if}

			{#if submitError}
				<div class="confirm-alert confirm-alert--danger" role="alert" data-testid="agent-confirm-submit-error">
					{submitError}
				</div>
			{/if}

			<Card title={preview.summary}>
				<div class="confirm-payload" data-testid="agent-confirm-payload">
					{#if preview.toolName === 'mail_send'}
						<dl class="confirm-meta">
							{#if preview.payload.fromAddr}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.from')}</dt>
									<dd>{String(preview.payload.fromAddr)}</dd>
								</div>
							{/if}
							{#if formatAddressList(preview.payload.to)}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.to')}</dt>
									<dd>{formatAddressList(preview.payload.to)}</dd>
								</div>
							{/if}
							{#if formatAddressList(preview.payload.cc)}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.cc')}</dt>
									<dd>{formatAddressList(preview.payload.cc)}</dd>
								</div>
							{/if}
							{#if formatAddressList(preview.payload.bcc)}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.bcc')}</dt>
									<dd>{formatAddressList(preview.payload.bcc)}</dd>
								</div>
							{/if}
							{#if preview.payload.subject !== undefined}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.subject')}</dt>
									<dd>{String(preview.payload.subject)}</dd>
								</div>
							{/if}
						</dl>
						{#if preview.payload.bodyText}
							<div class="confirm-body-block">
								<span class="confirm-body-label">{t('agent.confirm.field.body')}</span>
								<pre class="confirm-body-pre" data-testid="agent-confirm-mail-body">{String(preview.payload.bodyText)}</pre>
							</div>
						{/if}
						{#if formatMailAttachments(preview.payload.attachments).length > 0}
							<div class="confirm-body-block" data-testid="agent-confirm-mail-attachments">
								<span class="confirm-body-label">{t('agent.confirm.field.attachments')}</span>
								<ul class="confirm-list">
									{#each formatMailAttachments(preview.payload.attachments) as att, index (index)}
										<li>
											<span>{att.filename}</span>
											{#if att.contentType}
												<span class="mono">({att.contentType}, {att.sizeBytes} B)</span>
											{:else if att.sizeBytes > 0}
												<span class="mono">({att.sizeBytes} B)</span>
											{/if}
										</li>
									{/each}
								</ul>
							</div>
						{/if}
					{:else if preview.toolName === 'mail_trash'}
						<div class="confirm-body-label">{t('agent.confirm.field.messages')}</div>
						<ul class="confirm-list" data-testid="agent-confirm-trash-list">
							{#each formatTrashMessages(preview.payload.messages) as msg (msg.id)}
								<li>
									<span class="mono">#{msg.id}</span>
									{#if msg.subject}
										<span>— {msg.subject}</span>
									{/if}
								</li>
							{/each}
						</ul>
					{:else if preview.toolName === 'calendar_propose_mutate'}
						<dl class="confirm-meta">
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.calendar_action')}</dt>
								<dd class="mono">{String(preview.payload.action ?? '')}</dd>
							</div>
							{#if preview.payload.eventId}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.event_id')}</dt>
									<dd class="mono">{String(preview.payload.eventId)}</dd>
								</div>
							{/if}
							{#if preview.payload.title}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.title')}</dt>
									<dd>{String(preview.payload.title)}</dd>
								</div>
							{/if}
							{#if preview.payload.start || preview.payload.end}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.when')}</dt>
									<dd class="mono">{String(preview.payload.start ?? '')} → {String(preview.payload.end ?? '')}</dd>
								</div>
							{/if}
							{#if preview.payload.location}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.location')}</dt>
									<dd>{String(preview.payload.location)}</dd>
								</div>
							{/if}
							{#if formatAddressList(preview.payload.attendees)}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.attendees')}</dt>
									<dd>{formatAddressList(preview.payload.attendees)}</dd>
								</div>
							{/if}
						</dl>
					{:else if preview.toolName === 'drive_share'}
						<dl class="confirm-meta" data-testid="agent-confirm-drive-share">
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.space')}</dt>
								<dd>{String(preview.payload.spaceName ?? preview.payload.spaceId ?? '')}</dd>
							</div>
							{#if preview.payload.folderName || preview.payload.folderNodeId}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.folder')}</dt>
									<dd>{String(preview.payload.folderName ?? preview.payload.folderNodeId)}</dd>
								</div>
							{/if}
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.grantee')}</dt>
								<dd>{String(preview.payload.granteeEmail ?? preview.payload.granteeUserId ?? '')}</dd>
							</div>
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.role')}</dt>
								<dd class="mono">{String(preview.payload.role ?? '')}</dd>
							</div>
							{#if preview.payload.requiresOrgApproval}
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.approval_policy')}</dt>
									<dd><Badge variant="info" label={t('agent.confirm.field.approval_policy_hold')} /></dd>
								</div>
							{/if}
						</dl>
					{:else if preview.toolName === 'drive_delete'}
						<dl class="confirm-meta" data-testid="agent-confirm-drive-delete">
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.space')}</dt>
								<dd>{String(preview.payload.spaceName ?? preview.payload.spaceId ?? '')}</dd>
							</div>
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.node')}</dt>
								<dd>{String(preview.payload.nodeName ?? preview.payload.nodeId ?? '')}</dd>
							</div>
							<div class="confirm-meta__row">
								<dt>{t('agent.confirm.field.delete_mode')}</dt>
								<dd>
									{#if preview.payload.permanent}
										<Badge variant="danger" label={t('agent.confirm.field.delete_mode_permanent')} />
									{:else}
										<Badge variant="warning" label={t('agent.confirm.field.delete_mode_trash')} />
									{/if}
								</dd>
							</div>
						</dl>
					{:else if preview.toolName === 'chat_post_message'}
						<div data-testid="agent-confirm-chat-message">
							{#if preview.payload.federated}
								<div class="confirm-federated-banner" data-testid="agent-confirm-federated-badge">
									<Badge variant="warning" label="[EXTERNAL FEDERATED]" />
									<span>{String(preview.payload.provenance ?? t('agent.confirm.federated_warning'))}</span>
								</div>
							{/if}
							<dl class="confirm-meta">
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.chat_action')}</dt>
									<dd class="mono">{String(preview.payload.action ?? 'post')}</dd>
								</div>
								<div class="confirm-meta__row">
									<dt>{t('agent.confirm.field.channel')}</dt>
									<dd>{String(preview.payload.channelName || preview.payload.channelId || '')}</dd>
								</div>
								{#if preview.payload.federatedPeerDomain}
									<div class="confirm-meta__row">
										<dt>{t('agent.confirm.field.federated_peer')}</dt>
										<dd class="mono">{String(preview.payload.federatedPeerDomain)}</dd>
									</div>
								{/if}
								{#if preview.payload.messageId}
									<div class="confirm-meta__row">
										<dt>{t('agent.confirm.field.message_id')}</dt>
										<dd class="mono">#{String(preview.payload.messageId)}</dd>
									</div>
								{/if}
							</dl>
							{#if preview.payload.priorBody}
								<div class="confirm-body-block">
									<span class="confirm-body-label">{t('agent.confirm.field.prior_body')}</span>
									<pre class="confirm-body-pre" data-testid="agent-confirm-chat-prior-body">{String(preview.payload.priorBody)}</pre>
								</div>
							{/if}
							{#if preview.payload.body}
								<div class="confirm-body-block">
									<span class="confirm-body-label">{t('agent.confirm.field.body')}</span>
									<pre class="confirm-body-pre" data-testid="agent-confirm-chat-body">{String(preview.payload.body)}</pre>
								</div>
							{/if}
						</div>
					{:else}
						<p role="alert">{t('agent.confirm.unsupported_tool')}</p>
					{/if}
				</div>
			</Card>

			<Card title={t('agent.confirm.payload_title')}>
				<dl class="confirm-meta" data-testid="agent-confirm-meta">
					<div class="confirm-meta__row">
						<dt>{t('agent.confirm.grant_label')}</dt>
						<dd>{preview.grantName} <span class="mono">({preview.agentGrantId})</span></dd>
					</div>
					<div class="confirm-meta__row">
						<dt>{t('agent.confirm.client_label')}</dt>
						<dd class="mono">{preview.clientId}</dd>
					</div>
					<div class="confirm-meta__row">
						<dt>{t('agent.confirm.tool_label')}</dt>
						<dd class="mono">{preview.toolName}</dd>
					</div>
					<div class="confirm-meta__row">
						<dt>{t('agent.confirm.scope_label')}</dt>
						<dd class="mono">{preview.requiredScope}</dd>
					</div>
					<div class="confirm-meta__row">
						<dt>{t('agent.confirm.digest_label')}</dt>
						<dd class="mono" data-testid="agent-confirm-digest">{preview.payloadSha256}</dd>
					</div>
				</dl>
			</Card>

			{#if supportedTool && preview.errorDetail}
				<Card title={t('agent.confirm.error_title')}>
					<p class="confirm-error-detail" data-testid="agent-confirm-error-detail">{preview.errorDetail}</p>
				</Card>
			{/if}

			{#if supportedTool && preview.resultSummary}
				<Card title={t('agent.confirm.result_title')}>
					<pre class="confirm-body-pre" data-testid="agent-confirm-result-summary">{JSON.stringify(preview.resultSummary, null, 2)}</pre>
				</Card>
			{/if}

			<Card>
				<div class="confirm-actions">
					{#if effectiveStatus === 'pending' && !preview.grantRevoked}
						<Input
							label={t('agent.confirm.reason_label')}
							placeholder={t('agent.confirm.reason_placeholder')}
							bind:value={rejectReason}
							error={rejectReasonError}
							maxlength={512}
							data-testid="agent-confirm-reason-input"
							disabled={deciding !== null}
						/>
					{/if}
					<div class="confirm-actions__buttons">
						<Button
							variant="primary"
							disabled={!canDecide || !supportedTool}
							onclick={() => submitDecision('approve')}
							data-testid="agent-confirm-approve-btn"
						>
							{deciding === 'approve' ? t('agent.confirm.approving') : t('agent.confirm.approve')}
						</Button>
						<Button
							variant="danger"
							disabled={!canDecide}
							onclick={() => submitDecision('reject')}
							data-testid="agent-confirm-reject-btn"
						>
							{deciding === 'reject' ? t('agent.confirm.rejecting') : t('agent.confirm.reject')}
						</Button>
						<Button
							variant="secondary"
							disabled={deciding !== null}
							onclick={refreshStatus}
							data-testid="agent-confirm-refresh-btn"
						>
							{t('agent.confirm.refresh_status')}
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
	.confirm-page {
		min-height: 100%;
		overflow-wrap: anywhere;
		padding: var(--space-6) var(--space-4);
		background: var(--surface-page);
	}
	.confirm-shell {
		max-width: 720px;
		margin: 0 auto;
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.confirm-header {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-3);
	}
	.confirm-subtitle {
		margin-top: var(--space-1);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.confirm-header-badges {
		max-width: 100%;
		flex-wrap: wrap;
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.confirm-header-badges :global(.badge) {
		height: auto;
		min-height: var(--space-5);
		max-width: 100%;
		white-space: normal;
	}
	.confirm-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-8);
	}
	.confirm-alert {
		padding: var(--space-3) var(--space-4);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		border: 1px solid var(--border-default);
	}
	.confirm-alert--danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	.confirm-alert--warning {
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	.confirm-alert__title {
		margin: 0 0 var(--space-1);
		font-weight: var(--weight-semibold);
	}
	.confirm-alert__text {
		margin: 0;
	}
	.confirm-alert__detail {
		margin: var(--space-2) 0 0;
		font-size: var(--text-xs);
		overflow-wrap: anywhere;
	}
	.confirm-error-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: center;
		gap: var(--space-3);
	}
	.confirm-meta {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin: 0;
	}
	.confirm-meta__row {
		display: grid;
		grid-template-columns: 160px 1fr;
		gap: var(--space-3);
		font-size: var(--text-sm);
	}
	.confirm-meta__row dt {
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}
	.confirm-meta__row dd {
		margin: 0;
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.confirm-body-block {
		margin-top: var(--space-3);
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.confirm-federated-banner {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		border: 1px solid var(--border-subtle);
		background: var(--surface-sunken);
		font-size: var(--text-xs);
		color: var(--text-primary);
	}
	.confirm-body-label {
		font-size: var(--text-xs);
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}
	.confirm-body-pre {
		margin: 0;
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		color: var(--text-primary);
	}
	.confirm-list {
		margin: var(--space-2) 0 0;
		padding-left: var(--space-4);
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		font-size: var(--text-sm);
	}
	.confirm-error-detail {
		color: var(--danger-fg);
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}
	.confirm-actions {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.confirm-actions__buttons {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	@media (max-width: 480px) {
		.confirm-page {
			padding: var(--space-4) var(--space-3);
		}
		.confirm-header {
			flex-direction: column;
		}
		.confirm-meta__row {
			grid-template-columns: minmax(0, 1fr);
			gap: var(--space-1);
		}
		.confirm-actions__buttons > :global(button),
		.confirm-error-actions > :global(button) {
			flex: 1 1 auto;
			max-width: 100%;
			height: auto;
			min-height: var(--control-height);
			padding-block: var(--space-2);
			white-space: normal;
		}
	}
</style>
