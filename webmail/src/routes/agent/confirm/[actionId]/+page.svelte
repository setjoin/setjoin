<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { createEdgeClient, EDGE_DEFAULT_ALLOW_STATUSES } from '$lib/edge/client';
	import { authenticated, authInitializing } from '$lib/stores/auth';
	import { Badge, Button, Card, EmptyState, Input, Spinner } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { validate, maxLength, normalize } from '$lib/validation';
	import type { components } from '$lib/edge/schema';

	const confirmEdge = createEdgeClient({
		loginRedirect: null,
		allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 403]
	});

	type PendingAction = components['schemas']['Agent.AgentPendingActionResponse'];
	type ConfirmDecision = components['schemas']['Agent.AgentConfirmDecisionResponse'];
	type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info' | 'accent';

	let actionId = $derived(page.params.actionId ?? '');
	let loading = $state(true);
	let errorState = $state<'none' | 'disabled' | 'not_found' | 'auth_required' | 'error'>('none');
	let errorMessage = $state('');
	let preview = $state<PendingAction | null>(null);
	let decisionResult = $state<ConfirmDecision | null>(null);
	let rejectReason = $state('');
	let rejectReasonError = $state('');
	let deciding = $state<'approve' | 'reject' | null>(null);
	let submitError = $state('');
	let nowMs = $state(Date.now());
	let lastLoadedKey = '';

	onMount(() => {
		const timer = setInterval(() => {
			nowMs = Date.now();
		}, 1000);
		return () => clearInterval(timer);
	});

	let expiresAtMs = $derived(preview ? Date.parse(preview.expiresAt) : Number.NaN);
	let remainingSeconds = $derived(
		Number.isFinite(expiresAtMs) ? Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000)) : 0
	);
	let isExpiredClient = $derived(
		preview?.status === 'pending' && Number.isFinite(expiresAtMs) && remainingSeconds <= 0
	);
	let effectiveStatus = $derived.by(() => {
		if (decisionResult) return decisionResult.status;
		if (!preview) return '';
		return isExpiredClient ? 'expired' : preview.status;
	});
	let canDecide = $derived(
		preview !== null &&
			preview.agentAccessEnabled !== false &&
			effectiveStatus === 'pending' &&
			!preview.grantRevoked &&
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

	async function loadPreview(id: string) {
		loading = true;
		errorState = 'none';
		errorMessage = '';
		submitError = '';
		decisionResult = null;
		preview = null;

		try {
			const { data, error, response } = await confirmEdge.GET(
				'/api/v1/agent/confirm/{actionId}',
				{
					params: { path: { actionId: id } },
				}
			);
			if (data) {
				if (data.agentAccessEnabled === false) {
					errorState = 'disabled';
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
			errorState = 'error';
			errorMessage = t('agent.confirm.load_error');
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
		if (!actionId) {
			loading = false;
			errorState = 'not_found';
			return;
		}
		const key = `${actionId}`;
		if (key !== lastLoadedKey) {
			lastLoadedKey = key;
			void loadPreview(actionId);
		}
	});

	async function submitDecision(decision: 'approve' | 'reject') {
		if (!preview || deciding !== null) return;
		rejectReasonError = '';
		submitError = '';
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
		deciding = decision;
		try {
			const body: { decision: 'approve' | 'reject'; reason?: string } = { decision };
			if (decision === 'reject' && cleanReason.length > 0) {
				body.reason = cleanReason;
			}
			const { data, error, response } = await confirmEdge.POST(
				'/api/v1/agent/confirm/{actionId}',
				{
					params: { path: { actionId: preview.actionId } },
					body,
				}
			);
			if (data) {
				decisionResult = data;
				preview = {
					...preview,
					status: data.status,
					decidedAt: data.decidedAt,
					resultSummary: data.resultSummary,
					errorDetail: data.errorDetail,
				};
				return;
			}
			const problem = error as Record<string, unknown> | undefined;
			const problemType = typeof problem?.type === 'string' ? problem.type : '';
			if (response.status === 403 && problemType === 'agent_access_disabled') {
				errorState = 'disabled';
				return;
			}
			submitError =
				typeof problem?.detail === 'string' ? problem.detail : t('agent.confirm.load_error');
			if (response.status === 409) {
				await loadPreview(preview.actionId);
			}
		} catch {
			submitError = t('agent.confirm.load_error');
		} finally {
			deciding = null;
		}
	}
</script>

<main class="confirm-page" data-testid="agent-confirm-page">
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
							<Button variant="secondary" onclick={() => goto('/')}>
								{t('agent.confirm.back_to_inbox')}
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
							<Button variant="primary" onclick={() => goto('/')}>
								{t('agent.confirm.back_to_inbox')}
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
							<Button variant="secondary" onclick={() => goto('/')}>
								{t('agent.confirm.back_to_inbox')}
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
							<Button variant="secondary" onclick={() => loadPreview(actionId)}>
								{t('agent.confirm.back_to_inbox')}
							</Button>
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

			{#if submitError}
				<div class="confirm-alert confirm-alert--danger" role="alert" data-testid="agent-confirm-submit-error">
					{submitError}
				</div>
			{/if}

			<Card title={preview.summary}>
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

			<Card title={t('agent.confirm.payload_title')}>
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
									{#each formatMailAttachments(preview.payload.attachments) as att (att.blobSha256 || att.filename)}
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
						<pre class="confirm-body-pre">{JSON.stringify(preview.payload, null, 2)}</pre>
					{/if}
				</div>
			</Card>

			{#if preview.errorDetail}
				<Card title={t('agent.confirm.error_title')}>
					<p class="confirm-error-detail" data-testid="agent-confirm-error-detail">{preview.errorDetail}</p>
				</Card>
			{/if}

			{#if preview.resultSummary}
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
							disabled={!canDecide}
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
	.confirm-page {
		min-height: 100%;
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
		display: flex;
		align-items: center;
		gap: var(--space-2);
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
</style>
