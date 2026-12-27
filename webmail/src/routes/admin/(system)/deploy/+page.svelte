<svelte:options runes={true} />

<script lang="ts">
	import { allowsDeployment, deploymentAccepted, deploymentPhase, duplicateHost } from '../deployment';
	import { onMount } from 'svelte';
	import { adminFetch } from '$lib/admin/client';
	import { isUnavailableError } from '$lib/admin/unavailable';
	import { parseError } from '$lib/errors';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { Button, Input, Card, Badge, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	interface NodeConfig {
		host: string;
		role: string;
		ssh_user: string;
		ssh_key: string;
	}

	interface DeploymentStep {
		name: string;
		status: string;
		output?: string;
		error?: string;
	}

	interface DeployState {
		profile: number;
		nodes: NodeConfig[];
		steps: DeploymentStep[] | null;
		status: string;
		log: string[] | null;
		started_at?: string;
	}

	type DeployPhase =
		| 'loading'
		| 'empty'
		| 'active'
		| 'resumed'
		| 'done'
		| 'failed'
		| 'unknown'
		| 'read-failed'
		| 'unavailable';

	// Backend polls `/admin/deploy/status`; the old client used a 2s interval.
	const POLL_INTERVAL_MS = 2000;

	let deployState = $state<DeployState | null>(null);
	let statusLoading = $state(true);
	let statusError = $state('');
	let statusUnavailable = $state<unknown>(null);
	let pollError = $state('');
	let statusConfirmed = $state(false);
	let lastUpdatedAt = $state<number | null>(null);

	let nodes = $state<NodeConfig[]>([
		{ host: '', role: 'primary', ssh_user: 'root', ssh_key: '/root/.ssh/id_rsa' },
		{ host: '', role: 'standby', ssh_user: 'root', ssh_key: '/root/.ssh/id_rsa' },
		{ host: '', role: 'standby', ssh_user: 'root', ssh_key: '/root/.ssh/id_rsa' }
	]);
	let deploying = $state(false);
	let error = $state('');
	let confirmOpen = $state(false);
	let cancelBusy = $state(false);
	let cancelInfo = $state('');
	let cancelError = $state('');

	let statusRequest = 0;
	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let pollGeneration = 0;
	let pollInFlight = false;
	let mounted = true;

	const logText = $derived(deployState?.log?.join('\n') ?? '');
	const canUseDeploy = $derived(hasPermission($adminPermissions, 'system.upgrade'));
	const phase = $derived.by<DeployPhase>(() => {
		if (deployState) return deploymentPhase(deployState.status);
		if (statusUnavailable) return 'unavailable';
		if (statusError) return 'read-failed';
		return 'loading';
	});
	// A non-active state can still be displayed when stale; starting is actionable
	// only after a successful status read confirms it and clears refresh errors.
	const canOfferStart = $derived(allowsDeployment(deployState?.status));
	const canStart = $derived(canOfferStart && statusConfirmed && pollError === '' && !statusLoading);

	$effect(() => {
		if (!canUseDeploy) confirmOpen = false;
	});

	onMount(() => {
		void loadStatus('initial');
		return () => {
			mounted = false;
			statusRequest += 1;
			stopPolling();
		};
	});

	function asDeployState(value: unknown): DeployState | null {
		if (!value || typeof value !== 'object') return null;
		const raw = value as Record<string, unknown>;
		if (typeof raw.status !== 'string') return null;
		return {
			profile: typeof raw.profile === 'number' ? raw.profile : 0,
			nodes: Array.isArray(raw.nodes) ? (raw.nodes as NodeConfig[]) : [],
			steps: Array.isArray(raw.steps) ? (raw.steps as DeploymentStep[]) : null,
			status: raw.status,
			log: Array.isArray(raw.log) ? (raw.log as string[]) : null,
			started_at: typeof raw.started_at === 'string' ? raw.started_at : undefined
		};
	}

	function isActiveStatus(status: string): boolean {
		return deploymentPhase(status) === 'active';
	}

	function stopPolling() {
		pollGeneration += 1;
		pollInFlight = false;
		if (pollTimer !== null) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
	}

	function ensurePolling() {
		if (!mounted || pollTimer !== null) return;
		const generation = ++pollGeneration;
		pollTimer = setInterval(() => {
			void pollOnce(generation);
		}, POLL_INTERVAL_MS);
	}

	function syncPolling(status: string) {
		if (isActiveStatus(status)) ensurePolling();
		// A new, unrecognized transition cannot confirm that a tracked job stopped.
		else if (deploymentPhase(status) !== 'unknown') {
			if (pollTimer !== null) error = '';
			stopPolling();
		}
	}

	async function pollOnce(generation: number) {
		if (!mounted || generation !== pollGeneration || pollInFlight) return;
		pollInFlight = true;
		try {
			await loadStatus('poll');
		} finally {
			if (generation === pollGeneration) pollInFlight = false;
		}
	}

	async function loadStatus(source: 'initial' | 'retry' | 'poll' | 'after-cancel' = 'retry') {
		const request = ++statusRequest;
		if (source === 'initial' || source === 'retry') {
			statusLoading = true;
			statusError = '';
			statusUnavailable = null;
			statusConfirmed = false;
		}
		try {
			const resp = await adminFetch('/admin/deploy/status');
			if (!mounted || request !== statusRequest) return false;
			const data = await resp.json().catch(() => null);
			if (!mounted || request !== statusRequest) return false;
			const next = asDeployState(data);
			// An idle snapshot cannot confirm the outcome of a tracked run.
			if (!next || (pollTimer !== null && deploymentPhase(next.status) === 'empty')) {
				statusConfirmed = false;
				if (deployState) {
					pollError = t('admin.deploy.refresh_failed');
					if (isActiveStatus(deployState.status)) ensurePolling();
				} else {
					statusError = t('admin.deploy.read_failed');
				}
				return false;
			}
			deployState = next;
			lastUpdatedAt = Date.now();
			statusError = '';
			statusUnavailable = null;
			pollError = '';
			statusConfirmed = true;
			syncPolling(next.status);
			return true;
		} catch (e) {
			if (!mounted || request !== statusRequest) return false;
			statusConfirmed = false;
			if (deployState) {
				// Keep the last confirmed state visible, but a failed refresh is not a
				// confirmed state: a new deployment cannot start until status is re-read.
				pollError = t('admin.deploy.refresh_failed');
				if (isActiveStatus(deployState.status)) ensurePolling();
			} else if (isUnavailableError(e)) {
				statusUnavailable = e;
			} else {
				statusError = t('admin.deploy.read_failed');
			}
			return false;
		} finally {
			if (request === statusRequest) statusLoading = false;
		}
	}

	function refreshStatus() {
		void loadStatus('retry');
	}

	function openStartReview() {
		if (!canUseDeploy || deploying || !canStart) return;
		error = '';
		const filled = nodes.filter((node) => node.host.trim() !== '');
		if (filled.length !== 3) {
			error = 'All 3 node hosts are required.';
			return;
		}
		const host = duplicateHost(nodes.map(node => node.host.trim()));
		if (host) {
			error = t('admin.deploy.duplicate_host', { host });
			return;
		}
		confirmOpen = true;
	}

	function closeStartReview() {
		if (deploying) return;
		confirmOpen = false;
	}

	async function confirmStartDeploy() {
		if (!canUseDeploy || deploying || !canStart) return;
		const payload = nodes.map((node) => ({ ...node, host: node.host.trim() }));
		deploying = true;
		error = '';
		cancelError = '';
		cancelInfo = '';
		try {
			const res = await adminFetch('/admin/deploy/start', {
				allowStatuses: [409],
				method: 'POST',
				body: JSON.stringify({ nodes: payload })
			});
			const accepted = await deploymentAccepted(res);
			if (!mounted) return;
			confirmOpen = false;
			statusConfirmed = false;
			// Track before refreshing so an idle snapshot cannot authorize a second start.
			ensurePolling();
			if (res.status === 409) {
				error = t('admin.system.ha_blocked');
				await loadStatus('retry');
				return;
			}
			if (!accepted) {
				pollError = t('admin.deploy.unknown_title');
				return;
			}
			deployState = {
				profile: deployState?.profile ?? 0,
				nodes: payload,
				steps: null,
				status: 'deploying',
				log: null
			};
			lastUpdatedAt = Date.now();
			pollError = '';
			statusError = '';
			statusUnavailable = null;
			void loadStatus('poll');
		} catch (e) {
			if (!mounted) return;
			confirmOpen = false;
			error = t('admin.deploy.start_failed', { detail: parseError(e).message });
		} finally {
			if (mounted) deploying = false;
		}
	}

	async function cancelDeploy() {
		if (cancelBusy || !canUseDeploy) return;
		cancelBusy = true;
		cancelError = '';
		cancelInfo = '';
		try {
			await adminFetch('/admin/deploy/cancel', { method: 'POST' });
			if (!mounted) return;
			cancelInfo = t('admin.deploy.cancel_requested');
		} catch {
			if (!mounted) return;
			// Rejected request or lost receipt: report it and keep checking the job.
			cancelError = t('admin.deploy.cancel_failed');
		} finally {
			if (mounted) cancelBusy = false;
		}
		if (!mounted) return;
		await loadStatus('after-cancel');
	}

	function failedStageName(steps: DeploymentStep[] | null): string {
		if (!steps) return '';
		for (let i = steps.length - 1; i >= 0; i -= 1) {
			if (steps[i].status === 'failed') return steps[i].name;
		}
		return '';
	}

	function formatClock(value: number | null): string {
		if (value === null) return '—';
		const date = new Date(value);
		return Number.isNaN(date.getTime()) ? '—' : date.toLocaleTimeString();
	}

	function stepBadgeVariant(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
		switch (status) {
			case 'done':
			case 'ok': return 'success';
			case 'running': return 'warning';
			case 'failed': return 'danger';
			default: return 'neutral';
		}
	}

	function stepLabel(status: string): string {
		switch (status) {
			case 'done':
			case 'ok': return 'Done';
			case 'running': return 'Running';
			case 'failed': return 'Failed';
			default: return 'Pending';
		}
	}

	function statusVariant(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
		switch (status) {
			case 'done': return 'success';
			case 'deploying': return 'warning';
			case 'verifying': return 'warning';
			case 'failed': return 'danger';
			default: return 'neutral';
		}
	}

	function statusLabel(status: string): string {
		switch (status) {
			case 'done': return 'Complete';
			case 'deploying': return 'Deploying';
			case 'verifying': return 'Verifying';
			case 'failed': return 'Failed';
			default: return 'Ready';
		}
	}
</script>

{#snippet deploySteps(steps: DeploymentStep[] | null, emptyText: string)}
	{#if steps && steps.length > 0}
		<div class="sj-steps">
			{#each steps as step, index (step.name + ':' + index)}
				<div class="sj-step-row" data-deploy-step={step.name} data-deploy-step-status={step.status}>
					<Badge variant={stepBadgeVariant(step.status)} label={stepLabel(step.status)} dot={true} />
					<span class="sj-step-name">{step.name}</span>
					{#if step.error}
						<span class="sj-step-error">{step.error}</span>
					{/if}
				</div>
			{/each}
		</div>
	{:else}
		<p class="sj-deploy-msg" data-deploy-no-steps>{emptyText}</p>
	{/if}
{/snippet}

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>HA Deployment Wizard</h1>
			<p class="sj-page-desc">Deploy a 3-node high-availability mail server cluster via SSH.</p>
		</div>
		{#if deployState}
			<Button variant="secondary" size="sm" onclick={refreshStatus} disabled={statusLoading}>
				{t('admin.deploy.refresh')}
			</Button>
		{/if}
	</header>

	{#if error}
		<div class="sj-alert-danger" role="alert">{error}</div>
	{/if}
	{#if cancelError}
		<div class="sj-alert-danger" role="alert" data-deploy-cancel-error>{cancelError}</div>
	{/if}
	{#if cancelInfo && phase === 'active'}
		<p class="sj-deploy-msg" role="status" data-deploy-cancel-info>{cancelInfo}</p>
	{/if}
	{#if pollError}
		<div class="sj-alert-danger sj-deploy-poll-alert" role="alert" data-deploy-poll-error>
			<span>{pollError}</span>
			{#if deployState && !isActiveStatus(deployState.status)}
				<Button variant="secondary" size="sm" onclick={refreshStatus} disabled={statusLoading}>
					{t('common.retry')}
				</Button>
			{/if}
		</div>
	{/if}

	{#if phase === 'loading'}
		<Card>
			{#snippet children()}
				<p class="sj-loading" role="status" data-deploy-state="loading">{t('admin.deploy.loading')}</p>
			{/snippet}
		</Card>
	{:else if phase === 'unavailable'}
		<div data-deploy-state="unavailable">
			<AdminUnavailableState error={statusUnavailable} onRetry={refreshStatus} />
		</div>
	{:else if phase === 'read-failed'}
		<Card>
			{#snippet children()}
				<div class="sj-alert-danger" role="alert" data-deploy-state="read-failed">
					{statusError || t('admin.deploy.read_failed')}
				</div>
				<div class="sj-deploy-actions">
					<Button variant="secondary" onclick={refreshStatus} disabled={statusLoading}>
						{t('common.retry')}
					</Button>
				</div>
			{/snippet}
		</Card>
	{:else if deployState && phase === 'unknown'}
		{@const ds = deployState}
		<Card>
			{#snippet children()}
				<div class="sj-deploy-header" data-deploy-state="unknown">
					<Badge variant="neutral" label={ds.status || 'Unknown'} dot={true} />
				</div>
				<h2 class="sj-section-head">{t('admin.deploy.unknown_title')}</h2>
				<p class="sj-deploy-msg">{t('admin.deploy.unknown_body', { status: ds.status })}</p>
				<p class="sj-deploy-msg" data-deploy-last-updated={lastUpdatedAt}>
					{t('admin.deploy.last_updated', { time: formatClock(lastUpdatedAt) })}
				</p>
			{/snippet}
		</Card>
	{:else if deployState && phase === 'resumed'}
		{@const ds = deployState}
		<Card>
			{#snippet children()}
				<div class="sj-deploy-header" data-deploy-state="resumed">
					<Badge variant="warning" label={t('admin.deploy.resumed_title')} dot={true} />
				</div>
				<p class="sj-deploy-msg">{t('admin.deploy.resumed_body')}</p>
				<p class="sj-deploy-msg" data-deploy-last-updated={lastUpdatedAt}>
					{t('admin.deploy.last_updated', { time: formatClock(lastUpdatedAt) })}
				</p>
				{@render deploySteps(ds.steps, t('admin.deploy.no_steps'))}
			{/snippet}
		</Card>
	{:else if deployState && phase === 'empty' && statusConfirmed}
		<Card>
			{#snippet children()}
				<p class="sj-deploy-msg" data-deploy-state="empty">{t('admin.deploy.empty')}</p>
			{/snippet}
		</Card>
	{:else if deployState && phase === 'active'}
		{@const ds = deployState}
		<Card>
			{#snippet children()}
				<div class="sj-deploy-header" data-deploy-state="active">
					<Badge variant={statusVariant(ds.status)} label={statusLabel(ds.status)} dot={true} />
				</div>
				<p class="sj-deploy-msg" data-deploy-last-updated={lastUpdatedAt}>
					{t('admin.deploy.last_updated', { time: formatClock(lastUpdatedAt) })}
				</p>
				{@render deploySteps(ds.steps, t('admin.deploy.no_steps_yet'))}
				<div class="sj-deploy-actions">
					<Button
						variant="danger"
						size="sm"
						onclick={cancelDeploy}
						disabled={cancelBusy || !canUseDeploy}
					>
						{cancelBusy ? t('admin.deploy.cancelling') : 'Cancel Deployment'}
					</Button>
				</div>
			{/snippet}
		</Card>
	{:else if deployState && phase === 'done'}
		<Card>
			{#snippet children()}
				<div class="sj-deploy-header" data-deploy-state="done">
					<Badge variant="success" label="Complete" dot={true} />
				</div>
				<p class="sj-deploy-msg">The HA cluster is ready. Update your gateway DSN to point to Pgpool-II.</p>
				<p class="sj-deploy-msg" data-deploy-last-updated={lastUpdatedAt}>
					{t('admin.deploy.last_updated', { time: formatClock(lastUpdatedAt) })}
				</p>
			{/snippet}
		</Card>
	{:else if deployState && phase === 'failed'}
		{@const ds = deployState}
		{@const stage = failedStageName(ds.steps)}
		<Card>
			{#snippet children()}
				<div class="sj-deploy-header" data-deploy-state="failed">
					<Badge variant="danger" label="Failed" dot={true} />
				</div>
				{#if stage}
					<p class="sj-deploy-msg" data-failed-stage={stage}>
						{t('admin.deploy.failure_stage', { stage })}
					</p>
				{/if}
				<p class="sj-deploy-msg">{t('admin.deploy.recovery')}</p>
				{#if ds.steps && ds.steps.length > 0}
					<h3 class="sj-subhead">{t('admin.deploy.failure_steps')}</h3>
				{/if}
				{@render deploySteps(ds.steps, t('admin.deploy.no_steps'))}
				<p class="sj-deploy-msg" data-deploy-last-updated={lastUpdatedAt}>
					{t('admin.deploy.last_updated', { time: formatClock(lastUpdatedAt) })}
				</p>
			{/snippet}
		</Card>
	{/if}

	{#if deployState && canOfferStart}
		<Card>
			{#snippet children()}
				<h2 class="sj-section-head">Node Configuration</h2>
				<p class="sj-hint">Enter the hostnames/IPs and SSH credentials for 3 clean Ubuntu 24.04 servers.</p>

				{#each nodes as node, i (i)}
					<fieldset class="sj-node-group">
						<legend>Node {i + 1} &mdash; {node.role === 'primary' ? 'Primary (read/write)' : 'Standby (read-only)'}</legend>
						<div class="sj-node-fields">
							<Input
								label="Host"
								type="text"
								value={node.host}
								placeholder="10.0.0.{i + 1}"
								oninput={(e) => node.host = (e.target as HTMLInputElement).value}
							/>
							<Input
								label="SSH User"
								type="text"
								value={node.ssh_user}
								placeholder="root"
								oninput={(e) => node.ssh_user = (e.target as HTMLInputElement).value}
							/>
						</div>
						<Input
							label="SSH Key Path"
							type="text"
							value={node.ssh_key}
							placeholder="/root/.ssh/id_rsa"
							oninput={(e) => node.ssh_key = (e.target as HTMLInputElement).value}
						/>
					</fieldset>
				{/each}

				<Button variant="primary" onclick={openStartReview} disabled={deploying || !canUseDeploy || !canStart}>
					{deploying ? 'Starting...' : 'Start Deployment'}
				</Button>
			{/snippet}
		</Card>
	{/if}

	{#if logText}
		<Card>
			{#snippet children()}
				<h2 class="sj-section-head">Deployment Log</h2>
				<pre class="sj-deploy-log">{logText}</pre>
			{/snippet}
		</Card>
	{/if}
</div>

{#if confirmOpen}
	<Dialog open={true} title={t('admin.deploy.confirm_title')} onClose={closeStartReview}>
		{#snippet children()}
			<p class="sj-dialog-copy">{t('admin.deploy.confirm_body')}</p>
			<ul class="sj-confirm-list" data-deploy-confirm>
				{#each nodes as node, i (i)}
					<li class="sj-confirm-row" data-deploy-confirm-row={i} data-deploy-confirm-role={node.role}>
						<span class="sj-confirm-node">Node {i + 1}</span>
						<Badge
							variant={node.role === 'primary' ? 'warning' : 'neutral'}
							label={node.role === 'primary' ? t('admin.deploy.role_primary') : t('admin.deploy.role_standby')}
							dot={true}
						/>
						<span class="sj-confirm-host">{node.host.trim()}</span>
					</li>
				{/each}
			</ul>
		{/snippet}
		{#snippet footer()}
			<Button variant="secondary" onclick={closeStartReview} disabled={deploying}>
				{t('common.cancel')}
			</Button>
			<Button variant="primary" onclick={confirmStartDeploy} disabled={deploying || !canUseDeploy || !canStart}>
				{deploying ? 'Starting...' : t('admin.deploy.confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-page { max-width: 900px; }
	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
		flex-wrap: wrap;
	}
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-page-desc {
		margin: 4px 0 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-alert-danger {
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		margin-bottom: 12px;
		font-size: var(--text-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
	}
	.sj-deploy-poll-alert {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		flex-wrap: wrap;
	}
	.sj-section-head {
		margin: 0 0 8px;
		font-size: var(--text-md);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-subhead {
		margin: var(--space-3) 0 var(--space-1);
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-hint {
		font-size: var(--text-xs);
		color: var(--text-tertiary);
		margin: 0 0 12px;
	}
	.sj-loading { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-deploy-header { margin-bottom: 12px; }
	.sj-deploy-actions { margin-top: 12px; }
	.sj-deploy-msg { font-size: var(--text-sm); color: var(--text-secondary); margin: 8px 0 0; }
	.sj-steps { margin: 12px 0; }
	.sj-step-row {
		display: flex;
		align-items: center;
		gap: 10px;
		padding: 8px 0;
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}
	.sj-step-row:last-child { border-bottom: none; }
	.sj-step-name { flex: 1; font-size: var(--text-sm); color: var(--text-primary); }
	.sj-step-error { font-size: var(--text-xs); color: var(--danger-fg); }
	.sj-node-group {
		min-width: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: 16px;
		margin-bottom: 16px;
	}
	.sj-node-group legend {
		font-size: var(--text-sm);
		font-weight: 600;
		padding: 0 8px;
		color: var(--text-primary);
	}
	.sj-node-fields {
		display: flex;
		gap: 12px;
		margin-bottom: 12px;
	}

	@media (max-width: 600px) {
		.sj-node-fields { flex-direction: column; }
	}
	.sj-step-name, .sj-step-error, .sj-confirm-host { overflow-wrap: anywhere; }
	.sj-node-fields > :global(*) {
		min-width: 0;
		flex: 1;
	}
	.sj-deploy-log {
		background: var(--surface-sunken);
		padding: 16px;
		border-radius: var(--radius-sm);
		font-size: var(--text-xs);
		font-family: var(--font-mono);
		max-height: 400px;
		overflow-y: auto;
		white-space: pre-wrap;
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}
	.sj-dialog-copy { margin: 0 0 var(--space-3); font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-confirm-list {
		list-style: none;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin: 0;
		padding: 0;
	}
	.sj-confirm-row {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		font-size: var(--text-sm);
	}
	.sj-confirm-node { font-weight: 600; color: var(--text-primary); }
	.sj-confirm-host { font-family: var(--font-mono); color: var(--text-primary); }
</style>
