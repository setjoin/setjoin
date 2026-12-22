<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { adminConsoles, adminPermissions, authenticated, authGeneration, authIdentity, hasPermission, user } from '$lib/stores/auth';
	import { adminFetch } from '$lib/admin/client';
	import { getUnavailableStatus, isUnavailableError } from '$lib/admin/unavailable';
	import { parseError } from '$lib/errors';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { Badge, Button, Dialog, EmptyState, ListSkeleton, Table, Tabs } from '$lib/components/ui';
	import type { TableColumn, TabItem } from '$lib/components/ui';
	import { formatNumber, t } from '$lib/i18n';

	type QueueItem = {
		id: number;
		messageId: string;
		fromAddr: string;
		recipients: string[];
		status: string;
		attemptCount: number;
		lastError: string;
		queuedAt: string;
	};
	type Summary = {
		pending: number;
		deferred: number;
		bouncedToday: number;
		stuck: number;
		oldestMinutes: string;
	};
	type Action = 'retry' | 'bounce';
	type Operation = { id: number; action: Action };
	type Issue = { id: number; kind: 'refused' | 'unknown' | 'changed'; reason?: string };

	// Capability discovery may be newer than the profile's admin flag.
	const owner = $derived($authenticated && $user && $user.accountType !== 'guest' && $adminConsoles.includes('mail')
		? $authGeneration + ':' + authIdentity($user) : '');
	const canWrite = $derived(hasPermission($adminPermissions, 'queue.write'));
	let statusFilter = $state('all');
	let queue = $state.raw<{ items: QueueItem[]; summary: Summary } | null>(null);
	let readError = $state.raw<unknown>(null);
	let review = $state.raw<QueueItem | null>(null);
	let writing = $state.raw<Operation | null>(null);
	let confirmed = $state.raw<Operation | null>(null);
	let issue = $state.raw<Issue | null>(null);
	let reader: AbortController | undefined;
	let lifetime = 0;
	const loading = $derived(!queue && !readError);
	const bouncing = $derived(writing?.action === 'bounce');
	const locked = $derived(writing !== null || issue?.kind === 'unknown');

	$effect(() => {
		const actor = owner;
		untrack(() => {
			statusFilter = 'all';
			queue = null;
			readError = null;
			review = null;
			writing = null;
			confirmed = null;
			issue = null;
			if (actor) void loadAll();
		});
		return () => {
			lifetime++;
			reader?.abort();
		};
	});

	$effect(() => {
		if (!canWrite && review && !writing) invalidateReview(review.id);
	});

	function invalidateReview(id: number) {
		review = null;
		issue = { kind: 'changed', id };
	}

	async function loadAll() {
		const actor = owner;
		if (!actor) return;
		reader?.abort();
		const controller = new AbortController();
		reader = controller;
		const filter = statusFilter;
		const current = () => !controller.signal.aborted && owner === actor && filter === statusFilter;
		const previousIssue = issue;
		if (review && !writing) invalidateReview(review.id);
		queue = null;
		readError = null;
		try {
			const options = { signal: controller.signal };
			const [stats, list] = await Promise.all([
				adminFetch('/admin/queue/summary', options),
				adminFetch('/admin/queue?status=' + (filter === 'all' ? '' : filter) + '&limit=100', options)
			]);
			const [summary, items]: [Summary, QueueItem[]] = await Promise.all([stats.json(), list.json()]);
			if (!current()) return;
			// A rounded 64-bit ID must never become the target of a different write.
			if (!summary || typeof summary.oldestMinutes !== 'string' ||
				![summary.pending, summary.deferred, summary.bouncedToday, summary.stuck].every((n) => Number.isSafeInteger(n) && n >= 0) ||
				!Array.isArray(items) || items.some((item, index) =>
					!item || !Number.isSafeInteger(item.id) || item.id <= 0 ||
					items.findIndex((row) => row.id === item.id) !== index ||
					typeof item.fromAddr !== 'string' || !Array.isArray(item.recipients) ||
					!item.recipients.every((recipient) => typeof recipient === 'string') ||
					typeof item.status !== 'string' || typeof item.lastError !== 'string' ||
					!Number.isSafeInteger(item.attemptCount) || item.attemptCount < 0 ||
					typeof item.queuedAt !== 'string')) {
				throw new Error(t('admin.queue.invalid'));
			}
			queue = { summary, items };
			if (issue === previousIssue) issue = null;
		} catch (error) {
			// Only our own abort supersedes a read. A timeout is still a visible failure.
			if (current()) readError = error;
		}
	}

	function changeFilter(id: string) {
		if (locked || statusFilter === id) return;
		confirmed = null;
		issue = null;
		statusFilter = id;
		void loadAll();
	}

	function canRetry(item: QueueItem) {
		return item.status === 'pending' || item.status === 'deferred';
	}

	function canBounce(item: QueueItem) {
		return item.status === 'deferred' || (item.status === 'pending' && item.attemptCount >= 10);
	}

	function startReview(item: QueueItem) {
		if (!locked && canWrite && canBounce(item) && queue?.items.includes(item)) review = item;
	}

	function cancelReview() {
		if (!writing) review = null;
	}

	async function submit(item: QueueItem, action: Action) {
		if (locked) return;
		// Rows belong to one immutable read. Even a refresh with the same ID invalidates the review.
		const eligible = action === 'bounce' ? review === item && canBounce(item) : !review && canRetry(item);
		if (!owner || !canWrite || !eligible || !queue?.items.includes(item)) {
			invalidateReview(item.id);
			return;
		}
		const actor = owner;
		const session = lifetime;
		const id = item.id;
		const current = () => lifetime === session && owner === actor;
		writing = { action, id };
		confirmed = null;
		issue = null;
		try {
			const response = await adminFetch('/admin/queue/' + id + '/' + action, { method: 'POST' });
			if (!current()) return;
			if (response.status !== 204) {
				issue = { id, kind: 'unknown' };
				return;
			}
			confirmed = { action, id };
			// A failed follow-up read must not suggest repeating a confirmed command.
			void loadAll();
		} catch (error) {
			if (!current()) return;
			const status = getUnavailableStatus(error);
			const refused = status === 400 || status === 403 || status === 404;
			issue = { id, kind: refused ? 'refused' : 'unknown', reason: errorMessage(error) };
		} finally {
			if (current()) {
				writing = null;
				review = null;
			}
		}
	}

	function errorMessage(error: unknown) {
		if (error instanceof DOMException && error.name === 'AbortError') return t('admin.queue.timeout');
		if (error instanceof SyntaxError) return t('admin.queue.invalid');
		return parseError(error).message;
	}

	function formatSince(iso: string) {
		const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
		if (!Number.isFinite(seconds)) return t('admin.queue.unknown');
		if (seconds < 60) return t('admin.queue.age.seconds', { n: formatNumber(seconds) });
		if (seconds < 3600) return t('admin.queue.age.minutes', { n: formatNumber(Math.floor(seconds / 60)) });
		if (seconds < 86400) return t('admin.queue.age.hours', { n: formatNumber(Math.floor(seconds / 3600)) });
		return t('admin.queue.age.days', { n: formatNumber(Math.floor(seconds / 86400)) });
	}

	function statusLabel(status: string) {
		switch (status) {
			case 'pending':
			case 'deferred':
			case 'sending':
			case 'delivered':
			case 'bounced':
				return t('admin.queue.state.' + status);
			default:
				return status || t('admin.queue.unknown');
		}
	}

	function statusBadgeVariant(status: string): 'info' | 'warning' | 'danger' | 'neutral' {
		switch (status) {
			case 'pending': return 'info';
			case 'deferred': return 'warning';
			case 'bounced': return 'danger';
			default: return 'neutral';
		}
	}

	const tabs: TabItem[] = $derived([
		{ id: 'all', label: t('admin.queue.all') },
		{ id: 'pending', label: t('admin.queue.stats.pending') },
		{ id: 'deferred', label: t('admin.queue.stats.deferred') },
		{ id: 'failed', label: t('admin.queue.filter.bounced') },
		{ id: 'held', label: t('admin.queue.filter.held') }
	]);

	const columns: TableColumn[] = $derived([
		{ key: 'status', label: t('admin.common.status') },
		{ key: 'envelope', label: t('admin.queue.envelope') },
		{ key: 'age', label: t('admin.queue.age') },
		{ key: 'detail', label: t('admin.queue.detail') },
		{ key: 'actions', label: t('admin.common.actions') }
	]);
</script>

{#snippet envelope(item: QueueItem)}
	<div class="envelope">
		<strong>{t('admin.queue.item', { id: String(item.id) })}</strong>
		<dl>
			<div><dt>{t('admin.queue.from')}</dt><dd><bdi>{item.fromAddr || t('admin.queue.noSender')}</bdi></dd></div>
			<div><dt>{t('admin.queue.to')}</dt><dd><bdi>{item.recipients.join(', ') || t('admin.queue.noRecipients')}</bdi></dd></div>
		</dl>
	</div>
{/snippet}

<div class="queue-page">
	<header>
		<div>
			<h1>{t('admin.queue.title')}</h1>
			<p>{t('admin.queue.subtitle')}</p>
		</div>
		<Button variant="secondary" onclick={() => void loadAll()} disabled={loading || bouncing}>
			{t('admin.common.refresh')}
		</Button>
	</header>

	<div>
		<section aria-label={t('admin.queue.filter.status')} class="filters">
			<Tabs items={tabs} active={statusFilter} disabled={locked} onChange={changeFilter} />
		</section>
		<div role="status" aria-atomic="true" class:receipt={confirmed !== null}>
			{#if confirmed}
				{t(confirmed.action === 'retry' ? 'admin.queue.scheduled' : 'admin.queue.bounced', { id: String(confirmed.id) })}
			{/if}
		</div>
	</div>

	{#if issue}
		<div class="action-error" role="alert" data-testid="queue-action-error">
			<strong>{t(issue.kind === 'unknown' ? 'admin.queue.unknownOutcome' : 'admin.queue.' + issue.kind, { id: String(issue.id) })}</strong>
			{#if issue.reason}<p>{issue.reason}</p>{/if}
		</div>
	{/if}

	{#if readError}
		{#if isUnavailableError(readError)}
			<AdminUnavailableState error={readError} onRetry={() => void loadAll()} />
		{:else}
			<ErrorFallback
				error={readError}
				surface="admin"
				title={t('admin.queue.loadFailed')}
				description={errorMessage(readError)}
				onRetry={() => void loadAll()}
			/>
		{/if}
	{:else if queue}
		{@const stats = queue.summary}
		<section aria-label={t('admin.queue.summary')}>
			<dl class="summary">
				<div><dt>{t('admin.queue.stats.pending')}</dt><dd>{formatNumber(stats.pending)}</dd></div>
				<div><dt>{t('admin.queue.stats.deferred')}</dt><dd>{formatNumber(stats.deferred)}</dd></div>
				<div><dt>{t('admin.queue.stats.bounced')}</dt><dd>{formatNumber(stats.bouncedToday)}</dd></div>
				<div><dt>{t('admin.queue.stats.held')}</dt><dd>{formatNumber(stats.stuck)}</dd></div>
				<div>
					<dt>{t('admin.queue.stats.oldest')}</dt>
					<dd>{t('admin.queue.stats.elapsed', { n: stats.oldestMinutes.replace(/ min$/, '') })}</dd>
				</div>
			</dl>
		</section>

		{#if queue.items.length === 0}
			<EmptyState title={t('admin.queue.empty')} />
		{:else}
			{#if !canWrite}<p class="hint">{t('admin.queue.readOnly')}</p>{/if}
			{#if writing?.action === 'retry'}
				<p role="status">{t('admin.queue.retrying', { id: String(writing.id) })}</p>
			{/if}
			<div class="queue-list">
				<Table
					{columns}
					rows={queue.items}
					rowKey={(item) => String(item.id)}
					scrollLabel={t('admin.queue.items')}
				>
					{#snippet cell(item, column)}
						{#if column.key === 'status'}
							<Badge variant={statusBadgeVariant(item.status)} dot={true} label={statusLabel(item.status)} />
						{:else if column.key === 'envelope'}
							{@render envelope(item)}
						{:else if column.key === 'age'}
							<span class="compact-label" aria-hidden="true">{column.label}</span>
							<span>{formatSince(item.queuedAt)}</span>
						{:else if column.key === 'detail'}
							<div class="detail">
								<span>{t('admin.queue.attempts', { n: formatNumber(item.attemptCount) })}</span>
								{#if item.lastError}<bdi>{item.lastError}</bdi>{/if}
							</div>
						{:else if column.key === 'actions' && canRetry(item)}
							<div class="actions">
								<Button
									variant="secondary"
									data-testid={'queue-retry-' + item.id}
									disabled={locked || !canWrite}
									onclick={() => void submit(item, 'retry')}
								>
									{t('admin.queue.retry')}
								</Button>
								{#if canBounce(item)}
									<Button
										variant="ghost"
										data-testid={'queue-bounce-' + item.id}
										disabled={locked || !canWrite}
										onclick={() => startReview(item)}
									>
										{t('admin.queue.bounce')}
									</Button>
								{/if}
							</div>
						{/if}
					{/snippet}
				</Table>
			</div>
		{/if}
	{:else}
		<ListSkeleton rows={5} variant="table" label={t('loading.admin')} />
	{/if}
</div>

{#if review}
	{@const target = review}
	<Dialog
		open={true}
		title={t('admin.queue.confirm')}
		focusableBody={true}
		onClose={bouncing ? undefined : cancelReview}
	>
		{#snippet children()}
			{@render envelope(target)}
			<p class="consequence">{t('admin.queue.consequence')}</p>
			{#if bouncing}<p role="status">{t('admin.queue.bouncing')}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<div class="confirmation">
				<Button variant="secondary" onclick={cancelReview} disabled={bouncing}>{t('common.cancel')}</Button>
				<Button
					variant="danger"
					data-testid="queue-confirm-bounce"
					disabled={bouncing || !canWrite}
					onclick={() => void submit(target, 'bounce')}
				>
					{t('admin.queue.confirm')}
				</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.queue-page {
		container-type: inline-size;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		max-width: 144ch;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-3);
	}

	header h1 {
		margin: 0;
		font-size: var(--text-xl);
		letter-spacing: var(--tracking-heading);
	}

	header p,
	.hint {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
	}

	.filters :global(.tabs) {
		flex-wrap: wrap;
		row-gap: var(--space-1);
	}

	.receipt {
		margin-top: var(--space-3);
		color: var(--text-primary);
		font-weight: var(--weight-medium);
	}

	dl,
	dd {
		margin: 0;
	}

	.summary {
		display: grid;
		grid-template-columns: repeat(5, minmax(0, 1fr));
		gap: var(--space-3);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
	}

	dt,
	.compact-label,
	.detail span {
		color: var(--text-secondary);
	}

	.summary dd {
		margin-top: var(--space-1);
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}

	.queue-list {
		min-width: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
	}

	.envelope,
	.detail {
		display: grid;
		gap: var(--space-1);
		overflow-wrap: anywhere;
		white-space: normal;
		line-height: var(--leading-normal);
	}

	.envelope {
		color: var(--text-primary);
	}

	.envelope dl > div {
		display: grid;
		grid-template-columns: 6ch minmax(0, 1fr);
		gap: var(--space-2);
	}

	.detail bdi {
		color: var(--danger-fg);
	}

	.actions,
	.confirmation {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: flex-end;
		gap: var(--space-2);
	}

	.actions {
		padding-block: var(--space-1);
	}

	.compact-label {
		display: none;
	}

	.action-error {
		padding: var(--space-3);
		border: 1px solid var(--danger-fg);
		border-radius: var(--radius-md);
		background: var(--danger-bg);
		color: var(--danger-fg);
	}

	.action-error p {
		margin: var(--space-1) 0 0;
	}

	.consequence {
		margin: var(--space-4) 0 0;
		color: var(--text-primary);
	}

	@container (max-width: 870px) {
		.summary {
			grid-template-columns: repeat(auto-fit, minmax(min(100%, 15ch), 1fr));
		}

		.queue-list :global(.sj-table),
		.queue-list :global(.sj-table tbody) {
			display: block;
		}

		.queue-list :global(.sj-table thead) {
			position: absolute;
			width: 1px;
			height: 1px;
			overflow: hidden;
			clip-path: inset(50%);
		}

		.queue-list :global(.sj-table tbody tr) {
			display: grid;
			grid-template-columns: minmax(0, 1fr) auto;
			gap: var(--space-2);
			padding: var(--space-3);
			border-bottom: 1px solid var(--border-default);
		}

		.queue-list :global(.sj-table td) {
			padding: 0;
			height: auto;
			border: none;
			white-space: normal;
			grid-column: 1 / -1;
		}

		.queue-list :global(.sj-table td:first-child) {
			grid-column: 1;
			grid-row: 1;
		}

		.queue-list :global(.sj-table td:nth-child(3)) {
			grid-column: 2;
			grid-row: 1;
		}

		.compact-label {
			display: inline;
			margin-inline-end: var(--space-1);
		}

		.actions {
			justify-content: flex-start;
		}
	}

	@media (max-width: 767px), (pointer: coarse) {
		.queue-page :global(.sj-btn),
		.filters :global(.tab),
		.confirmation :global(.sj-btn) {
			height: auto;
			min-height: var(--touch-target-min);
			white-space: normal;
			overflow-wrap: anywhere;
		}
	}

	@media (forced-colors: active) {
		.filters :global([aria-selected="true"]) {
			background-color: Highlight;
			color: HighlightText;
		}
	}
</style>
