<svelte:options runes={true} />
<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Card, Button, Dialog, ListSkeleton } from '$lib/components/ui';
	import { adminFetch } from '$lib/admin/client';
	import { errorStatus } from '$lib/admin/domainInput';
	import { parseError } from '$lib/errors';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { t } from '$lib/i18n';

	type PendingSpamAction =
		| { kind: 'reset'; userId: number; email: string }
		| { kind: 'toggle'; userId: number; email: string; disabled: boolean };

	type SpamModel = {
		user_id: number;
		email: string;
		disabled: boolean;
		sample_count: number;
		model_size_kb: number;
		trained_at: string;
	};

	type SpamStats = {
		enabled: boolean;
		total_models: number;
		total_samples: number;
		active_week: number;
		total_classified: number;
		total_fp: number;
		fp_rate: number;
		feature_size: number;
		min_samples: number;
		top_users: SpamModel[];
	};

	// Placeholder only: nothing renders from `d` until a validated response sets
	// `loaded` to true, so these zero values are never shown as real statistics.
	let d = $state<SpamStats>({
		enabled: false,
		total_models: 0,
		total_samples: 0,
		active_week: 0,
		total_classified: 0,
		total_fp: 0,
		fp_rate: 0,
		feature_size: 0,
		min_samples: 0,
		top_users: [],
	});
	let loaded = $state(false);
	let loading = $state(true);
	let readError = $state('');
	let lastSuccessAt = $state<number | null>(null);
	let mutationNeedsRefresh = $state(false);
	let mutationUnconfirmed = $state(false);
	let pendingAction = $state<PendingSpamAction | null>(null);
	let actionError = $state('');
	let actionBusy = $state(false);
	let loadSeq = 0;

	const canWrite = $derived(hasPermission($adminPermissions, 'security.write'));
	const statsStale = $derived(loaded && Boolean(readError));
	const rowActionsBlocked = $derived(
		!canWrite || loading || actionBusy || statsStale || mutationNeedsRefresh,
	);

	function isPlainObject(value: unknown): value is Record<string, unknown> {
		if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
		const proto: unknown = Object.getPrototypeOf(value);
		return proto === Object.prototype || proto === null;
	}

	function isNonNegativeSafeInteger(value: unknown): value is number {
		return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
	}

	function isFiniteNonNegativeNumber(value: unknown): value is number {
		return typeof value === 'number' && Number.isFinite(value) && value >= 0;
	}

	function parseSpamModel(entry: unknown): SpamModel | null {
		if (!isPlainObject(entry)) return null;
		const { user_id, email, sample_count, model_size_kb, trained_at, disabled } = entry;
		if (typeof user_id !== 'number' || !Number.isSafeInteger(user_id) || user_id < 1) return null;
		if (typeof email !== 'string' || email.trim().length === 0) return null;
		if (!isNonNegativeSafeInteger(sample_count)) return null;
		if (!isFiniteNonNegativeNumber(model_size_kb)) return null;
		if (typeof trained_at !== 'string') return null;
		if (typeof disabled !== 'boolean') return null;
		return { user_id, email, sample_count, model_size_kb, trained_at, disabled };
	}

	function pickSpamStats(body: unknown): SpamStats {
		const invalid = () => new Error(t('admin.spam.invalid_response'));
		if (!isPlainObject(body)) throw invalid();
		const {
			enabled,
			total_models,
			total_samples,
			active_week,
			total_classified,
			total_fp,
			fp_rate,
			feature_size,
			min_samples,
			top_users,
		} = body;
		if (typeof enabled !== 'boolean') throw invalid();
		if (
			!isNonNegativeSafeInteger(total_models) ||
			!isNonNegativeSafeInteger(total_samples) ||
			!isNonNegativeSafeInteger(active_week) ||
			!isNonNegativeSafeInteger(total_classified) ||
			!isNonNegativeSafeInteger(total_fp) ||
			!isFiniteNonNegativeNumber(fp_rate) ||
			!isNonNegativeSafeInteger(feature_size) ||
			!isNonNegativeSafeInteger(min_samples)
		) {
			throw invalid();
		}
		if (!Array.isArray(top_users)) throw invalid();
		const models: SpamModel[] = [];
		const seenUserIds = new SvelteSet<number>();
		for (const entry of top_users) {
			const model = parseSpamModel(entry);
			if (!model || seenUserIds.has(model.user_id)) throw invalid();
			seenUserIds.add(model.user_id);
			models.push(model);
		}
		return {
			enabled,
			total_models,
			total_samples,
			active_week,
			total_classified,
			total_fp,
			fp_rate,
			feature_size,
			min_samples,
			top_users: models,
		};
	}

	function formatTime(ts: number): string {
		return new Date(ts).toLocaleTimeString();
	}

	async function errorDetail(res: Response): Promise<string> {
		try {
			const body = (await res.json()) as unknown;
			if (body && typeof body === 'object') {
				const record = body as Record<string, unknown>;
				for (const key of ['detail', 'title', 'error']) {
					const value = record[key];
					if (typeof value === 'string' && value.trim()) return value;
				}
			}
		} catch {
			// Fall back to the status text when the body is not JSON.
		}
		return '';
	}

	async function loadStats() {
		const seq = ++loadSeq;
		loading = true;
		try {
			const res = await adminFetch('/admin/spam');
			if (!res.ok) {
				const detail = await errorDetail(res);
				const status = res.status ? ` (${res.status})` : '';
				throw new Error(detail || `${t('errors.request_failed')}${status}`);
			}
			const body = pickSpamStats(await res.json());
			if (seq !== loadSeq) return;
			d = body;
			loaded = true;
			readError = '';
			lastSuccessAt = Date.now();
			mutationNeedsRefresh = false;
			mutationUnconfirmed = false;
		} catch (error) {
			if (seq !== loadSeq) return;
			readError = error instanceof Error && error.message ? error.message : t('errors.request_failed');
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	onMount(() => {
		void loadStats();
	});

	function resetModel(userId: number, email: string) {
		if (rowActionsBlocked) return;
		actionError = '';
		pendingAction = { kind: 'reset', userId, email };
	}

	function toggleModel(userId: number, email: string, disabled: boolean) {
		if (rowActionsBlocked) return;
		actionError = '';
		pendingAction = { kind: 'toggle', userId, email, disabled };
	}

	function closeAction() {
		if (actionBusy) return;
		pendingAction = null;
		actionError = '';
	}

	function actionErrorMessage(email: string, status: number | undefined, detail: string): string {
		if (status !== undefined && status >= 400 && status < 500) {
			const reason = detail || t('admin.spam.http_status', { status: String(status) });
			return t('admin.spam.action_not_completed', { email, reason });
		}
		if (status !== undefined && status >= 500) {
			const reason = detail
				? t('admin.spam.http_error', { status: String(status), error: detail })
				: t('admin.spam.http_status', { status: String(status) });
			return t('admin.spam.action_not_confirmed', { email, reason });
		}
		return t('admin.spam.action_not_confirmed', {
			email,
			reason: detail || t('errors.network'),
		});
	}

	async function confirmAction() {
		if (!pendingAction || actionBusy || mutationNeedsRefresh) return;
		if (!canWrite) {
			actionError = t('admin.spam.permission_lost');
			return;
		}
		const target = pendingAction;
		actionBusy = true;
		actionError = '';
		try {
			let res: Response;
			if (target.kind === 'reset') {
				res = await adminFetch(`/admin/spam/models/${target.userId}`, { method: 'DELETE' });
			} else {
				const action = target.disabled ? 'enable' : 'disable';
				res = await adminFetch(`/admin/spam/models/${target.userId}/${action}`, { method: 'POST' });
			}
			if (!res.ok) {
				const detail = await errorDetail(res);
				const message = actionErrorMessage(target.email, res.status, detail);
				actionError = message;
				if (!(res.status >= 400 && res.status < 500)) {
					mutationNeedsRefresh = true;
					mutationUnconfirmed = true;
					readError = message;
				}
				return;
			}
			pendingAction = null;
			actionError = '';
			await loadStats();
			if (readError) {
				mutationNeedsRefresh = true;
				mutationUnconfirmed = false;
			}
		} catch (err) {
			const status = errorStatus(err);
			const message = actionErrorMessage(target.email, status, parseError(err).message);
			actionError = message;
			if (!(status !== undefined && status >= 400 && status < 500)) {
				mutationNeedsRefresh = true;
				mutationUnconfirmed = true;
				readError = message;
			}
		} finally {
			actionBusy = false;
		}
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.spam.title')}</h1>
		</div>
		<div class="sj-page-head-right">
			<Button variant="secondary" size="sm" disabled={loading || actionBusy} onclick={() => void loadStats()}>
				{t('admin.common.refresh')}
			</Button>
		</div>
	</header>

	{#if !canWrite}
		<p class="sj-meta sj-hint" role="status">{t('admin.spam.read_only')}</p>
	{/if}

	{#if readError}
		<div class="alert alert-danger sj-section-error" role="alert">
			{#if statsStale}
				<span>
					{t(mutationNeedsRefresh && !mutationUnconfirmed ? 'admin.spam.mutation_stale' : 'admin.spam.stale', {
						time: lastSuccessAt !== null ? formatTime(lastSuccessAt) : '',
						error: readError,
					})}
				</span>
			{:else}
				<span>{t('admin.spam.load_failed')}: {readError}</span>
			{/if}
			<Button variant="secondary" size="sm" disabled={loading || actionBusy} onclick={() => void loadStats()}>
				{t('common.retry')}
			</Button>
		</div>
	{/if}

	{#if !loaded}
		{#if loading}
			<Card>
				{#snippet children()}
					<ListSkeleton rows={5} variant="table" label={t('loading.admin')} />
				{/snippet}
			</Card>
		{/if}
	{:else}
		{#if loading}
			<p class="sj-meta sj-hint" role="status" aria-live="polite" data-spam-refreshing>{t('loading.admin')}</p>
		{/if}
		<Card>
			{#snippet children()}
				<div class="sj-stat-grid">
					<Card>
						{#snippet children()}
							<div class="sj-stat">
								<span class="sj-stat-label">{t('admin.common.status')}</span>
								<span class="sj-stat-value" class:sj-stat-value--enabled={d.enabled} class:sj-stat-value--disabled={!d.enabled}>
									{d.enabled ? t('admin.common.enabled') : t('admin.common.disabled')}
								</span>
							</div>
						{/snippet}
					</Card>
					<Card>
						{#snippet children()}
							<div class="sj-stat">
								<span class="sj-stat-label">{t('admin.spam.trained_users')}</span>
								<span class="sj-stat-value">{d.total_models}</span>
							</div>
						{/snippet}
					</Card>
					<Card>
						{#snippet children()}
							<div class="sj-stat">
								<span class="sj-stat-label">{t('admin.spam.total_training_samples')}</span>
								<span class="sj-stat-value">{d.total_samples}</span>
							</div>
						{/snippet}
					</Card>
					<Card>
						{#snippet children()}
							<div class="sj-stat">
								<span class="sj-stat-label">{t('admin.spam.active_this_week')}</span>
								<span class="sj-stat-value">{d.active_week}</span>
							</div>
						{/snippet}
					</Card>
					<Card>
						{#snippet children()}
							<div class="sj-stat">
								<span class="sj-stat-label">{t('admin.spam.feature_space')}</span>
								<span class="sj-stat-value">{d.feature_size.toLocaleString()}</span>
							</div>
						{/snippet}
					</Card>
					<Card>
						{#snippet children()}
							<div class="sj-stat">
								<span class="sj-stat-label">{t('admin.spam.min_samples')}</span>
								<span class="sj-stat-value">{d.min_samples}</span>
							</div>
						{/snippet}
					</Card>
					{#if d.total_classified > 0}
						<Card>
							{#snippet children()}
								<div class="sj-stat">
									<span class="sj-stat-label">
										{t('admin.spam.false_positive_rate', {
											rescues: String(d.total_fp),
											classified: String(d.total_classified),
										})}
									</span>
									<span class="sj-stat-value">{(d.fp_rate * 100).toFixed(2)}%</span>
								</div>
							{/snippet}
						</Card>
					{/if}
				</div>

				<div class="sj-section sj-section-spaced">
					<h2 class="sj-section-head">{t('admin.spam.top_users')}</h2>
					<Card flush={true}>
						{#snippet children()}
							<!-- Expose the model table to keyboard scrolling on narrow layouts. -->
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div class="sj-table-region" role="region" tabindex="0" aria-label={t('admin.spam.models_region')}>
								<table class="sj-table">
									<thead>
										<tr>
											<th scope="col">{t('admin.spam.col_user')}</th>
											<th scope="col">{t('admin.spam.col_samples')}</th>
											<th scope="col">{t('admin.spam.col_model_size')}</th>
											<th scope="col">{t('admin.spam.col_last_trained')}</th>
											<th scope="col">{t('admin.common.actions')}</th>
										</tr>
									</thead>
									<tbody>
										{#each d.top_users ?? [] as u (u.user_id)}
											<tr>
												<td>{u.email} {u.disabled ? t('admin.spam.model_disabled') : ''}</td>
												<td>{u.sample_count}</td>
												<td>{u.model_size_kb} KB</td>
												<td>{u.trained_at}</td>
												<td>
													<div class="sj-actions">
														<Button
															variant="ghost"
															size="sm"
															disabled={rowActionsBlocked}
															aria-label={u.disabled
																? t('admin.spam.enable_action', { email: u.email })
																: t('admin.spam.disable_action', { email: u.email })}
															onclick={() => toggleModel(u.user_id, u.email, u.disabled)}
														>
															{u.disabled ? t('admin.spam.enable_confirm') : t('admin.spam.disable_confirm')}
														</Button>
														<Button
															variant="danger"
															size="sm"
															disabled={rowActionsBlocked}
															aria-label={t('admin.spam.reset_action', { email: u.email })}
															onclick={() => resetModel(u.user_id, u.email)}
														>
															{t('admin.spam.reset_confirm')}
														</Button>
													</div>
												</td>
											</tr>
										{:else}
											<tr><td colspan="5" class="sj-empty-cell">{t('admin.spam.no_models')}</td></tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/snippet}
					</Card>
				</div>
			{/snippet}
		</Card>
	{/if}
</div>

{#if pendingAction}
	{@const actionTarget = pendingAction}
	{@const isReset = actionTarget.kind === 'reset'}
	{@const isEnable = actionTarget.kind === 'toggle' && actionTarget.disabled}
	<Dialog
		open={true}
		title={isReset
			? t('admin.spam.reset_title')
			: isEnable
				? t('admin.spam.enable_title')
				: t('admin.spam.disable_title')}
		onClose={closeAction}
	>
		{#snippet children()}
			<p>
				{isReset
					? t('admin.spam.reset_body', { email: actionTarget.email })
					: isEnable
						? t('admin.spam.enable_body', { email: actionTarget.email })
						: t('admin.spam.disable_body', { email: actionTarget.email })}
			</p>
			{#if !canWrite}
				<div class="alert alert-danger sj-action-error" role="alert">{t('admin.spam.permission_lost')}</div>
			{:else if actionError}
				<div class="alert alert-danger sj-action-error" role="alert">{actionError}</div>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={actionBusy} onclick={closeAction}>
				{t('common.cancel')}
			</Button>
			<Button variant={isReset || !isEnable ? 'danger' : 'primary'} disabled={actionBusy || !canWrite || mutationNeedsRefresh} onclick={confirmAction}>
				{#if actionError}
					{isReset
						? t('admin.spam.retry_reset')
						: isEnable
							? t('admin.spam.retry_enable')
							: t('admin.spam.retry_disable')}
				{:else}
					{isReset
						? t('admin.spam.reset_confirm')
						: isEnable
							? t('admin.spam.enable_confirm')
							: t('admin.spam.disable_confirm')}
				{/if}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-page { max-width: 980px; }
	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
	}
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-section-head {
		margin: 0 0 8px;
		font-size: var(--text-md);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-stat-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
		gap: 12px;
	}
	.sj-stat {
		padding: 4px 0;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.sj-stat-label {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-stat-value {
		font-size: var(--text-xl);
		font-weight: 600;
		color: var(--text-primary);
		font-family: var(--font-mono);
	}
	.sj-stat-value--enabled { color: var(--success-fg); }
	.sj-stat-value--disabled { color: var(--text-secondary); }
	.sj-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	.sj-table th {
		text-align: left;
		padding: 8px 12px;
		font-size: var(--text-2xs);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-secondary);
		font-weight: 600;
		border-bottom: 1px solid var(--border-default);
	}
	.sj-table td {
		padding: 8px 12px;
		border-bottom: 1px solid var(--border-subtle);
	}
	.sj-actions { display: flex; gap: 4px; }
	.sj-empty-cell {
		color: var(--text-secondary);
		font-style: italic;
	}
	.sj-meta {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		margin-top: 12px;
	}
	.sj-page-head-right {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin-left: auto;
	}
	.sj-hint {
		margin: 0 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-section-error {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
	}
	.sj-section-spaced { margin-top: var(--space-4); }
	.sj-table-region { overflow-x: auto; }
	.sj-table-region:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		border-radius: var(--radius-sm);
	}
	.sj-action-error { margin-top: var(--space-3); }

	@media (max-width: 767px) {
		.sj-page-head {
			flex-wrap: wrap;
			align-items: center;
		}
		.sj-stat-grid {
			grid-template-columns: 1fr;
		}
	}

	@media (forced-colors: active) {
		.sj-table-region:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
