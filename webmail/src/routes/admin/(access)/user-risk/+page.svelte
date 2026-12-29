<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Dialog, EmptyState, Pagination, Select, Spinner, Table, showToast } from '$lib/components/ui';
	import type { TableColumn, SortDir, SelectionScope } from '$lib/components/ui';
	import { t, formatDate } from '$lib/i18n';
	import { adminFetch } from '$lib/admin/transport';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { onDestroy, untrack } from 'svelte';
	import { authGeneration, user, adminPermissions, hasPermission } from '$lib/stores/auth';

	interface RiskRow { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string; }
	type View = 'loading' | 'error' | 'empty-off' | 'empty-clean' | 'ready';
	type ResetKind = 'success' | 'failed' | 'denied' | 'not_found' | 'unknown' | 'non_standard' | 'skipped';
	type BulkScope = 'page' | 'all';
	interface ResetResult { kind: ResetKind; status?: number; }
	interface ResetReceipt { user_id: number; email: string; kind: ResetKind; status?: number; }
	interface BulkPlan { scope: BulkScope; targets: RiskRow[]; page: number; }
	interface BulkSummary {
		scope: BulkScope;
		page: number;
		total: number;
		success: number;
		notConfirmed: number;
		retained: number;
	}

	let rows = $state<RiskRow[]>([]);
	let view = $state<View>('loading');
	let levelFilter = $state('all');
	let sortKey = $state('score');
	let sortDir = $state<SortDir>('desc');
	let page = $state(1);
	let pageSize = $state(25);

	const selectedKeys = new SvelteSet<string>();
	let allMatchingSelected = $state(false);
	let confirmRow = $state<RiskRow | null>(null);
	let bulkConfirmOpen = $state(false);
	let bulkPlan = $state<BulkPlan | null>(null);
	let resetting = $state(false);
	let announce = $state('');
	let firstLoad = $state(true);
	const receipts = new SvelteMap<number, ResetReceipt>();
	let receiptSummary = $state<BulkSummary | null>(null);
	const canReset = $derived(hasPermission($adminPermissions, 'access.policy_write'));
	const completed = new SvelteMap<number, RiskRow>();
	let accessLost = $state(false);
	let accessEpoch = 0;
	let loadToken = 0;
	let bulkRunId = 0;

	const BADGE: Record<string, 'danger' | 'warning' | 'info' | 'neutral'> =
		{ high: 'danger', medium: 'warning', low: 'info', none: 'neutral' };

	const filtered = $derived(
		rows
			.filter((r) => levelFilter === 'all' || r.level === levelFilter)
			.sort((a, b) => {
				const dir = sortDir === 'asc' ? 1 : -1;
				return sortKey === 'updated_at'
					? a.updated_at.localeCompare(b.updated_at) * dir
					: (a.score - b.score) * dir;
			})
	);
	const paged = $derived(filtered.slice((page - 1) * pageSize, page * pageSize));
	const bulkTargets = $derived(
		filtered.filter((row) => {
			const prior = completed.get(row.user_id);
			return (allMatchingSelected || selectedKeys.has(String(row.user_id))) &&
				(!prior || !sameRiskRow(prior, row));
		})
	);

	const COLUMNS: TableColumn[] = [
		{ key: 'email',      label: t('risk.col_user'),    sortable: false },
		{ key: 'level',      label: t('risk.col_level'),   sortable: false },
		{ key: 'score',      label: t('risk.col_score'),   sortable: true },
		{ key: 'signals',    label: t('risk.col_signals'), sortable: false },
		{ key: 'updated_at', label: t('risk.col_updated'), sortable: true },
		{ key: 'actions',    label: '',                    sortable: false, width: '80px' },
	];

	function statusOf(error: unknown): number | undefined {
		if (typeof error !== 'object' || error === null) return undefined;
		const candidate = error as { status?: unknown; response?: { status?: unknown } };
		if (typeof candidate.status === 'number') return candidate.status;
		if (candidate.response && typeof candidate.response.status === 'number') return candidate.response.status;
		return undefined;
	}

	function isAccessFailure(error: unknown): boolean {
		const status = statusOf(error);
		return status === 401 || status === 403;
	}

	function classifyResetStatus(status: number): ResetResult {
		if (status === 401 || status === 403) return { kind: 'denied', status };
		if (status === 404) return { kind: 'not_found', status };
		if (status === 408 || status === 425 || status >= 500) {
			return { kind: 'unknown', status };
		}
		if (status >= 200 && status < 300) return { kind: 'non_standard', status };
		if (status >= 400) return { kind: 'failed', status };
		return { kind: 'unknown', status };
	}

	async function postUserRiskReset(id: number): Promise<ResetResult> {
		try {
			const res = await adminFetch(`/admin/user-risk/${id}/reset`, { method: 'POST' });
			if (res.status === 204) return { kind: 'success', status: 204 };
			if (res.status >= 200 && res.status < 300) return { kind: 'non_standard', status: res.status };
			return classifyResetStatus(res.status);
		} catch (err) {
			const status = statusOf(err);
			if (status === undefined) return { kind: 'unknown' };
			return classifyResetStatus(status);
		}
	}

	function sameRiskRow(a: RiskRow, b: RiskRow): boolean {
		return a.user_id === b.user_id &&
			a.email === b.email &&
			a.score === b.score &&
			a.level === b.level &&
			a.updated_at === b.updated_at &&
			a.signals.length === b.signals.length &&
			a.signals.every((signal, index) => signal === b.signals[index]);
	}

	function clearReceipts() {
		receipts.clear();
		receiptSummary = null;
		announce = '';
	}

	function invalidateAccess(options: { retainReceipts?: boolean } = {}) {
		accessLost = true;
		rows = [];
		if (!options.retainReceipts) clearReceipts();
		resetting = false;
		accessEpoch += 1;
		loadToken += 1;
		selectedKeys.clear();
		allMatchingSelected = false;
		confirmRow = null;
		bulkConfirmOpen = false;
		bulkPlan = null;
		view = 'error';
	}

	async function load(): Promise<RiskRow[] | null> {
		const token = ++loadToken;
		view = 'loading';
		try {
			const res = await adminFetch('/admin/user-risk', { allowStatuses: [409] });
			if (token !== loadToken) return null;
			if (!res.ok && (res.status === 409 || res.headers.get('x-feature-off') === 'user_risk')) {
				view = 'empty-off'; return null;
			}
			if (res.status === 401 || res.status === 403) {
				invalidateAccess();
				return null;
			}
			if (!res.ok) { view = 'error'; return null; }
			const next = await res.json() as RiskRow[];
			if (token !== loadToken) return null;
			if (!Array.isArray(next) || next.some((r) => !r || !Number.isSafeInteger(r.user_id) || r.user_id < 1 || !Array.isArray(r.signals))) { view = 'error'; return null; }
			rows = next;
			page = Math.min(page, Math.max(1, Math.ceil(filtered.length / pageSize)));
			accessLost = false;
			view = rows.length === 0 ? 'empty-clean' : 'ready';
			if (view === 'ready' && firstLoad) {
				announce = t('risk.count_announce', { n: String(rows.length) });
			}
			firstLoad = false;
			return next;
		} catch (err) {
			if (token !== loadToken) return null;
			if (isAccessFailure(err)) { invalidateAccess(); return null; }
			view = 'error';
			return null;
		}
	}

	async function doReset() {
		if (!canReset || !confirmRow || resetting || accessLost) return;
		const email = confirmRow.email;
		const id = confirmRow.user_id;
		const epoch = accessEpoch;
		resetting = true;
		try {
			const result = await postUserRiskReset(id);
			if (accessLost || epoch !== accessEpoch) return;
			if (result.kind === 'denied') { invalidateAccess(); return; }
			if (result.kind !== 'success') { showToast(t('risk.reset_failed'), { variant: 'danger' }); return; }
			showToast(t('risk.reset_done', { email }), { variant: 'success' });
			announce = t('risk.reset_announce', { email });
			confirmRow = null;
			selectedKeys.clear();
			allMatchingSelected = false;
			// A successful single-user reset starts a fresh reconciliation state.
			receipts.clear();
			receiptSummary = null;
			await load();
		} finally { if (epoch === accessEpoch) resetting = false; }
	}

	function openBulkConfirm() {
		if (resetting || accessLost || bulkTargets.length === 0) return;
		bulkPlan = {
			scope: allMatchingSelected ? 'all' : 'page',
			targets: bulkTargets.map((row) => ({ ...row, signals: [...row.signals] })),
			page
		};
		bulkConfirmOpen = true;
	}

	function closeBulkConfirm() {
		if (resetting) return;
		bulkConfirmOpen = false;
		bulkPlan = null;
	}

	function receiptText(receipt: ResetReceipt): string {
		const status = receipt.status === undefined ? '' : String(receipt.status);
		switch (receipt.kind) {
			case 'success':
				return t('risk.review.target_success', { email: receipt.email });
			case 'failed':
				return t('risk.review.target_failed', { email: receipt.email, status });
			case 'denied':
				return t('risk.review.target_denied', { email: receipt.email, status });
			case 'not_found':
				return t('risk.review.target_not_found', { email: receipt.email });
			case 'non_standard':
				return t('risk.review.target_nonstandard', { email: receipt.email, status });
			case 'skipped':
				return t('risk.review.target_skipped', { email: receipt.email });
			case 'unknown':
			default:
				return t('risk.review.target_unknown', { email: receipt.email });
		}
	}

	function summarizeRun(plan: BulkPlan, runReceipts: SvelteMap<number, ResetReceipt>, retained: number): BulkSummary {
		let success = 0;
		for (const target of plan.targets) {
			if (runReceipts.get(target.user_id)?.kind === 'success') success += 1;
		}
		const total = plan.targets.length;
		return {
			scope: plan.scope,
			page: plan.page,
			total,
			success,
			notConfirmed: total - success,
			retained
		};
	}

	async function doBulkReset() {
		const plan = bulkPlan;
		if (!canReset || !plan || resetting || accessLost || plan.targets.length === 0) return;
		const runId = ++bulkRunId;
		const epoch = accessEpoch;
		const runReceipts = new SvelteMap<number, ResetReceipt>();
		resetting = true;
		try {
			let denied = false;
			for (let i = 0; i < plan.targets.length; i += 1) {
				if (runId !== bulkRunId || accessLost || epoch !== accessEpoch) return;
				const target = plan.targets[i];
				if (!canReset) {
					denied = true;
					runReceipts.set(target.user_id, { user_id: target.user_id, email: target.email, kind: 'skipped' });
					continue;
				}
				const result = await postUserRiskReset(target.user_id);
				if (runId !== bulkRunId || accessLost || epoch !== accessEpoch) return;
				runReceipts.set(target.user_id, { user_id: target.user_id, email: target.email, ...result });
				if (result.kind === 'success') {
					completed.set(target.user_id, target);
					selectedKeys.delete(String(target.user_id));
				}
				if (result.kind === 'denied') {
					denied = true;
					for (let j = i + 1; j < plan.targets.length; j += 1) {
						const skipped = plan.targets[j];
						runReceipts.set(skipped.user_id, {
							user_id: skipped.user_id,
							email: skipped.email,
							kind: 'skipped'
						});
					}
					break;
				}
			}
			if (runId !== bulkRunId || epoch !== accessEpoch) return;

			receipts.clear();
			for (const [id, receipt] of runReceipts) receipts.set(id, receipt);
			const immediateSummary = summarizeRun(plan, runReceipts, 0);
			receiptSummary = immediateSummary;
			announce = t('risk.review.announce', {
				succeeded: String(immediateSummary.success),
				notConfirmed: String(immediateSummary.notConfirmed),
				total: String(immediateSummary.total)
			});
			bulkConfirmOpen = false;
			bulkPlan = null;

			if (denied) {
				// Keep this batch's per-user receipts and announcement for reconciliation,
				// while clearing rows, selection, and write access.
				invalidateAccess({ retainReceipts: true });
				showToast(t('risk.review.toast_partial'), { variant: 'danger' });
				return;
			}

			const freshRows = await load();
			if (runId !== bulkRunId || accessLost || epoch !== accessEpoch) return;

			const retainedKeys = new SvelteSet<string>();
			if (freshRows && canReset) {
				for (const target of plan.targets) {
					const receipt = runReceipts.get(target.user_id);
					if (!receipt || receipt.kind === 'success' || receipt.kind === 'denied' || receipt.kind === 'skipped' || receipt.kind === 'not_found') continue;
					const fresh = freshRows.find((row) => row.user_id === target.user_id);
					if (fresh && fresh.level !== 'none' && sameRiskRow(fresh, target)) {
						retainedKeys.add(String(target.user_id));
					}
				}
			}
			selectedKeys.clear();
			for (const key of retainedKeys) selectedKeys.add(key);
			for (const [id, receipt] of runReceipts) {
				if (receipt.kind === 'success') selectedKeys.delete(String(id));
			}
			allMatchingSelected = false;

			const finalSummary = summarizeRun(plan, runReceipts, retainedKeys.size);
			receiptSummary = finalSummary;
			if (finalSummary.notConfirmed === 0) {
				showToast(t('risk.review.toast_success', { count: String(finalSummary.success) }), { variant: 'success' });
			} else {
				showToast(t('risk.review.toast_partial'), { variant: 'danger' });
			}
		} finally {
			if (runId === bulkRunId && epoch === accessEpoch) resetting = false;
		}
	}

	function handleSort(key: string, dir: SortDir) {
		sortKey = key;
		sortDir = dir;
		page = 1;
	}

	function handleSelectionChange(keys: Set<string>, scope: SelectionScope) {
		if (resetting || accessLost) return;
		selectedKeys.clear();
		for (const key of keys) selectedKeys.add(key);
		allMatchingSelected = scope === 'all';
	}

	// Retire every pending read or batch before the next login can issue work.
	$effect(() => {
		void $authGeneration;
		void $user?.userId;
		void $user?.email;
		untrack(() => {
			invalidateAccess();
			completed.clear();
			firstLoad = true;
			levelFilter = 'all';
			page = 1;
			void load();
		});
	});
	onDestroy(() => {
		loadToken++;
		accessEpoch++;
		bulkRunId++;
	});
</script>

<section class="risk-dash">
	<h1>{t('risk.title')}</h1>
	<p class="risk-note">{t('risk.honesty')}</p>
	{#if view === 'ready' && rows.length >= 100}
		<p class="risk-note">{t('risk.read_limit', { count: String(rows.length) })}</p>
	{/if}
	<div class="sr-only" aria-live="polite">{announce}</div>

	{#if view === 'loading'}
		<div class="risk-center"><Spinner /></div>
	{:else if view === 'error'}
		<div class="risk-error" role="alert">
			<span>{t('risk.load_failed')}</span>
			<Button variant="secondary" size="sm" onclick={load}>{t('common.retry')}</Button>
		</div>
	{:else if view === 'empty-off'}
		<EmptyState title={t('risk.off_title')} watermark>
			{#snippet action()}
				<Button variant="primary" onclick={() => location.assign('/admin/features')}>{t('risk.off_cta')}</Button>
			{/snippet}
		</EmptyState>
	{:else if view === 'empty-clean'}
		<EmptyState title={t('risk.clean_title')} watermark>
			{#snippet action()}
				<span class="risk-clean-sub">{t('risk.clean_sub')}</span>
			{/snippet}
		</EmptyState>
	{:else}
		<Table
			columns={COLUMNS}
			rows={paged as unknown as Record<string, unknown>[]}
			sortKey={sortKey}
			sortDir={sortDir}
			onSort={handleSort}
			selectable={canReset}
			rowKey={(row) => String((row as unknown as RiskRow).user_id)}
			rowLabel={(row) => (row as unknown as RiskRow).email}
			{selectedKeys}
			onSelectionChange={handleSelectionChange}
			totalCount={filtered.length}
			{allMatchingSelected}
			onSelectAllMatching={() => (allMatchingSelected = true)}
			scrollLabel={t('risk.table_label')}
		>
			{#snippet toolbar()}
				<div class="risk-toolbar">
					<label class="risk-filter-label" for="risk-level-filter">{t('risk.filter_label')}</label>
					<Select
						id="risk-level-filter"
						value={levelFilter}
						onchange={(e: Event) => {
							levelFilter = (e.target as HTMLSelectElement).value;
							page = 1;
							selectedKeys.clear();
							allMatchingSelected = false;
						}}
					>
						{#snippet children()}
							<option value="all">{t('risk.filter_all')}</option>
							<option value="high">{t('risk.level_high')}</option>
							<option value="medium">{t('risk.level_medium')}</option>
							<option value="low">{t('risk.level_low')}</option>
						{/snippet}
					</Select>
					<span class="risk-count">{t('risk.showing_of', { shown: String(paged.length), total: String(filtered.length) })}</span>
				</div>
			{/snippet}
			{#snippet batchActions()}
				<Button
					variant="danger"
					size="sm"
					disabled={accessLost || !canReset || !bulkTargets.length}
					onclick={() => openBulkConfirm()}
				>
					{t('risk.bulk_reset_action')}
				</Button>
			{/snippet}
			{#snippet cell(row, col)}
				{@const r = row as unknown as RiskRow}
				{#if col.key === 'email'}
					<span class="risk-email" title={r.email}>{r.email}</span>
				{:else if col.key === 'level'}
					<Badge variant={BADGE[r.level] ?? 'neutral'} label={t('risk.level_' + r.level)} />
				{:else if col.key === 'score'}
					{r.score}
				{:else if col.key === 'signals'}
					{r.signals.length ? r.signals.map((s) => t('risk.signal_' + s)).join(t('common.list_sep')) : '—'}
				{:else if col.key === 'updated_at'}
					<time datetime={r.updated_at}>{formatDate(r.updated_at)}</time>
				{:else if col.key === 'actions'}
					<Button
						variant="ghost"
						size="sm"
						aria-label={t('risk.reset_for', { email: r.email })}
						disabled={!canReset || resetting}
						onclick={() => (confirmRow = r)}
					>{t('risk.reset')}</Button>
				{/if}
			{/snippet}
			{#snippet footer()}
				<Pagination
					page={page}
					{pageSize}
					onPageSizeChange={(size) => {
						pageSize = size;
						page = 1;
						selectedKeys.clear();
						allMatchingSelected = false;
					}}
					total={filtered.length}
					onPageChange={(p) => {
						page = p;
						if (!allMatchingSelected) {
							selectedKeys.clear();
						}
					}}
				/>
			{/snippet}
		</Table>
	{/if}
	{#if receiptSummary}
		<section class="risk-receipts" aria-label={t('risk.review.receipts_label')}>
			<h2 class="risk-receipts-title">{t('risk.review.receipts_heading')}</h2>
			<p class="risk-receipts-scope">
				{receiptSummary.scope === 'all'
					? t('risk.review.scope_all', { count: String(receiptSummary.total) })
					: t('risk.review.scope_page', { count: String(receiptSummary.total), page: String(receiptSummary.page) })}
			</p>
			<p class="risk-receipts-summary">
				{t('risk.review.summary', {
					succeeded: String(receiptSummary.success),
					total: String(receiptSummary.total),
					notConfirmed: String(receiptSummary.notConfirmed),
					retained: String(receiptSummary.retained)
				})}
			</p>
			<ul class="risk-receipt-list">
				{#each [...receipts.values()] as receipt (receipt.user_id)}
					<li class="risk-receipt" data-receipt-kind={receipt.kind}>
						<span>{receiptText(receipt)}</span>
					</li>
				{/each}
			</ul>
			{#if receiptSummary.notConfirmed > 0}
				<p class="risk-receipt-limit">{t('risk.review.limitation_absence')}</p>
			{/if}
		</section>
	{/if}
</section>

<!-- Dangerous action: reset confirm (§brief Tier 1 simple-confirm) -->
<Dialog
	open={!!confirmRow}
	title={confirmRow ? t('risk.reset_title', { email: confirmRow.email }) : ''}
	onClose={() => (confirmRow = null)}
>
	{#snippet children()}
		<p>{t('risk.reset_body')}</p>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={() => (confirmRow = null)} disabled={resetting}>{t('common.cancel')}</Button>
		<Button variant="danger" onclick={doReset} disabled={!canReset || resetting}>{t('risk.reset_confirm')}</Button>
	{/snippet}
</Dialog>

<!-- Dangerous action: bulk reset confirm stating exact affected scope -->
<Dialog
	open={bulkConfirmOpen && bulkPlan !== null}
	title={bulkPlan
		? bulkPlan.scope === 'all'
			? t('risk.bulk_reset_all_title', { count: String(bulkPlan.targets.length) })
			: t('risk.bulk_reset_page_title', { count: String(bulkPlan.targets.length) })
		: ''}
	focusableBody
	onClose={closeBulkConfirm}
>
	{#snippet children()}
		<p>
			{#if bulkPlan}
				{bulkPlan.scope === 'all'
					? t('risk.bulk_reset_all_body', { count: String(bulkPlan.targets.length) })
					: t('risk.bulk_reset_page_body', { count: String(bulkPlan.targets.length) })}
			{/if}
		</p>
		<ul class="risk-receipt-list">
			{#each bulkPlan?.targets ?? [] as target (target.user_id)}
				<li>{target.email} (#{target.user_id})</li>
			{/each}
		</ul>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={closeBulkConfirm} disabled={resetting}>{t('common.cancel')}</Button>
		<Button variant="danger" onclick={doBulkReset} disabled={!canReset || resetting || !bulkPlan}>
			{t('risk.bulk_reset_confirm', { count: String(bulkPlan?.targets.length ?? 0) })}
		</Button>
	{/snippet}
</Dialog>

<style>
	@media (max-width: 640px) {
		.risk-dash :global(.sj-pagination),
		.risk-dash :global(.sj-table__batch-bar) { flex-wrap: wrap; }
		.risk-dash :global(.sj-table__toolbar-slot),
		.risk-dash :global(.sj-table__utility-bar),
		.risk-dash :global(.sj-table__batch-bar) { height: auto; }
	}
	.risk-dash { padding: var(--space-4); color: var(--text-primary); }
	.risk-note { color: var(--text-caption); font-size: var(--text-sm); max-width: 64ch; margin-bottom: var(--space-3); }
	.risk-center { display: flex; justify-content: center; padding: var(--space-8); }
	.risk-error {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border-radius: var(--radius-md);
	}
	.risk-clean-sub { color: var(--text-tertiary); font-size: var(--text-sm); }
	.risk-receipts { margin-top: var(--space-4); display: grid; gap: var(--space-3); }
	.risk-receipts-title { margin: 0; color: var(--text-primary); font-size: var(--text-sm); }
	.risk-receipts-scope, .risk-receipts-summary, .risk-receipt-limit { margin: 0; color: var(--text-caption); font-size: var(--text-sm); }
	.risk-receipt-list { list-style: none; margin: 0; padding: 0; display: grid; gap: var(--space-3); }
	.risk-receipt { display: flex; flex-wrap: wrap; gap: var(--space-3); font-size: var(--text-sm); }
	.risk-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); height: 100%; }
	.risk-filter-label { font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); white-space: nowrap; }
	.risk-count { color: var(--text-caption); font-size: var(--text-xs); white-space: nowrap; }
	.risk-email { max-width: 22ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; }
	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}

	@media (max-width: 900px) {
		.risk-email { max-width: 100%; }
	}

	@media (prefers-reduced-motion: reduce) {
		/* Badge level-swap cross-fade and skeleton shimmer disabled. */
		:global(.risk-dash *) { transition: none !important; animation: none !important; }
	}
</style>
