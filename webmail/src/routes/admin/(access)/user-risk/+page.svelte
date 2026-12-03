<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Dialog, EmptyState, Pagination, Select, Spinner, Table, showToast } from '$lib/components/ui';
	import type { TableColumn, SortDir, SelectionScope } from '$lib/components/ui';
	import { t, formatDate } from '$lib/i18n';
	import { adminFetch } from '$lib/admin/transport';

	interface RiskRow { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string; }
	type View = 'loading' | 'error' | 'empty-off' | 'empty-clean' | 'ready';

	let rows = $state<RiskRow[]>([]);
	let view = $state<View>('loading');
	let levelFilter = $state('all');
	let sortKey = $state('score');
	let sortDir = $state<SortDir>('desc');
	let page = $state(1);
	const PAGE = 25;

	let selectedKeys = $state<Set<string>>(new Set());
	let allMatchingSelected = $state(false);
	let confirmRow = $state<RiskRow | null>(null);
	let bulkConfirmOpen = $state(false);
	let resetting = $state(false);
	let announce = $state('');
	// ponytail: firstLoad flag prevents load() from overwriting a reset announce
	let firstLoad = $state(true);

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
	const paged = $derived(filtered.slice((page - 1) * PAGE, page * PAGE));
	const bulkTargets = $derived(
		allMatchingSelected
			? filtered
			: filtered.filter((r) => selectedKeys.has(String(r.user_id)))
	);
	const bulkCount = $derived(bulkTargets.length);

	const COLUMNS: TableColumn[] = [
		{ key: 'email',      label: t('risk.col_user'),    sortable: false },
		{ key: 'level',      label: t('risk.col_level'),   sortable: false },
		{ key: 'score',      label: t('risk.col_score'),   sortable: true },
		{ key: 'signals',    label: t('risk.col_signals'), sortable: false },
		{ key: 'updated_at', label: t('risk.col_updated'), sortable: true },
		{ key: 'actions',    label: '',                    sortable: false, width: '80px' },
	];

	async function load() {
		view = 'loading';
		try {
			const res = await adminFetch('/admin/user-risk', { allowStatuses: [409] });
			if (!res.ok && (res.status === 409 || res.headers.get('x-feature-off') === 'user_risk')) {
				view = 'empty-off'; return;
			}
			if (!res.ok) { view = 'error'; return; }
			rows = await res.json();
			view = rows.length === 0 ? 'empty-clean' : 'ready';
			if (view === 'ready' && firstLoad) {
				announce = t('risk.count_announce', { n: String(rows.length) });
			}
			firstLoad = false;
		} catch { view = 'error'; }
	}

	async function postUserRiskReset(id: number): Promise<boolean> {
		try {
			await adminFetch(`/admin/user-risk/${id}/reset`, { method: 'POST' });
			return true;
		} catch {
			return false;
		}
	}

	async function doReset() {
		if (!confirmRow) return;
		const email = confirmRow.email;
		const id = confirmRow.user_id;
		resetting = true;
		try {
			const ok = await postUserRiskReset(id);
			if (!ok) { showToast(t('risk.reset_failed'), { variant: 'danger' }); return; }
			showToast(t('risk.reset_done', { email }), { variant: 'success' });
			announce = t('risk.reset_announce', { email });
			confirmRow = null;
			selectedKeys = new Set();
			allMatchingSelected = false;
			await load();
		} finally { resetting = false; }
	}

	async function doBulkReset() {
		if (bulkTargets.length === 0) return;
		const targets = [...bulkTargets];
		resetting = true;
		try {
			const results = await Promise.all(targets.map((r) => postUserRiskReset(r.user_id)));
			const succeeded = results.filter(Boolean).length;
			if (succeeded !== targets.length) {
				showToast(t('risk.reset_failed'), { variant: 'danger' });
				if (succeeded > 0) await load();
				return;
			}
			const countStr = String(succeeded);
			showToast(t('risk.bulk_reset_done', { count: countStr }), { variant: 'success' });
			announce = t('risk.bulk_reset_announce', { count: countStr });
			bulkConfirmOpen = false;
			selectedKeys = new Set();
			allMatchingSelected = false;
			await load();
		} finally { resetting = false; }
	}

	function handleSort(key: string, dir: SortDir) {
		sortKey = key;
		sortDir = dir;
		page = 1;
	}

	function handleSelectionChange(keys: Set<string>, scope: SelectionScope) {
		selectedKeys = keys;
		allMatchingSelected = scope === 'all';
	}

	$effect(() => { load(); });
</script>

<section class="risk-dash">
	<h1>{t('risk.title')}</h1>
	<p class="risk-note">{t('risk.honesty')}</p>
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
			selectable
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
							selectedKeys = new Set();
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
					onclick={() => (bulkConfirmOpen = true)}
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
						onclick={() => (confirmRow = r)}
					>{t('risk.reset')}</Button>
				{/if}
			{/snippet}
			{#snippet footer()}
				<Pagination
					page={page}
					pageSize={PAGE}
					total={filtered.length}
					onPageChange={(p) => {
						page = p;
						if (!allMatchingSelected) {
							selectedKeys = new Set();
						}
					}}
				/>
			{/snippet}
		</Table>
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
		<Button variant="danger" onclick={doReset} disabled={resetting}>{t('risk.reset_confirm')}</Button>
	{/snippet}
</Dialog>

<!-- Dangerous action: bulk reset confirm stating exact affected scope -->
<Dialog
	open={bulkConfirmOpen}
	title={allMatchingSelected
		? t('risk.bulk_reset_all_title', { count: String(bulkCount) })
		: t('risk.bulk_reset_page_title', { count: String(bulkCount) })}
	onClose={() => (bulkConfirmOpen = false)}
>
	{#snippet children()}
		<p>
			{allMatchingSelected
				? t('risk.bulk_reset_all_body', { count: String(bulkCount) })
				: t('risk.bulk_reset_page_body', { count: String(bulkCount) })}
		</p>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={() => (bulkConfirmOpen = false)} disabled={resetting}>{t('common.cancel')}</Button>
		<Button variant="danger" onclick={doBulkReset} disabled={resetting}>
			{t('risk.bulk_reset_confirm', { count: String(bulkCount) })}
		</Button>
	{/snippet}
</Dialog>

<style>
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
	.risk-toolbar { display: flex; align-items: center; gap: var(--space-3); height: 100%; }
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
