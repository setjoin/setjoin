<svelte:options runes={true} />

<script lang="ts">
	import { Button, Input, Select, Table, type SortDir } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { parseMatrix, statuses, visibleRows, type MatrixView } from './matrix';

	/** Accept a snapshot of FamilyReport[] from the parent. Validate before displaying any results. */
	let { reports = [] }: { reports?: unknown } = $props();
	const uid = $props.id();
	const labels = $derived({ ...copy[$locale], number: new Intl.NumberFormat(localeCode()).format });
	const matrix = $derived(parseMatrix(reports));
	const view = $state<MatrixView>({ query: '', status: 'all', sort: 'id', direction: 'asc' });
	const rows = $derived(matrix ? visibleRows(matrix.rows, labels.names, view) : []);
	const columns = $derived([
		{ key: 'id', label: labels.family, sortable: true },
		{ key: 'status', label: labels.filter, sortable: true },
		{ key: 'coverage', label: labels.coverage, sortable: true },
		{ key: 'passed', label: labels.passed, sortable: true },
		{ key: 'failed', label: labels.failed, sortable: true }
	] satisfies { key: MatrixView['sort']; label: string; sortable: boolean }[]);

	function sortBy(key: string, direction: SortDir) {
		const column = columns.find(col => col.key === key);
		if (column) {
			view.sort = column.key;
			view.direction = direction;
		}
	}

	function clearFilters() {
		view.query = '';
		view.status = 'all';
	}
</script>

<section aria-labelledby={uid} lang={$locale}>
	<header>
		<h2 id={uid}>{labels.title}</h2>
		<p>{labels.scope}</p>
	</header>

	{#if !matrix}
		<p role="alert">{labels.invalid}</p>
	{:else}
		<dl>
			<div>
				<dt>{labels.verified}</dt>
				<dd>{matrix.byStatus.verified} / {matrix.rows.length}</dd>
			</div>
			<div>
				<dt>{labels.reported}</dt>
				<dd>{matrix.reported} / {matrix.rows.length}</dd>
			</div>
			{#if matrix.totals}
				<div>
					<dt>{labels.coverage}</dt>
					<dd>{labels.number(matrix.totals.checked)} / {labels.number(matrix.totals.total)}</dd>
				</div>
				<div>
					<dt>{labels.passed}</dt>
					<dd>{labels.number(matrix.totals.passed)}</dd>
				</div>
				<div>
					<dt>{labels.failed}</dt>
					<dd>{labels.number(matrix.totals.failed)}</dd>
				</div>
			{/if}
		</dl>
		{#if !matrix.totals}
			<p>{labels.noReports}</p>
		{/if}

		<div class="filters">
			<div class="search">
				<Input type="search" label={labels.search} bind:value={view.query} />
			</div>
			<Select label={labels.filter} bind:value={view.status}>
				<option value="all">{labels.all}</option>
				{#each statuses as status (status)}
					<option value={status}>{labels.status[status]} ({matrix.byStatus[status]})</option>
				{/each}
			</Select>
			<Button variant="secondary" onclick={clearFilters}>{labels.clear}</Button>
		</div>

		<p role="status" aria-live="polite" aria-atomic="true">
			{#if rows.length}
				{labels.showing} {rows.length} / {matrix.rows.length}
			{:else}
				{labels.empty}
			{/if}
		</p>
		{#if rows.length}
			<Table
				{columns}
				{rows}
				rowKey={row => row.id}
				sortKey={view.sort}
				sortDir={view.direction}
				onSort={sortBy}
				scrollLabel={labels.family}
			>
				{#snippet cell(row, column)}
					{#if column.key === 'id'}
						<div class="family">
							<code>{row.id}</code>
							<div>
								{labels.names[row.id]}
								{#if row.id === 'X28'}
									<p>{labels.external}</p>
								{:else if row.id === 'X29'}
									<p>{labels.cube}</p>
								{/if}
							</div>
						</div>
					{:else if column.key === 'status'}
						<span class="status" data-status={row.status}>{labels.status[row.status]}</span>
					{:else if !row.counts}
						<span class="missing">{labels.missing}</span>
					{:else if column.key === 'coverage'}
						<span class="count">{labels.number(row.counts.checked)} / {labels.number(row.counts.total)}</span>
					{:else}
						<span class="count">{labels.number(column.key === 'passed' ? row.counts.passed : row.counts.failed)}</span>
					{/if}
				{/snippet}
			</Table>
		{/if}
	{/if}
</section>

<style>
	section {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		min-width: 0;
		color: var(--text-primary);
		font: var(--weight-regular) var(--text-sm)/var(--leading-normal) var(--font-sans);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	h2, p, dl, dd {
		margin: 0;
	}

	h2 {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
	}

	p, dt, code, .missing {
		color: var(--text-secondary);
	}

	[role='alert'] {
		color: var(--danger-fg);
	}

	dl, .filters {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}

	dl {
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-subtle);
		column-gap: var(--space-6);
	}

	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	.filters {
		align-items: end;
	}

	.search {
		flex: 1 1 var(--datetime-picker-min-width);
		min-width: 0;
	}

	.filters :global(.sj-select-wrap) {
		min-width: 0;
		max-width: 100%;
	}

	.family {
		display: flex;
		gap: var(--space-3);
		min-width: var(--menu-min-width);
		max-width: var(--drawer-width-compact);
		white-space: normal;
	}

	code {
		font-family: var(--font-mono);
	}

	.status {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
	}

	.status::before {
		content: '';
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}

	.status[data-status='verified']::before {
		background: var(--success-solid);
	}

	.status[data-status='partial']::before {
		background: var(--warning-solid);
	}

	.status[data-status='unsupported']::before {
		background: var(--danger-solid);
	}

	.count, .missing {
		display: block;
		text-align: end;
	}

	section :global(.sj-table th[aria-sort='ascending'] svg),
	section :global(.sj-table th[aria-sort='descending'] svg) {
		color: var(--accent);
	}

	/* Table draws the down arrow first and the up arrow second, two paths each. */
	section :global(.sj-table th[aria-sort='ascending'] svg path:nth-child(-n+2)),
	section :global(.sj-table th[aria-sort='descending'] svg path:nth-child(n+3)) {
		display: none;
	}

	@media (pointer: coarse), (width <= 767px) {
		section :global(.sj-table__sort) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.status::before {
			border: 1px solid currentcolor;
		}
	}
</style>
