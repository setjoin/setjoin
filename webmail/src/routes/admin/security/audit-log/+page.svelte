<svelte:options runes={true} />

<script lang="ts">
	import { Button, Dialog, Pagination, Select, Table } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import {
		actions, auditPage, confirmedExport, displayTime, outcomes, pageSizes,
		type AuditEvent, type AuditPage, type Query
	} from './auditLog';
	import { copy } from './copy';

	const sample = [
		{ id: 112, occurredAt: '2026-06-18T14:32:08Z', actor: 'administrator', action: 'updatePolicy', target: 'policy', outcome: 'success' },
		{ id: 111, occurredAt: '2026-06-18T14:27:41Z', actor: 'member', action: 'signIn', target: 'account', outcome: 'denied' },
		{ id: 110, occurredAt: '2026-06-18T13:56:20Z', actor: 'service', action: 'reviewAccess', target: 'mailbox', outcome: 'success' },
		{ id: 109, occurredAt: '2026-06-18T13:24:06Z', actor: 'administrator', action: 'grantRole', target: 'role', outcome: 'success' },
		{ id: 108, occurredAt: '2026-06-18T12:17:50Z', actor: 'member', action: 'signIn', target: 'account', outcome: 'success' },
		{ id: 107, occurredAt: '2026-06-18T10:06:54Z', actor: 'administrator', action: 'grantRole', target: 'role', outcome: 'denied' },
		{ id: 106, occurredAt: '2026-06-18T09:42:15Z', actor: 'member', action: 'signIn', target: 'account', outcome: 'success' },
		{ id: 105, occurredAt: '2026-06-18T09:05:42Z', actor: 'administrator', action: 'reviewAccess', target: 'account', outcome: 'success' },
		{ id: 104, occurredAt: '2026-06-18T08:43:09Z', actor: 'member', action: 'signIn', target: 'account', outcome: 'denied' },
		{ id: 103, occurredAt: '2026-06-17T23:14:57Z', actor: 'service', action: 'updatePolicy', target: 'policy', outcome: 'success' },
		{ id: 102, occurredAt: '2026-06-17T22:51:05Z', actor: 'administrator', action: 'signIn', target: 'account', outcome: 'success' },
		{ id: 101, occurredAt: '2026-06-17T21:32:48Z', actor: 'member', action: 'signIn', target: 'account', outcome: 'denied' }
	] as const satisfies readonly AuditEvent[];

	const initial: Query = { action: 'all', outcome: 'all', page: 1, pageSize: pageSizes[0] };
	let query = $state.raw(initial);
	let reviewed = $state.raw<AuditPage | null>(null);
	let failed = $state(false);

	const text = $derived(copy[$locale]);
	const view = $derived(auditPage(sample, query));
	const rows = $derived(view ? [...view.rows] : []);
	const columns = $derived([
		{ key: 'occurredAt', label: text.occurredAt, mono: true },
		{ key: 'action', label: text.action },
		{ key: 'actor', label: text.actor },
		{ key: 'target', label: text.target },
		{ key: 'outcome', label: text.outcome },
		{ key: 'id', label: text.id, mono: true }
	]);
	const actionOptions = $derived([
		{ value: 'all', label: text.allActions },
		...actions.map(value => ({ value, label: text[value] }))
	]);
	const outcomeOptions = $derived([
		{ value: 'all', label: text.allOutcomes },
		...outcomes.map(value => ({ value, label: text[value] }))
	]);

	function change(patch: Partial<Query>) {
		reviewed = null;
		failed = false;
		query = { ...query, page: 1, ...patch };
	}

	function download() {
		const json = confirmedExport(view, reviewed);
		reviewed = null;
		if (!json) return;
		try {
			downloadBlob(new Blob([json], { type: 'application/json' }), 'audit-sample.json');
		} catch {
			failed = true;
		}
	}
</script>

<svelte:head>
	<title>{text.title}</title>
</svelte:head>

<div class="audit" lang={$locale}>
	<header>
		<div>
			<h1>{text.title}</h1>
			<p>{text.preview}</p>
		</div>
		<Button
			variant="secondary" disabled={!rows.length} aria-haspopup="dialog"
			onclick={() => { failed = false; reviewed = view; }}
		>
			{text.exportPage}
		</Button>
	</header>

	{#if failed}
		<p role="alert">{text.failed}</p>
	{/if}

	<div class="log">
		<div class="filters">
			<Select
				label={text.action} options={actionOptions} value={query.action}
				onchange={(event) => change({ action: event.currentTarget.value })}
			/>
			<Select
				label={text.outcome} options={outcomeOptions} value={query.outcome}
				onchange={(event) => change({ outcome: event.currentTarget.value })}
			/>
			<Button variant="ghost" onclick={() => change(initial)}>{text.reset}</Button>
			<p role="status" aria-atomic="true">
				{#if view}
					{text.matches} <strong>{view.total}</strong>
				{/if}
			</p>
		</div>

		{#if !view}
			<p class="notice" role="alert">{text.invalid}</p>
		{:else if !rows.length}
			<p class="notice">{text.empty}</p>
		{:else}
			<Table {columns} {rows} rowKey={(row) => String(row.id)} scrollLabel={text.events}>
				{#snippet cell(row, column)}
					{#if column.key === 'occurredAt'}
						<time datetime={row.occurredAt}>{displayTime(row)}</time>
					{:else if column.key === 'action'}
						<strong>{text[row.action]}</strong>
					{:else if column.key === 'actor'}
						{text[row.actor]}
					{:else if column.key === 'target'}
						{text[row.target]}
					{:else if column.key === 'outcome'}
						<span class="outcome" class:denied={row.outcome === 'denied'}>{text[row.outcome]}</span>
					{:else if column.key === 'id'}
						{row.id}
					{/if}
				{/snippet}
			</Table>
			<Pagination
				page={view.page} pageSize={view.pageSize} total={view.total} pageSizeOptions={[...pageSizes]}
				onPageChange={(page) => change({ page })}
				onPageSizeChange={(pageSize) => change({ pageSize })}
			/>
		{/if}
	</div>

	{#if reviewed}
		{@const scope = text.scope.replace('{page}', String(reviewed.page)).replace('{count}', String(reviewed.rows.length))}
		<Dialog open title={text.confirmTitle} onClose={() => reviewed = null}>
			<strong>{scope}</strong>
			<p>{text.details}</p>
			{#snippet footer()}
				<Button variant="secondary" onclick={() => reviewed = null}>{text.cancel}</Button>
				<Button onclick={download}>{text.download}</Button>
			{/snippet}
		</Dialog>
	{/if}
</div>

<style>
	.audit {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-5);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	header, .filters {
		display: flex;
		align-items: end;
		flex-wrap: wrap;
		gap: var(--space-3);
	}

	header {
		justify-content: space-between;
		align-items: center;
	}

	h1, p {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-display);
	}

	p {
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}

	header p, strong + p {
		margin-block-start: var(--space-2);
		max-width: 68ch;
	}

	.log {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.filters {
		padding: var(--space-4) var(--space-3);
		border-block-end: 1px solid var(--border-default);
	}

	.filters :global(.sj-select-wrap) {
		flex: 0 1 calc(var(--menu-min-width) + var(--space-8));
		min-width: min(100%, var(--menu-min-width));
	}

	.filters p {
		margin-inline-start: auto;
		font-size: var(--text-sm);
		line-height: var(--control-height);
	}

	strong {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}

	.outcome {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		font-weight: var(--weight-medium);
		color: var(--success-fg);
	}

	.outcome::before {
		content: '';
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: currentcolor;
	}

	.denied, [role="alert"] {
		color: var(--danger-fg);
	}

	.notice {
		padding: var(--space-6) var(--space-3);
	}

	.log :global(.sj-pagination), .audit :global(.sj-dialog__footer) {
		flex-wrap: wrap;
	}

	@media (pointer: coarse), (width < 48em) {
		.log :global(.sj-pagination__btn), .log :global(.sj-pagination__select) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.log {
			border-color: CanvasText;
		}

		.log :global(.sj-table-scroll:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
	}
</style>
