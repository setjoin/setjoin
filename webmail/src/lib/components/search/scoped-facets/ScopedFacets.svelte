<svelte:options runes={true} />

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';
	import { copy } from './copy';
	import { projectScopedFacets, type SearchAclSnapshot, type SearchKind, type SearchPage } from './scopedFacets';

	let { scopeKey, page, acl }: {
		scopeKey: string;
		page: SearchPage;
		acl?: SearchAclSnapshot | null;
	} = $props();

	const labels = $derived(copy[$locale]);
	const results = $derived(projectScopedFacets(scopeKey, page, acl));
	let selection = $state<{ scopeKey: string; kind: SearchKind } | null>(null);
	const active = $derived(
		selection?.scopeKey === scopeKey && results.facets.some((facet) => facet.kind === selection?.kind)
			? selection.kind : null,
	);
	const rows = $derived(active ? results.rows.filter((row) => row.kind === active) : results.rows);
	const filters = $derived([
		{ kind: null, label: labels.all, count: formatNumber(results.rows.length) },
		...results.facets.map(({ kind, count }) => ({
			kind, label: labels.kinds[kind], count: formatNumber(count),
		})),
	]);
</script>

<section lang={$locale} aria-label={labels.heading}>
	<h2>{labels.heading}</h2>
	{#if results.rows.length}
		<div class="filters" role="group" aria-label={labels.filter}>
			{#each filters as filter (filter.kind ?? 'all')}
				<Button
					variant={filter.kind === active ? 'primary' : 'secondary'}
					aria-pressed={filter.kind === active}
					onclick={() => { selection = filter.kind ? { scopeKey, kind: filter.kind } : null; }}
				>
					<span class:chosen={filter.kind === active}>{filter.label} ({filter.count})</span>
				</Button>
			{/each}
		</div>
	{/if}
	<p role="status" aria-live="polite" aria-atomic="true">
		{rows.length ? labels.shown(formatNumber(rows.length)) : labels.empty}
	</p>
	{#if rows.length}
		<ul aria-label={labels.heading}>
			{#each rows as row (row.key)}
				<li>
					<strong><bdi dir="auto">{row.title}</bdi></strong>
					{#if row.snippet}
						<p><bdi dir="auto">{row.snippet}</bdi></p>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h2,
	p,
	ul {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	.filters {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		font-variant-numeric: tabular-nums;
	}

	.filters :global(button.sj-btn) {
		max-width: 100%;
		height: auto;
		padding-block: var(--space-2);
		white-space: normal;
	}

	.chosen {
		text-decoration: underline;
		text-underline-offset: var(--space-0-5);
	}

	p {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		display: grid;
		gap: var(--space-1);
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}

	strong {
		font-size: var(--text-md);
		font-weight: var(--weight-medium);
	}
</style>
