<svelte:options runes={true} />

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Input, ListSkeleton, Select } from '$lib/components/ui';
	import type { MediaScope } from '$lib/drive/photoScanTimeline';
	import { formatDate, locale } from '$lib/i18n';
	import { copy } from './copy';
	import { filterTimeline, utcTimeline, type KindFilter, type TimelineMedia } from './timeline';

	let { scope, items, loading = false }: {
		scope: MediaScope;
		items: readonly TimelineMedia[];
		loading?: boolean;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const kinds: readonly KindFilter[] = ['all', 'photo', 'screenshot', 'scan'];
	let kind = $state<KindFilter>('all');
	let day = $state('');

	const timeline = $derived(loading ? [] : utcTimeline(scope, items));
	const results = $derived(filterTimeline(timeline ?? [], kind, day));
	const groups = $derived.by(() => {
		// formatDate reads the locale store internally. Track live switches here, too.
		$locale;
		return results.days.map((group) => ({ ...group, heading: formatDate(group.day, 'long') }));
	});

	function clearFilters() {
		kind = 'all';
		day = '';
	}
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{labels.title}</h2>
		{#if !loading && timeline}
			<span role="status" aria-live="polite" aria-atomic="true">{labels.results} · {results.count}</span>
		{/if}
	</header>

	{#if loading}
		<ListSkeleton variant="list" label={labels.loading} />
	{:else if !timeline}
		<p role="alert">{labels.unavailable}</p>
	{:else}
		<div class="filters" role="group" aria-label={labels.filters}>
			<div class="sj-filter-field">
				<Select
					label={labels.kind}
					options={kinds.map((value) => ({ value, label: labels[value] }))}
					bind:value={kind}
				/>
			</div>
			<div class="sj-filter-field">
				<Input type="date" label={labels.day} bind:value={day} />
			</div>
			<Button variant="secondary" onclick={clearFilters}>{labels.clear}</Button>
		</div>

		{#each groups as group (group.day)}
			<h3 id="{uid}-{group.day}">
				<time datetime={group.day}>{group.heading}</time>
				<small>{group.items.length}</small>
			</h3>
			<ul aria-labelledby="{uid}-{group.day}">
				{#each group.items as item (item.key)}
					<li>
						<time datetime={item.instant}>{item.instant.slice(11, 16)} {labels.utc}</time>
						<span class="symbol">
							<Icon name={item.kind === 'scan' ? 'FileText' : 'Image'} size={18} strokeWidth={1.75} aria-hidden={true} />
						</span>
						<div class="file">
							<bdi>{item.name}</bdi>
							<span>{labels[item.kind]}{item.source === 'upload' ? ` · ${labels.uploaded}` : ''}</span>
						</div>
					</li>
				{/each}
			</ul>
		{:else}
			<p>{timeline.length ? labels.noMatches : labels.empty}</p>
		{/each}
	{/if}
</section>

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}

	header, .filters, h3, li {
		display: flex;
		align-items: center;
		gap: var(--space-3);
	}

	header, .filters {
		flex-wrap: wrap;
	}

	header {
		justify-content: space-between;
		margin-bottom: var(--space-3);
	}

	h2, h3, p, ul {
		margin: 0;
	}

	h2, h3 {
		font-weight: var(--weight-semibold);
	}

	h2 {
		font-size: var(--text-lg);
	}

	.filters {
		align-items: end;
		padding-bottom: var(--space-3);
		border-bottom: 1px solid var(--border-default);
	}

	.sj-filter-field {
		flex: 1 1 18ch;
	}

	h3 {
		margin-top: var(--space-5);
		font-size: var(--text-md);
	}

	[role='status'], small, li time, .file span {
		color: var(--text-caption);
		font-variant-numeric: tabular-nums;
	}

	small {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
	}

	ul {
		list-style: none;
		padding: 0;
	}

	li {
		padding-block: var(--space-2);
	}

	li + li {
		border-top: 1px solid var(--border-subtle);
	}

	li time {
		white-space: nowrap;
	}

	.symbol {
		display: grid;
		place-items: center;
		flex: none;
		width: var(--space-8);
		height: var(--space-8);
		border-radius: var(--radius-md);
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
	}

	.file {
		display: grid;
		gap: var(--space-0-5);
		min-width: 0;
		overflow-wrap: anywhere;
	}

	bdi {
		font-weight: var(--weight-medium);
	}

	p {
		padding-block: var(--space-6);
		color: var(--text-secondary);
	}
</style>
