<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';
	import { messages } from './messages';
	import { validateMapiIcsReport, type MapiIcsReport } from './validator';

	let { report }: { report: MapiIcsReport | null } = $props();

	const variants = {
		healthy: 'success', attention: 'warning', critical: 'danger', idle: 'info', unavailable: 'warning'
	} as const;
	const snapshot = $derived(validateMapiIcsReport(report));
	const health = $derived(snapshot?.health ?? 'unavailable');
	const { copy, groups, open } = $derived.by(() => {
		const copy = messages[$locale];
		if (!snapshot) return { copy, groups: [], open: '' };
		const groups = [
			{ key: 'queue', rows: snapshot.conflicts },
			{ key: 'notifications', rows: snapshot.push }
		] as const;
		return {
			copy,
			open: formatNumber(snapshot.open),
			groups: groups.map(group => ({
				key: group.key,
				rows: group.rows.map(row => ({ key: row.key, value: formatNumber(row.count) }))
			}))
		};
	});
</script>

<section lang={$locale} aria-label={copy.title}>
	<Card title={copy.title}>
		<div role="status" aria-live="polite" aria-atomic="true">
			<Badge dot variant={variants[health]} label={copy[health]} />
			{#if snapshot}
				<span class="summary">{copy[snapshot.watermark]} {copy[snapshot.delivery]}</span>
				<span class="total">{copy.open} <strong><bdi>{open}</bdi></strong></span>
			{:else}
				<span>{copy.missing}</span>
			{/if}
		</div>
		{#if snapshot}
			<div class="details">
				{#each groups as group (group.key)}
					<div>
						<h3>{copy[group.key]}</h3>
						<dl>
							{#each group.rows as row (row.key)}
								<div>
									<dt>{copy[row.key]}</dt>
									<dd><bdi>{row.value}</bdi></dd>
								</div>
							{/each}
						</dl>
					</div>
				{/each}
			</div>
		{/if}
	</Card>
</section>

<style>
	section {
		min-inline-size: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	[role='status'], .total, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2);
	}
	.summary { flex: 1 1 calc(var(--space-16) * 5); }
	.details {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-4);
		margin-block-start: var(--space-4);
	}
	.details > div { flex: 1 1 calc(var(--space-16) * 4); }
	h3, dl, dd { margin: 0; }
	h3 {
		margin-block-end: var(--space-1);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	dl > div {
		justify-content: space-between;
		padding-block: var(--space-1);
	}
	dt { color: var(--text-secondary); }
	dd, strong {
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
</style>
