<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { validateEwsPreflight, type EwsPreflightSnapshot } from './preflight';

	let { snapshot }: { snapshot: EwsPreflightSnapshot } = $props();

	const result = $derived(validateEwsPreflight(snapshot));
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
</script>

<Card title={labels.title}>
	<div class="preflight" lang={$locale}>
		<div role="status" aria-live="polite" aria-atomic="true">
			<div class="summary">
				<Badge
					dot
					variant={result.readyForReview ? 'success' : 'warning'}
					label={result.readyForReview ? labels.ready : labels.blocked}
				/>
				<p>{labels.notice}</p>
			</div>
			<h3>{labels.delegation}</h3>
			<p>{labels[result.guard]}</p>
			<p>{result.copyMatches ? labels.copyMatch : labels.copyMismatch}</p>
			<h3>{labels.fence}</h3>
			<p>{labels[result.fence]}</p>
			{#if result.fenceEpoch !== undefined && result.authorityEpoch !== undefined}
				<dl class="epochs">
					<div><dt>{labels.fenceEpoch}</dt><dd>{numbers.format(result.fenceEpoch)}</dd></div>
					<div><dt>{labels.authorityEpoch}</dt><dd>{numbers.format(result.authorityEpoch)}</dd></div>
				</dl>
			{/if}
		</div>

		<h3>{labels.estate}</h3>
		<dl class="probes">
			{#each result.probes as probe (probe.key)}
				<div>
					<dt>{labels[probe.key]}</dt>
					<dd>
						{#if probe.count !== null}
							<strong>{numbers.format(probe.count)}</strong>
						{/if}
						<span>{labels[probe.status]}</span>
					</dd>
				</div>
			{/each}
		</dl>
	</div>
</Card>

<style>
	.preflight {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}

	h3 {
		margin: var(--space-4) 0 var(--space-1);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	p,
	dl,
	dd {
		margin: 0;
	}

	p,
	dd span,
	.epochs dt {
		color: var(--text-secondary);
	}

	.summary,
	.epochs,
	dl div,
	.probes dd {
		display: flex;
		align-items: baseline;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-2);
	}

	.epochs {
		margin-top: var(--space-1);
		column-gap: var(--space-4);
	}

	.probes div {
		justify-content: space-between;
		padding-block: var(--space-1);
	}

	.probes div + div {
		border-block-start: thin solid var(--border-subtle);
	}
</style>
