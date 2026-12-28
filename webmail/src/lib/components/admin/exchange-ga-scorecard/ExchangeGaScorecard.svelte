<svelte:options runes={true} />

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { CLIENTS, PROBE, validateScorecard, type ScorecardCell } from './scorecard';

	let { cells = [] }: { cells?: readonly ScorecardCell[] } = $props();

	const icons = { verified: 'CheckCircle2', pending: 'CircleDashed', failed: 'AlertTriangle' } as const;
	const text = $derived(copy[$locale]);
	const score = $derived(validateScorecard(cells));
</script>

<div class="scorecard" lang={$locale}>
	<Card title={text.title}>
		<div class="summary" role="status" aria-live="polite" aria-atomic="true">
			<strong>{text.required}</strong>
			<span>{text.summary(score.required)}</span>
			<strong>{text.clients[PROBE]}</strong>
			<span>{text.summary(score.probe)}</span>
		</div>

		<!-- A keyboard user must be able to scroll the matrix on narrow screens. -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="scroll" role="region" aria-label={text.matrix} tabindex="0">
			<table aria-label={text.matrix}>
				<thead>
					<tr>
						<th scope="col">{text.journey}</th>
						{#each CLIENTS as client (client)}
							<th scope="col" class:probe={client === PROBE}>
								{text.clients[client]}
							</th>
						{/each}
					</tr>
				</thead>
				<tbody>
					{#each score.rows as row (row.journey)}
						<tr>
							<th scope="row">{text.journeys[row.journey]}</th>
							{#each row.cells as cell (cell.client)}
								<td class:probe={cell.client === PROBE}>
									<span class="outcome" data-status={cell.status}>
										<Icon name={icons[cell.status]} size={16} aria-hidden="true" />
										{text.status[cell.status]}
									</span>
									{#if cell.reason}
										<span class="reason">{text[cell.reason]}</span>
									{/if}
								</td>
							{/each}
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p>{text.guidance}</p>
	</Card>
</div>

<style>
	.scorecard {
		inline-size: 100%;
		min-inline-size: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		container-type: inline-size;
	}

	.summary {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: var(--space-1) var(--space-4);
		font-variant-numeric: tabular-nums;
	}

	@container (width < 75ch) {
		.summary {
			grid-template-columns: 1fr;
		}

		.summary strong + span + strong {
			margin-block-start: var(--space-2);
		}
	}

	.scroll {
		overflow-x: auto;
		margin-block: var(--space-4);
	}

	.scroll:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	table {
		inline-size: 100%;
		border-collapse: collapse;
		text-align: start;
	}

	th,
	td {
		text-align: start;
		padding: var(--space-2) var(--space-3);
		border-block-end: thin solid var(--border-default);
	}

	thead th {
		background: var(--surface-sunken);
		font-weight: var(--weight-semibold);
	}

	tbody th {
		min-inline-size: 20ch;
		inline-size: 32%;
		font-weight: var(--weight-medium);
	}

	.probe {
		border-inline-start: thin solid var(--border-default);
	}

	.outcome {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		white-space: nowrap;
		vertical-align: middle;
		color: var(--text-secondary);
	}

	[data-status="verified"] {
		color: var(--success-fg);
	}

	[data-status="failed"] {
		color: var(--danger-fg);
		font-weight: var(--weight-semibold);
	}

	.reason,
	p {
		display: block;
		color: var(--text-secondary);
		margin: 0;
	}

	@media (forced-colors: active) {
		.scroll:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
