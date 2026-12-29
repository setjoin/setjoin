<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { offlineSource, validateScorecard, type Evidence, type Outcome } from './scorecard';

	interface Props {
		enabled?: boolean;
		evidence?: readonly Evidence[];
	}

	let { enabled = false, evidence = [] }: Props = $props();
	let filter = $state<'all' | Outcome>('all');

	const variants = { pending: 'warning', fail: 'danger', pass: 'success' } as const;
	const outcomes = ['pending', 'fail', 'pass'] as const;
	const sources = [offlineSource, 'setjoin'] as const;
	const view = $derived({
		text: copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		})
	});
	const text = $derived(view.text);
	const options = $derived([
		{ value: 'all', label: text.all },
		...outcomes.map((value) => ({ value, label: text.outcome[value] }))
	]);

	const score = $derived(validateScorecard(evidence));
	const visible = $derived(score.rows.filter((row) => filter === 'all' || row.status === filter));
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<div class="scorecard">
				<p>{text.guidance}</p>
				<div class="summary">
					<div role="status" aria-live="polite" aria-atomic="true">
						{#if score.status === 'invalid'}
							<p>{text.invalid}</p>
						{:else}
							<strong>{text.overall} · {text.outcome[score.status]}</strong>
							<div class="counts">
								{#each outcomes as outcome (outcome)}
									<span>{text.outcome[outcome]} {score.counts[outcome]}</span>
								{/each}
								<span>
									{text.shown} {visible.length}/{score.rows.length}
									{#if filter !== 'all'} · {text.outcome[filter]}{/if}
								</span>
							</div>
						{/if}
					</div>
					{#if score.status !== 'invalid'}
						<Select label={text.filter} {options} bind:value={filter} />
					{/if}
				</div>

				{#if score.status !== 'invalid'}
					{#each sources as source (source)}
						{@const rows = visible.filter((row) => row.source === source)}
						{#if rows.length}
							<div>
								<h3>{text.source[source]}</h3>
								<ul aria-label={text.source[source]}>
									{#each rows as row (row.check)}
										<li>
											<div>
												{text.check[row.check]}
												{#if row.status !== 'pending'}
													<p>
														{text.run} {row.runId} ·
														<time datetime={row.checkedAt}>{view.date.format(Date.parse(row.checkedAt))} UTC</time>
													</p>
												{/if}
											</div>
											<Badge dot variant={variants[row.status]} label={text.outcome[row.status]} />
										</li>
									{/each}
								</ul>
							</div>
						{/if}
					{/each}
					{#if !visible.length}
						<p>{text.empty}</p>
					{/if}
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-width: 0;
		overflow-wrap: anywhere;
	}

	.scorecard {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		color: var(--text-primary);
	}

	p, h3, ul {
		margin: 0;
	}

	p, .counts {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	h3, strong {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	.summary, .counts, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}

	.summary, li {
		justify-content: space-between;
	}

	.counts {
		margin-top: var(--space-1);
		font-variant-numeric: tabular-nums;
	}

	ul {
		list-style: none;
		padding: 0;
		margin-top: var(--space-2);
	}

	li {
		border-top: thin solid var(--border-subtle);
		padding-block: var(--list-item-py);
		min-height: var(--row-height);
	}

	li > div {
		flex: 1 1 32ch;
	}
</style>
