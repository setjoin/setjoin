<svelte:options runes={true} />

<script lang="ts">
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { summarizeProtection, type Protection } from './summary';

	let { protection }: { protection: Protection } = $props();

	const headingId = $props.id();
	const text = $derived(copy[$locale]);
	const summary = $derived(summarizeProtection(protection));
</script>

<Card>
	<section lang={$locale} aria-labelledby={headingId}>
		<h2 id={headingId}>{text.title}</h2>
		<div role="status" aria-live="polite" aria-atomic="true">
			<p class="outcome">{text[summary.outcome]}</p>
			<dl>
				{#each summary.rows as row (row.source)}
					<div class="source">
						<dt>{text[row.source]}</dt>
						<dd class:active={row.state === 'active' || row.state === 'reported'}>
							{text[row.state]}
						</dd>
					</div>
				{/each}
			</dl>
		</div>
		<p>{text.rule}</p>
	</section>
</Card>

<style>
	section {
		display: grid;
		gap: var(--space-2);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h2, p, dl, dd {
		margin: 0;
	}

	h2 {
		color: var(--text-primary);
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	.outcome {
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	dl {
		margin-top: var(--space-3);
		border-block: 1px solid var(--border-subtle);
	}

	.source {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-3);
		padding-block: var(--space-1);
	}

	dd {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		text-align: end;
	}

	.active {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}

	.active::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}

	@media (forced-colors: active) {
		dl {
			border-color: CanvasText;
		}

		.active::before {
			background: CanvasText;
			forced-color-adjust: none;
		}
	}
</style>
