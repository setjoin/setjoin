<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateEnvelope, type CompanyTx, type SignEnvelope } from './envelope';

	let { enabled = false, company, envelope }: {
		enabled?: boolean;
		company?: CompanyTx | null;
		envelope?: SignEnvelope | null;
	} = $props();

	const view = $derived(enabled === true ? validateEnvelope(company, envelope) : null);
	const next = $derived(view && 'steps' in view ? view.steps[view.signedCount] : undefined);
	const display = $derived({
		text: copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC',
			dateStyle: 'medium',
			timeStyle: 'medium',
			hourCycle: 'h23'
		})
	});
</script>

{#if view}
	<section lang={$locale} aria-label={display.text.title}>
		<Card title={display.text.title}>
			<div class="summary" role="status" aria-live="polite" aria-atomic="true">
				{#if 'steps' in view}
					<strong><bdi>{view.documentName}</bdi></strong>
					<div class="progress">
						<span>{display.text.signed} {view.signedCount} / {view.steps.length}</span>
						{#if next}
							<span>{display.text.pending} <bdi>{next.name}</bdi></span>
						{:else}
							<span>{display.text.complete}</span>
						{/if}
					</div>
					{#if view.preserved}
						<p>{display.text.preserved}</p>
					{/if}
				{:else}
					<p>{display.text[view.state]}</p>
				{/if}
			</div>
			{#if 'steps' in view}
				<ol aria-label={display.text.order}>
					{#each view.steps as step (step.order)}
						<li aria-current={step === next ? 'step' : undefined}>
							<div class="step">
								<bdi>{step.name}</bdi>
								{#if step.signedAt}
									<time datetime={step.signedAt}>{display.date.format(Date.parse(step.signedAt))} UTC</time>
									<Badge dot variant="success" label={display.text.signed} />
								{:else if step === next}
									<Badge dot variant="accent" label={display.text.next} />
								{:else}
									<Badge dot label={display.text.waiting} />
								{/if}
							</div>
						</li>
					{/each}
				</ol>
				<p>{display.text.preview}</p>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	.summary {
		display: grid;
		gap: var(--space-1);
	}

	.progress,
	.step {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}

	.step bdi {
		flex: 1;
	}

	ol {
		margin: var(--space-3) 0;
		padding-inline-start: var(--space-6);
	}

	li {
		padding-block: var(--space-2);
	}

	p,
	time {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
</style>
