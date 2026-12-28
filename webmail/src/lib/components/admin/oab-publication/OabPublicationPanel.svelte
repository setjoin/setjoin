<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { messages } from './messages';
	import { validatePublication, type PublicationSnapshot } from './publication';

	let { snapshot }: { snapshot: PublicationSnapshot | null } = $props();
	const copy = $derived(messages[$locale]);
	const state = $derived(validatePublication(snapshot));
</script>

<section aria-label={copy.title} lang={$locale}>
	<Card title={copy.title}>
		<div role="status" aria-live="polite" aria-atomic="true">
			{#if 'purge' in state}
				<div class="summary">
					<Badge dot variant="danger" label={copy[state.mode]} />
					<strong class:failure={state.purge === 'failed'}>{copy[state.purge]}</strong>
				</div>
			{:else if state.mode === 'unpublished' || 'generation' in state}
				<div class="summary">
					<Badge dot variant="success" label={copy.active} />
					<strong>{copy[state.mode]}</strong>
				</div>
			{:else}
				<p class:failure={state.mode !== 'unavailable'}>{copy[state.mode]}</p>
			{/if}
			{#if 'generation' in state}
				{#if state.mode === 'fallback'}
					<p class="warning">{copy.warning}</p>
				{/if}
				<dl>
					<div>
						<dt>{copy.published}</dt>
						<dd>{state.generation}</dd>
					</div>
					<div>
						<dt>{copy.cached}</dt>
						<dd>{state.cachedGeneration ?? copy.none}</dd>
					</div>
					<div>
						<dt>{copy.base}</dt>
						<dd>{state.incrementalFrom ?? copy.fullOnly}</dd>
					</div>
					<div>
						<dt>{copy.tenant}</dt>
						<dd>{state.tenantId}</dd>
					</div>
					<div>
						<dt>{copy.policy}</dt>
						<dd>{state.abpId}</dd>
					</div>
				</dl>
			{/if}
		</div>
	</Card>
</section>

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	.summary {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-3);
	}

	strong {
		font-weight: var(--weight-semibold);
	}

	p,
	dd {
		margin: 0;
	}

	.warning {
		margin-block-start: var(--space-3);
		padding: var(--space-2) var(--space-3);
		color: var(--warning-fg);
		background: var(--warning-bg);
		border-radius: var(--radius-sm);
	}

	.failure {
		color: var(--danger-fg);
	}

	dl {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3) var(--space-6);
		margin: var(--space-4) 0 0;
	}

	dt {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-medium);
	}
</style>
