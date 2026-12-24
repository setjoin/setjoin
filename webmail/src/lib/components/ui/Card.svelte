<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		title?: string;
		/** Heading level for the card title. Defaults to 2; a page-level card uses 1. */
		headingLevel?: 1 | 2 | 3 | 4 | 5 | 6;
		flush?: boolean;
		actions?: Snippet;
		children: Snippet;
	}

	let { title = '', headingLevel = 2, flush = false, actions, children }: Props = $props();
</script>

<div class="card">
	{#if title || actions}
		<div class="card__header">
			{#if title}
				<span class="card__title" role="heading" aria-level={headingLevel}>{title}</span>
			{/if}
			{#if actions}<span class="card__actions">{@render actions()}</span>{/if}
		</div>
	{/if}
	<div class="card__body" class:card__body--flush={flush}>
		{@render children()}
	</div>
</div>

<style>
	.card {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		box-shadow: var(--shadow-xs);
		font-family: var(--font-sans);
	}
	.card__header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-3) var(--space-4);
		border-bottom: 1px solid var(--border-subtle);
	}
	.card__title {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.card__actions {
		display: flex;
		gap: var(--space-2);
	}
	.card__body {
		padding: var(--space-4);
	}
	.card__body--flush {
		padding: 0;
	}

	@media (forced-colors: active) {
		.card {
			border-color: ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
		.card__header {
			border-bottom-color: ButtonBorder;
		}
	}
</style>
