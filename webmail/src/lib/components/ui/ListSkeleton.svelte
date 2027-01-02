<svelte:options runes={true} />

<script lang="ts">
	import { t } from '$lib/i18n';

	type SkeletonVariant = 'list' | 'table' | 'grid';

	let {
		rows = 5,
		variant = 'list',
		compact = false,
		label,
	}: {
		rows?: number;
		variant?: SkeletonVariant;
		compact?: boolean;
		label?: string;
	} = $props();

	const maxPlaceholderRows = 1000;
	let rowCount = $derived(Number.isFinite(rows) && rows <= maxPlaceholderRows ? Math.max(1, Math.floor(rows)) : 5);
	let rowIndices = $derived(Array.from({ length: rowCount }, (_, i) => i));
	let effectiveLabel = $derived(label ?? t('loading.list'));
</script>

<div
	class="sj-skeleton sj-skeleton--{variant}"
	class:sj-skeleton--compact={compact}
	role="status"
	aria-busy="true"
	aria-label={effectiveLabel}
>
	<span class="sj-skeleton__sr">{effectiveLabel}</span>
	{#if variant === 'table'}
		<div class="sj-skeleton__header" aria-hidden="true">
			<span class="sj-skeleton__bar sj-skeleton__bar--short"></span>
			<span class="sj-skeleton__bar sj-skeleton__bar--medium"></span>
			<span class="sj-skeleton__bar sj-skeleton__bar--short"></span>
		</div>
	{/if}
	{#each rowIndices as idx (idx)}
		<div class="sj-skeleton__row" aria-hidden="true">
			{#if variant === 'list'}
				<span class="sj-skeleton__avatar"></span>
			{/if}
			<div class="sj-skeleton__lines">
				<span
					class="sj-skeleton__bar"
					class:sj-skeleton__bar--wide={idx % 2 === 0}
					class:sj-skeleton__bar--medium={idx % 2 === 1}
				></span>
				<span class="sj-skeleton__bar sj-skeleton__bar--sub"></span>
			</div>
			{#if variant === 'table'}
				<span class="sj-skeleton__bar sj-skeleton__bar--short"></span>
			{/if}
		</div>
	{/each}
</div>

<style>
	.sj-skeleton {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-3);
		width: 100%;
		box-sizing: border-box;
	}

	.sj-skeleton--grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(var(--sidebar-width), 1fr));
		gap: var(--space-3);
	}

	.sj-skeleton__sr {
		position: absolute;
		width: 1px;
		height: 1px;
		margin: 0;
		padding: 0;
		border: 0;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}

	.sj-skeleton__header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
	}

	.sj-skeleton__row {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		min-height: var(--space-12);
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		border: 1px solid var(--border-subtle);
	}

	.sj-skeleton--compact .sj-skeleton__row {
		min-height: var(--row-height);
		padding: var(--space-1) var(--space-2);
	}

	.sj-skeleton__avatar {
		width: var(--space-8);
		height: var(--space-8);
		border-radius: var(--radius-full);
		background: var(--surface-sunken);
		flex: none;
		animation: sj-skeleton-pulse 1.4s ease-in-out infinite;
	}

	.sj-skeleton__lines {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.sj-skeleton__bar {
		display: block;
		height: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		animation: sj-skeleton-pulse 1.4s ease-in-out infinite;
	}

	.sj-skeleton__bar--wide {
		width: 72%;
	}

	.sj-skeleton__bar--medium {
		width: 54%;
	}

	.sj-skeleton__bar--short {
		width: 28%;
	}

	.sj-skeleton__bar--sub {
		height: var(--space-2);
		width: 42%;
	}

	@keyframes sj-skeleton-pulse {
		0%,
		100% {
			opacity: 1;
		}

		50% {
			opacity: 0.45;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-skeleton__bar,
		.sj-skeleton__avatar {
			animation: none;
		}
	}

	@media (forced-colors: active) {
		.sj-skeleton__header {
			border-bottom-color: ButtonBorder;
		}
		.sj-skeleton__row,
		.sj-skeleton__avatar,
		.sj-skeleton__bar {
			border: 1px solid ButtonBorder;
			background: Canvas;
		}
	}
</style>
