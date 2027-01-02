<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { formatNumber, t } from '$lib/i18n';
	import { clampPage, pageCount, rangeBounds, validCount } from './pagination';

	let {
		page,
		pageSize,
		total,
		pageSizeOptions = [25, 50, 100],
		onPageChange,
		onPageSizeChange
	}: {
		page: number;
		pageSize: number;
		total: number;
		pageSizeOptions?: number[];
		onPageChange?: (page: number) => void;
		onPageSizeChange?: (size: number) => void;
	} = $props();

	const uid = $props.id();
	const sizes = $derived(new SvelteSet(pageSizeOptions.filter(validCount)));
	const pages = $derived(pageCount(total, pageSize));
	const current = $derived(clampPage(page, pages));
	const bounds = $derived(rangeBounds(page, pageSize, total));
	const rangeLabel = $derived(
		bounds.empty
			? t('pagination.empty_range')
			: t('pagination.range', {
				start: formatNumber(bounds.start),
				end: formatNumber(bounds.end),
				total: formatNumber(bounds.total),
			}),
	);
</script>

<div class="sj-pagination">
	<span class="sj-pagination__range">{rangeLabel}</span>
	<label class="sj-pagination__label" for="{uid}-size">{t('pagination.rows_per_page')}</label>
	<select
		id="{uid}-size"
		class="sj-pagination__select"
		value={String(pageSize)}
		disabled={sizes.size === 0}
		onchange={(e) => {
			const size = Number(e.currentTarget.value);
			e.currentTarget.value = String(pageSize);
			if (sizes.has(size)) onPageSizeChange?.(size);
		}}
	>
		{#each sizes as opt (opt)}
			<option value={String(opt)}>{opt}</option>
		{/each}
	</select>
	<button
		type="button"
		class="sj-pagination__btn"
		aria-label={t('pagination.previous_page')}
		disabled={current <= 1}
		onclick={current <= 1 ? undefined : () => onPageChange?.(current - 1)}
	>
		<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
			<path d="m15 18-6-6 6-6" />
		</svg>
	</button>
	<button
		type="button"
		class="sj-pagination__btn"
		aria-label={t('pagination.next_page')}
		disabled={current >= pages}
		onclick={current >= pages ? undefined : () => onPageChange?.(current + 1)}
	>
		<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
			<path d="m9 18 6-6-6-6" />
		</svg>
	</button>
</div>

<style>
	.sj-pagination {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-pagination__range {
		margin-right: auto;
		font-family: var(--font-mono);
		color: var(--text-caption);
	}
	.sj-pagination__label {
		color: var(--text-secondary);
	}
	.sj-pagination__select {
		height: var(--control-height-sm);
		padding: 0 calc(var(--space-1) + var(--space-0-5));
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		cursor: pointer;
		transition: border-color var(--duration-fast) var(--ease-out), box-shadow var(--duration-fast) var(--ease-out);
	}
	.sj-pagination__select:hover:not(:disabled, :focus) {
		border-color: var(--border-strong);
	}
	.sj-pagination__select:focus-visible {
		outline: none;
		border-color: var(--accent);
		box-shadow: var(--focus-ring);
	}
	.sj-pagination__btn {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		flex: none;
		width: var(--control-height-sm);
		height: var(--control-height-sm);
		background: transparent;
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		color: var(--text-secondary);
		cursor: pointer;
		transition: background var(--duration-fast) var(--ease-out), color var(--duration-fast) var(--ease-out);
	}
	.sj-pagination__btn:hover:not(:disabled) {
		background: var(--surface-hover);
		color: var(--text-primary);
	}
	.sj-pagination__btn:active:not(:disabled) {
		background: var(--gray-200);
	}
	.sj-pagination__btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-pagination__btn:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}

	@media (forced-colors: active) {
		.sj-pagination__range,
		.sj-pagination__label {
			color: CanvasText;
		}
		.sj-pagination__select {
			border-color: ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
		.sj-pagination__btn {
			border-color: ButtonBorder;
			background: ButtonFace;
			color: ButtonText;
		}
		.sj-pagination__btn:hover:not(:disabled) {
			border-color: Highlight;
		}
		.sj-pagination__select:focus-visible,
		.sj-pagination__btn:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.sj-pagination__btn:disabled {
			opacity: 1;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
	}
</style>
