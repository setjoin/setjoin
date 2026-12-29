<svelte:options runes={true} />

<script lang="ts">
	import { tick, type Snippet } from 'svelte';
	import { t } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';
	import Badge from './Badge.svelte';
	import Button from './Button.svelte';
	import Tag from './Tag.svelte';
	import {
		countActiveFilters,
		nextFocusAfterChipRemoval,
		type FilterChip,
		type FilterFocusTarget,
	} from './filterBar';

	let {
		chips = [],
		onRemoveChip,
		onClearAll,
		onOpenFilters,
		filterTriggerLabel,
		clearAllLabel,
		resultCountText,
		focusFallbackEl = null,
		leading,
		actions,
		ariaLabel,
		class: className = '',
	}: {
		chips?: readonly FilterChip[];
		onRemoveChip?: (chip: FilterChip) => void;
		onClearAll?: () => void;
		onOpenFilters?: () => void;
		filterTriggerLabel?: string;
		clearAllLabel?: string;
		resultCountText?: string;
		focusFallbackEl?: HTMLElement | null;
		leading?: Snippet;
		actions?: Snippet;
		ariaLabel?: string;
		class?: string;
	} = $props();

	let barEl = $state<HTMLElement | undefined>(undefined);
	let chipsWrapEl = $state<HTMLElement | undefined>(undefined);
	let triggerWrapEl = $state<HTMLElement | undefined>(undefined);

	const activeCount = $derived(countActiveFilters(chips));

	function focusFallback() {
		if (focusFallbackEl && focusFallbackEl.isConnected) {
			focusFallbackEl.focus();
			if (document.activeElement === focusFallbackEl) return;
		}
		const triggerBtn = triggerWrapEl?.querySelector<HTMLButtonElement>('button');
		if (triggerBtn && triggerBtn.isConnected) {
			triggerBtn.focus();
			return;
		}
		const anyControl = barEl?.querySelector<HTMLElement>(
			'input:enabled:not([type="hidden"]), select:enabled, button:enabled:not([data-filter-clear="true"])',
		);
		if (anyControl && anyControl.isConnected) {
			anyControl.focus();
		}
		if (document.activeElement === document.body) barEl?.focus();
	}

	function applyFocusTarget(target: FilterFocusTarget) {
		if (target.kind === 'chip') {
			const chipNodes = chipsWrapEl?.querySelectorAll('[data-filter-chip]') ?? [];
			const btn = chipNodes[target.index]?.querySelector<HTMLButtonElement>('button.tag__x, button');
			if (btn && btn.isConnected) {
				btn.focus();
				return;
			}
		} else if (target.kind === 'clear-all') {
			const clearBtn = chipsWrapEl?.querySelector<HTMLButtonElement>('[data-filter-clear="true"]');
			if (clearBtn && clearBtn.isConnected) {
				clearBtn.focus();
				return;
			}
		}
		focusFallback();
	}

	async function handleRemoveChip(chip: FilterChip, index: number) {
		const beforeCount = chips.length;
		onRemoveChip?.(chip);
		await tick();
		const remaining = chips.length < beforeCount ? chips.length : Math.max(0, beforeCount - 1);
		const target = nextFocusAfterChipRemoval(index, remaining, { hasClearAll: true });
		applyFocusTarget(target);
	}

	async function handleClearAll() {
		onClearAll?.();
		await tick();
		focusFallback();
	}
</script>

<div
	class="sj-filterbar {className}"
	role="region"
	tabindex="-1"
	aria-label={ariaLabel ?? t('filter.bar_label')}
	bind:this={barEl}
	data-filter-bar="true"
>
	<div class="sj-filterbar__controls">
		{#if leading}
			<div class="sj-filterbar__leading">{@render leading()}</div>
		{/if}
		{#if onOpenFilters}
			<span class="sj-filterbar__trigger-wrap" bind:this={triggerWrapEl}>
				<Button
					variant="secondary"
					size="sm"
					data-filter-trigger="true"
					onclick={() => onOpenFilters?.()}
				>
					{#snippet icon()}
						<Icon name="ListFilter" size={14} strokeWidth={1.75} />
					{/snippet}
					<span>{filterTriggerLabel ?? t('filter.open_filters')}</span>
					{#if activeCount > 0}
						<Badge count={activeCount} />
					{/if}
				</Button>
			</span>
		{/if}
		{#if actions}
			<div class="sj-filterbar__actions">{@render actions()}</div>
		{/if}
		<div
			class="sj-filterbar__status"
			role="status"
			aria-live="polite"
			aria-atomic="true"
			data-filter-status="true"
		>
			{resultCountText ?? ''}
		</div>
	</div>

	{#if chips.length > 0}
		<div class="sj-filterbar__chips" bind:this={chipsWrapEl} data-filter-chips="true">
			{#each chips as chip, index (chip.id)}
				<span class="sj-filterbar__chip" data-filter-chip={chip.id}>
					<Tag
						label={`${chip.label}: ${chip.value}`}
						color={chip.color ?? 'gray'}
						dot={chip.color !== undefined && chip.color !== 'gray'}
						onremove={() => void handleRemoveChip(chip, index)}
					/>
				</span>
			{/each}
			<Button
				variant="ghost"
				size="sm"
				class="sj-filterbar__clear"
				data-filter-clear="true"
				onclick={() => void handleClearAll()}
			>
				{clearAllLabel ?? t('filter.clear_all')}
			</Button>
		</div>
	{/if}
</div>

<style>
	.sj-filterbar {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin-top: var(--space-3);
		margin-bottom: var(--space-3);
		font-family: var(--font-sans);
	}

	.sj-filterbar__controls {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
	}

	.sj-filterbar__leading {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
		min-width: 0;
	}

	.sj-filterbar__trigger-wrap {
		display: inline-flex;
		align-items: center;
	}

	.sj-filterbar__actions {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
	}

	.sj-filterbar__status {
		margin-left: auto;
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-caption);
		white-space: nowrap;
	}

	.sj-filterbar__chips {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.sj-filterbar__chip {
		display: inline-flex;
		align-items: center;
	}

	@media (forced-colors: active) {
		.sj-filterbar {
			color: CanvasText;
		}

		.sj-filterbar__status {
			color: CanvasText;
		}
	}
</style>
