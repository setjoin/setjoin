<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { t } from '$lib/i18n';
	import Button from './Button.svelte';
	import Drawer from './Drawer.svelte';
	import type { DrawerMode, DrawerSize } from './types';

	let {
		open = false,
		title,
		ariaLabel,
		size = 'compact',
		mode = 'overlay',
		lightDismiss = true,
		applyLabel,
		resetLabel,
		applyDisabled = false,
		resetDisabled = false,
		onClose,
		onApply,
		onReset,
		children,
		class: className = '',
	}: {
		open?: boolean;
		title?: string;
		ariaLabel?: string;
		size?: DrawerSize;
		mode?: DrawerMode;
		lightDismiss?: boolean;
		applyLabel?: string;
		resetLabel?: string;
		applyDisabled?: boolean;
		resetDisabled?: boolean;
		onClose?: () => void;
		onApply?: () => void;
		onReset?: () => void;
		children: Snippet;
		class?: string;
	} = $props();
</script>

<Drawer
	{open}
	title={title ?? t('filter.drawer_title')}
	{ariaLabel}
	{size}
	{mode}
	{lightDismiss}
	{onClose}
	class="sj-filter-drawer {className}"
>
	<div class="sj-filter-drawer__body" data-filter-drawer-body="true">
		{@render children()}
	</div>

	{#snippet footer()}
		<div class="sj-filter-drawer__footer" data-filter-drawer-footer="true">
			{#if onReset}
				<Button
					variant="ghost"
					size="md"
					disabled={resetDisabled}
					data-filter-reset="true"
					onclick={() => onReset?.()}
				>
					{resetLabel ?? t('filter.reset')}
				</Button>
			{/if}
			<Button
				variant="primary"
				size="md"
				disabled={applyDisabled}
				data-filter-apply="true"
				onclick={() => onApply?.()}
			>
				{applyLabel ?? t('filter.apply')}
			</Button>
		</div>
	{/snippet}
</Drawer>

<style>
	.sj-filter-drawer__body {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		font-family: var(--font-sans);
	}

	.sj-filter-drawer__footer {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		gap: var(--space-2);
		width: 100%;
	}

	@media (forced-colors: active) {
		.sj-filter-drawer__body {
			color: CanvasText;
		}
	}
</style>
