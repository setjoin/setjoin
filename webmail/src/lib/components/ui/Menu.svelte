<!-- webmail/src/lib/components/ui/Menu.svelte -->
<svelte:options runes={true} />

<script lang="ts" module>
	import type { MenuOption } from './menuNav';
	export type MenuItem = MenuOption;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import type { Snippet } from 'svelte';
	import { registerEscapeLayer } from '$lib/actions/focusTrap';
	import { nextEnabledMenuIndex } from './menuNav';

	interface Props {
		items: MenuItem[];
		onSelect?: (id: string) => void;
		/** Accessible name for the menu; also the trigger text when no children snippet is given. */
		label?: string;
		/** Popover horizontal alignment relative to the trigger. */
		align?: 'start' | 'end';
		/** Optional tabindex override on the trigger button (used by CommandBar roving focus). */
		triggerTabIndex?: number;
		/** Optional extra CSS class on the trigger button. */
		triggerClass?: string;
		/** Disables the menu trigger button. */
		disabled?: boolean;
		/** Custom trigger content (rendered inside the trigger button). */
		children?: Snippet;
	}

	let {
		items,
		onSelect,
		label = 'Menu',
		align = 'start',
		triggerTabIndex,
		triggerClass = '',
		disabled = false,
		children
	}: Props = $props();

	let open = $state(false);
	let activeId = $state<string>();
	const activeIndex = $derived(items.findIndex((item) => item.id === activeId && !item.disabled));
	let root = $state<HTMLDivElement | null>(null);
	let triggerEl = $state<HTMLButtonElement | null>(null);
	let itemEls = $state<HTMLButtonElement[]>([]);

	function focusItem(i: number) {
		if (i < 0 || i >= items.length) return;
		activeId = items[i].id;
		itemEls[i]?.focus();
	}

	async function openMenu(key: 'Home' | 'End') {
		const idx = nextEnabledMenuIndex(items, -1, key);
		if (idx === -1) return;
		activeId = items[idx].id;
		open = true;
		await tick();
		if (open) itemEls[activeIndex]?.focus();
	}

	function close(refocusTrigger: boolean) {
		open = false;
		if (refocusTrigger) triggerEl?.focus();
	}

	function onTriggerClick() {
		if (disabled) return;
		if (open) close(true);
		else void openMenu('Home');
	}

	function onTriggerKeydown(e: KeyboardEvent) {
		if (disabled || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.altKey || e.ctrlKey || e.metaKey) return;
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			void openMenu('Home');
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			void openMenu('End');
		}
	}

	function onItemKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
			if (e.altKey || e.ctrlKey || e.metaKey) return;
			e.preventDefault();
			focusItem(nextEnabledMenuIndex(items, activeIndex, e.key));
		} else if (e.key === 'Tab') {
			open = false; // let focus proceed naturally
		}
	}

	function onItemClick(item: MenuItem) {
		if (disabled || item.disabled) return;
		onSelect?.(item.id);
		close(true);
	}

	$effect(() => {
		if (open && (disabled || activeIndex === -1)) close(!disabled);
	});

	$effect(() => {
		if (!open) return;
		function onPointerDown(e: Event) {
			if (root && !root.contains(e.target as Node)) open = false;
		}
		const unregisterEscape = registerEscapeLayer(() => close(true));
		document.addEventListener('pointerdown', onPointerDown);
		return () => {
			unregisterEscape();
			document.removeEventListener('pointerdown', onPointerDown);
		};
	});
</script>

<div class="menu-root" bind:this={root}>
	<button
		type="button"
		class="menu-trigger {triggerClass}"
		bind:this={triggerEl}
		{disabled}
		tabindex={triggerTabIndex}
		aria-haspopup="menu"
		aria-expanded={open}
		aria-label={children ? label : undefined}
		onclick={onTriggerClick}
		onkeydown={onTriggerKeydown}
	>
		{#if children}{@render children()}{:else}{label}{/if}
	</button>
	{#if open}
		<div class="menu" class:menu--end={align === 'end'} role="menu" aria-label={label}>
			{#each items as item, i (item.id)}
				<button
					type="button"
					role="menuitem"
					class="menu__item"
					class:menu__item--destructive={item.destructive}
					disabled={item.disabled}
					tabindex={i === activeIndex ? 0 : -1}
					bind:this={itemEls[i]}
					onfocus={() => { activeId = item.id; }}
					onclick={() => onItemClick(item)}
					onkeydown={onItemKeydown}
				>
					{item.label}
				</button>
			{/each}
		</div>
	{/if}
</div>

<style>
	.menu-root {
		position: relative;
		display: inline-flex;
	}
	.menu-trigger {
		display: inline-flex;
		align-items: center;
		gap: calc(var(--space-1) + var(--space-0-5));
		height: var(--control-height); /* kit default control height */
		padding: 0 calc(var(--space-2) + var(--space-0-5));
		background: transparent;
		border: none;
		border-radius: var(--radius-sm); /* 4px */
		cursor: pointer;
		font-family: var(--font-sans);
		font-size: var(--text-sm); /* 13px */
		color: var(--text-primary);
		transition: background var(--duration-fast) var(--ease-out);
	}
	.menu-trigger:hover {
		background: var(--surface-hover);
	}
	.menu-trigger:active {
		background: var(--surface-pressed);
	}
	.menu-trigger:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.menu {
		position: absolute;
		top: calc(100% + var(--space-1));
		left: 0;
		z-index: 50;
		min-width: var(--menu-min-width);
		display: flex;
		flex-direction: column;
		padding: var(--space-1);
		background: var(--surface-raised);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md); /* 6px */
		box-shadow: var(--shadow-md);
	}
	.menu--end {
		left: auto;
		right: 0;
	}
	.menu__item {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		height: var(--sidebar-item-height); /* fixed 30px row */
		padding: 0 var(--space-2);
		background: transparent;
		border: none;
		cursor: pointer;
		text-align: left;
		font-family: var(--font-sans);
		font-size: var(--text-sm); /* 13px */
		color: var(--text-primary);
		border-radius: var(--radius-sm); /* 4px */
	}
	.menu__item:hover {
		background: var(--surface-hover);
	}
	.menu__item:active {
		background: var(--surface-pressed);
	}
	.menu__item:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		background: var(--surface-hover);
	}
	.menu__item--destructive {
		color: var(--danger-fg);
	}
	.menu__item--destructive:hover,
	.menu__item--destructive:focus-visible {
		background: var(--danger-bg);
	}
	.menu__item--destructive:active {
		background: var(--danger-solid);
		color: var(--text-inverse);
	}

	@media (forced-colors: active) {
		.menu-trigger {
			border: 1px solid ButtonBorder;
			background: ButtonFace;
			color: ButtonText;
		}
		.menu-trigger:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.menu {
			border-color: ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
		.menu__item {
			background: Canvas;
			color: CanvasText;
		}
		.menu__item:hover,
		.menu__item:focus-visible {
			forced-color-adjust: none;
			background: Highlight;
			color: HighlightText;
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.menu__item--destructive {
			color: CanvasText;
		}
	}
</style>
