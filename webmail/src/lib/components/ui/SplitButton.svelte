<!--
	SplitButton — pairs a primary action button and an attached dropdown menu
	trigger button sharing control height, a 1px divider, and independent focus rings.
-->
<svelte:options runes={true} />

<script lang="ts" module>
	import type { MenuOption } from './menuNav';
	export type SplitButtonItem = MenuOption;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import type { Snippet } from 'svelte';
	import type { ButtonSize } from './types';
	import { t } from '$lib/i18n';
	import { registerEscapeLayer } from '$lib/actions/focusTrap';
	import { enabledMenuIndices, nextEnabledMenuIndex } from './menuNav';
	import Tooltip from './Tooltip.svelte';

	interface Props {
		/** Primary button text (or accessible name when iconOnly is true). */
		label: string;
		/** Optional aria-label override on the primary action button. */
		primaryLabel?: string;
		/** Accessible label for the attached chevron menu trigger. Defaults to localized "More options". */
		menuLabel?: string;
		/** Dropdown menu items. */
		items: SplitButtonItem[];
		/** Visual variant matching Button: 'primary' (default) or 'secondary'. */
		variant?: 'primary' | 'secondary';
		/** Shared control height: sm=26px, md=32px (default), lg=40px. */
		size?: ButtonSize;
		/** Optional leading icon snippet inside the primary button. */
		icon?: Snippet;
		/** Render only the icon inside the primary button, keeping `label` as accessible name + tooltip. */
		iconOnly?: boolean;
		/** Optional tooltip text for the primary button (falls back to `label` when iconOnly). */
		tooltip?: string;
		/** Popover horizontal alignment. Default 'start'. */
		align?: 'start' | 'end';
		/** Disables both primary action and menu trigger. */
		disabled?: boolean;
		/** Primary action click handler. */
		onclick?: () => void;
		/** Dropdown item selection handler. */
		onSelect?: (id: string) => void;
		/** Optional additional CSS classes on root wrapper. */
		class?: string;
		/** Optional tabindex override on the primary/trigger buttons (used by CommandBar roving focus). */
		primaryTabIndex?: number;
		triggerTabIndex?: number;
	}

	let {
		label,
		primaryLabel,
		menuLabel,
		items,
		variant = 'primary',
		size = 'md',
		icon,
		iconOnly = false,
		tooltip,
		align = 'start',
		disabled = false,
		onclick,
		onSelect,
		class: className = '',
		primaryTabIndex,
		triggerTabIndex
	}: Props = $props();

	let open = $state(false);
	let activeId = $state<string>();
	const activeIndex = $derived(items.findIndex((item) => item.id === activeId && !item.disabled));
	let root = $state<HTMLDivElement | null>(null);
	let triggerEl = $state<HTMLButtonElement | null>(null);
	let itemEls = $state<HTMLButtonElement[]>([]);

	const resolvedMenuLabel = $derived(menuLabel ?? t('splitButton.moreOptions'));
	const primaryAriaLabel = $derived(primaryLabel ?? (iconOnly ? label : undefined));
	const resolvedTooltip = $derived(tooltip ?? (iconOnly ? label : ''));
	const menuDisabled = $derived(disabled || items.length === 0);

	function focusEnabledIndex(targetIdx: number) {
		const enabled = enabledMenuIndices(items);
		if (enabled.length === 0) return;
		const resolved = enabled.includes(targetIdx) ? targetIdx : enabled[0];
		activeId = items[resolved].id;
		itemEls[resolved]?.focus();
	}

	async function openMenu(fromEnd: boolean) {
		if (menuDisabled) return;
		const idx = nextEnabledMenuIndex(items, -1, fromEnd ? 'End' : 'Home');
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

	function handlePrimaryClick() {
		if (disabled) return;
		close(false);
		onclick?.();
	}

	function handleTriggerClick() {
		if (menuDisabled) return;
		if (open) close(true);
		else void openMenu(false);
	}

	function handleTriggerKeydown(e: KeyboardEvent) {
		if (menuDisabled || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.altKey || e.ctrlKey || e.metaKey) return;
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			void openMenu(false);
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			void openMenu(true);
		}
	}

	function handleItemKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
			if (e.altKey || e.ctrlKey || e.metaKey) return;
			e.preventDefault();
			focusEnabledIndex(nextEnabledMenuIndex(items, activeIndex, e.key));
		} else if (e.key === 'Tab') {
			open = false;
		}
	}

	function handleItemClick(item: SplitButtonItem) {
		if (disabled || item.disabled) return;
		onSelect?.(item.id);
		close(true);
	}

	$effect(() => {
		if (open && (menuDisabled || activeIndex === -1)) close(!menuDisabled);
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

<div
	bind:this={root}
	class="sj-splitbtn {className}"
	class:sj-splitbtn--primary={variant === 'primary'}
	class:sj-splitbtn--secondary={variant === 'secondary'}
	class:sj-splitbtn--sm={size === 'sm'}
	class:sj-splitbtn--md={size === 'md'}
	class:sj-splitbtn--lg={size === 'lg'}
	class:sj-splitbtn--disabled={disabled}
>
	<Tooltip text={resolvedTooltip}>
		<button
			type="button"
			class="sj-splitbtn__primary"
			class:sj-splitbtn__primary--icon-only={iconOnly}
			{disabled}
			tabindex={primaryTabIndex}
			aria-label={primaryAriaLabel}
			onclick={handlePrimaryClick}
		>
			{#if icon}<span class="sj-splitbtn__icon">{@render icon()}</span>{/if}
			{#if !iconOnly}<span class="sj-splitbtn__label">{label}</span>{/if}
		</button>
	</Tooltip>
	<span class="sj-splitbtn__divider" aria-hidden="true"></span>
	<button
		type="button"
		class="sj-splitbtn__trigger"
		bind:this={triggerEl}
		disabled={menuDisabled}
		tabindex={triggerTabIndex}
		aria-haspopup="menu"
		aria-expanded={open}
		aria-label={resolvedMenuLabel}
		onclick={handleTriggerClick}
		onkeydown={handleTriggerKeydown}
	>
		<svg
			width="12"
			height="12"
			viewBox="0 0 12 12"
			fill="none"
			stroke="currentColor"
			stroke-width="1.75"
			stroke-linecap="round"
			stroke-linejoin="round"
			aria-hidden="true"
		>
			<path d="M3 4.5 6 7.5 9 4.5" />
		</svg>
	</button>

	{#if open}
		<div
			class="sj-splitbtn__menu"
			class:sj-splitbtn__menu--end={align === 'end'}
			role="menu"
			aria-label={resolvedMenuLabel}
		>
			{#each items as item, i (item.id)}
				<button
					type="button"
					role="menuitem"
					class="sj-splitbtn__menuitem"
					class:sj-splitbtn__menuitem--destructive={item.destructive}
					disabled={item.disabled}
					tabindex={i === activeIndex ? 0 : -1}
					bind:this={itemEls[i]}
					onfocus={() => { activeId = item.id; }}
					onclick={() => handleItemClick(item)}
					onkeydown={handleItemKeydown}
				>
					{item.label}
				</button>
			{/each}
		</div>
	{/if}
</div>

<style>
	.sj-splitbtn {
		position: relative;
		display: inline-flex;
		align-items: stretch;
		border-radius: var(--radius-sm);
	}

	.sj-splitbtn__primary,
	.sj-splitbtn__trigger {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		font-family: var(--font-sans);
		font-weight: var(--weight-medium);
		white-space: nowrap;
		border: 1px solid transparent;
		cursor: pointer;
		transition:
			background var(--duration-fast) var(--ease-out),
			border-color var(--duration-fast) var(--ease-out),
			color var(--duration-fast) var(--ease-out),
			opacity var(--duration-base) var(--ease-out);
	}

	.sj-splitbtn__primary {
		gap: var(--space-1);
		border-radius: var(--radius-sm) 0 0 var(--radius-sm);
	}

	.sj-splitbtn__trigger {
		width: var(--space-6);
		padding: 0;
		border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
		flex: none;
	}

	.sj-splitbtn__divider {
		width: 1px;
		flex: none;
		align-self: stretch;
	}

	.sj-splitbtn--sm .sj-splitbtn__primary,
	.sj-splitbtn--sm .sj-splitbtn__trigger {
		height: var(--control-height-sm);
	}
	.sj-splitbtn--sm .sj-splitbtn__primary {
		padding: 0 var(--space-2);
		font-size: var(--text-xs);
	}
	.sj-splitbtn--sm .sj-splitbtn__primary--icon-only {
		width: var(--control-height-sm);
		padding: 0;
	}

	.sj-splitbtn--md .sj-splitbtn__primary,
	.sj-splitbtn--md .sj-splitbtn__trigger {
		height: var(--control-height);
	}
	.sj-splitbtn--md .sj-splitbtn__primary {
		padding: 0 var(--space-3);
		font-size: var(--text-sm);
	}
	.sj-splitbtn--md .sj-splitbtn__primary--icon-only {
		width: var(--control-height);
		padding: 0;
	}

	.sj-splitbtn--lg .sj-splitbtn__primary,
	.sj-splitbtn--lg .sj-splitbtn__trigger {
		height: var(--control-height-lg);
	}
	.sj-splitbtn--lg .sj-splitbtn__primary {
		padding: 0 var(--space-4);
		font-size: var(--text-md);
		gap: var(--space-2);
	}
	.sj-splitbtn--lg .sj-splitbtn__trigger {
		width: var(--space-8);
	}
	.sj-splitbtn--lg .sj-splitbtn__primary--icon-only {
		width: var(--control-height-lg);
		padding: 0;
	}

	/* Primary variant */
	.sj-splitbtn--primary .sj-splitbtn__primary,
	.sj-splitbtn--primary .sj-splitbtn__trigger {
		background: var(--accent);
		color: var(--text-inverse);
	}
	.sj-splitbtn--primary .sj-splitbtn__primary:hover:not(:disabled),
	.sj-splitbtn--primary .sj-splitbtn__trigger:hover:not(:disabled) {
		background: var(--accent-solid-hover);
	}
	.sj-splitbtn--primary .sj-splitbtn__primary:active:not(:disabled),
	.sj-splitbtn--primary .sj-splitbtn__trigger:active:not(:disabled) {
		background: var(--accent-solid-active);
	}
	.sj-splitbtn--primary .sj-splitbtn__divider {
		background: var(--accent-solid-active);
	}

	/* Secondary variant */
	.sj-splitbtn--secondary .sj-splitbtn__primary,
	.sj-splitbtn--secondary .sj-splitbtn__trigger {
		background: var(--surface-card);
		color: var(--text-primary);
		border-color: var(--border-default);
		box-shadow: var(--shadow-xs);
	}
	.sj-splitbtn--secondary .sj-splitbtn__primary {
		border-right: none;
	}
	.sj-splitbtn--secondary .sj-splitbtn__trigger {
		border-left: none;
	}
	.sj-splitbtn--secondary .sj-splitbtn__divider {
		background: var(--border-default);
	}
	.sj-splitbtn--secondary .sj-splitbtn__primary:hover:not(:disabled),
	.sj-splitbtn--secondary .sj-splitbtn__trigger:hover:not(:disabled) {
		background: var(--surface-hover);
		border-color: var(--border-hover);
	}
	.sj-splitbtn--secondary .sj-splitbtn__primary:active:not(:disabled),
	.sj-splitbtn--secondary .sj-splitbtn__trigger:active:not(:disabled) {
		background: var(--surface-pressed);
		border-color: var(--border-active);
	}

	.sj-splitbtn__primary:focus-visible,
	.sj-splitbtn__trigger:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		position: relative;
		z-index: 1;
	}

	.sj-splitbtn__primary:disabled,
	.sj-splitbtn__trigger:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}

	.sj-splitbtn__icon {
		display: inline-flex;
		flex: none;
	}

	/* Dropdown menu */
	.sj-splitbtn__menu {
		position: absolute;
		top: calc(100% + var(--space-1));
		left: 0;
		z-index: var(--z-popover);
		min-width: calc(var(--space-16) * 2 + var(--space-8));
		display: flex;
		flex-direction: column;
		padding: var(--space-1);
		background: var(--surface-raised);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		box-shadow: var(--shadow-md);
	}

	.sj-splitbtn__menu--end {
		left: auto;
		right: 0;
	}

	.sj-splitbtn__menuitem {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		min-height: var(--sidebar-item-height);
		padding: 0 var(--space-2);
		background: transparent;
		border: none;
		border-radius: var(--radius-sm);
		cursor: pointer;
		text-align: left;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
		white-space: nowrap;
	}

	.sj-splitbtn__menuitem:hover:not(:disabled) {
		background: var(--surface-hover);
	}
	.sj-splitbtn__menuitem:active:not(:disabled) {
		background: var(--surface-pressed);
	}
	.sj-splitbtn__menuitem:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		background: var(--surface-hover);
	}
	.sj-splitbtn__menuitem:disabled {
		color: var(--text-disabled);
		cursor: not-allowed;
	}
	.sj-splitbtn__menuitem--destructive {
		color: var(--danger-fg);
	}
	.sj-splitbtn__menuitem--destructive:hover:not(:disabled),
	.sj-splitbtn__menuitem--destructive:focus-visible {
		background: var(--danger-bg);
	}
	.sj-splitbtn__menuitem--destructive:active:not(:disabled) {
		background: var(--danger-solid);
		color: var(--text-inverse);
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-splitbtn__primary,
		.sj-splitbtn__trigger {
			transition: none;
		}
	}

	@media (forced-colors: active) {
		.sj-splitbtn__primary,
		.sj-splitbtn__trigger {
			border: 1px solid ButtonBorder;
			background: ButtonFace;
			color: ButtonText;
		}
		.sj-splitbtn__divider {
			background: ButtonBorder;
		}
		.sj-splitbtn__primary:focus-visible,
		.sj-splitbtn__trigger:focus-visible,
		.sj-splitbtn__menuitem:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.sj-splitbtn__primary:disabled,
		.sj-splitbtn__trigger:disabled,
		.sj-splitbtn__menuitem:disabled {
			color: GrayText;
			border-color: GrayText;
		}
		.sj-splitbtn__menu {
			border: 1px solid ButtonBorder;
			background: Canvas;
		}
		.sj-splitbtn__menuitem:hover:not(:disabled),
		.sj-splitbtn__menuitem:focus-visible {
			background: Highlight;
			color: HighlightText;
		}
	}
</style>
