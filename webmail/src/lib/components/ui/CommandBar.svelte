<!--
	CommandBar — single-Tab-stop roving toolbar with deterministic priority-based
	overflow into Menu and at most one primary button per visible bar.
-->
<svelte:options runes={true} />

<script lang="ts">
	import { t } from '$lib/i18n';
	import Button from './Button.svelte';
	import IconButton from './IconButton.svelte';
	import Menu, { type MenuItem } from './Menu.svelte';
	import SplitButton from './SplitButton.svelte';
	import {
		nextToolbarIndex,
		partitionCommandItems,
		type CommandBarItem,
		type CommandBarItemKind
	} from './commandBar';

	interface Props {
		items: CommandBarItem[];
		/** Accessible name for role="toolbar". */
		label: string;
		/** Button/IconButton height: 'sm' (26px, default for toolbars) or 'md' (32px). */
		size?: 'sm' | 'md';
		/** Optional deterministic available-width override (useful in unit tests). */
		maxVisibleWidth?: number;
		/** Optional extra items rendered directly in the trailing overflow Menu. */
		overflowItems?: CommandBarItem[];
		/** Accessible label for the trailing overflow Menu trigger. */
		overflowLabel?: string;
		/** Optional CSS class on the toolbar root. */
		class?: string;
	}

	let {
		items,
		label,
		size = 'sm',
		maxVisibleWidth,
		overflowItems = [],
		overflowLabel,
		class: className = ''
	}: Props = $props();

	const OVERFLOW_ENTRY_ID = Symbol('overflow');
	type NavId = string | symbol;
	const MENU_TRIGGER = 'button[aria-haspopup="menu"]';

	let toolbarEl = $state<HTMLDivElement | null>(null);
	let measuredWidth = $state(0);
	let measuredSlotWidths = $state<Record<string, number>>({});
	let lastSlotWidths: Record<string, number> = {};
	let active = $state<{ id: NavId; splitTrigger: boolean } | null>(null);
	let slotEls = $state<Record<NavId, HTMLElement | null>>({});

	const resolvedOverflowLabel = $derived(overflowLabel ?? t('commandBar.moreActions'));
	const effectiveWidth = $derived(
		maxVisibleWidth !== undefined
			? maxVisibleWidth
			: measuredWidth > 0
				? measuredWidth
				: Number.POSITIVE_INFINITY
	);

	function hasOverflowAction(item: CommandBarItem) {
		return item.kind !== 'separator' && (item.kind !== 'menu' || !!item.menuItems?.length);
	}

	const staticOverflow = $derived(overflowItems.filter(hasOverflowAction));
	const toolbarItems = $derived(items.filter((item) => item.kind === 'separator' || hasOverflowAction(item)));
	const partitioned = $derived(
		partitionCommandItems(toolbarItems, effectiveWidth, {
			gap: 4,
			overflowButtonWidth: 32,
			hasStaticOverflow: staticOverflow.length > 0,
			measuredWidths: measuredSlotWidths
		})
	);

	const visibleItems = $derived(partitioned.visible);
	const allOverflowItems = $derived([
		...partitioned.overflow.map((item) => ({ item, key: `toolbar:${item.id}` })),
		...staticOverflow.map((item) => ({ item, key: `overflow:${item.id}` }))
	]);
	const hasOverflow = $derived(allOverflowItems.length > 0);
	const firstEndAlignIndex = $derived(visibleItems.findIndex((item) => item.align === 'end'));

	interface NavEntry {
		id: NavId;
		kind: CommandBarItemKind;
		disabled?: boolean;
		splitTrigger: boolean;
	}

	const navEntries = $derived.by<NavEntry[]>(() => {
		const entries: NavEntry[] = [];
		for (const item of visibleItems) {
			const { id, kind = 'button', disabled } = item;
			entries.push({ id, kind, disabled, splitTrigger: false });
			if (kind === 'split' && item.splitItems?.length) {
				entries.push({ id, kind, disabled, splitTrigger: true });
			}
		}
		if (hasOverflow) {
			entries.push({ id: OVERFLOW_ENTRY_ID, kind: 'menu', splitTrigger: false });
		}
		return entries;
	});

	const activeNavIndex = $derived.by(() => {
		if (active) {
			const { id, splitTrigger } = active;
			const idx = navEntries.findIndex(
				(e) => e.id === id && e.splitTrigger === splitTrigger && e.kind !== 'separator' && !e.disabled
			);
			if (idx !== -1) return idx;
		}
		return nextToolbarIndex(-1, 'ArrowRight', navEntries);
	});
	const activeEntry = $derived(navEntries[activeNavIndex]);

	const overflowMenuEntries = $derived.by(() => {
		const entries: Array<{
			menuItem: MenuItem;
			run: () => void;
		}> = [];
		// Tuple keys keep top-level and nested actions distinct even if IDs contain delimiters.
		for (const { item, key } of allOverflowItems) {
			if (item.kind === 'menu') {
				for (const sub of item.menuItems ?? []) {
					entries.push({
						menuItem: {
							id: JSON.stringify([key, sub.id]),
							label: sub.label,
							destructive: sub.destructive,
							disabled: item.disabled || sub.disabled
						},
						run: () => item.onMenuSelect?.(sub.id)
					});
				}
			} else if (item.kind === 'split') {
				entries.push({
					menuItem: {
						id: JSON.stringify([key]),
						label: item.label,
						destructive: item.destructive,
						disabled: item.disabled
					},
					run: () => item.onclick?.()
				});
				for (const sub of item.splitItems ?? []) {
					entries.push({
						menuItem: {
							id: JSON.stringify([key, sub.id]),
							label: sub.label,
							destructive: sub.destructive,
							disabled: item.disabled || sub.disabled
						},
						run: () => item.onSplitSelect?.(sub.id)
					});
				}
			} else {
				entries.push({
					menuItem: {
						id: JSON.stringify([key]),
						label: item.label,
						destructive: item.destructive,
						disabled: item.disabled
					},
					run: () => item.onclick?.()
				});
			}
		}
		return entries;
	});

	const overflowMenuItems = $derived<MenuItem[]>(
		overflowMenuEntries.map((entry) => entry.menuItem)
	);

	function handleOverflowSelect(selectedId: string) {
		const match = overflowMenuEntries.find((entry) => entry.menuItem.id === selectedId);
		match?.run();
	}

	function focusSlotButton(entry: NavEntry) {
		const selector = entry.splitTrigger ? MENU_TRIGGER : 'button:not([disabled])';
		slotEls[entry.id]?.querySelector<HTMLButtonElement>(selector)?.focus();
	}

	function ownsTarget(target: EventTarget | null): target is HTMLButtonElement {
		return (
			target instanceof HTMLButtonElement &&
			target.closest('.sj-cmdbar__slot')?.firstElementChild?.contains(target) === true &&
			target.closest('[role="toolbar"], [role="menu"], [role="dialog"]') === toolbarEl
		);
	}

	function handleToolbarKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.altKey || e.ctrlKey || e.metaKey) return;
		if (!ownsTarget(e.target)) return;

		if (
			e.key !== 'ArrowRight' &&
			e.key !== 'ArrowLeft' &&
			e.key !== 'Home' &&
			e.key !== 'End'
		) {
			return;
		}

		const nextIdx = nextToolbarIndex(activeNavIndex, e.key, navEntries);
		if (nextIdx === -1) return;

		e.preventDefault();
		focusSlotButton(navEntries[nextIdx]);
	}

	function recordSlotFocus(id: NavId, event: FocusEvent, split = false) {
		if (!ownsTarget(event.target)) return;
		active = { id, splitTrigger: split && event.target.matches(MENU_TRIGGER) };
	}

	$effect(() => {
		const el = toolbarEl;
		if (!el) return;

		function measure() {
			if (!el) return;
			const w = el.clientWidth;
			if (w > 0) measuredWidth = w;

			const nextSlots: Record<string, number> = { ...lastSlotWidths };
			let changed = false;
			for (const item of items) {
				const slot = slotEls[item.id];
				const sw = slot?.offsetWidth ?? 0;
				if (sw > 0 && nextSlots[item.id] !== sw) {
					nextSlots[item.id] = sw;
					changed = true;
				}
			}
			if (changed) {
				lastSlotWidths = nextSlots;
				measuredSlotWidths = nextSlots;
			}
		}

		measure();
		let ro: ResizeObserver | undefined;
		if (typeof ResizeObserver !== 'undefined') {
			ro = new ResizeObserver((entries) => {
				const rectW = entries[0]?.contentRect?.width ?? 0;
				const w = rectW > 0 ? Math.round(rectW) : el.clientWidth;
				if (w > 0) measuredWidth = w;
				measure();
			});
			ro.observe(el);
		}
		window.addEventListener('resize', measure);
		return () => {
			ro?.disconnect();
			window.removeEventListener('resize', measure);
		};
	});
</script>

<!-- Roving tabindex places tabindex="0" on the active toolbar item rather than the role="toolbar" container (DESIGN_PATTERNS.md §3.3). -->
<!-- svelte-ignore a11y_interactive_supports_focus -->
<div
	bind:this={toolbarEl}
	role="toolbar"
	aria-label={label}
	class="sj-cmdbar {className}"
	onkeydown={handleToolbarKeydown}
>
	{#each visibleItems as item, idx (item.id)}
		{#if idx === firstEndAlignIndex}
			<div class="sj-cmdbar__spacer" aria-hidden="true"></div>
		{/if}
		{#if item.kind === 'separator'}
			<span
				class="sj-cmdbar__separator"
				role="separator"
				aria-orientation="vertical"
			></span>
		{:else}
			{@const isTabStop = activeEntry?.id === item.id}
			<span
				class="sj-cmdbar__slot"
				bind:this={slotEls[item.id]}
				onfocusin={(event) => recordSlotFocus(item.id, event, item.kind === 'split')}
			>
				{#if item.kind === 'icon'}
					<IconButton
						label={item.label}
						tooltip={item.tooltip}
						shortcut={item.shortcut}
						{size}
						active={item.active}
						disabled={item.disabled}
						tabindex={isTabStop ? 0 : -1}
						aria-pressed={item.active}
						aria-expanded={item.popover ? !!item.expanded : undefined}
						onclick={item.onclick}
					>
						{#if item.icon}{@render item.icon()}{/if}
					</IconButton>
					{#if item.popover}{@render item.popover()}{/if}
				{:else if item.kind === 'menu'}
					<Menu
						items={item.menuItems ?? []}
						onSelect={item.onMenuSelect}
						label={item.label}
						align={item.align ?? 'start'}
						disabled={item.disabled}
						triggerTabIndex={isTabStop ? 0 : -1}
						triggerClass="sj-cmdbar__menu-trigger"
					>
						{#snippet children()}
							{#if item.icon}{@render item.icon()}{:else}{item.label}{/if}
						{/snippet}
					</Menu>
				{:else if item.kind === 'split'}
					<SplitButton
						label={item.label}
						menuLabel={item.menuLabel}
						items={item.splitItems ?? []}
						variant={item.variant === 'primary' ? 'primary' : 'secondary'}
						{size}
						icon={item.icon}
						tooltip={item.tooltip}
						align={item.align ?? 'start'}
						disabled={item.disabled}
						primaryTabIndex={isTabStop && !activeEntry.splitTrigger ? 0 : -1}
						triggerTabIndex={isTabStop && activeEntry.splitTrigger ? 0 : -1}
						onclick={item.onclick}
						onSelect={item.onSplitSelect}
					/>
				{:else}
					<Button
						variant={item.variant ?? 'secondary'}
						{size}
						disabled={item.disabled}
						icon={item.icon}
						tabindex={isTabStop ? 0 : -1}
						aria-pressed={item.active !== undefined ? item.active : undefined}
						onclick={item.onclick}
					>
						{item.label}
					</Button>
				{/if}
			</span>
		{/if}
	{/each}

	{#if hasOverflow}
		{@const overflowTabStop = activeEntry?.id === OVERFLOW_ENTRY_ID}
		{#if firstEndAlignIndex === -1}
			<div class="sj-cmdbar__spacer" aria-hidden="true"></div>
		{/if}
		<span
			class="sj-cmdbar__slot sj-cmdbar__overflow"
			bind:this={slotEls[OVERFLOW_ENTRY_ID]}
			onfocusin={(event) => recordSlotFocus(OVERFLOW_ENTRY_ID, event)}
		>
			<Menu
				items={overflowMenuItems}
				onSelect={handleOverflowSelect}
				label={resolvedOverflowLabel}
				align="end"
				triggerTabIndex={overflowTabStop ? 0 : -1}
				triggerClass="sj-cmdbar__overflow-trigger"
			>
				{#snippet children()}
					<svg
						width="16"
						height="16"
						viewBox="0 0 16 16"
						fill="currentColor"
						aria-hidden="true"
					>
						<circle cx="3.5" cy="8" r="1.25" />
						<circle cx="8" cy="8" r="1.25" />
						<circle cx="12.5" cy="8" r="1.25" />
					</svg>
				{/snippet}
			</Menu>
			{#each allOverflowItems as { item, key } (key)}
				{#if item.popover}{@render item.popover()}{/if}
			{/each}
		</span>
	{/if}
</div>

<style>
	.sj-cmdbar {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		min-width: 0;
		width: 100%;
	}

	.sj-cmdbar__slot {
		position: relative;
		display: inline-flex;
		align-items: center;
		flex: none;
	}

	.sj-cmdbar__spacer {
		flex: 1;
		min-width: 0;
	}

	.sj-cmdbar__separator {
		width: 1px;
		height: var(--space-4);
		background: var(--border-default);
		margin: 0 var(--space-1);
		flex: none;
	}

	.sj-cmdbar :global(.sj-cmdbar__menu-trigger),
	.sj-cmdbar :global(.sj-cmdbar__overflow-trigger) {
		height: var(--control-height-sm);
		padding: 0 var(--space-1);
		color: var(--text-secondary);
	}

	.sj-cmdbar :global(.sj-cmdbar__menu-trigger:hover),
	.sj-cmdbar :global(.sj-cmdbar__overflow-trigger:hover) {
		color: var(--text-primary);
	}

	@media (forced-colors: active) {
		.sj-cmdbar {
			border-color: ButtonBorder;
		}
		.sj-cmdbar__separator {
			background: ButtonBorder;
		}
		.sj-cmdbar :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
