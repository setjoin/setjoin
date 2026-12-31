<!--
	Drawer — shared right-anchored side-panel primitive (DESIGN_PATTERNS.md §3.1–3.2).
	Supports `inline` (non-blocking Wide push pane), `overlay` (scrim + focusTrap
	dialog), and `responsive` (default: inline >=1280px, overlay <=1279px, full-sheet
	100vw at <=767px). Overlay instances register on the shared focusTrap stack so
	nested Drawer + Dialog share one Escape stack and restore focus cleanly.
-->
<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { focusTrap } from '$lib/actions/focusTrap';
	import { t } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';
	import IconButton from './IconButton.svelte';
	import type { DrawerMode, DrawerSize } from './types';

	let {
		open = false,
		title,
		ariaLabel,
		size = 'compact',
		mode = 'responsive',
		lightDismiss = true,
		onClose,
		headerActions,
		children,
		footer,
		class: className = '',
	}: {
		open?: boolean;
		title: string;
		ariaLabel?: string;
		size?: DrawerSize;
		/** Presentation mode. Defaults to `'responsive'` (inline >=1280px, overlay <=1279px). */
		mode?: DrawerMode;
		/** In overlay mode, clicking the scrim dismisses the drawer (default true). */
		lightDismiss?: boolean;
		onClose?: () => void;
		headerActions?: Snippet;
		children: Snippet;
		footer?: Snippet;
		class?: string;
	} = $props();

	const uid = $props.id();
	const titleId = `${uid}-title`;
	const labelOverride = $derived(ariaLabel?.trim() || undefined);
	const OVERLAY_MEDIA_QUERY = '(max-width: 1279px)';

	function readNarrowViewport(): boolean {
		if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
			return false;
		}
		return window.matchMedia(OVERLAY_MEDIA_QUERY).matches;
	}

	let isNarrowViewport = $state(readNarrowViewport());

	$effect(() => {
		if (mode !== 'responsive') return;
		if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
			isNarrowViewport = false;
			return;
		}
		const query = window.matchMedia(OVERLAY_MEDIA_QUERY);
		isNarrowViewport = query.matches;
		function onChange(e: MediaQueryListEvent) {
			isNarrowViewport = e.matches;
		}
		query.addEventListener?.('change', onChange);
		return () => {
			query.removeEventListener?.('change', onChange);
		};
	});

	let effectiveMode = $derived<'inline' | 'overlay'>(
		mode === 'responsive' ? (isNarrowViewport ? 'overlay' : 'inline') : mode
	);
	let isOverlay = $derived(effectiveMode === 'overlay');

	function handleScrimClick() {
		if (lightDismiss) onClose?.();
	}
</script>

{#snippet drawerContent()}
	<header class="sj-drawer__head">
		<span class="sj-drawer__title" id={titleId}>{title}</span>
		{#if headerActions || onClose}
			<div class="sj-drawer__head-actions">
				{#if headerActions}
					{@render headerActions()}
				{/if}
				{#if onClose}
					<IconButton label={t('common.close')} onclick={() => onClose?.()}>
						<Icon name="X" size={16} strokeWidth={1.75} />
					</IconButton>
				{/if}
			</div>
		{/if}
	</header>
	<!-- Keyboard users need a focus target to scroll the drawer body even when it has no controls. -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="sj-drawer__body" role="region" aria-label={labelOverride ?? title} tabindex="0">
		{@render children()}
	</div>
	{#if footer}
		<footer class="sj-drawer__footer">{@render footer()}</footer>
	{/if}
{/snippet}

{#if open}
	{#if isOverlay}
		<div class="sj-drawer-scrim" aria-hidden="true" onclick={handleScrimClick}></div>
		<div
			class="sj-drawer sj-drawer--{size} sj-drawer--overlay {className}"
			data-drawer-size={size}
			data-drawer-mode="overlay"
			role="dialog"
			aria-modal="true"
			aria-label={labelOverride}
			aria-labelledby={labelOverride ? undefined : titleId}
			tabindex="-1"
			use:focusTrap={{ onEscape: () => onClose?.() }}
		>
			{@render drawerContent()}
		</div>
	{:else}
		<aside
			class="sj-drawer sj-drawer--{size} sj-drawer--inline {className}"
			data-drawer-size={size}
			data-drawer-mode="inline"
			aria-label={labelOverride ?? title}
		>
			{@render drawerContent()}
		</aside>
	{/if}
{/if}

<style>
	.sj-drawer-scrim {
		position: fixed;
		inset: 0;
		background: var(--scrim);
		z-index: var(--z-drawer);
		animation: sj-drawer-fade var(--duration-fast) var(--ease-out);
	}

	.sj-drawer {
		display: flex;
		flex-direction: column;
		min-height: 0;
		max-width: 100%;
		background: var(--surface-card);
		color: var(--text-primary);
		border-left: 1px solid var(--border-default);
		font-family: var(--font-sans);
		overflow: hidden;
		outline: none;
	}

	.sj-drawer--compact {
		width: var(--drawer-width-compact);
	}

	.sj-drawer--wide {
		width: var(--drawer-width-wide);
	}

	.sj-drawer--inline {
		flex: 0 0 auto;
		align-self: stretch;
	}

	.sj-drawer--overlay {
		position: fixed;
		top: 0;
		right: 0;
		bottom: 0;
		z-index: var(--z-drawer);
		box-shadow: var(--shadow-lg);
		animation: sj-drawer-fade var(--duration-fast) var(--ease-out);
	}

	.sj-drawer__head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		border-bottom: 1px solid var(--border-subtle);
		flex: 0 0 auto;
	}

	.sj-drawer__title {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.sj-drawer__head-actions {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		flex: 0 0 auto;
	}

	.sj-drawer__body {
		flex: 1 1 auto;
		min-height: 0;
		overflow-y: auto;
		overflow-wrap: anywhere;
		padding: var(--space-3) var(--space-4);
	}

	.sj-drawer__body:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-drawer__footer {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		border-top: 1px solid var(--border-subtle);
		background: var(--surface-sidebar);
		flex: 0 0 auto;
	}

	@keyframes sj-drawer-fade {
		from {
			opacity: 0;
		}
		to {
			opacity: 1;
		}
	}

	@media (max-width: 767px) {
		.sj-drawer,
		.sj-drawer--compact,
		.sj-drawer--wide {
			width: 100vw;
			max-width: 100vw;
			border-left: none;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-drawer-scrim,
		.sj-drawer {
			animation: none;
		}
	}

	@media (forced-colors: active) {
		.sj-drawer {
			background: Canvas;
			color: CanvasText;
			border-left: 1px solid ButtonBorder;
		}

		.sj-drawer:focus-visible,
		.sj-drawer__body:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}

		.sj-drawer__head,
		.sj-drawer__footer {
			border-color: ButtonBorder;
		}
	}

	@media (forced-colors: active) and (max-width: 767px) {
		.sj-drawer {
			border: 1px solid ButtonBorder;
		}
	}
</style>
