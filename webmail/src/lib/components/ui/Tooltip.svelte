<!-- webmail/src/lib/components/ui/Tooltip.svelte -->
<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { computeTooltipPosition } from './tooltipPosition';

	interface Props {
		text: string;
		shortcut?: string;
		class?: string;
		children: Snippet;
	}

	let { text, shortcut, class: className = '', children }: Props = $props();

	const CLOSE_GRACE_MS = 150;
	const uid = $props.id();
	const tipId = `${uid}-tip`;

	let visible = $state(false);
	let placement = $state<'above' | 'below'>('above');
	let coords = $state<{ top: number; left: number }>({ top: 0, left: 0 });
	let wrap = $state<HTMLSpanElement | null>(null);
	let tipEl = $state<HTMLDivElement | null>(null);
	let showTimer: ReturnType<typeof setTimeout> | undefined;
	let hideTimer: ReturnType<typeof setTimeout> | undefined;

	function clearShowTimer() {
		clearTimeout(showTimer);
		showTimer = undefined;
	}

	function clearHideTimer() {
		clearTimeout(hideTimer);
		hideTimer = undefined;
	}

	function show(immediate: boolean) {
		if (!text.trim()) return;
		clearHideTimer();
		clearShowTimer();
		if (immediate) visible = true;
		else showTimer = setTimeout(() => (visible = true), 500);
	}

	function scheduleHide() {
		clearShowTimer();
		clearHideTimer();
		if (wrap?.contains(document.activeElement)) return;
		hideTimer = setTimeout(() => {
			visible = false;
		}, CLOSE_GRACE_MS);
	}

	function hideNow() {
		clearShowTimer();
		clearHideTimer();
		visible = false;
	}

	function handleFocusOut(e: FocusEvent) {
		const next = e.relatedTarget as Node | null;
		if (next && (wrap?.contains(next) || tipEl?.contains(next))) return;
		hideNow();
	}

	function updatePosition() {
		if (!visible || !wrap) return;
		const triggerEl = wrap.firstElementChild ?? wrap;
		const rect = triggerEl.getBoundingClientRect();
		const tipWidth = tipEl?.offsetWidth ?? 0;
		const tipHeight = tipEl?.offsetHeight ?? 0;
		const pos = computeTooltipPosition(
			rect,
			{ width: tipWidth, height: tipHeight },
			{ width: window.innerWidth, height: window.innerHeight }
		);
		placement = pos.placement;
		coords = { top: pos.top, left: pos.left };
	}

	// Hide automatically if text becomes empty while open.
	$effect(() => {
		if (!text.trim() && visible) hideNow();
	});

	// Conditional aria-describedby attached ONLY while open, preserving pre-existing IDs.
	$effect(() => {
		if (!visible || !text.trim()) return;
		const el = wrap?.firstElementChild;
		if (!el) return;
		const prev = el.getAttribute('aria-describedby') ?? '';
		const tokens = prev.split(/\s+/).filter(Boolean);
		if (!tokens.includes(tipId)) {
			el.setAttribute('aria-describedby', [...tokens, tipId].join(' '));
		}
		return () => {
			const cur = el.getAttribute('aria-describedby') ?? '';
			const remaining = cur.split(/\s+/).filter((id) => id && id !== tipId);
			if (remaining.length > 0) el.setAttribute('aria-describedby', remaining.join(' '));
			else el.removeAttribute('aria-describedby');
		};
	});

	// While visible: compute fixed viewport-clamped coordinates, track scroll/resize, and listen for Escape.
	$effect(() => {
		if (!visible || !text.trim()) return;
		// Reference tipEl, text, and shortcut so measurement runs after render/content updates.
		void tipEl;
		void text;
		void shortcut;
		updatePosition();

		function onKeydown(e: KeyboardEvent) {
			if (e.key === 'Escape') hideNow();
		}
		function onReposition() {
			updatePosition();
		}
		window.addEventListener('keydown', onKeydown);
		window.addEventListener('resize', onReposition);
		window.addEventListener('scroll', onReposition, true);
		return () => {
			window.removeEventListener('keydown', onKeydown);
			window.removeEventListener('resize', onReposition);
			window.removeEventListener('scroll', onReposition, true);
		};
	});

	// Never leak pending show/hide timers.
	$effect(() => {
		return () => {
			clearShowTimer();
			clearHideTimer();
		};
	});
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<span
	class="tooltip-root {className}"
	bind:this={wrap}
	onmouseenter={() => show(false)}
	onmouseleave={scheduleHide}
	onfocusin={() => show(true)}
	onfocusout={handleFocusOut}
>
	{@render children()}
	{#if visible && text.trim()}
		<div
			class="tooltip"
			id={tipId}
			role="tooltip"
			data-placement={placement}
			style:top="{coords.top}px"
			style:left="{coords.left}px"
			bind:this={tipEl}
			onmouseenter={clearHideTimer}
			onmouseleave={scheduleHide}
		>
			<span class="tooltip__text">{text}</span>
			{#if shortcut}
				<kbd class="tooltip__kbd">{shortcut}</kbd>
			{/if}
		</div>
	{/if}
</span>

<style>
	.tooltip-root {
		display: inline-flex;
	}
	.tooltip {
		position: fixed;
		z-index: 1200;
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		width: max-content;
		max-width: min(var(--tooltip-max-width), calc(100vw - var(--space-4)));
		padding: var(--space-1) var(--space-2);
		background: var(--surface-inverse);
		color: var(--text-inverse);
		font-family: var(--font-sans);
		font-size: var(--text-2xs); /* 11px */
		line-height: 1.4;
		border-radius: var(--radius-sm); /* 4px */
		box-shadow: var(--shadow-md);
		pointer-events: auto;
		white-space: normal;
	}
	.tooltip__kbd {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		flex: none;
		padding: 0 var(--space-1);
		border-radius: var(--radius-xs);
		background: rgb(255, 255, 255, 0.14);
		border: 1px solid rgb(255, 255, 255, 0.24);
		color: var(--text-inverse);
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		line-height: 1.4;
	}

	@media (forced-colors: active) {
		.tooltip {
			border: 1px solid ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
		.tooltip__kbd {
			border-color: ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
	}
</style>
