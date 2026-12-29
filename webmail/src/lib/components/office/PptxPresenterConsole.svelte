<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { focusTrap } from '$lib/actions/focusTrap';

	interface Slide {
		id: string | number;
		lines: readonly string[];
		notes?: string;
		hidden?: boolean;
	}

	interface Props {
		slides: readonly Slide[];
		/** Only a confirmed private presenter display may receive the presenter frame. */
		displayMode: 'dual-screen' | 'single-screen' | 'shielded';
		elapsedSeconds: number;
		/** Zero-based deck index, including hidden slides. Defaults to the first visible slide. */
		currentIndex?: number;
		paused?: boolean;
		blackScreen?: boolean;
		readOnly?: boolean;
		revoked?: boolean;
		preview?: Snippet<[index: number, lines: readonly string[]]>;
		onSlideChange?: (index: number) => void;
		onBlackScreenChange?: (black: boolean) => void;
		onPauseChange?: (paused: boolean) => void;
		onEnd?: () => void;
	}

	let {
		slides, displayMode, elapsedSeconds, currentIndex, paused: hostPaused, blackScreen: hostBlackScreen,
		readOnly = false, revoked = false, preview, onSlideChange, onBlackScreenChange,
		onPauseChange, onEnd,
	}: Props = $props();

	const uid = $props.id();
	const sizes = ['md', 'lg', 'xl', '2xl', '3xl'];
	let size = $state(2);
	let ended = $state(false);
	let picking = $state(false);
	let localIndex = $state<number>();
	let localPaused = $state(false);
	let localBlackScreen = $state(false);
	let consoleRoot: HTMLElement | undefined;

	const paused = $derived(hostPaused === undefined ? localPaused : hostPaused === true);
	const blackScreen = $derived(hostBlackScreen === undefined ? localBlackScreen : hostBlackScreen === true);
	const visible = $derived(slides.flatMap((slide, i) =>
		slide.hidden === undefined || slide.hidden === false ? [i] : []));
	const index = $derived.by(() => {
		const selected = currentIndex ?? localIndex;
		if (selected === undefined || selected < 0 || selected >= slides.length) return visible[0];
		return selected;
	});
	const position = $derived(visible.indexOf(index));
	const previous = $derived(visible[position - 1]);
	const next = $derived(visible[position + 1]);
	const privateView = $derived(!revoked && !ended && displayMode === 'dual-screen');
	const enabled = $derived(privateView && !readOnly && position >= 0);
	const elapsed = $derived.by(() => {
		if (!Number.isFinite(elapsedSeconds) || elapsedSeconds < 0) return null;
		const seconds = Math.floor(elapsedSeconds);
		return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
			.map(value => String(value).padStart(2, '0')).join(':');
	});

	$effect(() => {
		if (!enabled) picking = false;
	});

	function goTo(target: number | undefined) {
		if (!enabled || target === undefined || !visible.includes(target)) return;
		picking = false;
		if (target === index) return;
		if (currentIndex === undefined) localIndex = target;
		onSlideChange?.(target);
	}

	function toggleBlack() {
		if (!enabled) return;
		const requested = !blackScreen;
		if (hostBlackScreen === undefined) localBlackScreen = requested;
		onBlackScreenChange?.(requested);
	}

	function togglePause() {
		if (!enabled) return;
		const requested = !paused;
		if (hostPaused === undefined) localPaused = requested;
		onPauseChange?.(requested);
	}

	function end() {
		if (readOnly || revoked || ended) return;
		ended = true;
		onEnd?.();
	}

	function setupPicker(node: HTMLDivElement) {
		const trap = focusTrap(node, { onEscape: () => picking = false });
		node.querySelector<HTMLButtonElement>('[aria-current]')?.focus();

		function moveFocus(event: KeyboardEvent) {
			if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
			const buttons = Array.from(node.querySelectorAll<HTMLButtonElement>('[data-slide]'));
			const at = buttons.findIndex(button => button === event.target);
			if (at < 0) return;
			const destinations: Record<string, number> = {
				ArrowLeft: at - 1, ArrowRight: at + 1, ArrowUp: at - 3, ArrowDown: at + 3,
				Home: 0, End: buttons.length - 1,
			};
			if (!Object.hasOwn(destinations, event.key)) return;
			event.preventDefault();
			buttons[destinations[event.key]]?.focus();
		}

		node.addEventListener('keydown', moveFocus);
		return {
			destroy() {
				node.removeEventListener('keydown', moveFocus);
				trap.destroy();
			},
		};
	}

	function shortcut(event: KeyboardEvent) {
		if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey
			|| (event.shiftKey && event.key !== 'B') || revoked || readOnly || ended || picking) return;
		const target = event.target;
		if (target instanceof Element && target !== document.body && target !== document.documentElement
			&& !consoleRoot?.contains(target)) return;
		if (target instanceof Element && target.closest('input, textarea, select, [contenteditable], a')) return;
		if (event.key === ' ' && target instanceof Element && target.closest('button')) return;
		if (event.repeat || (!enabled && event.key !== 'Escape')) return;
		switch (event.key) {
			case 'ArrowRight':
			case ' ': goTo(next); break;
			case 'ArrowLeft': goTo(previous); break;
			case 'b':
			case 'B': toggleBlack(); break;
			case 'Escape': end(); break;
			default: return;
		}
		event.preventDefault();
	}
</script>

<svelte:window onkeydown={shortcut} />

{#snippet frame(i: number)}
	<div class="slide">
		{#if preview}
			{@render preview(i, slides[i].lines)}
		{:else}
			<strong>{slides[i].lines[0] || `Slide ${i + 1}`}</strong>
			{#if slides[i].lines.length > 1}
				<p>{slides[i].lines.slice(1).join('\n')}</p>
			{/if}
		{/if}
	</div>
{/snippet}

<section class="console" aria-label="Presenter console" bind:this={consoleRoot}>
	<header class="row">
		<h2>Presenter view</h2>
		<div class="row status" role="status" aria-live="polite" aria-atomic="true">
			{#if revoked}
				Presentation access revoked
			{:else if ended}
				Presentation ended
			{:else if privateView}
				<span class="connection">Dual screen connected</span>
				{#if position >= 0}<strong>Slide {index + 1} of {slides.length}</strong>{/if}
				{#if readOnly}<span>Read-only</span>{/if}
				{#if paused}<span>Timer paused</span>{/if}
				{#if blackScreen}<strong class="black">Audience screen is black</strong>{/if}
			{:else if displayMode === 'single-screen'}
				Single screen · Presenter view hidden
			{:else}
				Displays shielded · Confirm the presenter display to continue
			{/if}
		</div>
		{#if privateView}
			{#if elapsed !== null}
				<span role="timer" aria-label="Elapsed time">{elapsed}</span>
			{:else}
				<span role="alert">Elapsed time unavailable</span>
			{/if}
		{/if}
	</header>

	{#if privateView}
		{#if position < 0}
			<p role="alert">{visible.length ? 'The selected slide is hidden or out of range.' : 'No visible slides to present.'}</p>
		{:else}
			<div class="workspace">
				<figure aria-label="Current slide">
					<figcaption>Current slide</figcaption>
					{@render frame(index)}
				</figure>
				<figure aria-label="Next slide">
					<figcaption>Next slide</figcaption>
					{#if next !== undefined}
						{@render frame(next)}
					{:else}
						<div class="slide">End of presentation</div>
					{/if}
				</figure>
				<section class="notes" aria-labelledby="{uid}-notes">
					<div class="row">
						<h3 id="{uid}-notes">Speaker notes</h3>
						<button type="button" aria-label="Decrease notes font size" disabled={!enabled || size === 0}
							onclick={() => size--}>A−</button>
						<button type="button" aria-label="Increase notes font size" disabled={!enabled || size === sizes.length - 1}
							onclick={() => size++}>A+</button>
					</div>
					<p style:font-size={`var(--text-${sizes[size]})`}>{slides[index].notes?.trim() || 'No speaker notes'}</p>
				</section>
			</div>
		{/if}
	{/if}

	{#if !revoked && !ended}
		<div class="row controls" role="group" aria-label="Presentation controls">
			{#if privateView && position >= 0}
				<button type="button" disabled={!enabled || previous === undefined} aria-keyshortcuts="ArrowLeft"
					onclick={() => goTo(previous)}>
					<svg aria-hidden="true" viewBox="0 0 24 24"><path d="m15 6-6 6 6 6" /></svg>
					Previous
				</button>
				<button type="button" class="primary" disabled={!enabled || next === undefined}
					aria-keyshortcuts="ArrowRight Space" onclick={() => goTo(next)}>
					Next
					<svg aria-hidden="true" viewBox="0 0 24 24"><path d="m9 6 6 6-6 6" /></svg>
				</button>
				<button type="button" disabled={!enabled} aria-haspopup="dialog" aria-expanded={picking}
					aria-controls={picking ? `${uid}-picker` : undefined}
					onclick={(event) => { event.currentTarget.focus(); picking = true; }}>
					<svg aria-hidden="true" viewBox="0 0 24 24"><path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z" /></svg>
					Jump to slide
				</button>
				<button type="button" disabled={!enabled} aria-keyshortcuts="B" aria-pressed={blackScreen}
					onclick={toggleBlack}>Black screen</button>
				<button type="button" disabled={!enabled} onclick={togglePause}>{paused ? 'Resume timer' : 'Pause timer'}</button>
			{/if}
			<button type="button" class="end" disabled={readOnly} aria-keyshortcuts="Escape" onclick={end}>End presentation</button>
		</div>
	{/if}

	{#if picking && enabled}
		<div class="scrim" role="presentation" onmousedown={(event) => {
			if (event.target === event.currentTarget) picking = false;
		}}>
			<div class="picker" role="dialog" aria-modal="true" aria-labelledby="{uid}-jump" id="{uid}-picker"
				tabindex="-1" use:setupPicker>
				<div class="row">
					<h3 id="{uid}-jump">Jump to slide</h3>
					<button type="button" onclick={() => picking = false}>Close</button>
				</div>
				<div class="grid">
					{#each visible as i (i)}
						<button type="button" data-slide={i} aria-current={i === index ? 'step' : undefined}
							onclick={() => goTo(i)}>
							<strong>Slide {i + 1}</strong>
							<span>{slides[i].lines[0] ?? ''}</span>
						</button>
					{/each}
				</div>
			</div>
		</div>
	{/if}
</section>

<style>
	.console, .notes, .workspace, .picker, .grid {
		display: grid;
		gap: var(--space-4);
		min-width: 0;
	}
	.console {
		padding: var(--space-4);
		background: var(--surface-page);
		color: var(--text-primary);
		font: var(--text-md)/var(--leading-normal) var(--font-sans);
	}
	.row, button, .connection {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.row { flex-wrap: wrap; }
	h2, h3, p, figure { margin: 0; }
	h2 { font-size: var(--text-xl); margin-inline-end: var(--space-2); }
	h3 { font-size: var(--text-lg); margin-inline-end: auto; }
	.status, figcaption { color: var(--text-secondary); font-size: var(--text-sm); }
	.connection::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		background: var(--success-solid);
		border-radius: var(--radius-full);
	}
	.black {
		background: var(--surface-inverse);
		color: var(--text-inverse);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
	}
	[role='timer'] { margin-inline-start: auto; font: var(--text-2xl) var(--font-mono); }
	[role='alert'], .end { color: var(--danger-fg); }
	.workspace { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); grid-template-rows: auto 1fr; }
	figure:first-child { grid-row: span 2; }
	figcaption { margin-bottom: var(--space-2); font-weight: var(--weight-semibold); }
	.slide, .notes, .picker {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-4);
		overflow-wrap: anywhere;
	}
	.slide {
		box-sizing: border-box;
		aspect-ratio: 16 / 9;
		width: 100%;
		display: flex;
		flex-direction: column;
		justify-content: safe center;
		gap: var(--space-2);
		overflow: auto;
	}
	.slide strong { font-size: var(--text-lg); }
	figure:first-child .slide { font-size: var(--text-lg); }
	figure:first-child strong { font-size: var(--text-2xl); }
	.notes { gap: var(--space-2); align-content: start; line-height: var(--leading-relaxed); }
	.controls {
		position: sticky;
		bottom: 0;
		background: var(--surface-page);
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-3);
	}
	p { white-space: pre-wrap; }
	button {
		justify-content: center;
		min-height: var(--control-height);
		padding: var(--space-1) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font: var(--weight-medium) var(--text-sm) var(--font-sans);
		cursor: pointer;
	}
	button:enabled:hover { background: var(--surface-hover); }
	button:enabled:active { background: var(--surface-pressed); }
	button:focus-visible, .picker:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	button:disabled { opacity: 0.5; cursor: not-allowed; }
	button.primary { background: var(--accent); color: var(--text-inverse); }
	button.primary:enabled:hover { background: var(--accent-solid-hover); }
	button.primary:enabled:active { background: var(--accent-solid-active); }
	button[aria-current], button[aria-pressed='true'] {
		border-color: var(--accent);
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-bold);
	}
	.end { margin-inline-start: auto; }
	svg {
		width: var(--space-4);
		height: var(--space-4);
		fill: none;
		stroke: currentcolor;
		stroke-width: 1.75;
		stroke-linejoin: round;
		stroke-linecap: round;
	}
	.scrim {
		position: fixed;
		inset: 0;
		z-index: var(--z-popover);
		background: var(--scrim);
		display: grid;
		place-items: center;
		padding: var(--space-4);
	}
	.picker {
		width: min(100%, var(--dialog-width-wide));
		box-sizing: border-box;
		max-height: 85vh;
		box-shadow: var(--shadow-lg);
	}
	.grid {
		overflow: auto;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: var(--space-2);
		padding: var(--space-1);
	}
	.grid button { flex-direction: column; min-height: var(--space-16); padding: var(--space-2); }
	.grid span { max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

	@media (max-width: 767px) {
		.workspace { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto; }
		figure:first-child { grid-row: auto; }
		.controls { position: static; }
	}

	@media (max-width: 767px), (pointer: coarse) {
		button { min-width: var(--touch-target-min); min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		button, .picker, .notes, .slide { border-color: ButtonBorder; }
		button:focus-visible, .picker:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		button[aria-current], button[aria-pressed='true'] { background: Highlight; color: HighlightText; }
		button:disabled { color: GrayText; border-color: GrayText; }
	}
</style>
