<svelte:options runes={true} />

<script lang="ts">
	import { mount, onMount, unmount } from 'svelte';
	import { ChartColumn, ChevronLeft, ChevronRight, Presentation, Shapes, Table2 } from 'lucide-svelte';
	import { Button, Checkbox } from '$lib/components/ui';
	import type { Locale } from '$lib/i18n';
	import { copy, sampleDeck } from './copy';
	import {
		clock, frameAt, maxZoomDepth, planTimeline, presenterNotes, viewerFrame, zoom, type Timing
	} from './show';
	import Stage from './Stage.svelte';
	import TimingEditor from './TimingEditor.svelte';

	let { language }: { language: Locale } = $props();
	const uid = $props.id();
	const icons = { shapes: Shapes, table: Table2, chart: ChartColumn };
	const labels = $derived(copy[language]);
	let edits = $state.raw<Record<string, Timing>>({});
	const deck = $derived(sampleDeck(labels).map(slide => ({
		...slide, timing: edits[slide.id] ?? slide.timing
	})));
	const timeline = $derived(planTimeline(deck));
	let at = $state(0);
	let playing = $state(false);
	let still = $state(true);
	let invalid = $state(false);
	let returns = $state.raw<readonly number[]>([]);
	let browse = $state<number | null>(null);

	const position = $derived(frameAt(timeline, at));
	const index = $derived(position.index);
	const frame = $derived(still ? viewerFrame(timeline, at, index) : position);
	const slide = $derived(deck.find(item => item.id === frame.cue.id)!);
	const viewer = $derived(browse === null ? frame : viewerFrame(timeline, at, browse));
	const last = $derived(timeline.cues.length - 1);

	// Anchor each run to the monotonic clock, including after a pause or a seek.
	let origin = 0;
	function togglePlayback() {
		if (playing) {
			playing = false;
			return;
		}
		if (invalid) return;
		if (at === timeline.totalMs) {
			at = 0;
			returns = [];
		}
		still = false;
		origin = performance.now() - at;
		playing = true;
	}

	$effect(() => {
		if (!playing) return;
		let request = requestAnimationFrame(advance);
		function advance() {
			at = Math.min(timeline.totalMs, Math.max(0, Math.floor(performance.now() - origin)));
			if (at === timeline.totalMs) playing = false;
			else request = requestAnimationFrame(advance);
		}
		return () => cancelAnimationFrame(request);
	});

	function seek(ms: number) {
		if (invalid || !Number.isSafeInteger(ms) || ms < 0 || ms > timeline.totalMs) return;
		at = ms;
		still = !playing && position.cue.startMs === ms;
		origin = performance.now() - ms;
	}

	function jump(target: number | 'back') {
		if (invalid) return;
		const result = zoom(timeline, { index, returns }, target);
		returns = result.returns;
		// Previous may already have reached the return slide. Pop it without restarting the cue.
		if (result.index !== index) seek(timeline.cues[result.index].startMs);
	}

	function edit(timing: Timing | null) {
		playing = false;
		invalid = timing === null;
		if (!timing) return;
		at = frame.cue.startMs;
		still = true;
		edits = { ...edits, [slide.id]: timing };
	}

	// Retain only the document we mounted, never a later navigation in that window.
	let audience = $state.raw<Document | null>(null);
	let blocked = $state(false);
	let confirmed = $state(false);
	const notes = $derived(presenterNotes(deck, slide.id, !!audience && confirmed));
	let release: (() => void) | undefined;

	function endShow() {
		confirmed = false;
		playing = false;
		const close = release;
		release = undefined;
		audience = null;
		close?.();
	}
	onMount(() => {
		window.addEventListener('pagehide', endShow);
		return () => {
			window.removeEventListener('pagehide', endShow);
			endShow();
		};
	});

	let preview: HTMLDivElement;
	function shortcut(event: KeyboardEvent) {
		if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.ctrlKey
			|| event.metaKey || event.shiftKey) return;
		const target = event.target;
		if (target instanceof Element && target !== document.body && target !== document.documentElement
			&& (!preview.contains(target) || target.closest('input, select, textarea, [contenteditable]'))) return;
		if (event.key === 'Escape' && audience) endShow();
		else if (event.key === 'ArrowRight' && index < last) seek(timeline.cues[index + 1].startMs);
		else if (event.key === 'ArrowLeft' && index > 0) seek(timeline.cues[index - 1].startMs);
		else return;
		event.preventDefault();
	}

	function createWindow(): Window | null {
		try {
			return window.open('about:blank', '_blank', 'popup');
		} catch {
			return null;
		}
	}

	function openAudience() {
		blocked = false;
		const output = createWindow();
		if (!output || output === window || output.closed) {
			blocked = true;
			return;
		}
		try {
			output.opener = null;
			const doc = output.document;
			// Only theme/component styles and a fresh public stage. No app shell,
			// presenter DOM, notes, session state or URL parameters are forwarded.
			for (const style of document.head.querySelectorAll('link[rel="stylesheet"], style')) {
				doc.head.append(doc.importNode(style, true));
			}
			doc.documentElement.dataset.theme = document.documentElement.dataset.theme ?? 'light';
			const stage = mount(Stage, {
				target: doc.body,
				props: { get frame() { return frame; }, full: true }
			});
			const checkClosed = window.setInterval(() => {
				if (output.closed) endShow();
			}, 500);
			release = () => {
				window.clearInterval(checkClosed);
				void unmount(stage);
				if (output.closed) return;
				output.removeEventListener('pagehide', endShow);
				output.removeEventListener('keydown', shortcut);
				output.close();
			};
			output.addEventListener('pagehide', endShow, { once: true });
			output.addEventListener('keydown', shortcut);
			audience = doc;
		} catch {
			if (release) endShow();
			else output.close();
			blocked = true;
		}
	}

	$effect(() => {
		if (!audience) return;
		audience.documentElement.lang = language;
		audience.title = labels.audience;
	});
</script>

<svelte:window onkeydown={shortcut} />

<header>
	<p>{labels.sample}</p>
	<Button onclick={() => audience ? endShow() : openAudience()}>
		<Presentation size={16} strokeWidth={1.75} aria-hidden="true" />
		{audience ? labels.close : labels.open}
	</Button>
</header>
{#if blocked}<p role="alert">{labels.blocked}</p>{/if}

<div class="workspace">
	<div class="preview" bind:this={preview}>
		<nav aria-label={labels.zoom}>
			{#each timeline.cues as cue, i (cue.id)}
				{@const Icon = icons[cue.visual.kind]}
				<button type="button" class="jump" aria-current={index === i ? 'step' : undefined}
					disabled={invalid || (index !== i && returns.length >= maxZoomDepth)}
					onclick={() => jump(i)}>
					<Icon size={18} strokeWidth={1.75} aria-hidden="true" />
					<span>{i + 1} · {cue.title}</span>
				</button>
			{/each}
		</nav>

		<Stage {frame} />

		<div class="controls">
			<Button variant="secondary" aria-keyshortcuts="ArrowLeft" disabled={invalid || index === 0}
				onclick={() => seek(timeline.cues[index - 1].startMs)}>
				<ChevronLeft size={16} strokeWidth={1.75} aria-hidden="true" />
				{labels.previous}
			</Button>
			<Button variant="secondary" disabled={invalid} onclick={togglePlayback}>
				{playing ? labels.pause : at === timeline.totalMs ? labels.restart : labels.play}
			</Button>
			<Button variant="secondary" aria-keyshortcuts="ArrowRight" disabled={invalid || index === last}
				onclick={() => seek(timeline.cues[index + 1].startMs)}>
				{labels.next}
				<ChevronRight size={16} strokeWidth={1.75} aria-hidden="true" />
			</Button>
			<Button variant="ghost" disabled={invalid || !returns.length} onclick={() => jump('back')}>
				{labels.back}
			</Button>
		</div>

		<div class="readout">
			<label for="{uid}-time">{labels.timeline}</label>
			<span>{clock(at)} / {clock(timeline.totalMs)}</span>
		</div>
		<input id="{uid}-time" type="range" min="0" max={timeline.totalMs} step="1" value={at}
			disabled={invalid} aria-valuetext={clock(at)} oninput={event => seek(event.currentTarget.valueAsNumber)} />

		{#if audience}
			<section class="private">
				<p>{labels.share}</p>
				<Checkbox label={labels.privateScreen} bind:checked={confirmed} />
				{#if notes !== null}
					<h2>{labels.notes}</h2>
					<p>{notes}</p>
				{/if}
			</section>
		{/if}
	</div>

	<aside aria-labelledby="{uid}-slide">
		<h2 id="{uid}-slide" aria-live="polite" aria-atomic="true">
			{labels.slide} {index + 1} / {timeline.cues.length} · {slide.title}
		</h2>
		{#key slide.id}
			<TimingEditor {labels} timing={slide.timing} onedit={edit} />
		{/key}
		{#if frame.sourceMs !== null}
			<p class="source">{labels.source} · {clock(frame.sourceMs)}</p>
		{/if}
	</aside>
</div>

<details>
	<summary>{labels.remote}</summary>
	<p>{labels.local}</p>
	<div class="remote">
		<Stage frame={viewer} />
		<div>
			<p role="status">
				{browse === null ? labels.following : labels.browsing} · {labels.slide} {viewer.index + 1}
			</p>
			<div class="controls">
				<Button variant="secondary" disabled={viewer.index === 0}
					onclick={() => browse = viewer.index - 1}>{labels.previous}</Button>
				<Button variant="secondary" disabled={viewer.index === last}
					onclick={() => browse = viewer.index + 1}>{labels.next}</Button>
				<Button variant="secondary" disabled={browse === null}
					onclick={() => browse = null}>{labels.follow}</Button>
			</div>
		</div>
	</div>
</details>

<style>
	header, .controls, .readout {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	header, .readout { justify-content: space-between; }
	header { margin-bottom: var(--space-4); }
	.controls, .readout { margin-top: var(--space-3); }
	.readout, p { font-size: var(--text-sm); color: var(--text-secondary); }
	.readout span, .source { font-family: var(--font-mono); }
	p { margin: 0; }
	p[role="alert"] { color: var(--danger-fg); margin-bottom: var(--space-3); }

	.workspace, .remote {
		display: grid;
		gap: var(--space-5);
		grid-template-columns: minmax(0, 1fr);
		align-items: start;
	}

	.remote { margin-top: var(--space-3); }

	nav {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
		margin-bottom: var(--space-2);
	}

	.jump {
		flex: 1 1 auto;
		display: flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
		min-height: var(--touch-target-min);
		padding: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		color: var(--text-primary);
		font: inherit;
		background: var(--surface-card);
		cursor: pointer;
	}

	.jump:hover:enabled, summary:hover { background: var(--surface-hover); }
	.jump:active:enabled { background: var(--surface-pressed); }

	.jump[aria-current] {
		border-color: var(--accent);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-semibold);
		background: var(--accent-subtle);
	}

	.jump:disabled { color: var(--text-disabled); cursor: not-allowed; }

	.jump:focus-visible, input:focus-visible, summary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	input {
		width: 100%;
		min-height: var(--control-height);
		margin: 0;
		accent-color: var(--accent);
	}

	aside {
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
	}

	h2 {
		margin: 0 0 var(--space-3);
		font-size: var(--text-lg);
	}

	.private, details {
		margin-top: var(--space-4);
		padding-top: var(--space-2);
		border-top: 1px solid var(--border-default);
	}

	.private p { margin-bottom: var(--space-2); }
	.private h2 { margin: var(--space-3) 0 var(--space-1); }

	summary {
		cursor: pointer;
		font-weight: var(--weight-semibold);
		padding-block: var(--space-3);
	}

	@container (min-width: 54rem) {
		.workspace { grid-template-columns: minmax(0, 1fr) var(--drawer-width-compact); }
		.remote { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
	}

	@media (pointer: coarse), (max-width: 767px) {
		input, summary, header :global(.sj-btn), .controls :global(.sj-btn), .private :global(.sj-check) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.jump, aside { border-color: buttonborder; }
		.jump[aria-current] { border-color: highlight; text-decoration: underline; }
		.jump:disabled { color: graytext; }

		.jump:focus-visible, input:focus-visible, summary:focus-visible {
			outline: var(--space-0-5) solid highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
