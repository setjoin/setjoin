<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { focusTrap } from '$lib/actions/focusTrap';
	import { Badge, Button, IconButton } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import {
		createPptxEditorStore, type PptxSlide, type SavePptxVersion, type SlideAction
	} from '$lib/office/pptxEditorStore.svelte';

	let {
		title = 'Presentation',
		initialSlides,
		readOnly = false,
		revoked = false,
		onSave,
		onStartSlideshow
	}: {
		title?: string;
		/** Replace the array to load a different version and reset local history. */
		initialSlides: readonly PptxSlide[];
		readOnly?: boolean;
		revoked?: boolean;
		onSave?: SavePptxVersion;
		onStartSlideshow?: (slideId: string) => void;
	} = $props();

	const uid = $props.id();
	const source = $derived(revoked ? null : initialSlides);
	const editor = $derived(createPptxEditorStore(source ?? [], () => readOnly || revoked));
	const slide = $derived(editor.current);
	const position = $derived(`Slide ${editor.index + 1} of ${editor.slides.length}`);
	let rail = $state<HTMLDivElement>();
	let slideshowTrigger = $state<HTMLButtonElement>();
	const presenting = $derived(slideshowTrigger !== undefined);

	$effect(() => {
		// Never present a replacement deck without an explicit start.
		if (source) return () => { slideshowTrigger = undefined; };
	});

	function endSlideshow() {
		const trigger = slideshowTrigger;
		slideshowTrigger = undefined;
		// Wait for the focus trap to unmount and the workspace to lose inert.
		void tick().then(() => {
			if (!presenting && trigger?.isConnected) trigger.focus();
		});
	}

	async function focusSelected() {
		await tick();
		rail?.querySelector<HTMLButtonElement>('[aria-selected="true"]')?.focus();
	}

	function act(action: SlideAction) {
		if (!editor.can(action)) return;
		editor.apply(action);
		void focusSelected();
	}

	function railKey(event: KeyboardEvent, index: number) {
		if (event.isComposing) return;
		const key = event.key;
		if (event.shiftKey && (event.altKey || !(event.ctrlKey || event.metaKey) || key.toLowerCase() !== 'z')) return;
		if (event.altKey) {
			if (event.ctrlKey || event.metaKey) return;
			if (key === 'ArrowUp') editor.apply('up');
			else if (key === 'ArrowDown') editor.apply('down');
			else return;
		} else if (event.ctrlKey || event.metaKey) {
			switch (key.toLowerCase()) {
				case 'd': editor.apply('duplicate'); break;
				case 'z': editor.restore(event.shiftKey ? 'redo' : 'undo'); break;
				case 'y': editor.restore('redo'); break;
				default: return;
			}
		} else {
			switch (key) {
				case 'ArrowUp': editor.select(index - 1); break;
				case 'ArrowDown': editor.select(index + 1); break;
				case 'Home': editor.select(0); break;
				case 'End': editor.select(editor.slides.length - 1); break;
				case 'Insert': editor.apply('add'); break;
				case 'Delete': editor.apply('delete'); break;
				default: return;
			}
		}
		event.preventDefault();
		event.stopPropagation();
		void focusSelected();
	}

	function showKey(event: KeyboardEvent) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		switch (event.key) {
			case 'ArrowRight':
			case 'ArrowDown': editor.select(editor.index + 1); break;
			case 'ArrowLeft':
			case 'ArrowUp': editor.select(editor.index - 1); break;
			case 'Home': editor.select(0); break;
			case 'End': editor.select(editor.slides.length - 1); break;
			case ' ':
			case 'Enter':
				if (event.target !== event.currentTarget) return;
				editor.select(editor.index + 1);
				break;
			default: return;
		}
		event.preventDefault();
		event.stopPropagation();
	}
</script>

{#snippet preview(item: PptxSlide, zoom: number)}
	<article class="slide" aria-label="Slide preview" style:width={`${zoom}%`}>
		<h3>{item.title || 'Untitled slide'}</h3>
		{#each item.elements as text, i (i)}
			<p>{text}</p>
		{/each}
	</article>
{/snippet}

{#if revoked}
	<p role="alert">Access to this presentation has been revoked.</p>
{:else if editor.invalid}
	<p role="alert">Cannot open presentation. Each slide needs a unique, non-empty ID.</p>
{:else}
	<section class="workspace" aria-label="Presentation workspace" inert={presenting}>
		<header class="row">
			<h2>{title}</h2>
			<span role="status" aria-live="polite" aria-atomic="true">
				{editor.saving ? 'Saving…' : editor.dirty ? 'Unsaved changes' : 'No unsaved changes'}
			</span>
			<Button variant="secondary" disabled={!slide} onclick={event => {
				if (!slide || revoked) return;
				// Applying inert can blur the button before focusTrap sees it.
				slideshowTrigger = event.currentTarget;
				onStartSlideshow?.(slide.id);
			}}>
				<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75">
					<path d="M3 3h18v13H3zM12 16v5m-4 0h8M10 7l4 2.5-4 2.5z" />
				</svg>
				Start slideshow
			</Button>
			<Button disabled={!onSave || editor.locked || !editor.dirty}
				aria-describedby={editor.saveFailed ? `${uid}-error` : undefined}
				onclick={() => void editor.save(onSave)}>Save new version</Button>
		</header>
		{#if readOnly}
			<p class="banner" role="status">Read-only. You can view and present these slides.</p>
		{/if}
		{#if editor.saveFailed}
			<p class="error" role="alert" id="{uid}-error">Could not save a new version. Your edits are still here.</p>
		{/if}

		<div class="row actions" role="group" aria-label="Slide actions">
			<Button variant="secondary" disabled={!editor.can('add')} onclick={() => act('add')}>
				<Icon name="Plus" size={16} aria-hidden="true" />Add slide
			</Button>
			<Button variant="ghost" disabled={!editor.can('duplicate')} onclick={() => act('duplicate')}>
				<Icon name="Copy" size={16} aria-hidden="true" />Duplicate
			</Button>
			<IconButton label="Move slide up" disabled={!editor.can('up')} onclick={() => act('up')}>
				<Icon name="ChevronUp" size={16} aria-hidden="true" />
			</IconButton>
			<IconButton label="Move slide down" disabled={!editor.can('down')} onclick={() => act('down')}>
				<Icon name="ChevronDown" size={16} aria-hidden="true" />
			</IconButton>
			<IconButton label="Delete slide" disabled={!editor.can('delete')} onclick={() => act('delete')}>
				<Icon name="Trash2" size={16} aria-hidden="true" />
			</IconButton>
			<Button variant="ghost" disabled={!editor.canUndo} onclick={() => editor.restore('undo')}>Undo</Button>
			<Button variant="ghost" disabled={!editor.canRedo} onclick={() => editor.restore('redo')}>Redo</Button>
		</div>

		{#if slide}
			<div class="panes">
				<div class="rail" role="tablist" aria-label="Slides" aria-orientation="vertical" bind:this={rail}>
					{#each editor.slides as item, i (item.id)}
						{#if item.section && item.section !== editor.slides[i - 1]?.section}
							<span class="section" aria-hidden="true">{item.section}</span>
						{/if}
						<button type="button" role="tab" id="{uid}-tab-{i}"
							aria-label={`Slide ${i + 1}, ${item.title || 'Untitled slide'}${item.section ? ', ' + item.section : ''}`}
							aria-selected={editor.index === i} aria-controls="{uid}-panel"
							aria-keyshortcuts={readOnly ? undefined : 'Insert Control+d Delete Alt+ArrowUp Alt+ArrowDown'}
							tabindex={editor.index === i ? 0 : -1}
							onclick={() => editor.select(i)} onkeydown={(event) => railKey(event, i)}>
							<span>{i + 1}</span>
							<span class="thumbnail">
								<strong>{item.title || 'Untitled slide'}</strong>
								{#each item.elements.slice(0, 3) as text, line (line)}
									<span>{text}</span>
								{/each}
							</span>
						</button>
					{/each}
				</div>

				<div class="panel" role="tabpanel" id="{uid}-panel" aria-labelledby="{uid}-tab-{editor.index}">
					<div class="row">
						<span class="position">{position}</span>
						<Badge variant="accent" label={slide.layout} />
						<div class="row zoom" role="group" aria-label="Zoom">
							<IconButton label="Zoom out" disabled={editor.zoom === 50} onclick={() => editor.changeZoom(-1)}>
								<Icon name="Minus" size={16} aria-hidden="true" />
							</IconButton>
							<span aria-live="polite">{editor.zoom}%</span>
							<IconButton label="Zoom in" disabled={editor.zoom === 200} onclick={() => editor.changeZoom(1)}>
								<Icon name="Plus" size={16} aria-hidden="true" />
							</IconButton>
						</div>
					</div>
					<!-- Keyboard users can pan oversized slides independently of the rail. -->
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="canvas" role="region" aria-label="Slide canvas" tabindex="0">
						{@render preview(slide, editor.zoom)}
					</div>
					<div class="fields">
						<label for="{uid}-title">Slide title</label>
						<input id="{uid}-title" value={slide.title} readonly={editor.locked}
							oninput={event => editor.update('title', event.currentTarget.value)} onblur={editor.endEdit} />
						<label for="{uid}-notes">Speaker notes</label>
						<textarea id="{uid}-notes" rows="3" value={slide.notes ?? ''} readonly={editor.locked}
							oninput={event => editor.update('notes', event.currentTarget.value)} onblur={editor.endEdit}></textarea>
					</div>
				</div>
			</div>
		{:else}
			<p class="empty">{readOnly ? 'No slides to display.' : 'Add a slide to begin.'}</p>
		{/if}
	</section>

	{#if presenting && slide}
		<div class="show" role="dialog" aria-modal="true" aria-label="Slideshow" tabindex="-1"
			use:focusTrap={{ onEscape: endSlideshow }} onkeydown={showKey}>
			<div class="screen" aria-live="polite" aria-atomic="true">
				{@render preview(slide, 100)}
			</div>
			<div class="row">
				<Button variant="secondary" disabled={editor.index === 0} onclick={() => editor.select(editor.index - 1)}>Previous slide</Button>
				<span>{position}</span>
				<Button variant="secondary" disabled={editor.index === editor.slides.length - 1}
					onclick={() => editor.select(editor.index + 1)}>Next slide</Button>
				<Button variant="ghost" onclick={endSlideshow}>End slideshow</Button>
			</div>
		</div>
	{/if}
{/if}

<style>
	.workspace, .show {
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	.workspace {
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.row {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	header, .actions, .panel > .row, .banner, .error, .empty {
		padding: var(--space-2) var(--space-3);
		margin: 0;
	}
	header, .actions {
		border-bottom: 1px solid var(--border-default);
	}
	h2 {
		margin: 0 auto 0 0;
		font-size: var(--text-lg);
		overflow-wrap: anywhere;
	}
	header span, .section, .position { color: var(--text-secondary); }
	.banner { background: var(--info-bg); color: var(--info-fg); }
	.error { background: var(--danger-bg); color: var(--danger-fg); }
	.panes {
		display: grid;
		grid-template-columns: min(26%, var(--sidebar-width)) minmax(0, 1fr);
	}
	.rail {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-3);
		overflow: auto;
		max-height: 75vh;
		background: var(--surface-sidebar);
		border-right: 1px solid var(--border-default);
	}
	.section {
		padding-inline: var(--space-1);
		font-weight: var(--weight-semibold);
		overflow-wrap: anywhere;
	}
	.rail button {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr);
		align-items: start;
		gap: var(--space-2);
		padding: var(--space-2);
		background: transparent;
		border: 1px solid transparent;
		border-radius: var(--radius-md);
		color: var(--text-secondary);
		font: inherit;
		text-align: start;
		cursor: pointer;
	}
	.rail button:hover { background: var(--surface-hover); }
	.rail button:active { background: var(--surface-pressed); }
	.rail button[aria-selected="true"] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--accent);
		font-weight: var(--weight-bold);
	}
	.thumbnail, .slide {
		aspect-ratio: 16 / 9;
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-top: var(--space-1) solid var(--accent);
	}
	.thumbnail {
		padding: var(--space-2);
		border-radius: var(--radius-xs);
		font-size: var(--text-xs);
		font-weight: var(--weight-regular);
	}
	.thumbnail > * {
		display: block;
		text-overflow: ellipsis;
		overflow: hidden;
		white-space: nowrap;
	}
	.zoom { margin-inline-start: auto; font-variant-numeric: tabular-nums; }
	.zoom span { min-width: 5ch; text-align: center; }
	.canvas {
		overflow: auto;
		max-height: 52vh;
		padding: var(--space-4);
		background: var(--surface-sunken);
	}
	.slide {
		container-type: inline-size;
		margin-inline: auto;
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
	.slide h3 {
		font-size: max(var(--text-lg), 5cqi);
		letter-spacing: var(--tracking-heading);
		line-height: var(--leading-tight);
		margin: 7% 8% 4%;
	}
	.slide p {
		font-size: max(var(--text-sm), 2.7cqi);
		margin: 0 8% 3%;
	}
	.fields {
		display: grid;
		gap: var(--space-1);
		padding: var(--space-3);
	}
	label { font-weight: var(--weight-medium); }
	input, textarea {
		min-width: 0;
		padding: var(--space-2);
		font: inherit;
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	input { margin-bottom: var(--space-1); }
	textarea { resize: vertical; }
	:is(button, input, textarea, .canvas):focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 1px;
	}
	.show {
		position: fixed;
		inset: 0;
		z-index: calc(var(--z-drawer) + 1);
		display: grid;
		justify-items: center;
		align-content: safe center;
		gap: var(--space-3);
		padding: var(--space-3);
		overflow: auto;
		background: var(--surface-page);
	}
	.screen { width: min(100%, 146vh); }

	@media (max-width: 767px) {
		.panes { grid-template-columns: minmax(0, 1fr); }
		.rail {
			max-height: 25vh;
			border-right: 0;
			border-bottom: 1px solid var(--border-default);
		}
		.thumbnail { aspect-ratio: auto; }
		.thumbnail span { display: none; }
		.canvas { padding: var(--space-2); }
	}

	@media (max-width: 767px), (pointer: coarse) {
		.rail button, input, .row :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.rail button[aria-selected="true"] { border: 2px solid Highlight; }
		:is(button, input, textarea, .canvas):focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
