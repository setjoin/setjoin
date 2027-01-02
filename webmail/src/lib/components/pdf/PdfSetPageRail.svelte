<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { locale } from '$lib/i18n';
	import { pdfLabels } from '$lib/pdf/labels';
	import type { PageCommand, PdfPages } from '$lib/pdf/types';

	interface Props {
		pages: PdfPages;
		selectedId: string;
		onSelect: (id: string) => void;
		onCommand: (command: PageCommand, index: number) => void;
	}

	let { pages, selectedId, onSelect, onCommand }: Props = $props();
	const labels = $derived(pdfLabels[$locale]);
	const tabStopId = $derived(pages.some((page) => page.id === selectedId) ? selectedId : pages[0]?.id);
	const hintId = $props.id();
	let rail: HTMLOListElement;
	let pendingFocus: { button: HTMLButtonElement; targetId: string; reordering: boolean } | undefined;
	let prevKey: string[] = [];

	$effect.pre(() => {
		const ids = pages.map((page) => page.id);
		if (ids.length === prevKey.length && ids.every((id, i) => id === prevKey[i])) return;
		prevKey = ids;
		const request = pendingFocus;
		if (!request) return;
		request.reordering = true;
		$effect(() => {
			if (prevKey === ids) request.reordering = false;
		});
	});

	function handleBlur(event: FocusEvent) {
		if (!pendingFocus || pendingFocus.button !== event.currentTarget) return;
		// Only a reorder can blur the button through DOM reinsertion.
		if (event.relatedTarget || !pendingFocus.reordering) pendingFocus = undefined;
	}

	function handleKey(event: KeyboardEvent, buttonId: string) {
		if (event.defaultPrevented || event.isComposing || event.keyCode === 229 ||
			event.altKey || event.ctrlKey || event.metaKey) return;
		const { key, shiftKey } = event;
		const button = event.currentTarget;
		if (!(button instanceof HTMLButtonElement)) return;
		// Selection and order can change before focus leaves the previous button.
		const id = pendingFocus?.button === button && pendingFocus.targetId === selectedId
			? selectedId : buttonId;
		const index = pages.findIndex((page) => page.id === id);
		if (index < 0) return;

		if (key === 'ArrowUp' || key === 'ArrowDown' || key === 'ArrowLeft' || key === 'ArrowRight') {
			event.preventDefault();
			const step = key === 'ArrowUp' || key === 'ArrowLeft' ? -1 : 1;
			const next = pages[index + step];
			if (!next) return;
			const targetId = shiftKey ? id : next.id;
			const request = { button, targetId, reordering: false };
			pendingFocus = request;
			if (shiftKey) {
				onCommand(step === -1 ? 'moveEarlier' : 'moveLater', index);
			} else {
				onSelect(next.id);
			}
			// Reinsertion can drop focus to the body. Respect a newer selection or focus change.
			void tick().then(() => {
				if (pendingFocus !== request) return;
				pendingFocus = undefined;
				if (!button.isConnected || selectedId !== targetId) return;
				if (document.activeElement !== button && document.activeElement !== document.body) return;
				rail.querySelector<HTMLButtonElement>('button[aria-current="page"]')?.focus();
			});
		} else if (key === 'Delete' || key.toLowerCase() === 'r') {
			event.preventDefault();
			if (!event.repeat) onCommand(key === 'Delete' ? 'toggleDelete' : 'rotate', index);
		}
	}
</script>

<svelte:document onfocusincapture={() => { pendingFocus = undefined; }} />

<section aria-label={labels.rail}>
	<h2>{labels.rail}</h2>
	<ol bind:this={rail}>
		{#each pages as page, index (page.id)}
			<li>
				<button
					type="button"
					aria-current={selectedId === page.id ? 'page' : undefined}
					aria-describedby={hintId}
					aria-keyshortcuts="Shift+ArrowUp Shift+ArrowDown R Delete"
					tabindex={tabStopId === page.id ? 0 : -1}
					onclick={() => onSelect(page.id)}
					onblur={handleBlur}
					onkeydown={(event) => handleKey(event, page.id)}
				>
					<span class="position" aria-hidden="true">{index + 1}</span>
					<span class="thumbnail" aria-hidden="true" class:deleted={page.deleted}
						class:landscape={page.rotationDeg === 90 || page.rotationDeg === 270}>
						{page.sourceIndex + 1}
					</span>
					<span>
						{labels.page} {page.sourceIndex + 1}
						<span class="detail">
							{page.rotationDeg}°
							{#if page.deleted}<strong>{labels.deleted}</strong>{/if}
						</span>
					</span>
				</button>
			</li>
		{/each}
	</ol>
	<p id={hintId}>{labels.shortcuts}</p>
</section>

<style>
	section {
		padding: var(--space-4);
		background: var(--surface-card);
		border-inline-end: 1px solid var(--border-default);
	}

	h2 {
		margin: 0;
		font-size: var(--text-lg);
	}

	ol {
		display: grid;
		gap: var(--space-2);
		margin: var(--space-3) 0;
		padding: 0;
		list-style: none;
	}

	button {
		display: grid;
		grid-template-columns: auto var(--space-12) 1fr;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		min-height: var(--space-16);
		padding: var(--space-2);
		text-align: start;
		font: inherit;
		font-variant-numeric: tabular-nums;
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		cursor: pointer;
		transition: background-color var(--duration-fast) var(--ease-out);
	}

	button:hover { background: var(--surface-hover); }

	button[aria-current] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
		font-weight: var(--weight-semibold);
	}

	button:active { background: var(--accent-subtle-hover); }

	button:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.thumbnail {
		display: grid;
		place-items: center;
		justify-self: center;
		width: var(--space-8);
		height: var(--space-10);
		border: 1px solid currentcolor;
		border-radius: var(--radius-xs);
	}

	.landscape {
		width: var(--space-10);
		height: var(--space-8);
	}

	.deleted { text-decoration: line-through; }

	p, .detail, .position {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.detail { display: block; }

	@media (max-width: 767px) {
		section {
			border-inline-end: 0;
			border-bottom: 1px solid var(--border-default);
		}

		ol { grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr)); }
	}

	@media (forced-colors: active) {
		button { border-color: ButtonBorder; }
		button[aria-current] { border: 2px solid Highlight; }

		button:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
