<svelte:options runes={true} />

<script lang="ts">
	import { Button, Checkbox, Dialog, Input, Select, Textarea } from '$lib/components/ui';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import { formatNumber, locale, localeCode } from '$lib/i18n';
	import { previewSharedPageCopy } from '$lib/notes/sharedPageCopy';
	import { openPrintWindow } from '$lib/utils/printWindow';
	import {
		compareFork, confirmCopy, copyInput, fitsPage, pageBounds, preserveFork, printDocument,
		quickCapture, type Format, type Note, type Review, type Section
	} from './canvas';
	import type { Labels } from './copy';

	let { labels }: { labels: Labels } = $props();

	type Page = Note & (
		| { kind: 'private'; offline: string; remote: string; preserved: boolean }
		| { kind: 'offline' | 'remote' | Section }
	);
	let pages = $state<Page[]>([]);
	let selected = $state('');
	const active = $derived(pages.find(page => page.id === selected));
	const nextId = $derived('page-' + (pages.length + 1));
	let body = $state('');
	let task = $state('');
	let attempted = $state(false);
	let notice = $state<'added' | 'preserved' | 'copied' | 'stale'>();
	const capture = $derived(quickCapture(body, task));
	const guard = useUnsavedGuard(() => !!(body || task || pages.length));

	function addPage(event: SubmitEvent) {
		event.preventDefault();
		attempted = true;
		notice = undefined;
		if (capture.kind !== 'ready') return;
		const id = nextId;
		pages.push({
			id, kind: 'private', body, taskId: capture.taskId,
			offline: body, remote: body, preserved: false
		});
		selected = id;
		body = '';
		task = '';
		attempted = false;
		notice = 'added';
	}

	const comparison = $derived(active?.kind === 'private' && !active.preserved
		? compareFork(active, active) : null);

	function keepBoth() {
		if (active?.kind !== 'private' || active.preserved || !comparison) return;
		const pair = preserveFork(active, active, comparison);
		if (!pair) {
			notice = 'stale';
			return;
		}
		active.preserved = true;
		pages.push({ ...pair.offline, kind: 'offline' }, { ...pair.remote, kind: 'remote' });
		notice = 'preserved';
	}

	let sharing = $state(false);
	let section = $state<Section | ''>('');
	let accepted = $state.raw<Review>();
	const review = $derived(sharing && active && section
		? previewSharedPageCopy(copyInput(active, section, nextId)) : null);

	function closeShare() {
		sharing = false;
		section = '';
		accepted = undefined;
	}

	function createCopy() {
		if (!active || !section || review?.kind !== 'preview' || !sharing) return;
		const page = confirmCopy(review, copyInput(active, section, nextId), accepted === review);
		if (!page) {
			closeShare();
			notice = 'stale';
			return;
		}
		pages.push({ id: page.pageId, body: page.body, taskId: null, kind: section });
		closeShare();
		notice = 'copied';
	}

	let format = $state<Format>('a4');
	let landscape = $state(false);
	let reading = $state(false);
	const bounds = $derived(pageBounds(format, landscape));
	const dimensions = $derived.by(() => {
		void $locale;
		return formatNumber(bounds.printableWidth) + ' × ' + formatNumber(bounds.printableHeight);
	});
	let available = $state(0);
	let textHeight = $state(0);
	let pageText: HTMLDivElement;
	const pixelsPerMm = 96 / 25.4;
	const scale = $derived(Math.min(1, available / (bounds.width * pixelsPerMm)));
	const overflow = $derived(textHeight > 0 && !fitsPage(
		bounds, bounds.margin, bounds.margin, bounds.printableWidth, textHeight / pixelsPerMm
	));

	function printPage() {
		if (!active || !pageText) return;
		const font = getComputedStyle(pageText).font;
		openPrintWindow(printDocument(active, labels.title, localeCode(), bounds, font));
	}
</script>

<p class="intro">{labels.preview}</p>
<div class="workspace">
	<div class="tools">
		<form class="stack" novalidate onsubmit={addPage}>
			<h2>{labels.capture}</h2>
			<Textarea label={labels.text} bind:value={body} rows={4} required
				error={attempted && capture.kind === 'empty' ? labels.empty : ''} />
			<Input label={labels.task} bind:value={task} hint={labels.taskHint} mono
				error={capture.kind === 'invalidTask' ? labels.invalidTask : ''} />
			<Button type="submit">{labels.add}</Button>
		</form>
		<p role="status" aria-atomic="true">{notice ? labels[notice] : ''}</p>
		{#if active}
			<section class="stack" aria-labelledby="canvas-pages">
				<h2 id="canvas-pages">{labels.pages} ({pages.length})</h2>
				<ol>
					{#each pages as page, i (page.id)}
						<li>
							<button type="button" aria-current={selected === page.id ? 'page' : undefined}
								onclick={() => { selected = page.id; notice = undefined; }}>
								<strong>{i + 1} · {labels[page.kind]}</strong>
								<span>{page.body}</span>
							</button>
						</li>
					{/each}
				</ol>
				{#if active.taskId}
					<p>{labels.task} · <bdi>{active.taskId}</bdi></p>
				{/if}
				{#if active.kind === 'private' || active.kind === 'remote' || active.kind === 'offline'}
					<Button variant="secondary" disabled={!active.body.trim()} onclick={() => { sharing = true; }}>
						{labels.share}
					</Button>
				{/if}
			</section>
			{#if active.kind === 'private'}
				<details>
					<summary>{labels.recovery}</summary>
					<div class="stack">
						{#if active.preserved}
							<p>{labels.preserved}</p>
						{:else}
							<p>{labels.simulate}</p>
							<Textarea label={labels.offline} bind:value={active.offline} />
							<Textarea label={labels.remote} bind:value={active.remote} />
							<p role="status">{comparison ? labels.conflict : labels.same}</p>
							<Button variant="secondary" disabled={!comparison} onclick={keepBoth}>
								{labels.preserve}
							</Button>
						{/if}
					</div>
				</details>
			{/if}
		{/if}
	</div>

	<section class="layout" aria-labelledby="canvas-layout">
		<div class="bar">
			<h2 id="canvas-layout">{labels.layout}</h2>
			<Select label={labels.paper} bind:value={format} options={[
				{ value: 'a4', label: labels.a4 }, { value: 'letter', label: labels.letter }
			]} />
			<Checkbox label={labels.landscape} bind:checked={landscape} />
			<Button variant="secondary" disabled={!active} onclick={printPage}>{labels.print}</Button>
		</div>
		<p class="dimensions" aria-live="polite">
			{labels.area} · {dimensions} {labels.mm}
		</p>
		{#if active}
			<Checkbox label={labels.read} bind:checked={reading} />
		{/if}
		{#if active && !reading && overflow}
			<p role="status">{labels.overflow}</p>
		{/if}
		{#if !active}
			<p>{labels.blank}</p>
		{/if}
		{#if active && reading}
			<div class="body reading" dir="auto" bind:this={pageText}>{active.body}</div>
		{:else}
			<div class="preview" bind:clientWidth={available}>
				<div class="paper" style:width={bounds.width + 'mm'} style:zoom={scale || 1}
					style:padding={bounds.margin + 'mm'} style:min-height={bounds.height + 'mm'}>
					<div class="boundary" aria-hidden="true" style:inset={bounds.margin + 'mm'}
						style:height={bounds.printableHeight + 'mm'}></div>
					{#if active}
						<div class="body" dir="auto" bind:this={pageText} bind:offsetHeight={textHeight}>{active.body}</div>
					{/if}
				</div>
			</div>
		{/if}
	</section>
</div>

<Dialog open={sharing} title={labels.share} onClose={closeShare}>
	<div class="stack">
		<Select label={labels.target} bind:value={section} options={[
			{ value: '', label: labels.choose },
			{ value: 'planning', label: labels.planning },
			{ value: 'minutes', label: labels.minutes }
		]} />
		{#if review?.kind === 'preview'}
			<strong>{labels.audience}</strong>
			<ul>
				{#each review.members as member (member.userId)}
					<li>{member.userId} · {member.role === 'viewer' ? labels.viewer : labels.editor}</li>
				{/each}
			</ul>
			<strong>{labels.body}</strong>
			<div class="body" dir="auto">{review.body}</div>
			<p>{labels.excluded}</p>
			<Checkbox label={labels.accept} checked={accepted === review}
				onchange={(event) => {
					accepted = event.currentTarget.checked && review?.kind === 'preview' ? review : undefined;
				}} />
		{:else if review}
			<p role="alert">{labels.stale}</p>
		{/if}
	</div>
	{#snippet footer()}
		<Button variant="secondary" onclick={closeShare}>{labels.cancel}</Button>
		<Button disabled={review?.kind !== 'preview' || accepted !== review} onclick={createCopy}>
			{labels.create}
		</Button>
	{/snippet}
</Dialog>
<UnsavedGuardDialog {guard} />

<style>
	h2, p, ol, ul { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	p {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}
	.intro { padding: var(--space-3) var(--space-5); }
	.workspace {
		display: grid;
		grid-template-columns: minmax(0, var(--drawer-width-compact)) minmax(0, 1fr);
		border-top: 1px solid var(--border-default);
	}
	.tools {
		background: var(--surface-card);
		border-inline-end: 1px solid var(--border-default);
		min-width: 0;
	}
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		overflow-wrap: anywhere;
	}
	.tools > .stack, details { padding: var(--space-5); }
	.tools > p:not(:empty) { padding: 0 var(--space-5) var(--space-4); }
	.tools section, details { border-top: 1px solid var(--border-default); }
	summary {
		cursor: pointer;
		font-weight: var(--weight-semibold);
		line-height: var(--touch-target-min);
	}
	ul { padding-inline-start: var(--space-5); }
	ol { list-style: none; padding: 0; }
	li button {
		display: grid;
		gap: var(--space-1);
		width: 100%;
		text-align: start;
		background: var(--surface-card);
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		padding: var(--space-2) var(--space-3);
		font: inherit;
		color: var(--text-primary);
		cursor: pointer;
	}
	li span {
		overflow: hidden;
		white-space: nowrap;
		text-overflow: ellipsis;
		font-size: var(--text-sm);
	}
	li button:hover { background: var(--surface-hover); }
	li button[aria-current] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
	}
	li button:active { background: var(--surface-pressed); }
	li button:focus-visible, summary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.layout {
		padding: var(--space-5);
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		gap: var(--space-3);
	}
	.bar {
		display: flex;
		gap: var(--space-3);
		align-items: end;
		flex-wrap: wrap;
	}
	.bar h2 {
		flex: auto;
		line-height: var(--control-height);
	}
	.layout :global(.sj-check) { min-height: var(--control-height); }
	.dimensions { font-variant-numeric: tabular-nums; }
	.preview { overflow: hidden; }
	.paper {
		position: relative;
		box-sizing: border-box;
		background: var(--surface-card);
		margin-inline: auto;
		outline: 1px solid var(--border-strong);
		outline-offset: -1px;
	}
	.boundary {
		position: absolute;
		pointer-events: none;
		outline: 1px dashed var(--border-strong);
		outline-offset: var(--space-1);
	}
	.reading {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		padding: var(--space-4);
	}
	.body {
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		line-height: var(--leading-normal);
		font-size: var(--text-lg);
	}
	.workspace :global(.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		white-space: normal;
	}

	@media (max-width: 767px) {
		.workspace { grid-template-columns: minmax(0, 1fr); }
		.layout { border-top: 1px solid var(--border-default); }
	}

	@media (max-width: 767px), (pointer: coarse) {
		.workspace :global(.sj-btn), .layout :global(.sj-check), .stack :global(.sj-check) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		li button, .paper, .boundary { border: 1px solid currentcolor; }
		li button[aria-current] { border: 2px solid highlight; }
		li button:focus-visible, summary:focus-visible {
			outline: 2px solid highlight;
			outline-offset: 2px;
		}
	}
</style>
