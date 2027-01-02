<svelte:options runes={true} />

<script lang="ts" module>
	export interface DocxPageLayout {
		paperSize: 'A4' | 'Letter' | 'Legal';
		orientation: 'portrait' | 'landscape';
		marginPreset: 'normal' | 'narrow' | 'wide';
		includeHeader: boolean;
		includeFooter: boolean;
	}

	type PageRange = { start: number; end: number };

	export interface DocxOutputOptions extends DocxPageLayout {
		/** Inclusive, one-based ranges in document order. */
		pages: 'all' | PageRange[];
		markup: 'cleanCopy' | 'withMarkup';
	}

	type Selection = { pages: DocxOutputOptions['pages']; count: number } | { error: string };

	function selectPages(
		mode: 'all' | 'current' | 'custom', text: string, current: number, total: number
	): Selection {
		if (!Number.isSafeInteger(total) || total < 1) {
			return { error: 'Page count unavailable. Wait for the document to finish paginating.' };
		}
		if (mode === 'all') return { pages: 'all', count: total };
		if (mode === 'current') {
			if (!Number.isSafeInteger(current) || current < 1 || current > total) {
				return { error: 'The current page is unavailable. Choose all pages or a custom range.' };
			}
			return { pages: [{ start: current, end: current }], count: 1 };
		}

		const ranges: PageRange[] = [];
		for (const part of text.split(',')) {
			const match = /^(\d+)(?:\s*-\s*(\d+))?$/.exec(part.trim());
			if (!match) return { error: 'Enter page numbers or ranges separated by commas, like 1-3, 5.' };
			const start = Number(match[1]);
			const end = Number(match[2] ?? match[1]);
			if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) ||
				start < 1 || end < 1 || start > total || end > total) {
				return { error: `Choose page numbers from 1 to ${total}.` };
			}
			if (start > end) return { error: 'Start each range with the lower page number.' };
			ranges.push({ start, end });
		}

		// Match PdfPageSelection without allocating an entry for every page.
		const pages: PageRange[] = [];
		for (const range of ranges.sort((a, b) => a.start - b.start)) {
			const last = pages.at(-1);
			if (last && range.start <= last.end + 1) last.end = Math.max(last.end, range.end);
			else pages.push(range);
		}
		return { pages, count: pages.reduce((sum, { start, end }) => sum + (end - start + 1), 0) };
	}
</script>

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button, Checkbox, Dialog, Input, Radio, Select } from '$lib/components/ui';

	type OutputHandler = (options: DocxOutputOptions, signal: AbortSignal) => void | Promise<void>;

	let {
		open = true, pageCount, currentPage = 1, readOnly = false, revoked = false,
		onPrint, onExportPdf, onClose
	}: {
		open?: boolean;
		/** Use the editor's pagination, optionally resolved per layout. */
		pageCount: number | ((layout: DocxPageLayout) => number);
		currentPage?: number;
		readOnly?: boolean;
		revoked?: boolean;
		onPrint: OutputHandler;
		onExportPdf: OutputHandler;
		onClose: () => void;
	} = $props();

	const uid = $props.id();
	const destinations = ['Print', 'Export to PDF'] as const;
	type Destination = typeof destinations[number];
	const paper = { A4: [11906, 16838], Letter: [12240, 15840], Legal: [12240, 20160] };
	const margins = { normal: 1440, narrow: 720, wide: 2160 };

	function defaults(): DocxPageLayout {
		return {
			paperSize: 'A4', orientation: 'portrait', marginPreset: 'normal',
			includeHeader: true, includeFooter: true
		};
	}

	let destination = $state<Destination>('Print');
	let layout = $state(defaults());
	let mode = $state<'all' | 'current' | 'custom'>('all');
	let custom = $state('');
	let includeMarkup = $state(false);
	let pending = $state.raw<AbortController>();
	let failure = $state('');

	const disabled = $derived(readOnly || revoked || !!pending);
	const total = $derived(!open || revoked ? 0 : typeof pageCount === 'function' ? pageCount({ ...layout }) : pageCount);
	const selection = $derived(selectPages(mode, custom, currentPage, total));
	const error = $derived('error' in selection ? selection.error : '');
	const dimensions = $derived(paper[layout.paperSize]);
	const width = $derived(dimensions[layout.orientation === 'portrait' ? 0 : 1]);
	const height = $derived(dimensions[layout.orientation === 'portrait' ? 1 : 0]);
	const inset = $derived(margins[layout.marginPreset]);

	function cancelPending() {
		pending?.abort();
		pending = undefined;
	}

	onDestroy(cancelPending);
	$effect(() => {
		if (!open || revoked || readOnly) {
			cancelPending();
			failure = '';
			destination = 'Print';
			layout = defaults();
			mode = 'all';
			custom = '';
			includeMarkup = false;
		}
	});

	function dismiss() {
		cancelPending();
		onClose();
	}

	function switchTab(event: KeyboardEvent) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		if (disabled) return;
		if (event.key === 'Home') destination = 'Print';
		else if (event.key === 'End') destination = 'Export to PDF';
		else if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
			destination = destination === 'Print' ? 'Export to PDF' : 'Print';
		} else return;
		event.preventDefault();
		failure = '';
		document.getElementById(`${uid}-tab-${destinations.indexOf(destination)}`)?.focus();
	}

	async function submit(form: HTMLFormElement) {
		if (!open || disabled || 'error' in selection) return;
		const output = destination === 'Print' ? onPrint : onExportPdf;
		const request = new AbortController();
		pending = request;
		failure = '';
		// Keep focus inside the trap before the submitting control becomes disabled.
		const dialog = form.closest<HTMLElement>('[role="dialog"]');
		if (dialog?.contains(document.activeElement)) dialog.focus({ preventScroll: true });
		try {
			await output({
				...layout, pages: selection.pages,
				markup: includeMarkup ? 'withMarkup' : 'cleanCopy'
			}, request.signal);
		} catch {
			if (!request.signal.aborted) {
				pending = undefined;
				failure = destination === 'Print'
					? 'Could not print the document. Try again.'
					: 'Could not export the PDF. Try again.';
			}
			return;
		}
		if (!request.signal.aborted) {
			pending = undefined;
			onClose();
		}
	}
</script>

<Dialog {open} title="Print or export to PDF" onClose={dismiss}>
	<div role="tablist" aria-label="Output">
		{#each destinations as item, index (item)}
			<button
				type="button" role="tab" id="{uid}-tab-{index}" aria-controls="{uid}-panel"
				aria-selected={destination === item} tabindex={destination === item ? 0 : -1}
				{disabled} onkeydown={switchTab}
				onclick={disabled ? undefined : () => { destination = item; failure = ''; }}
			>{item}</button>
		{/each}
	</div>
	<div role="tabpanel" id="{uid}-panel" aria-labelledby="{uid}-tab-{destinations.indexOf(destination)}">
		{#if revoked}
			<p role="alert">Access to this document was revoked.</p>
		{:else}
			{#if readOnly}
				<p role="alert">Printing and PDF export are unavailable in read-only mode.</p>
			{/if}
			<form id="{uid}-form" onsubmit={(event) => {
				event.preventDefault();
				void submit(event.currentTarget);
			}} oninput={() => failure = ''}>
				<div class="summary" role="status" aria-live="polite" aria-atomic="true">
					<svg aria-hidden="true" viewBox="0 0 {width} {height}" fill="none" stroke="currentColor" stroke-width="420">
						<rect x="210" y="210" width={width - 420} height={height - 420} rx="480" />
						<rect x={inset} y={inset} width={width - 2 * inset} height={height - 2 * inset}
							stroke-width="240" stroke-dasharray="620 420" />
						{#if layout.includeHeader}
							<path d="M{inset + 640} {inset + 760} H{width - inset - 640}" />
						{/if}
						{#if layout.includeFooter}
							<path d="M{inset + 640} {height - inset - 760} H{width - inset - 640}" />
						{/if}
					</svg>
					<div>
						<strong>
							{#if pending}
								{destination === 'Print' ? 'Preparing to print…' : 'Exporting PDF…'}
							{:else if 'count' in selection}
								{selection.count} of {total} {total === 1 ? 'page' : 'pages'} selected
							{:else}
								Check page selection
							{/if}
						</strong>
						{layout.paperSize} · {layout.orientation} · {includeMarkup ? 'With markup' : 'Clean copy'}
					</div>
				</div>
				<div class="geometry">
					<Select label="Paper size" bind:value={layout.paperSize} options={Object.keys(paper)} {disabled} />
					<Select label="Orientation" bind:value={layout.orientation} {disabled} options={[
						{ value: 'portrait', label: 'Portrait' }, { value: 'landscape', label: 'Landscape' }
					]} />
					<Select label="Margins" bind:value={layout.marginPreset} {disabled} options={[
						{ value: 'normal', label: 'Normal (1 in)' },
						{ value: 'narrow', label: 'Narrow (0.5 in)' },
						{ value: 'wide', label: 'Wide (1.5 in)' }
					]} />
				</div>
				<fieldset>
					<legend>Pages</legend>
					<div class="choices">
						<Radio name="{uid}-pages" label="All pages" value="all" checked={mode === 'all'}
							{disabled} onchange={() => mode = 'all'} />
						<Radio name="{uid}-pages" label="Current page ({currentPage})" value="current"
							checked={mode === 'current'} {disabled} onchange={() => mode = 'current'} />
						<Radio name="{uid}-pages" label="Custom" value="custom" checked={mode === 'custom'}
							{disabled} onchange={() => mode = 'custom'} />
					</div>
					{#if mode === 'custom'}
						<Input type="text" label="Page range" placeholder="1-3, 5" bind:value={custom} {disabled}
							aria-invalid={!!error} aria-describedby={error ? uid + '-error' : undefined} />
					{/if}
					{#if error}
						<p id="{uid}-error" role="alert">{error}</p>
					{/if}
				</fieldset>
				<fieldset>
					<legend>Include</legend>
					<div class="choices">
						<Checkbox label="Header" bind:checked={layout.includeHeader} {disabled} />
						<Checkbox label="Footer" bind:checked={layout.includeFooter} {disabled} />
					</div>
					<Checkbox label="Comments and tracked changes" bind:checked={includeMarkup} {disabled} />
				</fieldset>
				{#if failure}<p role="alert">{failure}</p>{/if}
			</form>
		{/if}
	</div>
	{#snippet footer()}
		<Button variant="ghost" onclick={dismiss}>Cancel</Button>
		<Button type="submit" form="{uid}-form" aria-busy={!!pending} disabled={disabled || !!error}>{destination}</Button>
	{/snippet}
</Dialog>

<style>
	[role="tablist"] {
		display: flex;
		border-bottom: 1px solid var(--border-default);
	}
	[role="tab"] {
		min-height: var(--tab-height);
		padding: 0 var(--space-3);
		border: none;
		border-bottom: var(--space-0-5) solid transparent;
		background: transparent;
		color: var(--text-secondary);
		font: inherit;
		font-weight: var(--weight-medium);
		cursor: pointer;
	}
	[role="tab"][aria-selected="true"] { color: var(--text-accent); border-color: var(--accent); }
	[role="tab"]:hover:enabled { background: var(--surface-hover); }
	[role="tab"]:active:enabled { background: var(--surface-pressed); }
	[role="tab"]:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	[role="tab"]:disabled { cursor: not-allowed; color: var(--text-disabled); }
	[role="tabpanel"], form, fieldset, .geometry {
		display: grid;
		min-width: 0;
		gap: var(--space-3);
	}
	[role="tabpanel"] { padding-top: var(--space-3); }
	.summary {
		display: flex;
		gap: var(--space-3);
		align-items: center;
		background: var(--surface-page);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		padding: var(--space-3);
	}
	svg { width: var(--space-10); height: var(--space-10); color: var(--text-accent); flex: none; }
	strong { display: block; color: var(--text-primary); font-size: var(--text-md); }
	.geometry { grid-template-columns: 1fr 1fr 1.3fr; gap: var(--space-2); }
	fieldset {
		border: none;
		margin: 0;
		padding: 0;
		gap: var(--space-2);
	}
	legend {
		padding: 0 0 var(--space-1);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.choices { display: flex; flex-wrap: wrap; gap: var(--space-2) var(--space-4); }
	[role="alert"] { margin: 0; color: var(--danger-fg); }

	@media (max-width: 440px) {
		.geometry { grid-template-columns: 1fr; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		[role="tab"], form :global(label.radio), form :global(label.sj-check),
		form :global(select), form :global(input[type="text"]) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		[role="tab"][aria-selected="true"] { border-color: Highlight; }
		[role="tab"]:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		[role="tab"]:disabled { color: GrayText; }
	}
</style>
