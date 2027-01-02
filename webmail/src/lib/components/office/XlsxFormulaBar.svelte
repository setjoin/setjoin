<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { ApprovedFunction, reconcileLtsc2024FunctionCatalog } from '$lib/office/ltsc2024FunctionCatalog';

	type CatalogRow = ReturnType<typeof reconcileLtsc2024FunctionCatalog>['rows'][number];
	type Entry = Pick<ApprovedFunction, 'name' | 'category' | 'kind'>;

	// The review model has no bundled inventory. A supplied catalog replaces this starter set.
	const defaults: Entry[] = Object.entries({
		'Date and time': 'DATE DATEDIF DAY EDATE EOMONTH HOUR MINUTE MONTH NETWORKDAYS NETWORKDAYS.INTL NOW SECOND TIME TODAY WEEKDAY WORKDAY YEAR',
		Financial: 'FV IRR NPV PMT PV RATE XIRR XNPV',
		Information: 'ISBLANK ISERROR ISNA ISNUMBER ISTEXT',
		Logical: 'AND FALSE IF IFERROR IFNA IFS LAMBDA LET NOT OR SWITCH TRUE XOR',
		'Lookup and reference': 'CHOOSE CHOOSECOLS CHOOSEROWS COLUMN DROP FILTER HLOOKUP HSTACK INDEX INDIRECT LOOKUP MATCH OFFSET ROW SORT SORTBY TAKE TOCOL TOROW TRANSPOSE UNIQUE VLOOKUP VSTACK XLOOKUP XMATCH',
		Math: 'ABS AGGREGATE CEILING.MATH FLOOR.MATH INT MOD POWER PRODUCT RAND RANDBETWEEN ROUND ROUNDDOWN ROUNDUP SEQUENCE SQRT SUBTOTAL SUM SUMIF SUMIFS SUMPRODUCT',
		Statistical: 'AVERAGE AVERAGEIF AVERAGEIFS COUNT COUNTA COUNTBLANK COUNTIF COUNTIFS LARGE MAX MAXIFS MEDIAN MIN MINIFS RANK.EQ SMALL STDEV.P STDEV.S VAR.P VAR.S',
		Text: 'CONCAT CONCATENATE EXACT FIND LEFT LEN LOWER MID PROPER REPLACE RIGHT SEARCH SUBSTITUTE TEXT TEXTAFTER TEXTBEFORE TEXTJOIN TEXTSPLIT TRIM UPPER VALUE'
	}).flatMap(([category, names]) => names.split(' ').map(name => ({ name, category, kind: 'built-in' as const })));

	function canInsert(row: CatalogRow) {
		// A version lock can record a rejected spelling. Reopening a file is a separate check.
		return row.status === 'version-locked' && !row.excludedBy &&
			['input', 'wizard'].every(operation =>
				row.checks.some(check => check.operation === operation && check.actual?.available === true)
			);
	}

	function available(entries: readonly (Entry | CatalogRow)[]) {
		const functions: { name: string; category: string }[] = [];
		const seen = new SvelteSet<string>();
		for (const row of entries) {
			if ('status' in row && !canInsert(row)) continue;
			if (row.kind !== 'built-in' && row.kind !== 'legacy-alias') continue;
			const spelling = row.name.trim();
			if (!/^[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)*$/.test(spelling)) continue;
			const name = spelling.toUpperCase();
			const category = row.category?.trim();
			if (!category || seen.has(name)) continue;
			seen.add(name);
			functions.push({ name, category });
		}
		return functions.sort((a, b) => a.name.localeCompare(b.name, 'en'));
	}

	function cellReference(text: string) {
		const match = /^\$?([a-zA-Z]{1,3})\$?([1-9]\d{0,6})$/.exec(text.trim());
		if (!match || Number(match[2]) > 1048576) return null;
		const letters = match[1].toUpperCase();
		if (letters.length === 3 && letters > 'XFD') return null;
		return letters + match[2];
	}

	// Check only obvious input errors. The workbook owns parsing and calculation.
	function validate(text: string) {
		if (!text.startsWith('=')) return '';
		if (!text.slice(1).trim()) return 'Enter a formula after the equals sign.';
		if (text.length > 8192) return 'Formulas can contain up to 8,192 characters.';
		let depth = 0;
		let quote = '';
		for (const char of text) {
			if (quote) {
				if (char === quote) quote = '';
			} else if (char === '"' || char === "'") quote = char;
			else if (char === '[') return ''; // Leave structured references to the workbook.
			else if (char === '(') depth++;
			else if (char === ')' && --depth < 0) break;
		}
		if (quote) return 'Close the quoted text or sheet name.';
		return depth === 0 ? '' : 'Check the parentheses in the formula.';
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Dialog, IconButton, Button } from '$lib/components/ui';

	let {
		activeCell, formula, formulaError = '', readOnly = false, revoked = false,
		catalog = defaults, onJump, onCommit, onCancel
	}: {
		activeCell: string;
		formula: string;
		formulaError?: string | null;
		readOnly?: boolean;
		revoked?: boolean;
		catalog?: readonly (Entry | CatalogRow)[];
		onJump: (cell: string) => void;
		onCommit: (value: string, cell: string) => void;
		onCancel?: () => void;
	} = $props();

	const uid = $props.id();
	let editor: HTMLTextAreaElement | undefined;
	let search: HTMLInputElement | undefined;
	let results: HTMLDivElement | undefined;
	let locked = $derived(readOnly || revoked);
	// Reset even when the next cell has identical text or access changes mid-edit.
	const sourceCell = $derived(revoked ? '' : activeCell);
	const sourceText = $derived(revoked ? '' : formula);
	let source = $derived({ cell: sourceCell, text: sourceText, locked });
	let address = $derived(source.cell);
	let draft = $derived(source.text);
	let addressError = $state(false);
	let localError = $state('');
	let dirty = $derived(!locked && draft !== formula);
	let error = $derived(!revoked && (localError || formulaError));
	let open = $state(false);
	let query = $state('');
	let category = $state('');
	let functions = $derived(available(catalog));
	let categories = $derived([...new SvelteSet(functions.map(item => item.category))].sort());
	let needle = $derived(query.trim().toUpperCase());
	let matches = $derived(functions.filter(item =>
		(!category || item.category === category) && item.name.includes(needle)
	));

	$effect(() => {
		void source;
		addressError = false;
		localError = '';
		open = false;
		query = '';
	});

	function nameKey(event: KeyboardEvent) {
		if (event.isComposing || revoked || dirty || !['Enter', 'Escape'].includes(event.key)) return;
		event.preventDefault();
		event.stopPropagation();
		const cell = cellReference(address);
		addressError = event.key === 'Enter' && !cell;
		if (addressError) return;
		address = activeCell;
		if (event.key === 'Enter' && cell) onJump(cell);
	}

	function commit() {
		if (!dirty || open) return;
		localError = validate(draft);
		if (localError) editor?.focus();
		else onCommit(draft, activeCell);
	}

	function cancel() {
		if (locked || open) return;
		draft = formula;
		localError = '';
		editor?.focus();
		onCancel?.();
	}

	function editKey(event: KeyboardEvent) {
		if (event.isComposing || locked || !['Enter', 'Escape'].includes(event.key)) return;
		event.preventDefault();
		event.stopPropagation();
		if (event.key === 'Escape') cancel();
		else if (!event.repeat) commit();
	}

	function showPicker(trigger: HTMLButtonElement) {
		if (locked) return;
		trigger.focus();
		query = '';
		category = '';
		open = true;
		void tick().then(() => { if (open) search?.focus(); });
	}

	function insert(name: string) {
		if (!open || locked || !editor || !matches.some(item => item.name === name)) return;
		const offset = draft.startsWith('=') ? 1 : 0;
		let start = Math.max(offset, editor.selectionStart);
		let end = Math.max(offset, editor.selectionEnd);
		// At a complete expression's boundary, wrap it instead of joining two operands.
		if (start === end && (start === offset || end === draft.length) &&
			!/[=+\-*/^&<>,;:(]$/.test(draft.trimEnd())) {
			start = offset;
			end = draft.length;
		}
		const prefix = (offset ? '' : '=') + draft.slice(0, start) + name + '(';
		draft = prefix + draft.slice(start, end) + ')' + draft.slice(end);
		const caret = prefix.length + (end > start ? end - start + 1 : 0);
		localError = '';
		open = false;
		void tick().then(() => {
			if (!editor || locked) return;
			editor.focus();
			editor.setSelectionRange(caret, caret);
		});
	}

	function navigate(event: KeyboardEvent, index = -1) {
		if (event.isComposing || !matches.length) return;
		if (index === -1 && event.key === 'Enter') {
			event.preventDefault();
			insert(matches.find(item => item.name === needle)?.name ?? matches[0].name);
			return;
		}
		const last = matches.length - 1;
		let next: number;
		if (event.key === 'ArrowDown') next = index === last ? 0 : index + 1;
		else if (event.key === 'ArrowUp') next = index <= 0 ? last : index - 1;
		else if (index >= 0 && event.key === 'Home') next = 0;
		else if (index >= 0 && event.key === 'End') next = last;
		else return;
		event.preventDefault();
		results?.querySelectorAll('button')[next]?.focus();
	}
</script>

<div role="group" aria-label="Formula bar" class="bar">
	<input class="input reference" aria-label="Name Box" autocomplete="off" spellcheck="false"
		value={address} disabled={revoked} readonly={dirty}
		aria-invalid={addressError} aria-describedby={addressError ? uid + '-address' : undefined}
		oninput={event => {
			if (revoked || dirty) return;
			address = event.currentTarget.value;
			addressError = false;
		}}
		onkeydown={nameKey}
		onblur={() => { address = revoked ? '' : activeCell; addressError = false; }} />
	<IconButton label="Cancel edit" shortcut="Esc" disabled={!dirty} onclick={cancel}>
		<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
			stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
			<path d="M6 6l12 12M18 6 6 18" />
		</svg>
	</IconButton>
	<IconButton label="Commit formula" shortcut="Enter" disabled={!dirty} onclick={commit}>
		<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
			stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
			<path d="m4 12 5 5L20 6" />
		</svg>
	</IconButton>
	<IconButton label="Insert function" disabled={locked} aria-haspopup="dialog" aria-expanded={open}
		onclick={event => showPicker(event.currentTarget)}>
		<span aria-hidden="true" class="fx">fx</span>
	</IconButton>
	<textarea class="input formula" bind:this={editor} aria-label="Formula" rows={1} wrap="off"
		readonly={locked} disabled={revoked} spellcheck="false" value={draft}
		aria-invalid={!!error} aria-describedby={error ? uid + '-error' : undefined}
		oninput={event => {
			if (locked) return;
			draft = event.currentTarget.value;
			localError = '';
		}}
		onkeydown={editKey}></textarea>
</div>
{#if addressError}
	<p role="alert" id={uid + '-address'}>Enter a cell reference from A1 to XFD1048576.</p>
{/if}
{#if error}
	<p role="alert" id={uid + '-error'}>{error}</p>
{/if}
{#if locked}
	<p role="status" aria-live="polite">{revoked ? 'Access revoked' : 'Read-only'}</p>
{/if}

<Dialog open={open && !locked} title="Insert function" onClose={() => open = false}>
	<div class="filters">
		<label class="sj-filter-field" for={uid + '-search'}>
			Search functions
			<input id={uid + '-search'} class="input" type="search" bind:this={search}
				bind:value={query} onkeydown={event => navigate(event)} />
		</label>
		<label class="sj-filter-field" for={uid + '-category'}>
			Category
			<select class="input" id={uid + '-category'} bind:value={category}>
				<option value="">All categories</option>
				{#each categories as group (group)}
					<option value={group}>{group}</option>
				{/each}
			</select>
		</label>
	</div>
	<p role="status" aria-live="polite" aria-atomic="true">
		LTSC 2024 · {matches.length ? matches.length + (matches.length === 1 ? ' function' : ' functions') : 'No matching functions'}
	</p>
	<div class="results" role="group" aria-label="Functions" bind:this={results}>
		{#each matches as item, index (item.name)}
			<button type="button" tabindex={index === 0 ? 0 : -1} onclick={() => insert(item.name)}
				onkeydown={event => navigate(event, index)}>
				<strong>{item.name}</strong>
				<span>{item.category}</span>
			</button>
		{/each}
	</div>
	{#snippet footer()}
		<Button variant="secondary" onclick={() => open = false}>Cancel</Button>
	{/snippet}
</Dialog>

<style>
	.bar, .filters {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		flex-wrap: wrap;
	}
	.reference, .formula, strong {
		font-family: var(--font-mono);
	}
	.reference {
		width: 14ch;
	}
	.formula {
		min-width: 14ch;
		flex: 1 1 16ch;
		padding-block: var(--space-2);
		resize: vertical;
	}
	.fx {
		font-size: var(--text-lg);
		font-style: italic;
		font-weight: var(--weight-semibold);
	}
	.filters {
		gap: var(--space-3);
	}
	label {
		flex: 1 1 16ch;
	}
	p {
		color: var(--text-caption);
		font-size: var(--text-sm);
		margin-block: var(--space-2);
		overflow-wrap: anywhere;
	}
	[role='alert'] {
		color: var(--danger-fg);
	}
	.results {
		max-height: 35vh;
		overflow-y: auto;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.results button {
		display: flex;
		justify-content: space-between;
		gap: var(--space-2);
		align-items: center;
		width: 100%;
		min-height: var(--control-height);
		padding-inline: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		border: none;
		cursor: pointer;
		font-size: var(--text-sm);
	}
	.results span { color: var(--text-secondary); }
	.results button:hover { background: var(--surface-hover); }
	.results button:active { background: var(--surface-selected); }
	.results button:focus-visible {
		background: var(--surface-selected);
		outline: 2px solid var(--accent);
		outline-offset: -2px;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.input, .results button { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.results, .input { border-color: ButtonBorder; }
		.input:focus-visible, .results button:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
	}
</style>
