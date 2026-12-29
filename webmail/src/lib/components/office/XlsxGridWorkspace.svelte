<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { Badge, Button, Dialog, Input } from '$lib/components/ui';
	import {
		createXlsxGridStore, displayCell,
		type CalculationMode, type XlsxChange, type XlsxSheet
	} from '$lib/office/xlsxGridStore.svelte';

	let {
		workbookId, initialSheets = [], rows = 16, columns = 8, calculationMode = 'auto',
		readOnly = false, revoked = false, onChange
	}: {
		/** Change this ID when switching workbooks to reset the grid view. */
		workbookId?: string;
		/** Replace the snapshot to refresh calculation results in the current workbook. */
		initialSheets?: readonly XlsxSheet[];
		rows?: number;
		columns?: number;
		calculationMode?: CalculationMode;
		readOnly?: boolean;
		revoked?: boolean;
		onChange?: (change: XlsxChange) => void;
	} = $props();

	const uid = $props.id();
	const locked = $derived(readOnly || revoked);
	const snapshot = $derived(revoked ? null : initialSheets);
	let loaded = untrack(() => snapshot);
	let loadedId = untrack(() => workbookId);
	let loadedLock = untrack(() => locked);
	const grid = createXlsxGridStore(
		loaded ?? [], () => !locked, (change) => onChange?.(change), () => ({ rows, columns })
	);
	let workspace = $state<HTMLElement>();
	let editor = $state<HTMLInputElement>();
	let reference = $state<string | null>(null);
	let invalidReference = $state(false);
	let renaming = $state(false);
	let name = $state('');
	let nameError = $state('');

	function resetReference() {
		reference = null;
		invalidReference = false;
	}

	function closeRename() {
		renaming = false;
		name = '';
		nameError = '';
	}

	$effect.pre(() => {
		const next = snapshot;
		if (next === loaded && workbookId === loadedId && locked === loadedLock) return;
		loadedLock = locked;
		if (next !== loaded || workbookId !== loadedId) {
			const reset = !next || !loaded || workbookId !== loadedId;
			// Navigation within the grid must not trigger another snapshot refresh.
			untrack(() => grid.refresh(next ?? [], reset));
			loaded = next;
			loadedId = workbookId;
		}
		if (locked) grid.cancel();
		closeRename();
		resetReference();
	});

	async function focusSelection(target: 'gridcell' | 'tab' = 'gridcell') {
		await tick();
		workspace?.querySelector<HTMLElement>(`[role="${target}"][aria-selected="true"]`)?.focus();
	}

	function goTo(address: string) {
		if (!grid.select(address)) {
			invalidReference = true;
			return;
		}
		resetReference();
		void focusSelection();
	}

	function activateSheet(index: number) {
		grid.selectSheet(index);
		resetReference();
		void focusSelection('tab');
	}

	function tabKey(event: KeyboardEvent) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		const count = grid.sheets.length;
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (grid.index + 1) % count; break;
			case 'ArrowLeft': next = (grid.index + count - 1) % count; break;
			case 'Home': next = 0; break;
			case 'End': next = count - 1; break;
			default: return;
		}
		event.preventDefault();
		activateSheet(next);
	}

	function startEdit() {
		if (locked) return;
		grid.edit();
		editor?.focus();
		editor?.select();
	}

	function finishEdit(save: boolean) {
		if (save) grid.commit();
		else grid.cancel();
		void focusSelection();
	}

	function handleKey(event: KeyboardEvent, inEditor = false) {
		if (event.isComposing || event.ctrlKey || event.metaKey || event.altKey) return;
		const key = event.key;
		if (inEditor && !grid.editing && key === 'Tab') return;
		if (key === 'Escape') {
			if (!inEditor && !grid.editing) return;
			event.stopPropagation();
			finishEdit(false);
		} else if (!inEditor && (key === 'Enter' || key === ' ' || key === 'F2')) {
			startEdit();
		} else if ((!inEditor || key === 'Tab' || key === 'Enter') && grid.navigate(key, event.shiftKey)) {
			resetReference();
			void focusSelection();
		} else {
			return;
		}
		event.preventDefault();
	}

	function openRename() {
		if (locked) return;
		grid.commit();
		name = grid.sheet.name;
		renaming = true;
	}
</script>

<section bind:this={workspace} aria-label="Spreadsheet" class="workspace">
	{#if revoked}
		<p role="alert">Access revoked. This workbook is no longer available.</p>
	{:else}
		{#if readOnly}
			<p class="lock" aria-live="polite">Read-only workbook. You can inspect cells and formulas.</p>
		{/if}
		<div class="strip">
			<div role="tablist" aria-label="Worksheets">
				{#each grid.sheets as sheet, i (sheet.id)}
					<button
						type="button" role="tab" id="{uid}-tab-{i}" aria-controls="{uid}-panel"
						aria-selected={grid.index === i} tabindex={grid.index === i ? 0 : -1}
						onclick={() => activateSheet(i)} onkeydown={tabKey}
					>{sheet.name}</button>
				{/each}
			</div>
			<Button variant="ghost" disabled={locked} onclick={() => {
				grid.addSheet();
				activateSheet(grid.index);
			}}>Add sheet</Button>
			<Button variant="ghost" disabled={locked} onclick={openRename}>Rename sheet</Button>
			<Badge variant="accent" dot label={`Calculation · ${calculationMode}`} />
			<Button
				variant={grid.formulas ? 'secondary' : 'ghost'} aria-pressed={grid.formulas}
				onclick={grid.toggleFormulas}
			>Show formulas</Button>
		</div>

		<div role="tabpanel" id="{uid}-panel" aria-labelledby="{uid}-tab-{grid.index}">
			<div class="strip formula">
				<form onsubmit={(event) => {
					event.preventDefault();
					goTo(reference ?? grid.address);
				}}>
					<input
						class="address" aria-label="Cell reference" spellcheck="false"
						value={reference ?? grid.address} aria-invalid={invalidReference}
						aria-describedby={invalidReference ? uid + '-invalid' : undefined}
						oninput={(event) => {
							reference = event.currentTarget.value;
							invalidReference = false;
						}}
						onkeydown={(event) => {
							if (event.key === 'Escape') {
								event.stopPropagation();
								resetReference();
								void focusSelection();
							}
						}}
					/>
					<Button type="submit" variant="secondary">Go</Button>
				</form>
				<label for="{uid}-editor" class="symbol">fx</label>
				<input
					bind:this={editor} class="editor" id="{uid}-editor"
					aria-label="Value or formula for {grid.address}" spellcheck="false"
					readonly={locked} value={grid.input}
					oninput={(event) => grid.edit(event.currentTarget.value)}
					onkeydown={(event) => handleKey(event, true)}
				/>
				<Button disabled={locked || !grid.editing} onclick={() => finishEdit(true)}>Apply</Button>
				<Button variant="ghost" disabled={locked || !grid.editing} onclick={() => finishEdit(false)}>Cancel</Button>
			</div>
			{#if invalidReference}
				<p id="{uid}-invalid" role="alert">Enter a single cell from A1 to XFD1048576 using uppercase letters.</p>
			{/if}

			<!-- The scroll region is a keyboard target independent of the grid's arrow navigation. -->
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="viewport" role="region" aria-label="Worksheet cells" tabindex="0">
				<table role="grid" aria-label={grid.sheet.name} aria-readonly={locked} aria-describedby="{uid}-help">
					<thead>
						<tr>
							<th scope="col" aria-label="Row number"></th>
							{#each grid.columns as column (column)}
								<th scope="col">{column}</th>
							{/each}
						</tr>
					</thead>
					<tbody>
						{#each grid.rows as row (row)}
							<tr>
								<th scope="row">{row}</th>
								{#each grid.columns as column (column)}
									{@const address = column + row}
									{@const selected = address === grid.address}
									{@const cell = grid.sheet.cells[address]}
									{@const text = displayCell(cell, grid.formulas)}
									<td
										role="gridcell" aria-selected={selected} tabindex={selected ? 0 : -1}
										aria-label={address + (text ? ' ' + text : '')}
										aria-describedby={cell?.spill || (cell?.error && text !== cell.error) ? uid + '-' + address : undefined}
										onclick={() => goTo(address)} ondblclick={startEdit}
										onkeydown={(event) => handleKey(event)}
									>
										{#if text && text !== cell?.error}
											<span class="value" class:numeric={typeof cell?.value === 'number' && !grid.formulas}>{text}</span>
										{/if}
										{#if cell?.error || cell?.spill}
											<span id="{uid}-{address}">
												{#if cell.error}<Badge variant="danger" label={cell.error} />{/if}
												{#if cell.spill}<Badge variant="info" label="Spill" />{/if}
											</span>
										{/if}
									</td>
								{/each}
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			<div class="strip foot">
				<span role="status" aria-live="polite" aria-atomic="true">
					{grid.sheet.name} · {grid.address}{grid.editing ? ' · Editing' : ''}
				</span>
				<span id="{uid}-help">
					Use arrows to move.{#if !locked} Enter edits or applies. Escape cancels.{/if}
				</span>
			</div>
		</div>

		<Dialog open={renaming && !locked} title="Rename sheet" onClose={closeRename}>
			<form id="{uid}-rename" onsubmit={(event) => {
				event.preventDefault();
				nameError = grid.renameSheet(name) ?? '';
				if (!nameError) closeRename();
			}}>
				<Input label="Sheet name" bind:value={name} error={nameError} oninput={() => nameError = ''} />
			</form>
			{#snippet footer()}
				<Button variant="ghost" onclick={closeRename}>Cancel</Button>
				<Button form="{uid}-rename" type="submit" disabled={locked}>Rename</Button>
			{/snippet}
		</Dialog>
	{/if}
</section>

<style>
	.workspace {
		min-width: 0;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font: var(--text-sm) var(--font-sans);
		color: var(--text-primary);
	}
	.strip, [role="tablist"], .formula form {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.strip {
		flex-wrap: wrap;
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
	}
	[role="tablist"] {
		max-width: 100%;
		overflow-x: auto;
		margin-right: auto;
	}
	[role="tab"] {
		min-height: var(--tab-height);
		padding: 0 var(--space-3);
		white-space: nowrap;
		background: transparent;
		border: 0;
		border-bottom: var(--space-0-5) solid transparent;
		color: var(--text-secondary);
		cursor: pointer;
	}
	[role="tab"]:hover, td:hover {
		background: var(--surface-hover);
	}
	[role="tab"][aria-selected="true"] {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		border-bottom-color: var(--accent);
		font-weight: var(--weight-semibold);
	}
	input {
		min-height: var(--control-height);
		padding: 0 var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font: inherit;
		font-family: var(--font-mono);
	}
	.address { width: 13ch; }
	.editor { flex: 1 1 18ch; min-width: 0; }
	.symbol {
		color: var(--text-secondary);
		font-style: italic;
		font-weight: var(--weight-semibold);
	}
	.viewport { overflow: auto; max-height: 60vh; }
	table {
		width: 100%;
		border-spacing: 0;
		font-variant-numeric: tabular-nums;
	}
	th, td {
		height: var(--row-height);
		padding: 0 var(--space-2);
		border-right: 1px solid var(--border-default);
		border-bottom: 1px solid var(--border-default);
		white-space: nowrap;
	}
	th {
		position: sticky;
		background: var(--surface-page);
		color: var(--text-secondary);
		font-weight: var(--weight-medium);
	}
	thead th { top: 0; z-index: 1; }
	tbody th { left: 0; text-align: right; }
	td {
		min-width: 14ch;
		cursor: cell;
		scroll-margin: var(--touch-target-min) 12ch;
	}
	.value {
		display: inline-block;
		max-width: 28ch;
		overflow: hidden;
		text-overflow: ellipsis;
		vertical-align: middle;
	}
	.numeric { text-align: right; }
	.numeric:only-child { width: 100%; }
	td[aria-selected="true"] {
		background: var(--surface-selected);
		outline: 2px solid var(--accent);
		outline-offset: -2px;
	}
	.workspace :is(button, td, input, .viewport):focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: -2px;
	}
	.foot { justify-content: space-between; color: var(--text-secondary); border: 0; }
	[role="status"] { font-weight: var(--weight-medium); }
	p { margin: 0; padding: var(--space-2) var(--space-3); }
	[role="alert"] { color: var(--danger-fg); background: var(--danger-bg); }
	.lock { background: var(--warning-bg); color: var(--warning-fg); }

	@media (pointer: coarse), (max-width: 767px) {
		input, [role="tab"] { min-height: var(--touch-target-min); }
		td { height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		[aria-selected="true"] { outline: 2px solid Highlight; outline-offset: -2px; }
		.workspace :is(button, td, input, .viewport):focus-visible { outline-color: Highlight; }
	}
</style>
