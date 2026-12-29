<svelte:options runes={true} />

<script lang="ts" module>
	const scopes = [
		{ id: 'active-sheet', label: 'Active sheet' },
		{ id: 'workbook', label: 'Entire workbook' },
		{ id: 'selection', label: 'Selection' },
		{ id: 'custom', label: 'Custom print area' }
	] as const;

	export interface XlsxPrintOptions {
		scope: (typeof scopes)[number]['id'];
		activeSheet: string;
		printArea: string | null;
		repeatHeaderRows: string | null;
		scaling: 'actual' | 'fit-sheet' | 'fit-columns';
		orientation: 'portrait' | 'landscape';
		gridlines: boolean;
		headings: boolean;
		formulaErrorsAcknowledged: boolean;
	}

	const maxRow = 1_048_576;
	const maxRepeatRows = 256;
	const formulaCodes = ['#REF!', '#DIV/0!', '#SPILL!', '#VALUE!', '#NAME?', '#N/A', '#NUM!'];

	function cell(value: string) {
		const match = /^\$?([a-zA-Z]{1,3})\$?([1-9]\d{0,6})$/.exec(value);
		if (!match) return null;
		const letters = match[1].toUpperCase();
		let column = 0;
		for (const letter of letters) column = column * 26 + letter.charCodeAt(0) - 64;
		const row = Number(match[2]);
		if (column > 16_384 || row > maxRow) return null;
		return { column, row, address: letters + row };
	}

	function parseArea(value: string) {
		const parts = value.trim().split(':', 3);
		const start = cell(parts[0]);
		if (!start || parts.length > 2) return null;
		if (parts.length === 1) return start.address;
		const end = cell(parts[1]);
		if (!end || end.column < start.column || end.row < start.row) return null;
		return start.address + ':' + end.address;
	}

	function parseRows(value: string) {
		const match = /^\$?([1-9]\d{0,6})(?::\$?([1-9]\d{0,6}))?$/.exec(value.trim());
		if (!match) return null;
		const first = Number(match[1]);
		const last = Number(match[2] ?? first);
		return first <= last && last <= maxRow && last - first + 1 <= maxRepeatRows ? first + ':' + last : null;
	}
</script>

<script lang="ts">
	import { Button, Checkbox, Dialog, Input, Select } from '$lib/components/ui';

	interface Props {
		activeSheet: string;
		selection?: string | null;
		/** Workbook-wide error codes. Supply null until the check completes, [] for a clean workbook. */
		formulaErrors: readonly string[] | null;
		readOnly?: boolean;
		revoked?: boolean;
		onExport: (options: XlsxPrintOptions) => void | Promise<void>;
		onCancel: () => void;
	}

	let { activeSheet, selection, formulaErrors, readOnly = false, revoked = false, onExport, onCancel }: Props = $props();
	const uid = $props.id();
	let open = $state(true);
	let scope = $state<XlsxPrintOptions['scope']>('active-sheet');
	let customArea = $state('');
	let areaTouched = $state(false);
	let headers = $state('');
	let scaling = $state<XlsxPrintOptions['scaling']>('actual');
	let orientation = $state<XlsxPrintOptions['orientation']>('portrait');
	let gridlines = $state(false);
	let headings = $state(false);
	let activeExport = $state<symbol>();
	const exporting = $derived(activeExport !== undefined);

	const locked = $derived(readOnly || revoked || exporting);
	const printArea = $derived(scope === 'custom' ? parseArea(customArea)
		: scope === 'selection' ? parseArea(selection ?? '') : null);
	const repeatHeaderRows = $derived(parseRows(headers));
	const invalidRows = $derived(!!headers.trim() && !repeatHeaderRows);
	const invalidArea = $derived((scope === 'custom' || scope === 'selection') && !printArea);

	// Only known codes may appear in the dialog. Never echo formula text or cell content.
	const findings = $derived.by(() => {
		if (formulaErrors == null) return null;
		const normalized = formulaErrors.map(error => error.trim().toUpperCase());
		const codes = formulaCodes.filter(code => normalized.includes(code)).join(', ');
		return { hasErrors: formulaErrors.length > 0, codes };
	});

	// Tie approval to this check and range, including replacements with the same error count.
	const review = $derived({ activeSheet, scope, printArea, repeatHeaderRows, findings, readOnly });
	let approved = $state.raw<typeof review>();
	let failedReview = $state.raw<typeof review>();
	const canExport = $derived(open && !locked && !invalidArea && !invalidRows &&
		findings !== null && (!findings.hasErrors || approved === review));

	let prevKey: string | undefined;
	let prevSheet: string | undefined;
	$effect(() => {
		const key = revoked ? 'revoked' : readOnly ? 'readOnly' : 'editable';
		const sheetChanged = prevSheet !== undefined && activeSheet !== prevSheet;
		prevSheet = activeSheet;
		if (key === prevKey && !sheetChanged) return;
		prevKey = key;
		if (readOnly || revoked) approved = undefined;
		if (revoked) {
			activeExport = undefined;
			customArea = '';
			areaTouched = false;
			headers = '';
			failedReview = undefined;
		} else if (sheetChanged) {
			activeExport = undefined;
			failedReview = undefined;
		}
	});

	function moveTab(event: KeyboardEvent, index: number) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		if (locked) return;
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (index + 1) % scopes.length; break;
			case 'ArrowLeft': next = (index + scopes.length - 1) % scopes.length; break;
			case 'Home': next = 0; break;
			case 'End': next = scopes.length - 1; break;
			default: return;
		}
		event.preventDefault();
		scope = scopes[next].id;
		document.getElementById(uid + '-tab-' + scope)?.focus();
	}

	function cancel() {
		if (!open) return;
		activeExport = undefined;
		open = false;
		onCancel();
	}

	function touchArea() {
		areaTouched = true;
	}

	async function exportPdf() {
		if (scope === 'custom' && !locked) touchArea();
		if (!canExport) return;
		const request = Symbol();
		const submitted = review;
		activeExport = request;
		failedReview = undefined;
		try {
			await onExport({
				scope, activeSheet, printArea, repeatHeaderRows, scaling, orientation, gridlines, headings,
				formulaErrorsAcknowledged: approved === review
			});
			if (activeExport === request && !revoked && review === submitted) open = false;
		} catch {
			if (activeExport === request && !revoked && review === submitted) failedReview = submitted;
		} finally {
			if (activeExport === request) activeExport = undefined;
		}
	}
</script>

<Dialog {open} wide title="Print area and PDF export" onClose={cancel}>
	<form id={uid} aria-label="Print settings" aria-busy={exporting} onsubmit={event => {
		event.preventDefault();
		void exportPdf();
	}}>
		{#if revoked}
			<p role="alert">Workbook access was revoked. Export is unavailable.</p>
		{:else}
			{#if readOnly}
				<p role="alert">This workbook is read-only. Export is unavailable.</p>
			{/if}
			<div>
				<div role="tablist" aria-label="Print scope">
					{#each scopes as item, index (item.id)}
						<button
							type="button" role="tab" id="{uid}-tab-{item.id}"
							aria-controls="{uid}-panel-{item.id}" aria-selected={scope === item.id}
							tabindex={scope === item.id ? 0 : -1} disabled={locked}
							onclick={() => { if (!locked) scope = item.id; }}
							onkeydown={event => moveTab(event, index)}
						>{item.label}</button>
					{/each}
				</div>
				{#each scopes as item (item.id)}
					<div role="tabpanel" id="{uid}-panel-{item.id}" aria-labelledby="{uid}-tab-{item.id}"
						hidden={scope !== item.id} tabindex={scope === item.id && scope !== 'custom' ? 0 : undefined}>
						{#if scope === item.id}
							{#if scope === 'workbook'}
								Apply these settings to all sheets in the workbook.
							{:else if scope === 'selection'}
								{#if printArea}
									<bdi>{activeSheet}</bdi> · <code>{printArea}</code>
								{:else}
									<p role="alert">Select a single cell or rectangular range on the active sheet.</p>
								{/if}
							{:else if scope === 'custom'}
								<Input label="Print area on {activeSheet}" mono bind:value={customArea} disabled={locked}
									placeholder="A1:F24" required
									oninput={touchArea} onblur={touchArea} oninvalid={touchArea}
									error={areaTouched && invalidArea ? 'Enter a cell or an ordered range from A1 to XFD1048576.' : undefined} />
							{:else}
								<bdi>{activeSheet}</bdi>
							{/if}
						{/if}
					</div>
				{/each}
			</div>
			<div class="layout">
				<Select label="Scaling" bind:value={scaling} disabled={locked} options={[
					{ value: 'actual', label: 'Actual size (100%)' },
					{ value: 'fit-sheet', label: 'Fit sheet on one page' },
					{ value: 'fit-columns', label: 'Fit all columns on one page' }
				]} />
				<Select label="Orientation" bind:value={orientation} disabled={locked} options={[
					{ value: 'portrait', label: 'Portrait' },
					{ value: 'landscape', label: 'Landscape' }
				]} />
			</div>
			<Input label="Repeat header rows" mono bind:value={headers} disabled={locked}
				hint="Use 1:3 to repeat the first three rows on each page, or leave blank."
				error={invalidRows ? 'Enter a row or an ordered range of up to 256 rows within rows 1–1048576.' : undefined} />
			<div class="checks">
				<Checkbox label="Gridlines" bind:checked={gridlines} disabled={locked} />
				<Checkbox label="Row and column headings" bind:checked={headings} disabled={locked} />
			</div>
			{#if findings?.hasErrors}
				<div class="warning">
					<p role="alert">
						The workbook contains formula errors{findings.codes ? ' (' + findings.codes + ')' : ''}.
						They may appear in the PDF.
					</p>
					<Checkbox label="Export despite formula errors" disabled={locked}
						checked={approved === review}
						onchange={event => { approved = event.currentTarget.checked ? review : undefined; }} />
				</div>
			{/if}
			{#if failedReview === review}
				<p role="alert">The PDF could not be exported. Try again.</p>
			{/if}
		{/if}
		<div role="status" aria-live="polite" aria-atomic="true">
			{#if !revoked && !readOnly}
				{#if exporting}Exporting PDF…
				{:else if !findings}Waiting for the formula check.
				{:else if scope === 'custom' && !areaTouched && !invalidRows}Enter a print area.
				{:else if invalidArea || invalidRows}Check the print range and header rows.
				{:else if findings.hasErrors && approved !== review}Review the formula errors before exporting.
				{:else}Ready to export.
				{/if}
			{/if}
		</div>
	</form>

	{#snippet footer()}
		<Button variant="secondary" onclick={cancel}>{exporting || revoked ? 'Dismiss' : 'Cancel'}</Button>
		<Button type="submit" form={uid} disabled={!canExport}>Export PDF</Button>
	{/snippet}
</Dialog>

<style>
	form, .warning {
		display: grid;
		gap: var(--space-4);
	}
	.layout {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: var(--space-3);
	}
	.checks, [role="tablist"] {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}
	[role="tablist"] {
		gap: var(--space-1);
		border-bottom: 1px solid var(--border-default);
	}
	[role="tab"] {
		min-height: var(--tab-height);
		padding: 0 var(--space-2);
		border: none;
		border-bottom: 2px solid transparent;
		background: transparent;
		color: var(--text-secondary);
		font: inherit;
		font-weight: var(--weight-medium);
		cursor: pointer;
	}
	[role="tab"]:enabled:hover { background: var(--surface-hover); }
	[role="tab"]:enabled:active { background: var(--surface-pressed); }
	[role="tab"][aria-selected="true"] {
		border-bottom-color: var(--accent);
		color: var(--text-accent);
	}
	[role="tab"]:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}
	[role="tabpanel"] { padding-top: var(--space-3); }
	[role="tab"]:focus-visible, [role="tabpanel"]:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	[role="status"] { color: var(--text-caption); }
	p {
		margin: 0;
		color: var(--danger-fg);
	}
	.warning {
		gap: var(--space-2);
		padding: var(--space-3);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
	}
	.warning p { color: var(--text-primary); }

	@media (width <= 600px) {
		.layout { grid-template-columns: minmax(0, 1fr); }
	}

	@media (pointer: coarse), (width <= 767px) {
		[role="tab"], form :global(.sj-check) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		[role="tab"]:focus-visible, [role="tabpanel"]:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		[role="tab"][aria-selected="true"] { border-bottom-color: Highlight; }
	}
</style>
