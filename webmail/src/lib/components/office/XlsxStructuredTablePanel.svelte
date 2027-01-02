<svelte:options runes={true} />

<script module lang="ts">
	type Criteria =
		| { type: 'list'; values: string[] }
		| { type: 'number'; min: number; max: number }
		| { type: 'date'; min: string; max: string }
		| { type: 'custom'; formula: string };

	/** One worksheet's tables and stop rules, plus the names visible in its two scopes. */
	export type XlsxEntry =
		| { kind: 'table'; name: string; range: string; headerRow: boolean; totalsRow: boolean }
		| { kind: 'name'; name: string; range: string; scope: 'workbook' | 'sheet' }
		| { kind: 'rule'; range: string; criteria: Criteria; errorMessage: string; allowBlank: boolean };

	const tabs = [
		{ kind: 'table', label: 'Tables', add: 'Create table', noun: 'table' },
		{ kind: 'name', label: 'Defined names', add: 'Add name', noun: 'defined name' },
		{ kind: 'rule', label: 'Data validation', add: 'Add rule', noun: 'rule' }
	] as const;
	const ruleTypes = [
		{ value: 'list', label: 'List' }, { value: 'number', label: 'Number' },
		{ value: 'date', label: 'Date' }, { value: 'custom', label: 'Custom' }
	];

	function cell(address: string) {
		const match = /^\$?([a-z]{1,3})\$?([1-9]\d{0,6})$/i.exec(address);
		if (!match) return;
		let col = 0;
		for (const letter of match[1].toUpperCase()) col = col * 26 + letter.charCodeAt(0) - 64;
		const row = Number(match[2]);
		if (col <= 16384 && row <= 1048576) return { col, row };
	}

	function rectangle(range: string) {
		const parts = range.split(':');
		const start = cell(parts[0]);
		const end = cell(parts[1] ?? parts[0]);
		if (parts.length > 2) return;
		if (start && end && start.col <= end.col && start.row <= end.row) return { start, end };
	}

	function validReference(range: string, sheets?: readonly string[]) {
		const match = /^(?:(?:'((?:[^']|'')+)'|([\p{L}\p{N}_.]+))!)?([^!]+)$/u.exec(range);
		if (!match || !rectangle(match[3])) return false;
		const sheet = match[1]?.replaceAll("''", "'") ?? match[2];
		if (!sheet) return true;
		if (sheet.length > 31 || /^'|'$|[\\/?*:[\]]|\p{Cc}/u.test(sheet) || !sheet.trim()) return false;
		return !sheets || sheets.filter((s) => s.toLowerCase() === sheet.toLowerCase()).length === 1;
	}

	function validDate(value: string) {
		if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value < '1900-01-01') return false;
		const [year, month, day] = value.split('-').map(Number);
		const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
		const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
		return day > 0 && day <= days[month - 1];
	}

	function decimal(value: string) {
		return /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(value) && Number.isFinite(Number(value));
	}

	// Check the input shape only. The workbook engine parses and evaluates the formula.
	function formulaError(value: string) {
		if (!value.startsWith('=') || !value.slice(1).trim() || value.startsWith('==')) {
			return 'Start with = and enter a formula, for example =A1>0.';
		}
		if (value.length > 8193) return 'Use at most 8,192 characters after =.';
		const expression = value.slice(1).replace(/'(?:[^']|'')*'|"(?:[^"]|"")*"/g,
			token => token.startsWith('"') ? 'x' : token);
		if (/[[\]]|#REF!/i.test(expression)) return 'Use valid A1 references in this workbook.';
		const body = expression.replace(/'(?:[^']|'')*'(?=!)/g, 'x');
		if (/["']/.test(body)) return 'Close the quotation marks in the formula.';
		let depth = 0;
		for (const token of body) {
			if (token === '(') depth++;
			if (token === ')' && --depth < 0) break;
		}
		if (depth !== 0) return 'Match each opening parenthesis with a closing parenthesis.';
		if (/==|^\s*[*/^&=<>:,!]|[+\-*/^&=<>:,!]\s*(?:\)|$)/.test(body)) return 'Complete the formula after the operator.';
	}

	function title(entry: XlsxEntry) {
		if (entry.kind !== 'rule') return entry.name;
		return ruleTypes.find((option) => option.value === entry.criteria.type)?.label + ' · ' + entry.range;
	}

	function actionTarget(entry: XlsxEntry) {
		return entry.kind === 'name' ? entry.name + ' · ' + detail(entry) : title(entry);
	}

	function detail(entry: XlsxEntry) {
		if (entry.kind === 'name') return entry.scope === 'sheet' ? 'This worksheet' : 'Workbook';
		if (entry.kind === 'table') {
			return [entry.headerRow ? 'Header' : 'No header', entry.totalsRow ? 'Totals' : 'No totals'].join(' · ');
		}
		const rule = entry.criteria;
		if (rule.type === 'list') return rule.values.join(', ');
		if (rule.type === 'custom') return rule.formula;
		return rule.min + ' to ' + rule.max;
	}

	function draftFor(entry?: XlsxEntry) {
		const rule = entry?.kind === 'rule' ? entry.criteria : undefined;
		const bounds = rule?.type === 'number' || rule?.type === 'date' ? rule : undefined;
		return {
			range: entry?.range ?? '',
			name: entry && entry.kind !== 'rule' ? entry.name : '',
			scope: entry?.kind === 'name' ? entry.scope : 'workbook' as const,
			headerRow: entry?.kind === 'table' ? entry.headerRow : true,
			totalsRow: entry?.kind === 'table' && entry.totalsRow,
			type: rule?.type ?? 'list',
			values: rule?.type === 'list' ? rule.values.join(', ') : '',
			min: bounds?.min.toString() ?? '',
			max: bounds?.max.toString() ?? '',
			formula: rule?.type === 'custom' ? rule.formula : '',
			errorMessage: entry?.kind === 'rule' ? entry.errorMessage : '',
			allowBlank: entry?.kind === 'rule' && entry.allowBlank
		};
	}

	type Draft = ReturnType<typeof draftFor>;
	type Issue = { field: keyof Draft; message: string };
	function issue(field: keyof Draft, message: string): Issue {
		return { field, message };
	}

	function validateRule(draft: Draft): Criteria | Issue {
		const { type } = draft;
		const min = draft.min.trim();
		const max = draft.max.trim();
		switch (type) {
			case 'list': {
				const values = draft.values.split(',').map((item) => item.trim());
				if (values.some((v) => !v)) return issue('values', 'Enter a value between each comma and remove empty items.');
				if (values.join(',').length > 255) return issue('values', 'Keep the list within 255 characters, including commas.');
				return { type, values };
			}
			case 'number':
				if (!decimal(min)) return issue('min', 'Enter a finite minimum number.');
				if (!decimal(max)) return issue('max', 'Enter a finite maximum number.');
				if (Number(max) < Number(min)) return issue('max', 'Maximum must be at least the minimum.');
				return { type, min: Number(min), max: Number(max) };
			case 'date':
				if (!validDate(min)) return issue('min', 'Enter a real start date from 1900 onward in YYYY-MM-DD format.');
				if (!validDate(max)) return issue('max', 'Enter a real end date from 1900 onward in YYYY-MM-DD format.');
				if (max < min) return issue('max', 'End date must be on or after the start date.');
				return { type, min, max };
			case 'custom': {
				const formula = draft.formula.trim();
				const error = formulaError(formula);
				return error ? issue('formula', error) : { type, formula };
			}
		}
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Checkbox, Dialog, Input, Select } from '$lib/components/ui';

	interface Props {
		/** Replace this snapshot when the worksheet or its contents change. */
		entries?: readonly XlsxEntry[];
		sheetNames?: readonly string[];
		readOnly?: boolean;
		revoked?: boolean;
		/** Resolve after accepting the new snapshot. Reject to keep the editor open. */
		onSave: (next: XlsxEntry[]) => void | Promise<void>;
		onCancel?: () => void;
	}

	let { entries = [], sheetNames, readOnly = false, revoked = false, onSave, onCancel }: Props = $props();
	const uid = $props.id();
	const snapshotEntries = $derived(entries);
	let rows = $derived(snapshotEntries);
	let active = $state(0);
	const tab = $derived(tabs[active]);
	const visible = $derived(rows.map((entry, index) => ({ entry, index })).filter(({ entry }) => entry.kind === tab.kind));
	let editor = $state.raw<{ index: number; source: readonly XlsxEntry[] } | null>(null);
	let draft = $state(draftFor());
	let deleting = $state(false);
	let submitted = $state<XlsxEntry[] | null>(null);
	const pending = $derived(submitted !== null);
	let attempted = $state(false);
	let failure = $state('');
	let notice = $state.raw<{ entries: readonly XlsxEntry[]; text: string }>();
	const statusText = $derived(revoked ? 'Workbook access revoked.' : readOnly ? 'Read-only workbook.' : notice?.text ?? '');
	const locked = $derived(readOnly || revoked);
	const creating = $derived(editor?.index === -1);
	const dialogTitle = $derived(deleting ? 'Delete ' + tab.noun : creating ? tab.add : 'Edit ' + tab.noun);

	$effect(() => {
		if (notice && notice.entries !== entries) notice = undefined;
		// A controlled parent may publish the submitted rows before onSave resolves.
		if (locked || (editor && editor.source !== rows && submitted !== rows)) {
			editor = null;
			submitted = null;
			draft = draftFor();
			notice = undefined;
		}
	});

	function selectTab(index: number) {
		if (editor) return;
		active = index;
		notice = undefined;
	}

	function navigate(event: KeyboardEvent, index: number) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		let next: number;
		switch (event.key) {
			case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
			case 'ArrowRight': next = (index + 1) % tabs.length; break;
			case 'Home': next = 0; break;
			case 'End': next = tabs.length - 1; break;
			default: return;
		}
		event.preventDefault();
		selectTab(next);
		document.getElementById(uid + '-tab-' + next)?.focus();
	}

	function openEditor(index = -1, remove = false) {
		if (locked || editor) return;
		editor = { index, source: rows };
		draft = draftFor(rows[index]);
		deleting = remove;
		attempted = false;
		failure = '';
		notice = undefined;
	}

	function cancel() {
		if (pending || !editor) return;
		editor = null;
		draft = draftFor();
		onCancel?.();
	}

	function validate(): XlsxEntry | Issue {
		const { headerRow, totalsRow, scope, allowBlank } = draft;
		const name = draft.name.trim();
		const range = draft.range.trim();
		const others = rows.filter((_, index) => index !== editor?.index);
		if (tab.kind !== 'rule') {
			if (!/^[\p{L}_\\][\p{L}\p{N}_.\\]*$/u.test(name) || [...name].length > 255) {
				return issue('name', 'Start with a letter, underscore or backslash. Use up to 255 letters, numbers, underscores, dots or backslashes.');
			}
			if (cell(name) || /^(?:true|false|r|c|r\d*c\d*)$/i.test(name)) {
				return issue('name', 'Choose a name other than a cell reference or reserved word.');
			}
			if (others.some((item) => item.kind !== 'rule' && item.name.toLowerCase() === name.toLowerCase()
				&& (item.kind === 'table' || tab.kind === 'table' || item.scope === scope))) {
				return issue('name', 'This name is already in use. Choose another name.');
			}
		}
		if (tab.kind === 'name') {
			const ref = range.replace(/^=\s*/, '');
			if (!validReference(ref, sheetNames)) return issue('range', 'Enter a cell or ordered A1 range on a worksheet in this workbook.');
			return { kind: 'name', name, range: ref, scope };
		}

		const rect = rectangle(range);
		if (!rect) return issue('range', 'Enter an ordered range from A1 through XFD1048576 on this worksheet.');
		if (tab.kind === 'table') {
			if (rect.end.row - rect.start.row + 1 <= Number(headerRow) + Number(totalsRow)) {
				return issue('range', 'Include at least one data row in addition to the header and totals rows.');
			}
			for (const item of others) {
				if (item.kind !== 'table') continue;
				const other = rectangle(item.range);
				if (other && rect.start.col <= other.end.col && other.start.col <= rect.end.col
					&& rect.start.row <= other.end.row && other.start.row <= rect.end.row) {
					return issue('range', 'This range overlaps the table ' + item.name + '.');
				}
			}
			return { kind: 'table', name, range, headerRow, totalsRow };
		}

		const criteria = validateRule(draft);
		if ('field' in criteria) return criteria;
		const errorMessage = draft.errorMessage.trim();
		if (!errorMessage || errorMessage.length > 225) {
			return issue('errorMessage', 'Enter a stop message of 1 to 225 characters for invalid values.');
		}
		return { kind: 'rule', range, criteria, errorMessage, allowBlank };
	}

	const result = $derived(editor && !deleting && !pending ? validate() : null);
	function error(field: keyof Draft) {
		return attempted && result && 'field' in result && result.field === field ? result.message : undefined;
	}

	async function save() {
		const session = editor;
		if (!session || locked || pending || session.source !== rows) return;
		const next = [...rows];
		if (deleting) {
			next.splice(session.index, 1);
		} else {
			attempted = true;
			if (!result) return;
			if ('field' in result) {
				const id = uid + '-' + result.field;
				await tick();
				document.getElementById(id)?.focus();
				return;
			}
			if (creating) next.push(result);
			else next[session.index] = result;
		}
		submitted = next;
		const snapshot = submitted;
		failure = '';
		try {
			await onSave(snapshot);
		} catch {
			if (session === editor) failure = 'Could not save changes. Check the workbook and try again.';
			return;
		} finally {
			if (session === editor) submitted = null;
		}
		if (editor !== session || locked || (rows !== session.source && rows !== snapshot)) return;
		notice = { entries, text: deleting ? 'Deleted ' + title(session.source[session.index]) + '.' : 'Changes saved.' };
		editor = null;
		draft = draftFor();
		if (rows === session.source) rows = snapshot;
		if (deleting) {
			await tick();
			document.getElementById(uid + '-add')?.focus();
		}
	}
</script>

<section class="panel" aria-label="Workbook structure">
	<p role="status" aria-live="polite" aria-atomic="true">{#if statusText}{statusText}{/if}</p>
	{#if !revoked}
		<div class="tabs" role="tablist" aria-label="Workbook tools">
			{#each tabs as item, index (item.kind)}
				<button
					type="button" role="tab" id="{uid}-tab-{index}"
					aria-controls="{uid}-panel-{index}" aria-selected={index === active}
					tabindex={index === active ? 0 : -1}
					onclick={() => selectTab(index)} onkeydown={(event) => navigate(event, index)}
				>{item.label}</button>
			{/each}
		</div>
		{#each tabs as item, index (item.kind)}
			<div role="tabpanel" id="{uid}-panel-{index}" aria-labelledby="{uid}-tab-{index}"
				tabindex={readOnly ? 0 : undefined} hidden={index !== active}>
				{#if index === active}
					<div class="toolbar">
						<strong>{item.label} ({visible.length})</strong>
						<Button id="{uid}-add" disabled={locked || pending} onclick={() => openEditor()}>{item.add}</Button>
					</div>
					{#if visible.length === 0}
						<p>No {item.label.toLowerCase()}{item.kind === 'rule' ? ' rules' : ''} yet.</p>
					{:else}
						<ul aria-label={item.label}>
							{#each visible as { entry, index: rowIndex } (rowIndex)}
								<li>
									<div class="summary">
										<strong>{title(entry)}</strong>
										<p>{#if entry.kind !== 'rule'}<code>{entry.range}</code> · {/if}{detail(entry)}</p>
										{#if entry.kind === 'rule'}
											<p>Stop on invalid input · {entry.allowBlank ? 'Blanks allowed' : 'Blanks rejected'}</p>
											<p>{entry.errorMessage}</p>
										{/if}
									</div>
									<div class="actions">
										<Button variant="secondary" size="sm" disabled={locked || pending}
											aria-label={'Edit ' + actionTarget(entry)} onclick={() => openEditor(rowIndex)}>Edit</Button>
										{#if entry.kind !== 'table'}
											<Button variant="ghost" size="sm" disabled={locked || pending}
												aria-label={'Delete ' + actionTarget(entry)} onclick={() => openEditor(rowIndex, true)}>Delete</Button>
										{/if}
									</div>
								</li>
							{/each}
						</ul>
					{/if}
				{/if}
			</div>
		{/each}
	{/if}
</section>

{#if editor && !locked}
	<Dialog open title={dialogTitle} onClose={pending ? undefined : cancel}>
		<form id="{uid}-form" novalidate aria-busy={pending} onsubmit={(event) => { event.preventDefault(); void save(); }}>
			{#if deleting}
				<p>Delete <strong>{actionTarget(editor.source[editor.index])}</strong> from the workbook?</p>
				{#if tab.kind === 'name'}<p>Formulas using this name may stop working.</p>{/if}
			{:else}
				{#if tab.kind !== 'rule'}
					<Input id="{uid}-name" label={tab.kind === 'table' ? 'Table name' : 'Name'}
						bind:value={draft.name} disabled={pending} error={error('name')} />
				{/if}
				{#if tab.kind === 'name'}
					<Select label="Scope" bind:value={draft.scope} disabled={pending}
						options={[{ value: 'workbook', label: 'Workbook' }, { value: 'sheet', label: 'This worksheet' }]} />
				{/if}
				<Input id="{uid}-range" mono label={tab.kind === 'name' ? 'Refers to' : 'Range'}
					hint={tab.kind === 'name' ? "Use a reference like 'Order log'!$B$2:$B$20." : 'Use a range like A1:D20.'}
					bind:value={draft.range} disabled={pending} error={error('range')} />
				{#if tab.kind === 'table'}
					<div class="actions">
						<Checkbox label="Header row" bind:checked={draft.headerRow} disabled={pending} />
						<Checkbox label="Totals row" bind:checked={draft.totalsRow} disabled={pending} />
					</div>
				{:else if tab.kind === 'rule'}
					<Select label="Rule type" options={ruleTypes} bind:value={draft.type} disabled={pending}
						onchange={() => { draft.min = ''; draft.max = ''; attempted = false; }} />
					{#if draft.type === 'list'}
						<Input id="{uid}-values" label="Allowed values" hint="Separate values with commas."
							bind:value={draft.values} disabled={pending} error={error('values')} />
					{:else if draft.type === 'custom'}
						<Input id="{uid}-formula" label="Formula" mono hint="Use = followed by a condition, such as =A1>0."
							bind:value={draft.formula} disabled={pending} error={error('formula')} />
					{:else}
						{@const date = draft.type === 'date'}
						<div class="bounds">
							<Input id="{uid}-min" label={date ? 'Start date' : 'Minimum'} placeholder={date ? 'YYYY-MM-DD' : undefined}
								bind:value={draft.min} disabled={pending} error={error('min')} />
							<Input id="{uid}-max" label={date ? 'End date' : 'Maximum'} placeholder={date ? 'YYYY-MM-DD' : undefined}
								bind:value={draft.max} disabled={pending} error={error('max')} />
						</div>
					{/if}
					<Checkbox label="Allow blank cells" bind:checked={draft.allowBlank} disabled={pending} />
					<Input id="{uid}-errorMessage" label="Error message" hint="Shown when the rule blocks an invalid value."
						bind:value={draft.errorMessage} disabled={pending} error={error('errorMessage')} />
				{/if}
			{/if}
			{#if failure}<p role="alert">{failure}</p>{/if}
		</form>
		{#snippet footer()}
			<Button variant="ghost" disabled={pending} onclick={cancel}>Cancel</Button>
			<Button type="submit" form="{uid}-form" variant={deleting ? 'danger' : 'primary'} disabled={pending}>
				{pending ? 'Saving…' : deleting ? 'Delete' : 'Save'}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.panel {
		font: var(--text-sm) / var(--leading-normal) var(--font-sans);
		color: var(--text-primary);
		background: var(--surface-card);
		overflow-wrap: anywhere;
	}
	.tabs, .toolbar, li, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.tabs {
		border-bottom: 1px solid var(--border-default);
		gap: var(--space-0-5);
	}
	.tabs button {
		border: 0;
		border-bottom: var(--space-0-5) solid transparent;
		background: transparent;
		color: var(--text-secondary);
		font: inherit;
		font-weight: var(--weight-medium);
		padding: 0 var(--space-2);
		min-height: var(--tab-height);
		cursor: pointer;
	}
	.tabs button:hover { background: var(--surface-hover); }
	.tabs button:active { background: var(--surface-pressed); }
	.tabs button[aria-selected="true"] { color: var(--text-accent); border-color: var(--accent); }
	.tabs button:focus-visible, [role="tabpanel"]:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.toolbar, li { justify-content: space-between; padding-block: var(--space-3); }
	ul, p { margin: 0; padding: 0; }
	ul { list-style: none; }
	li { border-top: 1px solid var(--border-subtle); }
	.summary { flex: 1 1 var(--menu-min-width); min-width: 0; }
	strong { font-weight: var(--weight-semibold); }
	code { font-family: var(--font-mono); }
	p { color: var(--text-secondary); }
	p[role="alert"] { color: var(--danger-fg); }
	form, .bounds { display: grid; gap: var(--space-3); }
	.bounds { grid-template-columns: repeat(2, minmax(0, 1fr)); }

	@media (pointer: coarse), (max-width: 767px) {
		.tabs button, .panel :global(.sj-btn), form :global(.sj-check) { min-height: var(--touch-target-min); }
		.bounds { grid-template-columns: 1fr; }
	}

	@media (forced-colors: active) {
		.tabs button:focus-visible, [role="tabpanel"]:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		.tabs button[aria-selected="true"] { color: Highlight; border-color: Highlight; }
	}
</style>
