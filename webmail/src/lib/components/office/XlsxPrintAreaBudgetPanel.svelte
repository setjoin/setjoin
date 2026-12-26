<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	// spreadsheet::print_area_cap allows tighter page and cell limits than PrintSettings defaults.
	const maxPages = 10_000;
	const maxCells = 1_000_000;
	const maxRepeatRows = 256;
	const maxRepeatColumns = 64;

	/** Aggregate layout estimates only. All limits are inclusive. */
	export interface XlsxPrintAreaBudgetReport {
		readonly pageCount: number;
		readonly pageLimit: number;
		/** Expanded grid positions across all pages, not just non-empty cells. */
		readonly renderedCells: number;
		readonly cellLimit: number;
		/** Header spans before filtering hidden rows and columns. */
		readonly repeatRows: number;
		readonly repeatColumns: number;
		readonly refusedExternalSheets: number;
	}

	function readBudget(report: XlsxPrintAreaBudgetReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		const { pageCount, pageLimit, renderedCells, cellLimit, repeatRows, repeatColumns, refusedExternalSheets } = report;
		const counts = { pageCount, pageLimit, renderedCells, cellLimit, repeatRows, repeatColumns, refusedExternalSheets };
		for (const [key, count] of Object.entries(counts)) {
			if (!Object.hasOwn(report, key) || !Number.isSafeInteger(count) || count < 0 || Object.is(count, -0)) return null;
		}
		if (!pageLimit || pageLimit > maxPages || !cellLimit || cellLimit > maxCells) return null;
		if (repeatRows > 1_048_576 || repeatColumns > 16_384) return null;

		const overPages = pageCount > pageLimit;
		const overCells = renderedCells > cellLimit;
		const overHeaders = repeatRows > maxRepeatRows || repeatColumns > maxRepeatColumns;
		const blocked = overPages || overCells || overHeaders || refusedExternalSheets > 0;
		// A refusal can stop pagination before expansion. Incomplete counts can never pass.
		if (!blocked) {
			const minimumPerPage = Math.max(1, repeatRows) * Math.max(1, repeatColumns);
			if (!pageCount || Math.floor(renderedCells / pageCount) < minimumPerPage) return null;
		}
		return { ...counts, overPages, overCells, overHeaders, blocked };
	}

	const en = {
		title: 'Excel print area for PDF',
		unavailable: 'Print area check unavailable. Please wait for a new check before exporting.',
		clear: 'The print area is within the PDF limits.',
		blocked: 'PDF export blocked.',
		overPages: 'Too many pages. Please reduce the print area or adjust the scaling.',
		overCells: 'Too many cells. Please reduce the print area or repeat fewer rows and columns.',
		overHeaders: 'Please reduce the number of repeated rows or columns to the limits shown below.',
		external: 'External sheets refused', localOnly: 'Please select a print area in this workbook.',
		pages: 'Pages', cells: 'Cells across all pages', limit: 'Limit',
		rows: 'Repeated rows per page', columns: 'Repeated columns per page',
		hint: 'These estimates include hidden and blank cells and repeated headers on each page.',
		recheck: 'Check print area again', pending: 'Checking the print area…',
		failed: 'Could not check the print area. Please try again before exporting.'
	};
	const copy = {
		en,
		zh: {
			title: 'Excel 导出为 PDF 的打印区域',
			unavailable: '暂时无法检查打印区域。请您等待重新检查后再导出。',
			clear: '打印区域符合 PDF 导出的各项限制。',
			blocked: '无法导出 PDF。',
			overPages: '页数超出上限。请您缩小打印区域或调整缩放比例。',
			overCells: '单元格数超出上限。请您缩小打印区域或减少重复打印的行列数。',
			overHeaders: '请您将重复打印的行数或列数减少至下方所示的上限以内。',
			external: '已拒绝的外部工作表数', localOnly: '请您在当前工作簿中选择打印区域。',
			pages: '页数', cells: '所有页面的单元格总数', limit: '上限',
			rows: '每页重复打印的行数', columns: '每页重复打印的列数',
			hint: '估算时计入隐藏的单元格、空白单元格和每页重复打印的标题行与标题列。',
			recheck: '重新检查打印区域', pending: '正在检查打印区域…',
			failed: '无法检查打印区域。请您重试后再导出。'
		},
		de: {
			title: 'Excel-Druckbereich für den PDF-Export',
			unavailable: 'Prüfung nicht verfügbar. Warten Sie vor dem Export auf eine erneute Prüfung.',
			clear: 'Der Druckbereich hält die Grenzwerte für den PDF-Export ein.',
			blocked: 'PDF-Export gesperrt.',
			overPages: 'Zu viele Seiten. Verkleinern Sie den Druckbereich oder ändern Sie die Skalierung.',
			overCells: 'Zu viele Zellen. Verkleinern Sie den Druckbereich oder wiederholen Sie weniger Zeilen und Spalten.',
			overHeaders: 'Reduzieren Sie die Zahl der Wiederholungszeilen oder -spalten auf die unten angegebenen Grenzwerte.',
			external: 'Abgelehnte externe Tabellenblätter', localOnly: 'Wählen Sie einen Druckbereich in dieser Arbeitsmappe.',
			pages: 'Seiten', cells: 'Zellen auf allen Seiten', limit: 'Grenzwert',
			rows: 'Wiederholungszeilen pro Seite', columns: 'Wiederholungsspalten pro Seite',
			hint: 'Die Schätzung umfasst auch ausgeblendete und leere Zellen sowie die auf jeder Seite wiederholten Überschriften.',
			recheck: 'Druckbereich erneut prüfen', pending: 'Druckbereich wird geprüft…',
			failed: 'Der Druckbereich konnte nicht geprüft werden. Versuchen Sie es vor dem Export erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRecheck }: {
		report: XlsxPrintAreaBudgetReport | null;
		/** The host publishes a new report when the layout changes. */
		onRecheck?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const budget = $derived(readBudget(report));
	let heading: HTMLHeadingElement;

	function format(count: number) {
		return numbers.format(count).replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '');
	}

	// Replacing either the report or the callback detaches the previous request's state.
	function createCheck(run: () => void | Promise<void>) {
		let phase = $state<'idle' | 'pending' | 'failed'>('idle');
		return {
			get phase() { return phase; },
			async start() {
				if (phase === 'pending') return;
				phase = 'pending';
				try {
					await run();
					phase = 'idle';
				} catch {
					phase = 'failed';
				}
			}
		};
	}
	const check = $derived(budget && typeof onRecheck === 'function' ? createCheck(onRecheck) : null);
	const pending = $derived(check?.phase === 'pending');

	$effect.pre(() => {
		if (!check && document.activeElement?.id === uid + '-recheck') heading.focus();
	});
</script>

{#snippet metric(label: string, count: number, limit: number)}
	<div>
		<dt>{label}</dt>
		<dd><bdi dir="auto">{format(count)}</bdi>
			<span>({labels.limit} <bdi dir="auto">{format(limit)}</bdi>)</span></dd>
	</div>
{/snippet}

<section class="print-budget" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{labels.title}</h2>
	{#if !budget}
		<p role="alert">{labels.unavailable}</p>
	{:else if budget.blocked}
		<div role="alert" id="{uid}-issues" aria-atomic="true">
			<p>{labels.blocked}</p>
			<ul>
				{#if budget.overPages}<li>{labels.overPages}</li>{/if}
				{#if budget.overCells}<li>{labels.overCells}</li>{/if}
				{#if budget.overHeaders}<li>{labels.overHeaders}</li>{/if}
				{#if budget.refusedExternalSheets}
					<li>
						{labels.external} <bdi dir="auto">{format(budget.refusedExternalSheets)}</bdi>
						<span>{labels.localOnly}</span>
					</li>
				{/if}
			</ul>
		</div>
	{/if}
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if pending}{labels.pending}
		{:else if budget && !budget.blocked && check?.phase !== 'failed'}{labels.clear}{/if}
	</p>
	{#if budget}
		<dl>
			{@render metric(labels.pages, budget.pageCount, budget.pageLimit)}
			{@render metric(labels.cells, budget.renderedCells, budget.cellLimit)}
			{@render metric(labels.rows, budget.repeatRows, maxRepeatRows)}
			{@render metric(labels.columns, budget.repeatColumns, maxRepeatColumns)}
		</dl>
		<p class="print-hint">{labels.hint}</p>
	{/if}
	{#if check}
		<Button id="{uid}-recheck" variant="secondary" aria-busy={pending} aria-disabled={pending}
			aria-describedby={budget?.blocked ? uid + '-issues' : undefined}
			onclick={() => void check?.start()}>
			{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
			{labels.recheck}
		</Button>
		{#if check.phase === 'failed'}<p role="alert">{labels.failed}</p>{/if}
	{/if}
</section>

<style>
	.print-budget {
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	p:not(:empty), dl { margin-block-start: var(--space-3); }
	[role='alert'] p, p[role='alert'], dd { font-weight: var(--weight-semibold); }
	[role='alert'] p::before, p[role='alert']::before, [role='status']:not(:empty)::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
	}
	[role='alert'] p::before { background: var(--danger-solid); }
	p[role='alert']::before { background: var(--warning-solid); }
	[role='status']:not(:empty)::before { background: var(--info-solid); }
	ul { padding-inline-start: var(--space-5); }
	li { margin-block-start: var(--space-1); }
	li span { display: block; }
	dl > div {
		display: flex;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-3);
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd { font-variant-numeric: tabular-nums; }
	dd span, .print-hint { font-weight: var(--weight-regular); color: var(--text-secondary); }
	.print-budget :global(button.sj-btn) {
		margin-block-start: var(--space-3);
		padding-block: var(--space-1);
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.print-budget :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.print-budget :global(button.sj-btn[aria-disabled='true']),
	.print-budget :global(button.sj-btn[aria-disabled='true']:hover),
	.print-budget :global(button.sj-btn[aria-disabled='true']:active) {
		cursor: progress;
		background: var(--surface-disabled);
		border-color: var(--border-disabled);
		color: var(--text-secondary);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.print-budget :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .print-budget :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.print-budget, .print-budget :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.print-budget, dd span, .print-hint { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		[role='alert'] p::before, p[role='alert']::before, [role='status']:not(:empty)::before {
			border: 1px solid CanvasText;
		}
		.print-budget :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.print-budget :global(button.sj-btn[aria-disabled='true']),
		.print-budget :global(button.sj-btn[aria-disabled='true']:hover),
		.print-budget :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .print-budget :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
