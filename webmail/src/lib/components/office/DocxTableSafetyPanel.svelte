<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Aggregate observations only. The scanner supplies inclusive limits and no document content. */
	export interface DocxTableSafetyReport {
		/** Top-level tables have depth one. Both maxima are zero for a document without tables. */
		readonly maxNestingDepth: number;
		readonly depthLimit: number;
		readonly maxGridSpan: number;
		readonly spanLimit: number;
		/** Expanded grid slots and distinct merged regions in the grids that could be read. */
		readonly gridCells: number;
		readonly mergedCells: number;
		readonly refusedVMerge: number;
		readonly refusedGridSpan: number;
	}

	function readReport(input: DocxTableSafetyReport | null) {
		if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
		const fields = ['maxNestingDepth', 'depthLimit', 'maxGridSpan', 'spanLimit',
			'gridCells', 'mergedCells', 'refusedVMerge', 'refusedGridSpan'];
		if (!fields.every(key => Object.hasOwn(input, key))) return null;
		const { maxNestingDepth, depthLimit, maxGridSpan, spanLimit,
			gridCells, mergedCells, refusedVMerge, refusedGridSpan } = input;
		const counts = [maxNestingDepth, depthLimit, maxGridSpan, spanLimit,
			gridCells, mergedCells, refusedVMerge, refusedGridSpan];
		if (!counts.every(n => Number.isSafeInteger(n) && n >= 0)) return null;
		if (!depthLimit || !spanLimit || mergedCells > Math.floor(gridCells / 2)) return null;

		const tooDeep = maxNestingDepth > depthLimit;
		const tooWide = maxGridSpan > spanLimit;
		const blocked = tooDeep || tooWide || refusedVMerge > 0 || refusedGridSpan > 0;
		// A refusal can precede grid expansion. Never present an incomplete grid as a clean scan.
		if (!maxNestingDepth && (gridCells || maxGridSpan || blocked)) return null;
		if (!blocked && maxNestingDepth && (!maxGridSpan || maxGridSpan > gridCells || maxNestingDepth > gridCells)) {
			return null;
		}
		if (!blocked && maxGridSpan > 1 && (!mergedCells || mergedCells - 1 > Math.floor((gridCells - maxGridSpan) / 2))) {
			return null;
		}
		return { maxNestingDepth, depthLimit, maxGridSpan, spanLimit, gridCells, mergedCells,
			refusedVMerge, refusedGridSpan, tooDeep, tooWide, blocked };
	}

	const en = {
		title: 'Word table safety',
		unavailable: 'Table safety report unavailable. Keep the document read-only.',
		clear: 'The check found no table issues.', empty: 'No tables found.',
		blocked: 'Table check failed. Keep the document read-only.',
		depth: 'Maximum nesting depth', span: 'Maximum column span', limit: 'Limit',
		grid: 'Grid cells', merged: 'Merged cells',
		tooDeep: 'Table nesting exceeds the depth limit.',
		tooWide: 'A cell spans more columns than allowed.',
		vertical: 'Invalid vertical merges refused (vMerge)',
		horizontal: 'Invalid column spans refused (gridSpan)',
		recheck: 'Check tables again', pending: 'Checking tables…',
		failed: 'Could not check the tables again. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: 'Word 表格安全检查',
			unavailable: '表格安全报告暂不可用。请您以只读方式查看文档。',
			clear: '检查未发现表格问题。', empty: '未找到表格。',
			blocked: '表格未通过检查。请您以只读方式查看文档。',
			depth: '最大嵌套深度', span: '单元格最大跨列数', limit: '上限',
			grid: '网格单元格数', merged: '合并单元格数',
			tooDeep: '表格嵌套深度超出上限。',
			tooWide: '单元格跨列数超出上限。',
			vertical: '已拒绝的无效纵向合并数（vMerge）',
			horizontal: '已拒绝的无效跨列设置数（gridSpan）',
			recheck: '重新检查表格', pending: '正在检查表格…',
			failed: '无法重新检查表格。请您重试。'
		},
		de: {
			title: 'Tabellensicherheit in Word',
			unavailable: 'Der Prüfbericht ist nicht verfügbar. Öffnen Sie das Dokument nur schreibgeschützt.',
			clear: 'Die Prüfung hat keine Tabellenprobleme ergeben.', empty: 'Keine Tabellen gefunden.',
			blocked: 'Die Tabellenprüfung ist fehlgeschlagen. Öffnen Sie das Dokument nur schreibgeschützt.',
			depth: 'Maximale Verschachtelungstiefe', span: 'Maximale Spaltenzahl pro Zelle', limit: 'Grenzwert',
			grid: 'Rasterzellen', merged: 'Verbundene Zellen',
			tooDeep: 'Die Tabellen sind zu tief verschachtelt.',
			tooWide: 'Eine Zelle überspannt zu viele Spalten.',
			vertical: 'Abgelehnte ungültige vertikale Verbindungen (vMerge)',
			horizontal: 'Abgelehnte ungültige Spaltenangaben (gridSpan)',
			recheck: 'Tabellen erneut prüfen', pending: 'Tabellen werden geprüft…',
			failed: 'Die erneute Tabellenprüfung ist fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRecheck }: {
		report: DocxTableSafetyReport | null;
		/** The owner replaces the report when new results are available. */
		onRecheck?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const summary = $derived(readReport(report));
	let heading: HTMLHeadingElement;

	function count(value: number) {
		return numbers.format(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Each report and callback pair owns its request, including late results.
	function requestState() {
		const state = $state<{ phase: 'idle' | 'pending' | 'failed' }>({ phase: 'idle' });
		return state;
	}
	const request = $derived(summary && typeof onRecheck === 'function' ? requestState() : null);
	const pending = $derived(request?.phase === 'pending');

	$effect.pre(() => {
		if (!request && document.activeElement?.id === uid + '-recheck') heading.focus();
	});

	async function recheck() {
		const current = request;
		if (!current || pending || !onRecheck) return;
		current.phase = 'pending';
		try {
			await onRecheck();
			current.phase = 'idle';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="docx-table-safety" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{labels.title}</h2>
	{#if !summary}
		<div role="alert"><p>{labels.unavailable}</p></div>
	{:else if summary.blocked}
		<div role="alert" aria-atomic="true" id="{uid}-issues">
			<p>{labels.blocked}</p>
			<ul>
				{#if summary.tooDeep}<li>{labels.tooDeep}</li>{/if}
				{#if summary.tooWide}<li>{labels.tooWide}</li>{/if}
				{#if summary.refusedVMerge}
					<li>{labels.vertical} <bdi dir="auto">{count(summary.refusedVMerge)}</bdi></li>
				{/if}
				{#if summary.refusedGridSpan}
					<li>{labels.horizontal} <bdi dir="auto">{count(summary.refusedGridSpan)}</bdi></li>
				{/if}
			</ul>
		</div>
	{/if}
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if pending}{labels.pending}
		{:else if summary && !summary.blocked && request?.phase !== 'failed'}
			{summary.maxNestingDepth ? labels.clear : labels.empty}
		{/if}
	</p>
	{#if summary}
		<dl>
			<div>
				<dt>{labels.depth}</dt>
				<dd><bdi dir="auto">{count(summary.maxNestingDepth)}</bdi>
					<span>({labels.limit} <bdi dir="auto">{count(summary.depthLimit)}</bdi>)</span></dd>
			</div>
			<div>
				<dt>{labels.span}</dt>
				<dd><bdi dir="auto">{count(summary.maxGridSpan)}</bdi>
					<span>({labels.limit} <bdi dir="auto">{count(summary.spanLimit)}</bdi>)</span></dd>
			</div>
			<div><dt>{labels.grid}</dt><dd><bdi dir="auto">{count(summary.gridCells)}</bdi></dd></div>
			<div><dt>{labels.merged}</dt><dd><bdi dir="auto">{count(summary.mergedCells)}</bdi></dd></div>
		</dl>
	{/if}
	{#if request}
		<Button id="{uid}-recheck" variant="secondary" aria-busy={pending} aria-disabled={pending}
			aria-describedby={summary?.blocked ? uid + '-issues' : undefined}
			onclick={() => void recheck()}>{labels.recheck}</Button>
		{#if request.phase === 'failed'}<p role="alert">{labels.failed}</p>{/if}
	{/if}
</section>

<style>
	.docx-table-safety {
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
	[role="alert"] { color: var(--danger-fg); }
	[role="alert"] p, dd { font-weight: var(--weight-semibold); }
	[role="alert"] p::before {
		content: "";
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	ul { padding-inline-start: var(--space-5); }
	li { margin-block-start: var(--space-1); }
	dl > div {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd { font-variant-numeric: tabular-nums; }
	dd span { color: var(--text-secondary); font-weight: var(--weight-regular); }
	.docx-table-safety :global(button.sj-btn) {
		margin-block-start: var(--space-3);
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.docx-table-safety :global(button.sj-btn[aria-busy="true"]) { cursor: progress; }

	@media (pointer: coarse), (max-width: 767px) {
		.docx-table-safety :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.docx-table-safety :global(button.sj-btn[aria-disabled="true"]:hover) {
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus-visible, .docx-table-safety :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.docx-table-safety, .docx-table-safety :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		dl > div { border-color: CanvasText; }
		[role="alert"] { color: CanvasText; }
		[role="alert"] p::before { border: 1px solid CanvasText; }
		.docx-table-safety :global(button.sj-btn[aria-disabled="true"]),
		.docx-table-safety :global(button.sj-btn[aria-disabled="true"]:hover) {
			color: GrayText;
			border-color: GrayText;
			background: ButtonFace;
		}
		h2:focus-visible, .docx-table-safety :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
