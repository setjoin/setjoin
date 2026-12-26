<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Complete workbook preflight. Use peaks, never totals across caches or raw cell data. */
	export interface XlsxPivotCacheReport {
		/** Includes calculated and grouped fields. */
		readonly maxFieldsPerCache: number;
		/** Distinct items in the largest field, including the blank item if present. */
		readonly maxItemsPerField: number;
		readonly maxSourceCellsPerCache: number;
		readonly refusedExternalCount: number;
		readonly refusedOlapCount: number;
		readonly refusedOdbcCount: number;
	}

	// Inclusive limits from spreadsheet::pivot and pivot_refresh_budget.
	const limits = { fields: 128, items: 32_768, cells: 500_000 };

	function readReport(input: XlsxPivotCacheReport | null) {
		if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
		if (!Object.hasOwn(input, 'maxFieldsPerCache') || !Object.hasOwn(input, 'maxItemsPerField')
			|| !Object.hasOwn(input, 'maxSourceCellsPerCache') || !Object.hasOwn(input, 'refusedExternalCount')
			|| !Object.hasOwn(input, 'refusedOlapCount') || !Object.hasOwn(input, 'refusedOdbcCount')) return null;
		const {
			maxFieldsPerCache: fields, maxItemsPerField: items, maxSourceCellsPerCache: cells,
			refusedExternalCount: external, refusedOlapCount: olap, refusedOdbcCount: odbc
		} = input;
		const counts = [fields, items, cells, external, olap, odbc];
		if (!counts.every(n => Number.isSafeInteger(n) && n >= 0 && !Object.is(n, -0))) return null;
		if (items > cells || (cells > 0 && (!fields || !items))) return null;

		const exceeded = fields > limits.fields || items > limits.items || cells > limits.cells;
		const refused = external > 0 || olap > 0 || odbc > 0;
		return { fields, items, cells, external, olap, odbc, exceeded, refused, hasIssues: exceeded || refused };
	}

	const en = {
		title: 'Pivot cache limits',
		unavailable: 'Pivot cache limits and data sources could not be checked.',
		empty: 'No pivot caches found.',
		clear: 'Pivot caches are within limits. No sources were blocked.',
		blocked: 'Pivot cache issues found.',
		fields: 'Fields per cache', items: 'Distinct items per field', cells: 'Source cells per cache',
		usage: 'Highest count / limit', exceeded: 'Limit exceeded',
		reduce: 'Please reduce the source range or the number of distinct items.',
		external: 'Blocked external sources', olap: 'Blocked OLAP sources', odbc: 'Blocked ODBC sources',
		local: 'Please use a range or table in this workbook.',
		review: 'Review issues', pending: 'Opening review…', failed: 'Could not open the review. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: '数据透视表缓存限制',
			unavailable: '暂时无法检查数据透视表缓存限制和数据源。',
			empty: '未找到数据透视表缓存。',
			clear: '数据透视表缓存未超出限制，未阻止任何数据源。',
			blocked: '发现数据透视表缓存问题。',
			fields: '每个缓存的字段数', items: '每个字段的不同项数', cells: '每个缓存的源单元格数',
			usage: '最大实际数量 / 上限', exceeded: '超出限制',
			reduce: '请您缩小源数据区域或减少不同项的数量。',
			external: '已阻止的外部数据源数', olap: '已阻止的 OLAP 数据源数', odbc: '已阻止的 ODBC 数据源数',
			local: '请您使用当前工作簿中的单元格区域或表格。',
			review: '查看问题', pending: '正在打开问题列表…', failed: '无法打开问题列表。请您重试。'
		},
		de: {
			title: 'Grenzwerte für Pivot-Caches',
			unavailable: 'Die Grenzwerte für Pivot-Caches und die Datenquellen konnten nicht geprüft werden.',
			empty: 'Keine Pivot-Caches gefunden.',
			clear: 'Die Pivot-Caches halten alle Grenzwerte ein. Keine Datenquellen wurden blockiert.',
			blocked: 'Bei der Prüfung der Pivot-Caches wurden Probleme gefunden.',
			fields: 'Felder pro Cache', items: 'Eindeutige Elemente pro Feld', cells: 'Quellzellen pro Cache',
			usage: 'Höchste Anzahl / Grenzwert', exceeded: 'Grenzwert überschritten',
			reduce: 'Verkleinern Sie den Quellbereich oder reduzieren Sie die Anzahl unterschiedlicher Elemente.',
			external: 'Blockierte externe Quellen', olap: 'Blockierte OLAP-Quellen', odbc: 'Blockierte ODBC-Quellen',
			local: 'Verwenden Sie einen Bereich oder eine Tabelle in dieser Arbeitsmappe.',
			review: 'Probleme prüfen', pending: 'Prüfung wird geöffnet…',
			failed: 'Die Prüfung konnte nicht geöffnet werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onReview }: {
		report: XlsxPivotCacheReport | null;
		/** Open the host's issue review without passing workbook data or refreshing a source. */
		onReview?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const summary = $derived(readReport(report));
	let heading: HTMLHeadingElement;

	function count(value: number) {
		return numbers.format(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Replacing either the report or the callback detaches the previous request.
	function reviewState(open: () => void | Promise<void>) {
		const state = $state<{ phase: 'idle' | 'pending' | 'failed' }>({ phase: 'idle' });
		return { open, state };
	}
	const review = $derived(summary?.hasIssues && typeof onReview === 'function' ? reviewState(onReview) : null);
	const pending = $derived(review?.state.phase === 'pending');

	$effect.pre(() => {
		if (!review && document.activeElement?.id === uid + '-review') heading.focus();
	});

	async function openReview() {
		const current = review;
		if (!current || current.state.phase === 'pending') return;
		current.state.phase = 'pending';
		try {
			await current.open();
			current.state.phase = 'idle';
		} catch {
			current.state.phase = 'failed';
		}
	}
</script>

{#snippet usage(label: string, used: number, limit: number)}
	<div class="pivot-usage">
		<dt>{label}</dt>
		<dd>
			<bdi dir="auto">{count(used)} / {count(limit)}</bdi>
			{#if used > limit}<strong>{labels.exceeded}</strong>{/if}
		</dd>
	</div>
{/snippet}

<section class="pivot-cache" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{labels.title}</h2>
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if !summary}{labels.unavailable}
		{:else if pending}{labels.pending}
		{:else if review?.state.phase === 'failed'}{labels.failed}
		{:else if summary.hasIssues}{labels.blocked}
		{:else if summary.fields}{labels.clear}
		{:else}{labels.empty}{/if}
	</p>
	{#if summary}
		<div>
			<p class="pivot-caption" id="{uid}-usage">{labels.usage}</p>
			<dl aria-labelledby="{uid}-usage">
				{@render usage(labels.fields, summary.fields, limits.fields)}
				{@render usage(labels.items, summary.items, limits.items)}
				{@render usage(labels.cells, summary.cells, limits.cells)}
			</dl>
		</div>
		{#if summary.hasIssues}
			<div class="pivot-alert" role="alert" aria-atomic="true" id="{uid}-issues">
				{#if summary.exceeded}<p><strong>{labels.exceeded}</strong> {labels.reduce}</p>{/if}
				{#if summary.external}<p>{labels.external} <bdi dir="auto">{count(summary.external)}</bdi></p>{/if}
				{#if summary.olap}<p>{labels.olap} <bdi dir="auto">{count(summary.olap)}</bdi></p>{/if}
				{#if summary.odbc}<p>{labels.odbc} <bdi dir="auto">{count(summary.odbc)}</bdi></p>{/if}
				{#if summary.refused}<p>{labels.local}</p>{/if}
			</div>
			<Button variant="secondary" id="{uid}-review" disabled={!review}
				aria-describedby="{uid}-issues" aria-disabled={!review || pending} aria-busy={pending}
				onclick={() => void openReview()}>{labels.review}</Button>
		{/if}
	{/if}
</section>

<style>
	.pivot-cache {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font: var(--text-sm)/var(--leading-normal) var(--font-sans);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	.pivot-caption { color: var(--text-secondary); text-align: end; }
	.pivot-usage {
		display: flex;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-3);
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd { text-align: end; margin-inline-start: auto; }
	dd strong { display: block; }
	.pivot-alert, dd strong { color: var(--danger-fg); }
	.pivot-alert p:first-child::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--danger-solid);
	}
	.pivot-cache :global(button.sj-btn) {
		justify-self: start;
		max-width: 100%;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.pivot-cache :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.pivot-cache :global(button.sj-btn[aria-disabled='true']),
		.pivot-cache :global(button.sj-btn[aria-disabled='true']:hover),
		.pivot-cache :global(button.sj-btn[aria-disabled='true']:active) {
			cursor: not-allowed;
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .pivot-cache :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.pivot-cache, .pivot-usage, .pivot-cache :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.pivot-cache, .pivot-caption, .pivot-alert, dd strong { color: CanvasText; }
		.pivot-alert p:first-child::before { border: 1px solid CanvasText; }
		.pivot-cache :global(button.sj-btn[aria-disabled='true']),
		.pivot-cache :global(button.sj-btn[aria-disabled='true']:hover),
		.pivot-cache :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
			opacity: 1;
		}
		h2:focus, .pivot-cache :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
