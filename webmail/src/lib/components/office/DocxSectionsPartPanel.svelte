<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const breakTypes = ['nextPage', 'continuous', 'evenPage', 'oddPage', 'nextColumn'] as const;
	// office-docx/templates/structure.rs accepts 1–45 columns. A scanner may set a tighter limit.
	const maxColumnLimit = 45;

	/** Aggregate scanner output only. No document content or relationship identifiers. */
	export interface DocxSectionsPartReport {
		/** Includes the optional final body w:sectPr, which is not a paragraph break. */
		readonly sectPrCount: number;
		readonly breaks: Readonly<Record<typeof breakTypes[number], number>>;
		/** Maximum effective columns across explicit properties, zero when there are none. */
		readonly maxColumns: number;
		readonly columnLimit: number;
		/** Count affected sections once per category, even if several edges are out of bounds. */
		readonly marginViolations: number;
		readonly pageDimensionViolations: number;
		/** Explicit default, first and even references, excluding inherited bindings. */
		readonly headerRefs: number;
		readonly footerRefs: number;
	}

	function readReport(input: DocxSectionsPartReport | null) {
		if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
		const fields = ['sectPrCount', 'maxColumns', 'columnLimit', 'marginViolations',
			'pageDimensionViolations', 'headerRefs', 'footerRefs'] as const;
		const counts = {} as Record<typeof fields[number], number>;
		for (const key of fields) {
			if (!Object.hasOwn(input, key)) return null;
			const n = input[key];
			if (!Number.isSafeInteger(n) || n < 0) return null;
			counts[key] = n || 0;
		}
		const { sectPrCount, columnLimit, maxColumns, marginViolations, pageDimensionViolations } = counts;
		if (!columnLimit || columnLimit > maxColumnLimit || (sectPrCount === 0) !== (maxColumns === 0)) return null;
		if (marginViolations > sectPrCount || pageDimensionViolations > sectPrCount) return null;
		if (Math.ceil(Math.max(counts.headerRefs, counts.footerRefs) / 3) > sectPrCount) return null;

		if (!Object.hasOwn(input, 'breaks')) return null;
		const { breaks } = input;
		if (!breaks || typeof breaks !== 'object' || Array.isArray(breaks)) return null;
		let total = 0;
		const breakdown = [];
		for (const type of breakTypes) {
			if (!Object.hasOwn(breaks, type)) return null;
			const n = breaks[type];
			if (!Number.isSafeInteger(n) || n < 0 || n > sectPrCount - total) return null;
			total += n;
			if (n) breakdown.push({ type, n });
		}
		if (sectPrCount - total > 1) return null;
		const overColumns = maxColumns > columnLimit;
		const blocked = overColumns || marginViolations > 0 || pageDimensionViolations > 0;
		return { ...counts, total, breakdown, overColumns, blocked };
	}

	const en = {
		title: 'Word sections',
		unavailable: 'The section report is unavailable.',
		blocked: 'Some sections exceed the layout limits.',
		advice: 'Please keep the document read-only.',
		clear: 'All sections are within the layout limits.',
		empty: 'No explicit section properties found.',
		properties: 'Section properties (w:sectPr)', breaks: 'Section breaks',
		nextPage: 'Next page', continuous: 'Continuous', evenPage: 'Even page',
		oddPage: 'Odd page', nextColumn: 'Next column',
		columns: 'Most columns in a section', limit: 'Column limit',
		overColumns: 'The number of columns exceeds the limit.',
		margins: 'Sections with out-of-bounds margins',
		dimensions: 'Sections with invalid page width or height',
		headers: 'Header references', footers: 'Footer references',
		recheck: 'Check sections again', pending: 'Checking sections…',
		failed: 'Could not check the sections. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: 'Word 分节',
			unavailable: '分节报告暂不可用。',
			blocked: '部分节的布局超出限制。',
			advice: '请您以只读方式查看文档。',
			clear: '所有节的布局均符合限制。',
			empty: '未找到显式设置的节属性。',
			properties: '节属性（w:sectPr）', breaks: '分节符',
			nextPage: '下一页', continuous: '连续', evenPage: '偶数页',
			oddPage: '奇数页', nextColumn: '下一栏',
			columns: '单节最大栏数', limit: '栏数上限',
			overColumns: '分栏数超出上限。',
			margins: '页边距超出范围的节数',
			dimensions: '页面宽度或高度无效的节数',
			headers: '页眉引用数', footers: '页脚引用数',
			recheck: '重新检查分节', pending: '正在检查分节…',
			failed: '无法检查分节。请您重试。'
		},
		de: {
			title: 'Word-Abschnitte',
			unavailable: 'Der Abschnittsbericht ist nicht verfügbar.',
			blocked: 'Einige Abschnitte überschreiten die Layoutgrenzen.',
			advice: 'Öffnen Sie das Dokument nur schreibgeschützt.',
			clear: 'Alle Abschnitte halten die Layoutgrenzen ein.',
			empty: 'Keine expliziten Abschnittseigenschaften gefunden.',
			properties: 'Abschnittseigenschaften (w:sectPr)', breaks: 'Abschnittsumbrüche',
			nextPage: 'Nächste Seite', continuous: 'Fortlaufend', evenPage: 'Gerade Seite',
			oddPage: 'Ungerade Seite', nextColumn: 'Nächste Spalte',
			columns: 'Höchste Spaltenzahl in einem Abschnitt', limit: 'Spaltenlimit',
			overColumns: 'Die Spaltenzahl überschreitet den Grenzwert.',
			margins: 'Abschnitte mit unzulässigen Seitenrändern',
			dimensions: 'Abschnitte mit ungültiger Seitenbreite oder -höhe',
			headers: 'Kopfzeilenverweise', footers: 'Fußzeilenverweise',
			recheck: 'Abschnitte erneut prüfen', pending: 'Abschnitte werden geprüft…',
			failed: 'Die Prüfung der Abschnitte ist fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRecheck }: {
		report: DocxSectionsPartReport | null;
		/** The host publishes the replacement report. */
		onRecheck?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const separator = $derived($locale === 'zh' ? '' : ' ');
	const numbers = $derived(new Intl.NumberFormat($locale));
	const summary = $derived(readReport(report));
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', '');
	}

	// Each report and callback pair owns its phase, so stale completions cannot affect a new check.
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
	const check = $derived(summary && typeof onRecheck === 'function' ? createCheck(onRecheck) : null);
	const pending = $derived(check?.phase === 'pending');
	const failed = $derived(check?.phase === 'failed');
	const description = $derived([
		summary?.blocked ? uid + '-issues' : null,
		failed ? uid + '-failure' : null
	].filter(Boolean).join(' ') || uid + '-status');

	$effect.pre(() => {
		if (!check && document.activeElement?.id === uid + '-recheck') heading.focus();
	});
</script>

{#snippet metric(label: string, value: number)}
	<div>
		<dt>{label}</dt>
		<dd><bdi dir="auto">{format(value)}</bdi></dd>
	</div>
{/snippet}

<section class="sections-part" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{labels.title}</h2>
	{#if !summary}
		<p role="alert">{labels.unavailable}{separator}{labels.advice}</p>
	{:else if summary.blocked}
		<div role="alert" id="{uid}-issues" aria-atomic="true">
			<p>{labels.blocked}{separator}{labels.advice}</p>
			<ul>
				{#if summary.overColumns}<li>{labels.overColumns}</li>{/if}
				{#if summary.marginViolations}
					<li>{labels.margins} <bdi dir="auto">{format(summary.marginViolations)}</bdi></li>
				{/if}
				{#if summary.pageDimensionViolations}
					<li>{labels.dimensions} <bdi dir="auto">{format(summary.pageDimensionViolations)}</bdi></li>
				{/if}
			</ul>
		</div>
	{/if}
	<p role="status" id="{uid}-status" aria-live="polite" aria-atomic="true">
		{#if pending}{labels.pending}
		{:else if summary && !summary.blocked && !failed}
			{summary.sectPrCount ? labels.clear : labels.empty}
		{/if}
	</p>
	{#if summary}
		<dl>
			{@render metric(labels.properties, summary.sectPrCount)}
			{@render metric(labels.breaks, summary.total)}
			{#each summary.breakdown as entry (entry.type)}
				{@render metric(labels[entry.type], entry.n)}
			{/each}
			{@render metric(labels.columns, summary.maxColumns)}
			{@render metric(labels.limit, summary.columnLimit)}
			{@render metric(labels.headers, summary.headerRefs)}
			{@render metric(labels.footers, summary.footerRefs)}
		</dl>
	{/if}
	{#if check}
		<Button id="{uid}-recheck" variant="secondary" aria-busy={pending} aria-disabled={pending}
			aria-describedby={description}
			onclick={() => void check?.start()}>
			{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
			{labels.recheck}
		</Button>
		{#if failed}<p role="alert" id="{uid}-failure">{labels.failed}</p>{/if}
	{/if}
</section>

<style>
	.sections-part {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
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
	dl > div {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dt { color: var(--text-secondary); }
	.sections-part :global(button.sj-btn) {
		justify-self: start;
		margin-block-start: var(--space-3);
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.sections-part :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.sections-part :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sections-part :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sections-part :global(button.sj-btn[aria-disabled='true']),
		.sections-part :global(button.sj-btn[aria-disabled='true']:hover),
		.sections-part :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .sections-part :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sections-part, .sections-part :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sections-part, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		[role='alert'] p::before, p[role='alert']::before, [role='status']:not(:empty)::before {
			border: 1px solid CanvasText;
		}
		.sections-part :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sections-part :global(button.sj-btn[aria-disabled='true']),
		.sections-part :global(button.sj-btn[aria-disabled='true']:hover),
		.sections-part :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sections-part :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
