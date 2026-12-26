<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	// Inclusive ceilings from office_docx::style_cascade_guard. A host may impose tighter limits.
	const maxStyles = 4096;
	const maxDepth = 32;

	/** Aggregate observations only. Each refused reference is counted by its relationship. */
	export interface DocxStylesPartReport {
		readonly styleCount: number;
		readonly styleLimit: number;
		/** Longest basedOn path in styles, including both endpoints. */
		readonly maxInheritanceDepth: number;
		readonly depthLimit: number;
		readonly refusedBasedOnCycles: number;
		readonly refusedNextCycles: number;
		readonly refusedLinkCycles: number;
		/** Repeated declarations after the first occurrence of each ID. */
		readonly duplicateIds: number;
	}

	function readReport(input: DocxStylesPartReport | null) {
		if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
		const own = (key: keyof DocxStylesPartReport) => Object.hasOwn(input, key) ? input[key] : NaN;
		const counts = {
			styleCount: own('styleCount'), styleLimit: own('styleLimit'),
			maxInheritanceDepth: own('maxInheritanceDepth'), depthLimit: own('depthLimit'),
			refusedBasedOnCycles: own('refusedBasedOnCycles'), refusedNextCycles: own('refusedNextCycles'),
			refusedLinkCycles: own('refusedLinkCycles'), duplicateIds: own('duplicateIds')
		} satisfies DocxStylesPartReport;
		if (!Object.values(counts).every(n => Number.isSafeInteger(n) && n >= 0)) return null;
		const { styleCount, styleLimit, maxInheritanceDepth, depthLimit, duplicateIds,
			refusedBasedOnCycles, refusedNextCycles, refusedLinkCycles } = counts;
		if (!styleLimit || styleLimit > maxStyles || !depthLimit || depthLimit > maxDepth) return null;
		if (duplicateIds && duplicateIds >= styleCount) return null;
		if (Math.max(maxInheritanceDepth, refusedBasedOnCycles, refusedNextCycles, refusedLinkCycles) > styleCount) {
			return null;
		}

		const tooMany = styleCount > styleLimit;
		const tooDeep = maxInheritanceDepth > depthLimit;
		const blocked = tooMany || tooDeep || duplicateIds > 0 ||
			refusedBasedOnCycles > 0 || refusedNextCycles > 0 || refusedLinkCycles > 0;
		// A refusal may stop resolution before the scanner measures depth.
		if (!blocked && styleCount && !maxInheritanceDepth) return null;
		return { ...counts, tooMany, tooDeep, blocked };
	}

	const en = {
		title: 'Word styles (styles.xml)',
		unavailable: 'The style report is unavailable.', blocked: 'The style check failed.',
		readOnly: 'Please keep the document read-only.',
		clear: 'The style check found no issues.', empty: 'No styles found.',
		styles: 'Styles', depth: 'Maximum inheritance depth', limit: 'Limit',
		tooMany: 'The style count exceeds the limit.', tooDeep: 'The inheritance chain is too deep.',
		cycles: 'Refused cycles', duplicates: 'Duplicate style IDs',
		unique: 'Each style needs a unique ID.',
		recheck: 'Check styles again', pending: 'Checking styles…',
		failed: 'Could not check the styles again. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: 'Word 样式（styles.xml）',
			unavailable: '样式报告暂不可用。', blocked: '样式未通过检查。',
			readOnly: '请您以只读方式查看文档。',
			clear: '检查未发现样式问题。', empty: '未找到样式。',
			styles: '样式总数', depth: '最大继承深度', limit: '上限',
			tooMany: '样式数量超出上限。', tooDeep: '样式继承深度超出上限。',
			cycles: '已拒绝的循环引用数', duplicates: '重复的样式 ID 数',
			unique: '每个样式都需要唯一的 ID。',
			recheck: '重新检查样式', pending: '正在检查样式…',
			failed: '无法重新检查样式。请您重试。'
		},
		de: {
			title: 'Word-Formatvorlagen (styles.xml)',
			unavailable: 'Der Prüfbericht ist nicht verfügbar.', blocked: 'Die Prüfung der Formatvorlagen ist fehlgeschlagen.',
			readOnly: 'Öffnen Sie das Dokument nur schreibgeschützt.',
			clear: 'Die Prüfung der Formatvorlagen hat keine Probleme ergeben.', empty: 'Keine Formatvorlagen gefunden.',
			styles: 'Formatvorlagen', depth: 'Maximale Vererbungstiefe', limit: 'Grenzwert',
			tooMany: 'Es gibt zu viele Formatvorlagen.', tooDeep: 'Die Vererbungskette ist zu lang.',
			cycles: 'Abgelehnte Zirkelverweise', duplicates: 'Doppelte Formatvorlagen-IDs',
			unique: 'Jede Formatvorlage benötigt eine eindeutige ID.',
			recheck: 'Formatvorlagen erneut prüfen', pending: 'Formatvorlagen werden geprüft…',
			failed: 'Die erneute Prüfung ist fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRecheck }: {
		report: DocxStylesPartReport | null;
		/** The host publishes a replacement report when it has new results. */
		onRecheck?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const space = $derived($locale === "zh" ? "" : " ");
	const numbers = $derived(new Intl.NumberFormat($locale));
	const summary = $derived(readReport(report));
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Late completions only update the state owned by the original report and callback.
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
	const description = $derived([
		summary?.blocked && uid + '-issues',
		check?.phase === 'failed' && uid + '-error',
		pending && uid + '-status'
	].filter(Boolean).join(' ') || undefined);

	$effect.pre(() => {
		if (!check && document.activeElement?.id === uid + '-recheck') heading.focus();
	});
</script>

{#snippet metric(label: string, value: number, limit?: number)}
	<div>
		<dt>{label}</dt>
		<dd><bdi dir="auto">{format(value)}</bdi>
			{#if limit}<span>({labels.limit} <bdi dir="auto">{format(limit)}</bdi>)</span>{/if}</dd>
	</div>
{/snippet}

{#snippet cycles(relation: 'basedOn' | 'next' | 'link', count: number)}
	{#if count}
		<li>{labels.cycles} ({relation}) <bdi dir="auto">{format(count)}</bdi></li>
	{/if}
{/snippet}

<section class="styles-part" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{labels.title}</h2>
	{#if !summary}
		<p role="alert">{labels.unavailable + space + labels.readOnly}</p>
	{:else if summary.blocked}
		<div role="alert" id="{uid}-issues" aria-atomic="true">
			<p>{labels.blocked + space + labels.readOnly}</p>
			<ul>
				{#if summary.tooMany}<li>{labels.tooMany}</li>{/if}
				{#if summary.tooDeep}<li>{labels.tooDeep}</li>{/if}
				{@render cycles('basedOn', summary.refusedBasedOnCycles)}
				{@render cycles('next', summary.refusedNextCycles)}
				{@render cycles('link', summary.refusedLinkCycles)}
				{#if summary.duplicateIds}<li>{labels.unique}</li>{/if}
			</ul>
		</div>
	{/if}
	<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true">
		{#if pending}{labels.pending}
		{:else if summary && !summary.blocked && check?.phase !== 'failed'}
			{summary.styleCount ? labels.clear : labels.empty}
		{/if}
	</p>
	{#if summary}
		<dl>
			{@render metric(labels.styles, summary.styleCount, summary.styleLimit)}
			{@render metric(labels.depth, summary.maxInheritanceDepth, summary.depthLimit)}
			{@render metric(labels.duplicates, summary.duplicateIds)}
		</dl>
	{/if}
	{#if check}
		<Button id="{uid}-recheck" variant="secondary" aria-busy={pending} aria-disabled={pending}
			aria-describedby={description} onclick={() => void check?.start()}>
			{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
			{labels.recheck}
		</Button>
		{#if check.phase === 'failed'}<p id="{uid}-error" role="alert">{labels.failed}</p>{/if}
	{/if}
</section>

<style>
	.styles-part {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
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
		background: var(--danger-solid);
	}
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
	dd { font-variant-numeric: tabular-nums; }
	dd span { color: var(--text-secondary); font-weight: var(--weight-regular); }
	.styles-part :global(button.sj-btn) {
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
	.styles-part :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.styles-part :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.styles-part :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.styles-part :global(button.sj-btn[aria-disabled='true']),
		.styles-part :global(button.sj-btn[aria-disabled='true']:hover),
		.styles-part :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .styles-part :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.styles-part, .styles-part :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.styles-part, dd span { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		[role='alert'] p::before, p[role='alert']::before, [role='status']:not(:empty)::before {
			border: 1px solid CanvasText;
		}
		.styles-part :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.styles-part :global(button.sj-btn[aria-disabled='true']),
		.styles-part :global(button.sj-btn[aria-disabled='true']:hover),
		.styles-part :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 1;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .styles-part :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
