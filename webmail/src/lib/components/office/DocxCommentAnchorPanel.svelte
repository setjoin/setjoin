<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	// Inclusive limits from office_docx::comment_threads. Roots have depth one.
	const maxDepth = 32;
	const maxComments = 1024;

	/** Scanner totals only. Replies share their root's range but own a reference. */
	export interface DocxCommentAnchorReport {
		readonly commentCount: number;
		readonly rootCount: number;
		readonly maxThreadDepth: number;
		readonly rangeStarts: number;
		readonly rangeEnds: number;
		readonly references: number;
		/** Roots with exactly one ordered start/end pair matching their ID. */
		readonly matchedRanges: number;
		/** Comments with exactly one matching reference at their root's end. */
		readonly matchedReferences: number;
		readonly refusedOrphans: number;
	}

	function readReport(input: DocxCommentAnchorReport | null) {
		if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
		const own = (key: keyof DocxCommentAnchorReport) => Object.hasOwn(input, key) ? input[key] : NaN;
		const counts = {
			commentCount: own('commentCount'), rootCount: own('rootCount'), maxThreadDepth: own('maxThreadDepth'),
			rangeStarts: own('rangeStarts'), rangeEnds: own('rangeEnds'), references: own('references'),
			matchedRanges: own('matchedRanges'), matchedReferences: own('matchedReferences'),
			refusedOrphans: own('refusedOrphans')
		} satisfies DocxCommentAnchorReport;
		if (!Object.values(counts).every(n => Number.isSafeInteger(n) && n >= 0)) return null;
		const { commentCount, rootCount, maxThreadDepth, rangeStarts, rangeEnds,
			references, matchedRanges, matchedReferences, refusedOrphans } = counts;
		if (rootCount > commentCount || (rootCount === 0) !== (commentCount === 0)) return null;
		const replies = commentCount - rootCount;
		const minimumDepth = replies ? 2 : rootCount ? 1 : 0;
		if (maxThreadDepth < minimumDepth || maxThreadDepth > commentCount || maxThreadDepth - 1 > replies) return null;
		if (matchedRanges > Math.min(rootCount, rangeStarts, rangeEnds) ||
			matchedReferences > Math.min(commentCount, references)) return null;

		// Equal marker totals alone cannot establish a bijection by ID.
		const badRanges = rangeStarts !== rootCount || rangeEnds !== rootCount || matchedRanges !== rootCount;
		const badReferences = references !== commentCount || matchedReferences !== commentCount;
		const tooDeep = maxThreadDepth > maxDepth;
		const tooMany = commentCount > maxComments;
		const blocked = badRanges || badReferences || tooDeep || tooMany || refusedOrphans > 0;
		return { ...counts, badRanges, badReferences, tooDeep, tooMany, blocked };
	}

	const en = {
		title: 'Word comment anchors',
		unavailable: 'Comment anchor report unavailable. Please keep the document read-only.',
		clear: 'All comment ranges and references match.', empty: 'No comments found.',
		blocked: 'Comment anchor check failed. Please keep the document read-only.',
		badRanges: 'Each thread needs one matching range start and end, in order.',
		badReferences: 'Each comment, including each reply, needs one matching reference at the end of its thread’s range.',
		tooDeep: 'A comment thread exceeds the depth limit.',
		tooMany: 'The document exceeds the comment limit.',
		orphans: 'Orphan anchors refused', comments: 'Comments including replies',
		depth: 'Maximum thread depth', limit: 'Limit', roots: 'Comment threads',
		starts: 'Range starts', ends: 'Range ends', references: 'References',
		matchedRanges: 'Matched ranges', matchedReferences: 'Matched references',
		recheck: 'Check anchors again', pending: 'Checking comment anchors…',
		failed: 'Could not check comment anchors. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: 'Word 批注锚点',
			unavailable: '批注锚点报告暂不可用。请您以只读方式查看文档。',
			clear: '所有批注范围和引用均匹配。', empty: '未找到批注。',
			blocked: '批注锚点未通过检查。请您以只读方式查看文档。',
			badRanges: '每个批注线程都应有且仅有一对匹配的范围起点和终点，且顺序正确。',
			badReferences: '每条批注（包括回复）都应在线程的范围末尾有且仅有一个匹配的引用。',
			tooDeep: '批注线程深度超出上限。', tooMany: '文档中的批注数量超出上限。',
			orphans: '已拒绝的孤立锚点数', comments: '批注总数（含回复）',
			depth: '最大线程深度', limit: '上限', roots: '批注线程数',
			starts: '范围起点数', ends: '范围终点数', references: '引用数',
			matchedRanges: '匹配的范围数', matchedReferences: '匹配的引用数',
			recheck: '重新检查锚点', pending: '正在检查批注锚点…',
			failed: '无法检查批注锚点。请您重试。'
		},
		de: {
			title: 'Kommentaranker in Word',
			unavailable: 'Der Prüfbericht ist nicht verfügbar. Öffnen Sie das Dokument nur schreibgeschützt.',
			clear: 'Alle Kommentarbereiche und Verweise sind korrekt zugeordnet.', empty: 'Keine Kommentare gefunden.',
			blocked: 'Die Prüfung der Kommentaranker ist fehlgeschlagen. Öffnen Sie das Dokument nur schreibgeschützt.',
			badRanges: 'Jeder Diskussionsfaden braucht genau einen passenden Anfang und ein zugehöriges Ende in dieser Reihenfolge.',
			badReferences: 'Jeder Kommentar und jede Antwort braucht genau einen passenden Verweis am Ende des zugehörigen Bereichs.',
			tooDeep: 'Ein Diskussionsfaden ist zu tief verschachtelt.',
			tooMany: 'Das Dokument enthält zu viele Kommentare.',
			orphans: 'Abgelehnte verwaiste Anker', comments: 'Kommentare einschließlich Antworten',
			depth: 'Maximale Verschachtelungstiefe', limit: 'Grenzwert', roots: 'Diskussionsfäden',
			starts: 'Bereichsanfänge', ends: 'Bereichsenden', references: 'Verweise',
			matchedRanges: 'Zugeordnete Bereiche', matchedReferences: 'Zugeordnete Verweise',
			recheck: 'Anker erneut prüfen', pending: 'Kommentaranker werden geprüft…',
			failed: 'Die Kommentaranker konnten nicht geprüft werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRecheck }: {
		report: DocxCommentAnchorReport | null;
		/** The owner publishes a replacement report after scanning. */
		onRecheck?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const summary = $derived(readReport(report));
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '');
	}

	// A new report or handler gets independent state, even if an old check is still running.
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

<section class="comment-anchor" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{labels.title}</h2>
	{#if !summary}
		<p role="alert">{labels.unavailable}</p>
	{:else if summary.blocked}
		<div role="alert" id="{uid}-issues" aria-atomic="true">
			<p>{labels.blocked}</p>
			<ul>
				{#if summary.badRanges}<li>{labels.badRanges}</li>{/if}
				{#if summary.badReferences}<li>{labels.badReferences}</li>{/if}
				{#if summary.refusedOrphans}
					<li>{labels.orphans} <bdi dir="auto">{format(summary.refusedOrphans)}</bdi></li>
				{/if}
				{#if summary.tooDeep}<li>{labels.tooDeep}</li>{/if}
				{#if summary.tooMany}<li>{labels.tooMany}</li>{/if}
			</ul>
		</div>
	{/if}
	<p role="status" aria-live="polite" aria-atomic="true" class:checking={pending}>
		{#if pending}{labels.pending}
		{:else if summary && !summary.blocked && check?.phase !== 'failed'}
			{summary.commentCount ? labels.clear : labels.empty}
		{/if}
	</p>
	{#if summary}
		<dl>
			{@render metric(labels.comments, summary.commentCount, maxComments)}
			{@render metric(labels.depth, summary.maxThreadDepth, maxDepth)}
			{@render metric(labels.roots, summary.rootCount)}
			{@render metric(labels.starts + ' (w:commentRangeStart)', summary.rangeStarts)}
			{@render metric(labels.ends + ' (w:commentRangeEnd)', summary.rangeEnds)}
			{@render metric(labels.matchedRanges, summary.matchedRanges)}
			{@render metric(labels.references + ' (w:commentReference)', summary.references)}
			{@render metric(labels.matchedReferences, summary.matchedReferences)}
		</dl>
	{/if}
	{#if check}
		<Button id="{uid}-recheck" variant="secondary" aria-disabled={pending} aria-busy={pending}
			aria-describedby={summary?.blocked ? uid + '-issues' : undefined}
			onclick={() => void check?.start()}>{labels.recheck}</Button>
		{#if check.phase === 'failed'}<p role="alert">{labels.failed}</p>{/if}
	{/if}
</section>

<style>
	.comment-anchor {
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
	[role='alert'] { color: var(--danger-fg); }
	[role='alert'] p, p[role='alert'], dd { font-weight: var(--weight-semibold); }
	p:not(:empty)::before {
		content: "";
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--danger-solid);
	}
	[role='status']:not(:empty)::before { background: var(--success-solid); }
	p.checking:not(:empty)::before { background: var(--info-solid); }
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
	.comment-anchor :global(button.sj-btn) {
		margin-block-start: var(--space-3);
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.comment-anchor :global(button.sj-btn[aria-disabled='true']),
	.comment-anchor :global(button.sj-btn[aria-disabled='true']:hover),
	.comment-anchor :global(button.sj-btn[aria-disabled='true']:active) {
		cursor: progress;
		background: var(--surface-disabled);
		border-color: var(--border-disabled);
		color: var(--text-secondary);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.comment-anchor :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, .comment-anchor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.comment-anchor, .comment-anchor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.comment-anchor, [role='alert'], dd span { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		p:not(:empty)::before { border: 1px solid CanvasText; }
		.comment-anchor :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: Highlight;
		}
		.comment-anchor :global(button.sj-btn[aria-disabled='true']),
		.comment-anchor :global(button.sj-btn[aria-disabled='true']:hover),
		.comment-anchor :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus-visible, .comment-anchor :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
