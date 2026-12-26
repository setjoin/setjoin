<svelte:options runes={true} />

<script module lang="ts">
	// spreadsheet::sparkline_data_plan counts source positions, including blanks.
	const maxSparklines = 64;
	const maxGroupPoints = 32_768;
	const maxLinePoints = 16_384;
	// Render a complete report or none of it. This is a UI bound, separate from planning limits.
	const maxDisplayedGroups = 256;
	const kinds = ['Line', 'Column', 'WinLoss'] as const;

	/** Aggregate demands before planning. Never pass ranges, cell contents or link targets. */
	export interface XlsxSparklineBudgetSummary {
		readonly groups: readonly {
			readonly kind: typeof kinds[number];
			readonly sparklineCount: number;
			readonly pointCount: number;
			readonly largestSparklinePoints: number;
		}[];
		readonly refusedExternalFormulaCount: number;
	}

	function isCount(value: number) {
		return Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0);
	}

	function stripControls(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	function readSummary(input: XlsxSparklineBudgetSummary | null) {
		if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
		if (!Object.hasOwn(input, 'groups') || !Object.hasOwn(input, 'refusedExternalFormulaCount')) return null;
		const { groups: source, refusedExternalFormulaCount: refused } = input;
		if (!isCount(refused) || !Array.isArray(source) || source.length > maxDisplayedGroups) return null;
		const groups = [];
		let exceeded = false;
		for (let i = 0; i < source.length; i++) {
			if (!Object.hasOwn(source, i)) return null;
			const group: XlsxSparklineBudgetSummary['groups'][number] = source[i];
			if (!group || typeof group !== 'object' || Array.isArray(group)) return null;
			if (!Object.hasOwn(group, 'kind') || !Object.hasOwn(group, 'sparklineCount')
				|| !Object.hasOwn(group, 'pointCount') || !Object.hasOwn(group, 'largestSparklinePoints')) return null;
			if (typeof group.kind !== 'string' || group.kind.length > 32) return null;
			const key = stripControls(group.kind);
			const kind = kinds.find(value => value === key);
			const { sparklineCount, pointCount, largestSparklinePoints } = group;
			if (!kind || !isCount(sparklineCount) || !isCount(pointCount) || !isCount(largestSparklinePoints)) return null;
			if (sparklineCount === 0 && pointCount !== 0) return null;
			const minimumPeak = sparklineCount ? Math.ceil(pointCount / sparklineCount) : 0;
			if (largestSparklinePoints < minimumPeak || largestSparklinePoints > pointCount) return null;
			exceeded ||= sparklineCount > maxSparklines || pointCount > maxGroupPoints
				|| largestSparklinePoints > maxLinePoints;
			groups.push({ kind, sparklineCount, pointCount, largestSparklinePoints });
		}
		return { groups, refused, exceeded };
	}

	const copy = {
		en: {
			title: 'Sparkline limits', groups: 'Sparkline groups', group: 'Group',
			Line: 'Line', Column: 'Column', WinLoss: 'Win/loss',
			count: 'Sparklines', points: 'Group points', largest: 'Points in the longest sparkline',
			hint: 'Each source cell counts as one point, including blank cells.',
			exceeded: 'Limit exceeded', refused: 'Blocked formulas with external workbook references',
			advice: 'Please use references within this workbook.',
			unavailable: 'Sparkline limits and external reference checks are unavailable.',
			review: 'Review issues', pending: 'Opening review…', failed: 'Could not open the review. Please try again.'
		},
		zh: {
			title: '迷你图限制', groups: '迷你图组数', group: '组',
			Line: '折线图', Column: '柱形图', WinLoss: '盈亏图',
			count: '迷你图数量', points: '组内数据点数', largest: '单个迷你图的最多数据点数',
			hint: '每个源单元格都计为一个数据点，包括空白单元格。',
			exceeded: '超出限制', refused: '因引用外部工作簿而被阻止的公式数',
			advice: '请您改用当前工作簿内的引用。',
			unavailable: '暂时无法检查迷你图限制和外部引用。',
			review: '查看问题', pending: '正在打开问题列表…', failed: '无法打开问题列表。请您重试。'
		},
		de: {
			title: 'Grenzwerte für Sparklines', groups: 'Sparklinegruppen', group: 'Gruppe',
			Line: 'Linie', Column: 'Säule', WinLoss: 'Gewinn/Verlust',
			count: 'Sparklines', points: 'Punkte der Gruppe', largest: 'Punkte der längsten Sparkline',
			hint: 'Jede Quellzelle zählt als ein Punkt, auch eine leere Zelle.',
			exceeded: 'Grenzwert überschritten', refused: 'Blockierte Formeln mit Verweisen auf externe Arbeitsmappen',
			advice: 'Verwenden Sie Verweise innerhalb dieser Arbeitsmappe.',
			unavailable: 'Grenzwerte für Sparklines und externe Verweise können derzeit nicht geprüft werden.',
			review: 'Probleme prüfen', pending: 'Prüfung wird geöffnet…',
			failed: 'Die Prüfung konnte nicht geöffnet werden. Versuchen Sie es erneut.'
		}
	};
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onReview }: {
		summary: XlsxSparklineBudgetSummary | null;
		/** Open the host's review for the current summary without forwarding workbook data. */
		onReview?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const percent = $derived(new Intl.NumberFormat($locale, { style: 'percent', maximumFractionDigits: 3 }));
	const report = $derived(readSummary(summary));
	const hasIssues = $derived(report && (report.refused > 0 || report.exceeded));
	let heading: HTMLHeadingElement;

	function formatCount(value: number) {
		return stripControls(numbers.format(value));
	}

	// Keep late completions scoped to the report that opened the review.
	function reviewState() {
		const state = $state<{ result: 'idle' | 'pending' | 'failed' }>({ result: 'idle' });
		return state;
	}
	const review = $derived(report && hasIssues && typeof onReview === 'function' ? reviewState() : null);
	const pending = $derived(review?.result === 'pending');

	$effect.pre(() => {
		if (!review && document.activeElement?.id === uid + '-review') heading.focus();
	});

	async function openReview() {
		const current = review;
		if (!current || pending || !onReview) return;
		current.result = 'pending';
		try {
			await onReview();
			current.result = 'idle';
		} catch {
			current.result = 'failed';
		}
	}
</script>

{#snippet usage(label: string, used: number, limit: number, id?: string)}
	<div class="sparkline-usage">
		<dt {id}>{label}</dt>
		<dd>
			<bdi dir="auto">{formatCount(used)} / {formatCount(limit)}</bdi>
			{#if used > limit}<strong>{labels.exceeded}</strong>{/if}
		</dd>
	</div>
{/snippet}

<section class="sparkline-budget" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{labels.title}</h2>
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if report}
			{labels.groups} <strong><bdi dir="auto">{formatCount(report.groups.length)}</bdi></strong>
			{#if pending}{labels.pending}{:else if review?.result === 'failed'}{labels.failed}{/if}
		{:else}
			{labels.unavailable}
		{/if}
	</p>
	{#if report}
		{#if hasIssues}
			<div class="sparkline-alert" role="alert" aria-atomic="true">
				{#if report.refused}
					<p>{labels.refused} <strong><bdi dir="auto">{formatCount(report.refused)}</bdi></strong></p>
					<p>{labels.advice}</p>
				{/if}
				{#if report.exceeded}<p>{labels.exceeded}</p>{/if}
			</div>
			<Button variant="secondary" id="{uid}-review" disabled={!review}
				aria-busy={pending} aria-disabled={!review || pending} onclick={() => void openReview()}>
				{labels.review}
			</Button>
		{/if}
		{#if report.groups.length}
			<p class="sparkline-hint">{labels.hint}</p>
			{#each report.groups as group, index (index)}
				{@const utilization = stripControls(percent.format(group.pointCount / maxGroupPoints))}
				<div class="sparkline-group">
					<h3 id="{uid}-group-{index}">{labels.group} {index + 1} · <bdi dir="auto">{labels[group.kind]}</bdi></h3>
					<dl aria-labelledby="{uid}-group-{index}">
						{@render usage(labels.count, group.sparklineCount, maxSparklines)}
						{@render usage(labels.largest, group.largestSparklinePoints, maxLinePoints)}
						{@render usage(labels.points, group.pointCount, maxGroupPoints, uid + '-points-' + index)}
					</dl>
					<div class="sparkline-meter">
						<meter min="0" max={maxGroupPoints} value={Math.min(group.pointCount, maxGroupPoints)}
							aria-labelledby="{uid}-group-{index} {uid}-points-{index}"
							aria-valuetext={utilization}></meter>
						<bdi dir="auto">{utilization}</bdi>
					</div>
				</div>
			{/each}
		{/if}
	{/if}
</section>

<style>
	.sparkline-budget {
		display: grid;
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	.sparkline-hint, dt { color: var(--text-secondary); }
	.sparkline-group {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-2);
	}
	.sparkline-usage, .sparkline-meter {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
		margin-block-start: var(--space-1);
	}
	meter { flex: 1; min-width: 0; }
	.sparkline-alert, dd strong { color: var(--danger-fg); }
	.sparkline-alert p:first-child::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-2);
		background: var(--danger-solid);
	}
	.sparkline-budget :global(button.sj-btn) {
		justify-self: start;
		max-width: 100%;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sparkline-budget :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sparkline-budget :global(button.sj-btn[aria-disabled="true"]),
		.sparkline-budget :global(button.sj-btn[aria-disabled="true"]:hover),
		.sparkline-budget :global(button.sj-btn[aria-disabled="true"]:active) {
			cursor: not-allowed;
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus-visible, .sparkline-budget :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sparkline-budget, .sparkline-group, .sparkline-budget :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.sparkline-budget, .sparkline-hint, dt, .sparkline-alert, dd strong { color: CanvasText; }
		.sparkline-alert p:first-child::before { border: 1px solid CanvasText; }
		.sparkline-budget :global(button.sj-btn[aria-disabled="true"]),
		.sparkline-budget :global(button.sj-btn[aria-disabled="true"]:hover),
		.sparkline-budget :global(button.sj-btn[aria-disabled="true"]:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus-visible, .sparkline-budget :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
