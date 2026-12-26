<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'astDepthRejections', 'limitOffsetOverflowBlocks', 'sortKeyCapHits', 'crossMailboxAclDenials'
	] as const;
	type Metric = (typeof metrics)[number];
	export type JmapQueryBudgetReport = Readonly<Record<Metric, number>>;

	function snapshot(report: JmapQueryBudgetReport | null) {
		if (!report || typeof report !== 'object') return null;
		// Read each allowed counter once, without enumerating any query metadata.
		try {
			if (Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			// An unreadable property invalidates the entire report.
			return null;
		}
	}

	const en = {
		title: 'JMAP Email/query limits',
		astDepthRejections: 'Queries rejected for excessive filter depth (AST)',
		limitOffsetOverflowBlocks: 'Queries blocked by limit or offset overflow',
		sortKeyCapHits: 'Sort key limit hits',
		crossMailboxAclDenials: 'Cross-mailbox access denials (ACL)',
		quiet: 'No queries reached a limit. No access denials reported.',
		limits: 'Queries reached or exceeded a limit.',
		denied: 'Access to other mailboxes was denied.',
		unavailable: 'Query counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JMAP Email/query 查询限制',
			astDepthRejections: '因筛选条件嵌套过深（AST）而拒绝的查询数',
			limitOffsetOverflowBlocks: '因 limit 或偏移量溢出而阻止的查询数',
			sortKeyCapHits: '触及排序键数量上限的次数',
			crossMailboxAclDenials: '跨邮箱访问被拒次数（ACL）',
			quiet: '未报告触及查询限制或访问被拒的情况。',
			limits: '有查询达到或超过限制。',
			denied: '跨邮箱访问被拒绝。',
			unavailable: '暂时无法获取查询统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Grenzwerte für JMAP Email/query',
			astDepthRejections: 'Abgelehnte Abfragen wegen zu großer Filtertiefe (AST)',
			limitOffsetOverflowBlocks: 'Blockierte Abfragen wegen Überlauf bei limit oder Offset',
			sortKeyCapHits: 'Abfragen am Limit für Sortierschlüssel',
			crossMailboxAclDenials: 'Verweigerte Zugriffe auf andere Postfächer (ACL)',
			quiet: 'Keine Grenzwerte erreicht und keine Zugriffe verweigert.',
			limits: 'Abfragen haben einen Grenzwert erreicht oder überschritten.',
			denied: 'Der Zugriff auf andere Postfächer wurde verweigert.',
			unavailable: 'Die Abfragestatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Parent supplies authorized aggregates. Replace on scope changes or withdraw with null. */
		report: JmapQueryBudgetReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(report));
	const limited = $derived(rows?.some(row => row.key !== 'crossMailboxAclDenials' && row.count > 0));
	const denied = $derived(rows?.some(row => row.key === 'crossMailboxAclDenials' && row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows ? [
		!limited && !denied && copy.quiet,
		limited && copy.limits,
		denied && copy.denied,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new report or callback retires the previous request before the button changes.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="jmap-query-budget" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!rows || limited || denied || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key]}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.jmap-query-budget {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.jmap-query-budget :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		border-color: var(--border-hover);
	}
	.jmap-query-budget :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.jmap-query-budget :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.jmap-query-budget :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.jmap-query-budget :global(button.sj-btn[aria-disabled='true']),
		.jmap-query-budget :global(button.sj-btn[aria-disabled='true']:hover),
		.jmap-query-budget :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .jmap-query-budget :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.jmap-query-budget, .jmap-query-budget :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.jmap-query-budget, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.jmap-query-budget :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.jmap-query-budget :global(button.sj-btn[aria-disabled='true']),
		.jmap-query-budget :global(button.sj-btn[aria-disabled='true']:hover),
		.jmap-query-budget :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .jmap-query-budget :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
