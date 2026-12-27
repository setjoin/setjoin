<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedQueries', 'depthCapDenials', 'termCapRefusals', 'abortedConnectionLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate SEARCH and ESEARCH events for one authorized scope. */
	export type ImapSearchCostCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ImapSearchCostCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// A getter for an earlier counter can delete a later own property.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IMAP SEARCH and ESEARCH cost limits',
		admittedQueries: 'Admitted queries',
		depthCapDenials: 'Queries denied for excessive nesting',
		termCapRefusals: 'Queries refused for too many terms',
		abortedConnectionLatches: 'Connections blocked after an abort',
		warnings: {
			depthCapDenials: 'Queries exceeded the nesting depth limit.',
			termCapRefusals: 'Queries exceeded the term limit.',
			abortedConnectionLatches: 'Aborted connections cannot run further queries.'
		},
		clear: 'No depth or term limits exceeded and no connections blocked.',
		unavailable: 'Search counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP SEARCH 和 ESEARCH 查询开销限制',
			admittedQueries: '允许的查询数',
			depthCapDenials: '因嵌套深度超限而拒绝的查询数',
			termCapRefusals: '因搜索项过多而拒绝的查询数',
			abortedConnectionLatches: '中止后禁止继续查询的连接数',
			warnings: {
				depthCapDenials: '部分查询的嵌套深度超过上限。',
				termCapRefusals: '部分查询的搜索项数量超过上限。',
				abortedConnectionLatches: '已中止的连接无法继续查询。'
			},
			clear: '未发现嵌套深度或搜索项数量超限，也没有连接被阻止。',
			unavailable: '暂时无法获取查询统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Kostenlimits für IMAP SEARCH und ESEARCH',
			admittedQueries: 'Zugelassene Abfragen',
			depthCapDenials: 'Wegen zu tiefer Verschachtelung abgelehnte Abfragen',
			termCapRefusals: 'Wegen zu vieler Suchbegriffe abgelehnte Abfragen',
			abortedConnectionLatches: 'Nach einem Abbruch gesperrte Verbindungen',
			warnings: {
				depthCapDenials: 'Abfragen überschritten die zulässige Verschachtelungstiefe.',
				termCapRefusals: 'Abfragen enthielten zu viele Suchbegriffe.',
				abortedConnectionLatches: 'Über abgebrochene Verbindungen sind keine weiteren Abfragen möglich.'
			},
			clear: 'Keine Überschreitungen der Suchlimits und keine gesperrten Verbindungen.',
			unavailable: 'Die Suchstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: ImapSearchCostCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedQueries' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);

	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const summary = warnings.length ? warnings : [copy.clear];
		return (phase ? [...summary, copy[phase]] : summary).join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire old feedback and move focus before a withdrawn action leaves the DOM.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="imap-search-cost" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.imap-search-cost {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	p { display: flex; align-items: center; gap: var(--space-2); }
	.status-dot {
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	dl > div {
		align-items: baseline;
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dt { flex: 1 1 24ch; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.imap-search-cost :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.imap-search-cost :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.imap-search-cost :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.imap-search-cost :global(button.sj-btn) { border-color: var(--text-caption); }
		.imap-search-cost :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.imap-search-cost :global(button.sj-btn[aria-disabled='true']),
		.imap-search-cost :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-search-cost :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .imap-search-cost :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.imap-search-cost, .imap-search-cost :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.imap-search-cost, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.status-dot { border: 1px solid CanvasText; }
		.imap-search-cost :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.imap-search-cost :global(button.sj-btn[aria-disabled='true']),
		.imap-search-cost :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-search-cost :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .imap-search-cost :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
