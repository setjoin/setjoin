<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const restrictions = ['depthCapDenials', 'wildcardCostRefusals', 'legalHoldFences'] as const;
	const fields = ['admittedQueries', ...restrictions] as const;
	type Field = (typeof fields)[number];

	/** Authorized KQL aggregates only. Admission does not imply a completed search. */
	export type EdiscoveryQueryCostReport = Readonly<Record<Field, number>>;

	function snapshot(report: EdiscoveryQueryCostReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'eDiscovery KQL query cost',
		admittedQueries: 'Admitted queries',
		depthCapDenials: 'Queries denied for exceeding the nesting limit',
		wildcardCostRefusals: 'Queries refused for excessive wildcard cost',
		legalHoldFences: 'Legal hold restrictions',
		warnings: {
			depthCapDenials: 'Some queries exceeded the nesting depth limit.',
			wildcardCostRefusals: 'Some wildcard searches exceeded the cost limit.',
			legalHoldFences: 'Legal holds restricted some queries.'
		},
		clear: 'Queries were admitted. No restrictions were reported.',
		empty: 'No queries were reported.',
		unavailable: 'Query counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '电子取证 KQL 查询开销',
			admittedQueries: '获准执行的查询数',
			depthCapDenials: '因嵌套深度超限被拒的查询数',
			wildcardCostRefusals: '因通配符开销超限被拒的查询数',
			legalHoldFences: '诉讼保留限制次数',
			warnings: {
				depthCapDenials: '部分查询的嵌套深度超过上限。',
				wildcardCostRefusals: '部分通配符查询的开销超过上限。',
				legalHoldFences: '部分查询受到诉讼保留限制。'
			},
			clear: '已有查询获准执行，未报告任何限制。',
			empty: '暂无查询记录。',
			unavailable: '暂时无法获取查询统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Kosten von KQL-Abfragen in eDiscovery',
			admittedQueries: 'Zugelassene Abfragen',
			depthCapDenials: 'Ablehnungen wegen zu tiefer Verschachtelung',
			wildcardCostRefusals: 'Ablehnungen wegen zu hoher Kosten für Platzhalter',
			legalHoldFences: 'Einschränkungen durch Aufbewahrungspflichten',
			warnings: {
				depthCapDenials: 'Einige Abfragen waren zu tief verschachtelt.',
				wildcardCostRefusals: 'Einige Abfragen mit Platzhaltern überschritten die Kostengrenze.',
				legalHoldFences: 'Aufbewahrungspflichten schränkten einige Abfragen ein.'
			},
			clear: 'Abfragen wurden zugelassen. Es wurden keine Einschränkungen gemeldet.',
			empty: 'Es wurden keine Abfragen gemeldet.',
			unavailable: 'Die Abfragestatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: EdiscoveryQueryCostReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(restrictions.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.admittedQueries ? copy.clear : copy.empty];
		return [...notices, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="ediscovery-query-cost" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
		class:warning={!counts || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ediscovery-query-cost {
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
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.ediscovery-query-cost :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ediscovery-query-cost :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ediscovery-query-cost :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']),
		.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']:hover),
		.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ediscovery-query-cost :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ediscovery-query-cost, .ediscovery-query-cost :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ediscovery-query-cost, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ediscovery-query-cost :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']),
		.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']:hover),
		.ediscovery-query-cost :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ediscovery-query-cost :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
