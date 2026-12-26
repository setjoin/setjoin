<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = [
		'lookupLimitBlocks', 'voidLimitRejections', 'includeCycles', 'unsafePtrDenials', 'unsafeExistsDenials'
	] as const;
	type Counter = (typeof counters)[number];

	/** Counts of events in one authorized scope, not the lookup usage of a single evaluation. */
	export type SpfLookupBudgetReport = Readonly<Record<Counter, number>>;

	function readReport(report: SpfLookupBudgetReport | null) {
		// Project only known counts. Never enumerate DNS or message metadata.
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Counter; count: number }[] = [];
			for (const key of counters) {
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
		title: 'SPF lookup budget (RFC 7208)',
		lookupLimitBlocks: 'Checks blocked for exceeding 10 DNS lookups',
		voidLimitRejections: 'Checks rejected for exceeding 2 void lookups',
		includeCycles: 'Detected include cycles',
		unsafePtrDenials: 'Unsafe ptr queries denied by policy',
		unsafeExistsDenials: 'Unsafe exists queries denied by policy',
		empty: 'No SPF lookup issues reported.',
		issues: 'SPF lookup issues reported. Each check shares both limits across all includes and redirects.',
		unavailable: 'SPF counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing SPF counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh SPF counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SPF 查询限额（RFC 7208）',
			lookupLimitBlocks: '因 DNS 查询超过 10 次而拦截的检查次数',
			voidLimitRejections: '因空结果查询超过 2 次而拒绝的检查次数',
			includeCycles: '检测到的 include 循环次数',
			unsafePtrDenials: '策略拒绝的不安全 ptr 查询次数',
			unsafeExistsDenials: '策略拒绝的不安全 exists 查询次数',
			empty: '未报告 SPF 查询问题。',
			issues: '检测到 SPF 查询问题。每次检查中的所有 include 和 redirect 共用这两项限额。',
			unavailable: '暂时无法获取 SPF 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新 SPF 统计数据…', requested: '已请求刷新。',
			failed: '无法刷新 SPF 统计数据。请您重试。'
		},
		de: {
			title: 'SPF-Abfragelimits (RFC 7208)',
			lookupLimitBlocks: 'Blockierte Prüfungen bei mehr als 10 DNS-Abfragen',
			voidLimitRejections: 'Abgelehnte Prüfungen bei mehr als 2 Abfragen ohne Ergebnis',
			includeCycles: 'Erkannte include-Schleifen',
			unsafePtrDenials: 'Durch die Richtlinie abgelehnte unsichere ptr-Abfragen',
			unsafeExistsDenials: 'Durch die Richtlinie abgelehnte unsichere exists-Abfragen',
			empty: 'Keine Probleme bei SPF-Abfragen gemeldet.',
			issues: 'Probleme bei SPF-Abfragen gemeldet. Beide Limits gelten pro Prüfung für alle include- und redirect-Verweise zusammen.',
			unavailable: 'Die SPF-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'SPF-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die SPF-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws all counts and the refresh action. */
		report: SpfLookupBudgetReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(readReport(report));
	const hasIssues = $derived(rows?.some(row => row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows
		? [hasIssues ? copy.issues : copy.empty, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ")
		: copy.unavailable);

	function format(count: number) {
		return numbers.format(count).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback when either input changes, before a focused action disappears.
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

<section class="spf-budget" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spf-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="spf-dot" class:spf-warning={!rows || hasIssues || phase === 'failed'} aria-hidden="true"></span>
		{status}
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
	.spf-budget {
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
	.spf-dot {
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.spf-warning { background: var(--warning-solid); }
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
	.spf-spinner { display: inline-flex; }
	.spf-budget :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.spf-budget :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.spf-budget :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.spf-budget :global(button.sj-btn) { border-color: var(--text-caption); }
		.spf-budget :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.spf-budget :global(button.sj-btn[aria-disabled='true']),
		.spf-budget :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-budget :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .spf-budget :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.spf-budget, .spf-budget :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.spf-budget, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.spf-dot { border: 1px solid CanvasText; }
		.spf-budget :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.spf-budget :global(button.sj-btn[aria-disabled='true']),
		.spf-budget :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-budget :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .spf-budget :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
