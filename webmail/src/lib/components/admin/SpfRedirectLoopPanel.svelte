<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = [
		'lookupBudgetRefusals', 'voidLookupBlocks', 'redirectIncludeCycles', 'ptrRejections', 'type99Rejections'
	] as const;
	type Counter = (typeof counters)[number];

	/** Aggregate events in one authorized scope. The limits apply per evaluation. */
	export type SpfRedirectLoopReport = Readonly<Record<Counter, number>>;

	function snapshot(report: SpfRedirectLoopReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Counter; count: number }[] = [];
			for (const key of counters) {
				// An earlier getter can delete a later field. Never enumerate the report.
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
		title: 'SPF limits and loops (RFC 7208)',
		lookupBudgetRefusals: { label: 'Checks refused for exceeding 10 DNS lookups', warning: 'DNS lookup budget exceeded.' },
		voidLookupBlocks: { label: 'Checks blocked for exceeding 2 void lookups', warning: 'Void lookup limit exceeded.' },
		redirectIncludeCycles: { label: 'Cycles involving redirect or include', warning: 'SPF redirect or include cycles detected.' },
		ptrRejections: { label: 'Deprecated ptr mechanisms rejected', warning: 'Deprecated ptr mechanisms rejected.' },
		type99Rejections: { label: 'Obsolete Type-99 records rejected', warning: 'Obsolete Type-99 records rejected.' },
		clear: 'No SPF limit violations, loops or rejections reported.',
		unavailable: 'SPF counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing SPF counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh SPF counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SPF 查询限额与循环（RFC 7208）',
			lookupBudgetRefusals: { label: '因 DNS 查询超过 10 次而拒绝的检查次数', warning: 'DNS 查询次数超限。' },
			voidLookupBlocks: { label: '因空结果查询超过 2 次而拦截的检查次数', warning: '空结果查询次数超限。' },
			redirectIncludeCycles: { label: '涉及 redirect 或 include 的循环次数', warning: '检测到 SPF redirect 或 include 循环。' },
			ptrRejections: { label: '拒绝使用已弃用的 ptr 机制的次数', warning: '已拒绝使用已弃用的 ptr 机制。' },
			type99Rejections: { label: '拒绝的废弃 Type-99 记录数', warning: '已拒绝废弃的 Type-99 记录。' },
			clear: '未报告 SPF 查询超限、循环或拒绝事件。',
			unavailable: '暂时无法获取 SPF 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新 SPF 统计数据…', requested: '已请求刷新。',
			failed: '无法刷新 SPF 统计数据。请您重试。'
		},
		de: {
			title: 'SPF-Limits und Schleifen (RFC 7208)',
			lookupBudgetRefusals: { label: 'Abgelehnte Prüfungen bei mehr als 10 DNS-Abfragen', warning: 'DNS-Abfragelimit überschritten.' },
			voidLookupBlocks: { label: 'Blockierte Prüfungen bei mehr als 2 Abfragen ohne Ergebnis', warning: 'Limit für Abfragen ohne Ergebnis überschritten.' },
			redirectIncludeCycles: { label: 'Schleifen mit redirect oder include', warning: 'SPF-Schleifen mit redirect oder include erkannt.' },
			ptrRejections: { label: 'Abgelehnte veraltete ptr-Mechanismen', warning: 'Veraltete ptr-Mechanismen abgelehnt.' },
			type99Rejections: { label: 'Abgelehnte veraltete Type-99-Einträge', warning: 'Veraltete Type-99-Einträge abgelehnt.' },
			clear: 'Keine SPF-Limitüberschreitungen, Schleifen oder Ablehnungen gemeldet.',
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
		report: SpfRedirectLoopReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const space = $derived($locale === "zh" ? "" : " ");
	const warnings = $derived(rows?.filter(row => row.count > 0).map(row => copy[row.key].warning).join(space));
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const summary = warnings || copy.clear;
		return phase ? copy[phase] + space + summary : summary;
	});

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

<section class="spf-redirect-loop" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="spf-dot" class:spf-warning={!rows || !!warnings || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key].label}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.spf-redirect-loop {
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
	.spf-redirect-loop :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.spf-redirect-loop :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.spf-redirect-loop :global(button.sj-btn) { border-color: var(--text-caption); }
		.spf-redirect-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']),
		.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .spf-redirect-loop :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.spf-redirect-loop, .spf-redirect-loop :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.spf-redirect-loop, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.spf-dot { border: 1px solid CanvasText; }
		.spf-redirect-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']),
		.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-redirect-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .spf-redirect-loop :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
