<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = ['compliantChecks', 'ptrBanDenials', 'plusAllBlocks', 'disabledDomainLatches'] as const;
	type Counter = (typeof counters)[number];

	/** Aggregate counts for one authorized scope. The receiver's policy sets the bans. */
	export type SpfPtrLookupBanReport = Readonly<Record<Counter, number>>;

	function snapshot(report: SpfPtrLookupBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Counter; count: number }[] = [];
			for (const key of counters) {
				// A getter can remove a later counter, exposing a value on the prototype.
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
		title: 'SPF policy for ptr and +all (RFC 7208)',
		compliantChecks: { label: 'Compliant checks', warning: null },
		ptrBanDenials: { label: 'Deprecated ptr lookups denied', warning: 'Policy denied deprecated ptr lookups.' },
		plusAllBlocks: { label: 'Checks blocked for +all', warning: 'Policy blocked +all.' },
		disabledDomainLatches: { label: 'Locks on disabled domains', warning: 'Locks recorded for disabled domains.' },
		clear: 'No SPF denials, blocks or domain locks reported.',
		unavailable: 'SPF counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing SPF counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh SPF counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '针对 ptr 和 +all 的 SPF 策略（RFC 7208）',
			compliantChecks: { label: '合规检查次数', warning: null },
			ptrBanDenials: { label: '拒绝使用已弃用的 ptr 查询的次数', warning: '策略已拒绝已弃用的 ptr 查询。' },
			plusAllBlocks: { label: '因 +all 而拦截的检查次数', warning: '策略已拦截 +all。' },
			disabledDomainLatches: { label: '已停用域的锁定次数', warning: '已记录对停用域的锁定。' },
			clear: '未报告 SPF 拒绝、拦截或域锁定事件。',
			unavailable: '暂时无法获取 SPF 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新 SPF 统计数据…', requested: '已请求刷新。',
			failed: '无法刷新 SPF 统计数据。请您重试。'
		},
		de: {
			title: 'SPF-Richtlinie für ptr und +all (RFC 7208)',
			compliantChecks: { label: 'Richtlinienkonforme Prüfungen', warning: null },
			ptrBanDenials: { label: 'Abgelehnte veraltete ptr-Abfragen', warning: 'Die Richtlinie hat veraltete ptr-Abfragen abgelehnt.' },
			plusAllBlocks: { label: 'Wegen +all blockierte Prüfungen', warning: 'Die Richtlinie hat +all blockiert.' },
			disabledDomainLatches: { label: 'Sperren für deaktivierte Domains', warning: 'Sperren für deaktivierte Domains wurden erfasst.' },
			clear: 'Keine SPF-Ablehnungen, Blockierungen oder Domainsperren gemeldet.',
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
		report: SpfPtrLookupBanReport | null;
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
	const warnings = $derived(rows
		?.filter(row => row.count > 0)
		.map(row => copy[row.key].warning)
		.filter(Boolean)
		.join(space));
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

<section class="spf-ptr-lookup-ban" lang={$locale} aria-labelledby="{uid}-title">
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
	.spf-ptr-lookup-ban {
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
	.spf-ptr-lookup-ban :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.spf-ptr-lookup-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.spf-ptr-lookup-ban :global(button.sj-btn) { border-color: var(--text-caption); }
		.spf-ptr-lookup-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']),
		.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .spf-ptr-lookup-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.spf-ptr-lookup-ban, .spf-ptr-lookup-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.spf-ptr-lookup-ban, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.spf-dot { border: 1px solid CanvasText; }
		.spf-ptr-lookup-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']),
		.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .spf-ptr-lookup-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
