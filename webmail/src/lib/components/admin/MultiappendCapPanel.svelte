<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = [
		'admittedBatches', 'messageCountRefusals', 'literalByteOrQuotaDenials', 'latchedAbortResets'
	] as const;
	type Counter = (typeof counters)[number];
	/** Authorized batch totals only. Admission does not imply a committed write. */
	export type MultiappendCapReport = Readonly<Record<Counter, number>>;

	function snapshot(report: MultiappendCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Counter; count: number }[] = [];
			for (const key of counters) {
				// A previous getter may have removed this field. Never fall back to the prototype.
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
		title: 'IMAP MULTIAPPEND limits (RFC 3502)',
		admittedBatches: 'Admitted batches',
		messageCountRefusals: 'Batches refused for message count',
		literalByteOrQuotaDenials: 'Batches denied for literal size or quota',
		latchedAbortResets: 'Latched abort resets',
		warnings: {
			messageCountRefusals: 'Some batches exceeded the message count limit.',
			literalByteOrQuotaDenials: 'Some batches exceeded a literal byte limit or quota.',
			latchedAbortResets: 'The guard reset batches after a latched abort.'
		},
		quiet: 'No batch refusals, denials or abort resets reported.',
		unavailable: 'MULTIAPPEND counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP MULTIAPPEND 限制（RFC 3502）',
			admittedBatches: '获准的批次数',
			messageCountRefusals: '因邮件数量超限而拒绝的批次数',
			literalByteOrQuotaDenials: '因字面量字节数或配额超限而拒绝的批次数',
			latchedAbortResets: '中止状态锁定后的重置次数',
			warnings: {
				messageCountRefusals: '部分批次的邮件数量超出上限。',
				literalByteOrQuotaDenials: '部分批次的字面量字节数超出上限或超出配额。',
				latchedAbortResets: '中止状态锁定后，系统已重置相关批次。'
			},
			quiet: '未报告批次被拒绝或中止后重置的情况。',
			unavailable: '暂时无法获取 MULTIAPPEND 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Grenzwerte für IMAP MULTIAPPEND (RFC 3502)',
			admittedBatches: 'Zugelassene Stapel',
			messageCountRefusals: 'Wegen der Nachrichtenanzahl abgelehnte Stapel',
			literalByteOrQuotaDenials: 'Wegen der Literalgröße oder des Kontingents abgelehnte Stapel',
			latchedAbortResets: 'Zurücksetzungen nach festgeschriebenem Abbruch',
			warnings: {
				messageCountRefusals: 'Einige Stapel enthielten zu viele Nachrichten.',
				literalByteOrQuotaDenials: 'Einige Stapel überschritten das Bytelimit für Literale oder das Kontingent.',
				latchedAbortResets: 'Nach einem festgeschriebenen Abbruch wurden Stapel zurückgesetzt.'
			},
			quiet: 'Keine Ablehnungen oder Zurücksetzungen nach einem Abbruch gemeldet.',
			unavailable: 'Die MULTIAPPEND-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Supply authorized aggregates only. Replace on scope or session change. Null withdraws all counts and the refresh action. */
		report: MultiappendCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const counts = $derived(snapshot(report));
	const rows = $derived(counts?.map(({ key, count }) => ({
		key, label: copy[key], value: format(count)
	})));
	const warnings = $derived(counts?.flatMap(({ key, count }) =>
		key !== 'admittedBatches' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows
		? [...warnings, !warnings.length && copy.quiet, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ")
		: copy.unavailable);

	function format(count: number) {
		return formatNumber(count).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="multiappend-cap" lang={$locale} aria-labelledby="{uid}-title">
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
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.multiappend-cap {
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
	.multiappend-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.multiappend-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.multiappend-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.multiappend-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.multiappend-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.multiappend-cap :global(button.sj-btn[aria-disabled='true']),
		.multiappend-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.multiappend-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .multiappend-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.multiappend-cap, .multiappend-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.multiappend-cap, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.status-dot { border: 1px solid CanvasText; }
		.multiappend-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.multiappend-cap :global(button.sj-btn[aria-disabled='true']),
		.multiappend-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.multiappend-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .multiappend-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
