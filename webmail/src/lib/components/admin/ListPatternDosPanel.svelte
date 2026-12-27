<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = [
		'wildcardDepthDenials', 'patternLengthRefusals', 'fanoutBudgetBlocks', 'latchedSessionTerminations'
	] as const;
	type Counter = (typeof counters)[number];
	export type ListPatternDosReport = Readonly<Record<Counter, number>>;

	function snapshot(report: ListPatternDosReport | null) {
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
		title: 'IMAP LIST wildcard protection',
		wildcardDepthDenials: {
			label: 'Requests denied for excessive wildcard depth',
			warning: 'Wildcard depth exceeded the limit.'
		},
		patternLengthRefusals: {
			label: 'Requests refused for excessive pattern length',
			warning: 'LIST patterns exceeded the length limit.'
		},
		fanoutBudgetBlocks: {
			label: 'Requests blocked by the fanout budget',
			warning: 'The fanout budget was exceeded.'
		},
		latchedSessionTerminations: {
			label: 'Latched session terminations',
			warning: 'The guard terminated sessions that cannot be resumed.'
		},
		quiet: 'No LIST requests were blocked and no sessions were terminated.',
		unavailable: 'LIST counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP LIST 通配符防护',
			wildcardDepthDenials: { label: '因通配符深度超限而拒绝的请求数', warning: '通配符深度超限。' },
			patternLengthRefusals: { label: '因匹配模式过长而拒绝的请求数', warning: 'LIST 匹配模式过长。' },
			fanoutBudgetBlocks: { label: '因扇出超出预算而拦截的请求数', warning: '扇出超出预算。' },
			latchedSessionTerminations: { label: '已终止且不可恢复的会话数', warning: '防护机制已终止部分会话，这些会话无法恢复。' },
			quiet: '未拦截任何 LIST 请求，也未终止任何会话。',
			unavailable: '暂时无法获取 LIST 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Schutz vor übermäßiger Platzhalternutzung bei IMAP LIST',
			wildcardDepthDenials: {
				label: 'Abgelehnte Anfragen wegen zu großer Platzhaltertiefe',
				warning: 'Die Platzhaltertiefe hat den Grenzwert überschritten.'
			},
			patternLengthRefusals: {
				label: 'Abgelehnte Anfragen wegen zu langer Suchmuster',
				warning: 'LIST-Suchmuster waren zu lang.'
			},
			fanoutBudgetBlocks: {
				label: 'Blockierte Anfragen wegen überschrittenen Fanout-Budgets',
				warning: 'Das Fanout-Budget wurde überschritten.'
			},
			latchedSessionTerminations: {
				label: 'Endgültig beendete Sitzungen',
				warning: 'Die beendeten Sitzungen lassen sich nicht fortsetzen.'
			},
			quiet: 'Keine LIST-Anfragen blockiert und keine Sitzungen beendet.',
			unavailable: 'Die LIST-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Supply authorized aggregates only. Replace on scope or session change. Null withdraws all counts and the refresh action. */
		report: ListPatternDosReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.filter(row => row.count > 0).map(row => copy[row.key].warning) ?? []);
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows
		? [...warnings, !warnings.length && copy.quiet, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ")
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

<section class="list-pattern-dos" lang={$locale} aria-labelledby="{uid}-title">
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
					<dt>{copy[row.key].label}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.list-pattern-dos {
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
	.list-pattern-dos :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.list-pattern-dos :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.list-pattern-dos :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.list-pattern-dos :global(button.sj-btn) { border-color: var(--text-caption); }
		.list-pattern-dos :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.list-pattern-dos :global(button.sj-btn[aria-disabled='true']),
		.list-pattern-dos :global(button.sj-btn[aria-disabled='true']:hover),
		.list-pattern-dos :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .list-pattern-dos :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.list-pattern-dos, .list-pattern-dos :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.list-pattern-dos, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.status-dot { border: 1px solid CanvasText; }
		.list-pattern-dos :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.list-pattern-dos :global(button.sj-btn[aria-disabled='true']),
		.list-pattern-dos :global(button.sj-btn[aria-disabled='true']:hover),
		.list-pattern-dos :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .list-pattern-dos :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
