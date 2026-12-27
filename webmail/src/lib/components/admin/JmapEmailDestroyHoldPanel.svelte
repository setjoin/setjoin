<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['admittedDeletes', 'holdBlockedDenials', 'replayBlocks', 'legalHoldLatches'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized Email/set destroy totals for one scope. Admission does not confirm deletion. */
	export type JmapEmailDestroyHoldReport = Readonly<Record<Metric, number>>;

	function snapshot(report: JmapEmailDestroyHoldReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later own counter. Check immediately before each read.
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
		title: 'JMAP Email/set deletion safeguards',
		admittedDeletes: 'Admitted delete requests',
		holdBlockedDenials: 'Deletes denied due to holds',
		replayBlocks: 'Blocked replays',
		legalHoldLatches: 'Legal hold latches',
		quiet: 'No holds or replay blocks were reported.',
		warnings: {
			holdBlockedDenials: 'Holds prevented deletion.',
			replayBlocks: 'Replayed delete requests were blocked.',
			legalHoldLatches: 'Legal holds triggered deletion locks.'
		},
		unavailable: 'Deletion counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JMAP Email/set 删除保护',
			admittedDeletes: '获准的删除请求数',
			holdBlockedDenials: '因保留要求被拒绝的删除请求数',
			replayBlocks: '重放拦截次数',
			legalHoldLatches: '法律保留锁定次数',
			quiet: '未报告保留限制或重放拦截。',
			warnings: {
				holdBlockedDenials: '部分删除请求因保留要求被拒绝。',
				replayBlocks: '已拦截重放的删除请求。',
				legalHoldLatches: '法律保留已触发删除锁定。'
			},
			unavailable: '暂时无法获取删除统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Löschschutz für JMAP Email/set',
			admittedDeletes: 'Zugelassene Löschanfragen',
			holdBlockedDenials: 'Wegen Aufbewahrungspflichten abgelehnte Löschanfragen',
			replayBlocks: 'Blockierte Wiederholungen',
			legalHoldLatches: 'Löschsperren zur Beweissicherung',
			quiet: 'Keine Aufbewahrungssperren oder blockierten Wiederholungen gemeldet.',
			warnings: {
				holdBlockedDenials: 'Aufbewahrungspflichten verhinderten das Löschen.',
				replayBlocks: 'Wiederholte Löschanfragen wurden blockiert.',
				legalHoldLatches: 'Zur Beweissicherung wurden Löschsperren aktiviert.'
			},
			unavailable: 'Die Löschstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on session or scope change. Null withdraws both counts and refresh. */
		report: JmapEmailDestroyHoldReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedDeletes' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const space = $locale === "zh" ? "" : " ";
		const summary = warnings.join(space) || copy.quiet;
		return phase ? summary + space + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus while the old button is still connected.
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

<section class="email-destroy-hold" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!rows || warnings.length > 0 || phase === 'failed'}>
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
	.email-destroy-hold {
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
	header {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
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
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; flex: none; }
	.email-destroy-hold :global(button.sj-btn) {
		box-shadow: none;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.email-destroy-hold :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.email-destroy-hold :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.email-destroy-hold :global(button.sj-btn) { border-color: var(--border-active); }
		.email-destroy-hold :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.email-destroy-hold :global(button.sj-btn[aria-disabled='true']),
		.email-destroy-hold :global(button.sj-btn[aria-disabled='true']:hover),
		.email-destroy-hold :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .email-destroy-hold :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.email-destroy-hold, .email-destroy-hold :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.email-destroy-hold, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.email-destroy-hold :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.email-destroy-hold :global(button.sj-btn[aria-disabled='true']),
		.email-destroy-hold :global(button.sj-btn[aria-disabled='true']:hover),
		.email-destroy-hold :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .email-destroy-hold :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
