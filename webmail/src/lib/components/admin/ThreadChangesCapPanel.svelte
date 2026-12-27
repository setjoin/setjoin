<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedQueries', 'maxChangesDenials', 'staleStateRefusals', 'revokedSessionBlocks'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate Thread/changes counts for one authorized scope. */
	export type ThreadChangesCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ThreadChangesCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter may have removed a later own property.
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
		title: 'JMAP Thread/changes (RFC 8621)',
		admittedQueries: 'Admitted queries',
		maxChangesDenials: 'Queries denied by the maxChanges limit',
		staleStateRefusals: 'Queries refused due to stale state',
		revokedSessionBlocks: 'Queries blocked from revoked sessions',
		quiet: 'No queries were denied, refused or blocked.',
		warnings: {
			maxChangesDenials: 'Queries exceeding the maxChanges limit were denied.',
			staleStateRefusals: 'Queries with stale state were refused.',
			revokedSessionBlocks: 'Queries from revoked sessions were blocked.'
		},
		unavailable: 'Thread/changes counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JMAP Thread/changes（RFC 8621）',
			admittedQueries: '已允许的查询数',
			maxChangesDenials: '因 maxChanges 超限而拒绝的查询数',
			staleStateRefusals: '因同步状态过期而拒绝的查询数',
			revokedSessionBlocks: '因会话已撤销而拦截的查询数',
			quiet: '没有查询被拒绝或拦截。',
			warnings: {
				maxChangesDenials: '部分查询因 maxChanges 值超过上限而被拒绝。',
				staleStateRefusals: '部分查询因同步状态过期而被拒绝。',
				revokedSessionBlocks: '已拦截来自已撤销会话的查询。'
			},
			unavailable: '暂时无法获取 Thread/changes 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'JMAP Thread/changes (RFC 8621)',
			admittedQueries: 'Zugelassene Abfragen',
			maxChangesDenials: 'Ablehnungen wegen Überschreitung des maxChanges-Limits',
			staleStateRefusals: 'Abgelehnte Abfragen mit veraltetem Synchronisierungsstand',
			revokedSessionBlocks: 'Blockierte Abfragen aus widerrufenen Sitzungen',
			quiet: 'Es wurden keine Abfragen abgelehnt oder blockiert.',
			warnings: {
				maxChangesDenials: 'Abfragen über dem maxChanges-Limit wurden abgelehnt.',
				staleStateRefusals: 'Abfragen mit veraltetem Synchronisierungsstand wurden abgelehnt.',
				revokedSessionBlocks: 'Abfragen aus widerrufenen Sitzungen wurden blockiert.'
			},
			unavailable: 'Die Thread/changes-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace the authorized report on scope changes. Null withdraws counts and refresh. */
		report: ThreadChangesCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedQueries' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived(rows ? [
		...(warnings.length ? warnings : [copy.quiet]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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
			const { run } = current;
			await run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="thread-changes" lang={$locale} aria-labelledby="{uid}-title">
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
	.thread-changes {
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
	.thread-changes :global(button.sj-btn) {
		box-shadow: none;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.thread-changes :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.thread-changes :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.thread-changes :global(button.sj-btn) { border-color: var(--border-active); }
		.thread-changes :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.thread-changes :global(button.sj-btn[aria-disabled='true']),
		.thread-changes :global(button.sj-btn[aria-disabled='true']:hover),
		.thread-changes :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .thread-changes :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.thread-changes, .thread-changes :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.thread-changes, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.thread-changes :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.thread-changes :global(button.sj-btn[aria-disabled='true']),
		.thread-changes :global(button.sj-btn[aria-disabled='true']:hover),
		.thread-changes :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .thread-changes :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
