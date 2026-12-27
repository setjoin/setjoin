<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['admittedQueries', null],
		['oversizedRangeDenials', 'denied'],
		['partialWindowClamps', 'clamped'],
		['revokedSessionBlocks', 'blocked']
	] as const;
	export type EsearchReturnCapReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: EsearchReturnCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, warning: n > 0 ? warning : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IMAP ESEARCH return limits',
		admittedQueries: 'Admitted queries',
		oversizedRangeDenials: 'Queries denied for oversized ranges',
		partialWindowClamps: 'PARTIAL windows reduced to the limit',
		revokedSessionBlocks: 'Queries blocked from revoked sessions',
		denied: 'The server denied queries with oversized ranges.',
		clamped: 'The server shortened PARTIAL result windows.',
		blocked: 'The server blocked queries from revoked sessions.',
		clear: 'No range denials, window reductions or session blocks reported.',
		unavailable: 'ESEARCH counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP ESEARCH 返回限制',
			admittedQueries: '允许的查询数',
			oversizedRangeDenials: '因范围过大而拒绝的查询数',
			partialWindowClamps: '缩减至上限的 PARTIAL 窗口数',
			revokedSessionBlocks: '因会话已撤销而拦截的查询数',
			denied: '服务器已拒绝范围过大的查询。',
			clamped: '服务器已缩小 PARTIAL 结果窗口。',
			blocked: '服务器已拦截来自已撤销会话的查询。',
			clear: '未报告范围超限、窗口缩减或会话拦截事件。',
			unavailable: '暂时无法获取 ESEARCH 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Rückgabelimits für IMAP ESEARCH',
			admittedQueries: 'Zugelassene Abfragen',
			oversizedRangeDenials: 'Wegen zu großer Bereiche abgelehnte Abfragen',
			partialWindowClamps: 'Auf das Limit verkleinerte PARTIAL-Fenster',
			revokedSessionBlocks: 'Blockierte Abfragen aus widerrufenen Sitzungen',
			denied: 'Der Server hat Abfragen mit zu großen Bereichen abgelehnt.',
			clamped: 'Der Server hat PARTIAL-Ergebnisfenster verkleinert.',
			blocked: 'Der Server hat Abfragen aus widerrufenen Sitzungen blockiert.',
			clear: 'Keine abgelehnten Bereiche, verkleinerten Fenster oder Sitzungssperren gemeldet.',
			unavailable: 'Die ESEARCH-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: EsearchReturnCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows ? [
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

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

<section class="esearch-cap" lang={$locale} aria-labelledby="{uid}-title">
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
	.esearch-cap {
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
	.esearch-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.esearch-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.esearch-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.esearch-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.esearch-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.esearch-cap :global(button.sj-btn[aria-disabled='true']),
		.esearch-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.esearch-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .esearch-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.esearch-cap, .esearch-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.esearch-cap, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.status-dot { border: 1px solid CanvasText; }
		.esearch-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.esearch-cap :global(button.sj-btn[aria-disabled='true']),
		.esearch-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.esearch-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .esearch-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
