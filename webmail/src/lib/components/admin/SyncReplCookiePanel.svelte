<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedBatches', warning: null },
		{ key: 'cookieReplayDenials', warning: 'replay' },
		{ key: 'csnRegressionBlocks', warning: 'regression' },
		{ key: 'revokedSessionLatches', warning: 'latched' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized RFC 4533 totals for one scope. Revoked sessions stay blocked. */
	export type SyncReplCookieReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: SyncReplCookieReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (warning && n > 0) warnings.push(warning);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'LDAP SyncRepl cookie protection (RFC 4533)',
		admittedBatches: 'Admitted batches',
		cookieReplayDenials: 'Cookie replays denied',
		csnRegressionBlocks: 'CSN regressions blocked',
		revokedSessionLatches: 'Revoked sessions still blocked',
		replay: 'Cookie replays were denied.',
		regression: 'Changes with older CSNs were blocked.',
		latched: 'Revoked sessions remain blocked.',
		clear: 'No replays, CSN regressions or revoked sessions reported.',
		unavailable: 'SyncRepl counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'LDAP SyncRepl Cookie 防护（RFC 4533）',
			admittedBatches: '已接受的批次数',
			cookieReplayDenials: '拒绝 Cookie 重放的次数',
			csnRegressionBlocks: '阻止 CSN 回退的次数',
			revokedSessionLatches: '仍被阻止的已撤销会话数',
			replay: '已拒绝 Cookie 重放。',
			regression: '已阻止 CSN 回退的更改。',
			latched: '已撤销的会话仍被阻止。',
			clear: '未报告 Cookie 重放、CSN 回退或已撤销的会话。',
			unavailable: '暂时无法获取 SyncRepl 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Cookie-Schutz für LDAP SyncRepl (RFC 4533)',
			admittedBatches: 'Zugelassene Stapel',
			cookieReplayDenials: 'Abgelehnte Cookie-Wiederholungen',
			csnRegressionBlocks: 'Blockierte CSN-Rückschritte',
			revokedSessionLatches: 'Weiterhin gesperrte widerrufene Sitzungen',
			replay: 'Die erneute Verwendung von Cookies wurde abgelehnt.',
			regression: 'Änderungen mit älteren CSNs wurden blockiert.',
			latched: 'Widerrufene Sitzungen bleiben gesperrt.',
			clear: 'Keine Cookie-Wiederholungen, CSN-Rückschritte oder widerrufenen Sitzungen gemeldet.',
			unavailable: 'Die SyncRepl-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: SyncReplCookieReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.warnings.map(key => copy[key]);
		if (!sentences.length) sentences.push(copy.clear);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused button.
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

<section class="sync-repl-cookie" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="sync-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="sync-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.sync-repl-cookie {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.sync-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.sync-dot.warning { background: var(--warning-solid); }
	.sync-spinner { display: inline-flex; }
	.sync-repl-cookie :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.sync-repl-cookie :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sync-repl-cookie :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']),
		.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']:hover),
		.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sync-repl-cookie :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sync-repl-cookie, .sync-repl-cookie :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sync-repl-cookie, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.sync-dot { border: 1px solid CanvasText; }
		.sync-repl-cookie :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']),
		.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']:hover),
		.sync-repl-cookie :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sync-repl-cookie :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
