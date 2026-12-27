<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'cursorAdvances', warning: null },
		{ key: 'regressedCursorRefusals', warning: 'regressed' },
		{ key: 'crossConnectorDenials', warning: 'crossConnector' },
		{ key: 'latchedCursors', warning: 'latched' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. Latched cursors are currently blocked due to revocation or corruption. */
	export type DeltaTokenReplayReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: DeltaTokenReplayReport | null) {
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
		title: 'Directory sync cursor replay protection',
		cursorAdvances: 'Cursor advances',
		regressedCursorRefusals: 'Cursor rollbacks refused',
		crossConnectorDenials: 'Cross-connector attempts denied',
		latchedCursors: 'Revoked or corrupted cursors still blocked',
		regressed: 'Older cursors were refused.',
		crossConnector: 'Cursors from other connectors were denied.',
		latched: 'Revoked or corrupted cursors remain blocked.',
		clear: 'No cursor refusals or blocks reported.',
		unavailable: 'Cursor counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '目录同步游标重放防护',
			cursorAdvances: '游标推进次数',
			regressedCursorRefusals: '拒绝游标回退的次数',
			crossConnectorDenials: '拒绝跨连接器使用游标的次数',
			latchedCursors: '仍被禁用的已撤销或损坏的游标数',
			regressed: '已拒绝使用旧游标。',
			crossConnector: '已拒绝使用其他连接器的游标。',
			latched: '已撤销或损坏的游标仍被禁用。',
			clear: '未报告游标被拒绝或禁用的情况。',
			unavailable: '暂时无法获取游标统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Verzeichnissynchronisierung: Schutz vor Cursor-Wiederverwendung',
			cursorAdvances: 'Cursor-Fortschreibungen',
			regressedCursorRefusals: 'Abgelehnte Cursor-Rücksetzungen',
			crossConnectorDenials: 'Abgelehnte Zugriffe über andere Konnektoren',
			latchedCursors: 'Weiterhin gesperrte widerrufene oder beschädigte Cursor',
			regressed: 'Ältere Cursor wurden abgelehnt.',
			crossConnector: 'Cursor anderer Konnektoren wurden abgelehnt.',
			latched: 'Widerrufene oder beschädigte Cursor bleiben gesperrt.',
			clear: 'Keine abgelehnten oder gesperrten Cursor gemeldet.',
			unavailable: 'Die Cursor-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: DeltaTokenReplayReport | null;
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

<section class="delta-replay" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="delta-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="delta-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.delta-replay {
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
	.delta-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.delta-dot.warning { background: var(--warning-solid); }
	.delta-spinner { display: inline-flex; }
	.delta-replay :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.delta-replay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.delta-replay :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.delta-replay :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.delta-replay :global(button.sj-btn[aria-disabled='true']),
		.delta-replay :global(button.sj-btn[aria-disabled='true']:hover),
		.delta-replay :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .delta-replay :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.delta-replay, .delta-replay :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.delta-replay, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.delta-dot { border: 1px solid CanvasText; }
		.delta-replay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.delta-replay :global(button.sj-btn[aria-disabled='true']),
		.delta-replay :global(button.sj-btn[aria-disabled='true']:hover),
		.delta-replay :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .delta-replay :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
