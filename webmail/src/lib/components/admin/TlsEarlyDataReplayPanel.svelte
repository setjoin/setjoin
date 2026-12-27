<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warningMetrics = ['replayRejections', 'nonIdempotentBlocks', 'disabledListenerLatches'] as const;
	const metrics = ['admittedSafeRequests', ...warningMetrics] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. Latches count events, not currently disabled listeners. */
	export type TlsEarlyDataReplayReport = Readonly<Record<Metric, number>>;

	function snapshot(report: TlsEarlyDataReplayReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				// A getter for an earlier counter may have removed this own property.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'TLS 1.3 0-RTT early data replay protection',
		admittedSafeRequests: 'Safe requests admitted',
		replayRejections: 'Replays rejected',
		nonIdempotentBlocks: 'Non-idempotent requests blocked',
		disabledListenerLatches: 'Disabled-listener latches',
		warnings: {
			replayRejections: 'Replayed requests were rejected.',
			nonIdempotentBlocks: 'Non-idempotent requests were blocked.',
			disabledListenerLatches: '0-RTT was disabled on one or more listeners.'
		},
		clear: 'No 0-RTT rejections, blocks or listener latches reported.',
		unavailable: '0-RTT counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 1.3 0-RTT 早期数据防重放保护',
			admittedSafeRequests: '获准通过的安全请求数',
			replayRejections: '被拒绝的重放请求数',
			nonIdempotentBlocks: '被阻止的非幂等请求数',
			disabledListenerLatches: '监听器锁定禁用 0-RTT 的次数',
			warnings: {
				replayRejections: '已拒绝重放请求。',
				nonIdempotentBlocks: '已阻止非幂等请求。',
				disabledListenerLatches: '一个或多个监听器曾禁用 0-RTT。'
			},
			clear: '未报告 0-RTT 请求被拒绝或阻止，也未报告监听器禁用锁定事件。',
			unavailable: '暂时无法获取 0-RTT 统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Replay-Schutz für 0-RTT-Frühdaten in TLS 1.3',
			admittedSafeRequests: 'Zugelassene sichere Anfragen',
			replayRejections: 'Abgewiesene Wiederholungen',
			nonIdempotentBlocks: 'Blockierte nicht idempotente Anfragen',
			disabledListenerLatches: 'Ausgelöste 0-RTT-Sperren an Listenern',
			warnings: {
				replayRejections: 'Wiederholte Anfragen wurden abgewiesen.',
				nonIdempotentBlocks: 'Nicht idempotente Anfragen wurden blockiert.',
				disabledListenerLatches: '0-RTT wurde an einem oder mehreren Listenern deaktiviert.'
			},
			clear: 'Keine abgewiesenen oder blockierten 0-RTT-Anfragen und keine Listener-Sperren gemeldet.',
			unavailable: 'Die 0-RTT-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws both counts and refresh. */
		report: TlsEarlyDataReplayReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts
		? warningMetrics.filter(key => counts[key] > 0).map(key => copy.warnings[key])
		: [copy.unavailable]);
	const warning = $derived(warnings.length > 0 || phase === 'failed');
	const status = $derived([
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Feedback belongs to the current report and callback. Move focus before removal.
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

<section class="tls-early-data" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="tls-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="tls-dot" class:tls-warning={warning}
			aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.tls-early-data {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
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
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.tls-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.tls-warning { background: var(--warning-solid); }
	.tls-spinner { display: inline-flex; }
	.tls-early-data :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-early-data :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-early-data :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-early-data :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-early-data :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-early-data :global(button.sj-btn[aria-disabled='true']),
		.tls-early-data :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-early-data :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-early-data :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-early-data, .tls-early-data :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-early-data, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.tls-dot { border: 1px solid CanvasText; }
		.tls-early-data :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-early-data :global(button.sj-btn[aria-disabled='true']),
		.tls-early-data :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-early-data :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-early-data :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
