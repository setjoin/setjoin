<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedIdempotentHits', 'replayDenials', 'nonIdempotentRefusals', 'sealedWindowTriggers'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized RFC 8446 early-data totals for one scope. Seals count events, not current state. */
	export type Tls13ZeroRttReplayReport = Readonly<Record<Metric, number>>;

	function snapshot(report: Tls13ZeroRttReplayReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				// A getter can delete a later field. Check ownership immediately before each read.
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
		title: 'TLS 1.3 0-RTT replay protection',
		admittedIdempotentHits: 'Idempotent requests accepted as early data',
		replayDenials: 'Replays denied',
		nonIdempotentRefusals: 'Non-idempotent requests refused',
		sealedWindowTriggers: 'Replay window seals triggered',
		clear: 'No 0-RTT refusals or window seals reported.',
		replayed: 'Replayed requests were denied.',
		refused: 'Non-idempotent requests were refused.',
		sealed: 'Replay windows were sealed.',
		unavailable: '0-RTT counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 1.3 0-RTT 防重放保护',
			admittedIdempotentHits: '以早期数据形式接受的幂等请求数',
			replayDenials: '被拒绝的重放请求数',
			nonIdempotentRefusals: '被拒绝的非幂等请求数',
			sealedWindowTriggers: '触发防重放窗口封闭的次数',
			clear: '未报告 0-RTT 请求被拒绝或防重放窗口被封闭的情况。',
			replayed: '已拒绝重放请求。',
			refused: '已拒绝非幂等请求。',
			sealed: '已触发防重放窗口封闭。',
			unavailable: '暂时无法获取 0-RTT 统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Replay-Schutz für TLS 1.3 mit 0-RTT',
			admittedIdempotentHits: 'Als Frühdaten akzeptierte idempotente Anfragen',
			replayDenials: 'Abgewiesene Wiederholungen',
			nonIdempotentRefusals: 'Abgewiesene nicht idempotente Anfragen',
			sealedWindowTriggers: 'Ausgelöste Sperren von Replay-Fenstern',
			clear: 'Keine abgewiesenen 0-RTT-Anfragen oder gesperrten Replay-Fenster gemeldet.',
			replayed: 'Wiederholte Anfragen wurden abgewiesen.',
			refused: 'Nicht idempotente Anfragen wurden abgewiesen.',
			sealed: 'Replay-Fenster wurden gesperrt.',
			unavailable: 'Die 0-RTT-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope or session changes. Null withdraws the counts and action. */
		report: Tls13ZeroRttReplayReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.replayDenials > 0 && copy.replayed,
		counts.nonIdempotentRefusals > 0 && copy.refused,
		counts.sealedWindowTriggers > 0 && copy.sealed
	].filter(Boolean) : [copy.unavailable]);
	const warning = $derived(warnings.length > 0 || phase === 'failed');
	const status = $derived([
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="tls-zero-rtt" lang={$locale} aria-labelledby="{uid}-title">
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
	.tls-zero-rtt {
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
	.tls-zero-rtt :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-zero-rtt :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-zero-rtt :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-zero-rtt :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']),
		.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-zero-rtt :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-zero-rtt, .tls-zero-rtt :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-zero-rtt, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.tls-dot { border: 1px solid CanvasText; }
		.tls-zero-rtt :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']),
		.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-zero-rtt :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-zero-rtt :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
