<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'validResumptions', 'nonIdempotentZeroRttBlocks', 'earlyDataCapDenials', 'latchedReplayRejections'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized event counts for one scope. Replay state stays on the server. */
	export type TlsSessionResumeReport = Readonly<Record<Metric, number>>;

	function snapshot(report: TlsSessionResumeReport | null) {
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
		title: 'TLS 1.3 session resumption and 0-RTT',
		validResumptions: 'Successful PSK resumptions',
		nonIdempotentZeroRttBlocks: 'Non-idempotent 0-RTT requests blocked',
		earlyDataCapDenials: 'Requests denied for exceeding the early data limit',
		latchedReplayRejections: 'Rejections due to a latched replay block',
		clear: 'No 0-RTT blocks or denials reported.',
		blocked: 'Non-idempotent 0-RTT requests were blocked.',
		overLimit: 'Requests were denied because the early data exceeded the size limit.',
		replayed: 'Repeated requests were rejected because a replay block remained in effect.',
		unavailable: 'TLS counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 1.3 会话恢复与 0-RTT',
			validResumptions: '使用 PSK 成功恢复会话的次数',
			nonIdempotentZeroRttBlocks: '被拦截的非幂等 0-RTT 请求数',
			earlyDataCapDenials: '因早期数据超限而被拒绝的请求数',
			latchedReplayRejections: '因重放拦截持续生效而被拒绝的请求数',
			clear: '未报告 0-RTT 请求被拦截或拒绝的情况。',
			blocked: '已拦截非幂等 0-RTT 请求。',
			overLimit: '已拒绝早期数据超限的请求。',
			replayed: '重放拦截持续生效，已拒绝重复请求。',
			unavailable: '暂时无法获取 TLS 统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Sitzungswiederaufnahme mit TLS 1.3 und 0-RTT',
			validResumptions: 'Erfolgreiche Sitzungswiederaufnahmen mit PSK',
			nonIdempotentZeroRttBlocks: 'Blockierte nicht idempotente 0-RTT-Anfragen',
			earlyDataCapDenials: 'Ablehnungen wegen Überschreitung des Frühdatenlimits',
			latchedReplayRejections: 'Ablehnungen aufgrund einer fortbestehenden Replay-Sperre',
			clear: 'Keine blockierten oder abgelehnten 0-RTT-Anfragen gemeldet.',
			blocked: 'Nicht idempotente 0-RTT-Anfragen wurden blockiert.',
			overLimit: 'Anfragen wurden abgelehnt, weil die Frühdaten die zulässige Größe überschritten.',
			replayed: 'Wiederholte Anfragen wurden abgelehnt, weil die Replay-Sperre weiterhin galt.',
			unavailable: 'Die TLS-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws the counts and action. */
		report: TlsSessionResumeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.nonIdempotentZeroRttBlocks > 0 && copy.blocked,
		counts.earlyDataCapDenials > 0 && copy.overLimit,
		counts.latchedReplayRejections > 0 && copy.replayed
	].filter(Boolean) : [copy.unavailable]);
	const warning = $derived(warnings.length > 0 || phase === 'failed');
	const status = $derived([
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="tls-resume" lang={$locale} aria-labelledby="{uid}-title">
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
	.tls-resume {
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
	.tls-resume :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-resume :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-resume :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-resume :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-resume :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-resume :global(button.sj-btn[aria-disabled='true']),
		.tls-resume :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-resume :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-resume :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-resume, .tls-resume :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-resume, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.tls-dot { border: 1px solid CanvasText; }
		.tls-resume :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-resume :global(button.sj-btn[aria-disabled='true']),
		.tls-resume :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-resume :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-resume :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
