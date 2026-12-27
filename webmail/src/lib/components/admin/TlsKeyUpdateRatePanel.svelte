<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedUpdates', warning: null },
		{ key: 'windowCapDenials', warning: 'denied' },
		{ key: 'invalidFlagRefusals', warning: 'invalid' },
		{ key: 'abortedConnectionLatches', warning: 'aborted' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized RFC 8446 §4.6.3 totals for one scope. Count each abort latch once. */
	export type TlsKeyUpdateRateReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: TlsKeyUpdateRateReport | null) {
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
		title: 'TLS 1.3 KeyUpdate rate limits (RFC 8446)',
		admittedUpdates: 'Updates admitted',
		windowCapDenials: 'Updates denied by the time window limit',
		invalidFlagRefusals: 'Updates refused for an invalid request flag',
		abortedConnectionLatches: 'Connections blocked after an abort',
		denied: 'The guard denied updates above the time window limit.',
		invalid: 'The guard refused updates with an invalid request flag.',
		aborted: 'The guard blocked further updates on aborted connections.',
		clear: 'No rate limit denials, invalid flags or blocked connections reported.',
		unavailable: 'KeyUpdate counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 1.3 密钥更新（KeyUpdate）速率限制（RFC 8446）',
			admittedUpdates: '允许的密钥更新次数',
			windowCapDenials: '因时间窗口内次数超限而拒绝的更新次数',
			invalidFlagRefusals: '因请求标志无效而拒绝的更新次数',
			abortedConnectionLatches: '中止后仍被阻止的连接数',
			denied: '已拒绝时间窗口内超限的密钥更新。',
			invalid: '已拒绝请求标志无效的密钥更新。',
			aborted: '已阻止中止的连接继续更新密钥。',
			clear: '未报告更新超限、请求标志无效或连接被阻止的情况。',
			unavailable: '暂时无法获取密钥更新统计。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'KeyUpdate-Limit für TLS 1.3 (RFC 8446)',
			admittedUpdates: 'Zugelassene Schlüsselaktualisierungen',
			windowCapDenials: 'Ablehnungen wegen Überschreitung des Limits pro Zeitfenster',
			invalidFlagRefusals: 'Ablehnungen wegen ungültiger Anforderungsflags',
			abortedConnectionLatches: 'Weiterhin gesperrte abgebrochene Verbindungen',
			denied: 'Aktualisierungen über dem Limit pro Zeitfenster wurden abgelehnt.',
			invalid: 'Aktualisierungen mit ungültigem Anforderungsflag wurden abgelehnt.',
			aborted: 'Weitere Aktualisierungen auf abgebrochenen Verbindungen wurden gesperrt.',
			clear: 'Keine Limitüberschreitungen, ungültigen Flags oder gesperrten Verbindungen gemeldet.',
			unavailable: 'Die KeyUpdate-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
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
		report: TlsKeyUpdateRateReport | null;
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
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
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

<section class="tls-key-update-rate" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="tls-dot" class:tls-warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.tls-key-update-rate {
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
	.tls-key-update-rate :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-key-update-rate :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-key-update-rate :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-key-update-rate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']),
		.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-key-update-rate :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-key-update-rate, .tls-key-update-rate :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-key-update-rate, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.tls-dot { border: 1px solid CanvasText; }
		.tls-key-update-rate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']),
		.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-key-update-rate :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-key-update-rate :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
