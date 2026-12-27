<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedUpdates', 'windowCapDenials', 'reflectionLoopBlocks', 'abortedConnections'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized TLS 1.3 KeyUpdate totals for one scope (RFC 8446 §4.6.3). */
	export type TlsKeyUpdateCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: TlsKeyUpdateCapReport | null) {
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
		title: 'TLS 1.3 KeyUpdate (RFC 8446)',
		admittedUpdates: 'Updates admitted',
		windowCapDenials: 'Updates denied by the time window limit',
		reflectionLoopBlocks: 'Reflection loops blocked',
		abortedConnections: 'Connections aborted',
		clear: 'No denials, reflection blocks or aborted connections reported.',
		denied: 'The guard denied updates that exceeded the time window limit.',
		blocked: 'The guard blocked reflection loops.',
		aborted: 'The guard aborted connections.',
		unavailable: 'KeyUpdate counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 1.3 密钥更新（KeyUpdate，RFC 8446）',
			admittedUpdates: '允许的密钥更新次数',
			windowCapDenials: '因时间窗口内次数超限而拒绝的更新次数',
			reflectionLoopBlocks: '拦截的反射循环次数',
			abortedConnections: '中止的连接数',
			clear: '未报告更新被拒绝、反射循环或连接中止的情况。',
			denied: '已拒绝时间窗口内超限的密钥更新。',
			blocked: '已拦截反射循环。',
			aborted: '已中止连接。',
			unavailable: '暂时无法获取密钥更新统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'KeyUpdate für TLS 1.3 (RFC 8446)',
			admittedUpdates: 'Zugelassene Schlüsselaktualisierungen',
			windowCapDenials: 'Ablehnungen wegen Überschreitung des Limits pro Zeitfenster',
			reflectionLoopBlocks: 'Blockierte Reflexionsschleifen',
			abortedConnections: 'Abgebrochene Verbindungen',
			clear: 'Keine Ablehnungen, Reflexionsschleifen oder Verbindungsabbrüche gemeldet.',
			denied: 'Aktualisierungen über dem Limit pro Zeitfenster wurden abgelehnt.',
			blocked: 'Der Schutzmechanismus hat Reflexionsschleifen blockiert.',
			aborted: 'Der Schutzmechanismus hat Verbindungen abgebrochen.',
			unavailable: 'Die KeyUpdate-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws the counts and action. */
		report: TlsKeyUpdateCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.windowCapDenials > 0 && copy.denied,
		counts.reflectionLoopBlocks > 0 && copy.blocked,
		counts.abortedConnections > 0 && copy.aborted
	].filter(Boolean) : [copy.unavailable]);
	const warning = $derived(warnings.length > 0 || phase === 'failed');
	const status = $derived([
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return formatNumber(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	const rows = $derived(counts && metrics.map(key => ({
		key, label: copy[key], value: format(counts[key])
	})));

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

<section class="tls-key-update" lang={$locale} aria-labelledby="{uid}-title">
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
	{#if rows}
		<dl>
			{#each rows as { key, label, value } (key)}
				<div>
					<dt>{label}</dt>
					<dd><bdi dir="auto">{value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.tls-key-update {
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
	.tls-key-update :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-key-update :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-key-update :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-key-update :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-key-update :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-key-update :global(button.sj-btn[aria-disabled='true']),
		.tls-key-update :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-key-update :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-key-update :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-key-update, .tls-key-update :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-key-update, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.tls-dot { border: 1px solid CanvasText; }
		.tls-key-update :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-key-update :global(button.sj-btn[aria-disabled='true']),
		.tls-key-update :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-key-update :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-key-update :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
