<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'crossProtocolRefusals', 'missingOfferDenials', 'duplicateTokenBlocks',
		'oversizedTokenBlocks', 'downgradeRejections'
	] as const;
	export type AlpnProtocolAllowReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: AlpnProtocolAllowReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read only the authorized counters, once each. Never enumerate handshake details.
			const rows = [];
			for (const key of metrics) {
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
		title: 'TLS listener ALPN allowlist',
		crossProtocolRefusals: 'Cross-protocol requests refused',
		missingOfferDenials: 'Handshakes denied without an ALPN offer',
		duplicateTokenBlocks: 'Duplicate ALPN tokens blocked',
		oversizedTokenBlocks: 'Oversized ALPN tokens blocked',
		downgradeRejections: 'Protocol downgrades rejected',
		blocked: 'The listener rejected TLS handshakes.',
		clear: 'No ALPN denials reported.',
		unavailable: 'ALPN counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 监听器 ALPN 协议允许列表',
			crossProtocolRefusals: '拒绝跨协议请求的次数',
			missingOfferDenials: '因未提供 ALPN 协议列表而拒绝握手的次数',
			duplicateTokenBlocks: '拦截重复 ALPN 标识符的次数',
			oversizedTokenBlocks: '拦截超长 ALPN 标识符的次数',
			downgradeRejections: '拒绝协议降级的次数',
			blocked: '监听器拒绝了部分 TLS 握手。',
			clear: '未报告因 ALPN 而拒绝握手的情况。',
			unavailable: '暂时无法获取 ALPN 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'ALPN-Zulassungsliste des TLS-Listeners',
			crossProtocolRefusals: 'Abgewiesene protokollübergreifende Anfragen',
			missingOfferDenials: 'Abgelehnte Handshakes ohne ALPN-Angebot',
			duplicateTokenBlocks: 'Blockierte doppelte ALPN-Kennungen',
			oversizedTokenBlocks: 'Blockierte überlange ALPN-Kennungen',
			downgradeRejections: 'Abgelehnte Protokollherabstufungen',
			blocked: 'Der Listener hat TLS-Handshakes abgelehnt.',
			clear: 'Keine ALPN-Ablehnungen gemeldet.',
			unavailable: 'Die ALPN-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Pass null to withdraw the counts and refresh action. */
		report: AlpnProtocolAllowReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const blocked = $derived(rows?.some(row => row.count > 0));

	// A late completion only updates the report and callback pair that started it.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
	}
	const request = $derived(rows && typeof onRefresh === 'function' ? new Refresh() : null);
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived(rows ? [
		blocked ? copy.blocked : copy.clear,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		if (!request && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || busy || typeof onRefresh !== 'function') return;
		current.phase = 'pending';
		try {
			await onRefresh();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="alpn-panel" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="alpn-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="alpn-dot" class:warning={!rows || blocked || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.alpn-panel {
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
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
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
	.alpn-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.alpn-dot.warning { background: var(--warning-solid); }
	.alpn-spinner { display: inline-flex; }
	.alpn-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.alpn-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.alpn-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.alpn-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.alpn-panel :global(button.sj-btn[aria-disabled='true']),
		.alpn-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.alpn-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .alpn-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.alpn-panel, .alpn-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.alpn-panel, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.alpn-dot { border: 1px solid CanvasText; }
		.alpn-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.alpn-panel :global(button.sj-btn[aria-disabled='true']),
		.alpn-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.alpn-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .alpn-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
