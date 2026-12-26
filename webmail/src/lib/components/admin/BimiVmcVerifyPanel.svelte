<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = [
		'dmarcPasses', 'expiredVmcRejections', 'ssrfBlocks', 'nonHttpsBlocks', 'activeSvgRefusals'
	] as const;
	type Counter = (typeof counters)[number];

	/** Authorized check counts. The same message can contribute to multiple checks. */
	export type BimiVmcVerifyReport = Readonly<Record<Counter, number>>;

	function readReport(report: BimiVmcVerifyReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		// Only read the five counters. Never copy identifiers or verifier diagnostics.
		const rows: { key: Counter; count: number }[] = [];
		for (const key of counters) {
			if (!Object.hasOwn(report, key)) return null;
			const n = report[key];
			if (!Number.isSafeInteger(n) || n < 0) return null;
			rows.push({ key, count: n || 0 });
		}
		return rows;
	}

	const en = {
		title: 'BIMI logo verification',
		guidance: 'Passing DMARC is a prerequisite. The logo still needs a valid VMC and an SVG Tiny PS check.',
		dmarcPasses: 'DMARC prerequisite passed',
		expiredVmcRejections: 'Expired VMCs rejected',
		ssrfBlocks: 'Indicator URLs blocked by SSRF protection',
		nonHttpsBlocks: 'Non-HTTPS indicator URLs blocked',
		activeSvgRefusals: 'SVG Tiny PS files refused for active content',
		unavailable: 'BIMI verification counts are unavailable.', later: 'Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing BIMI counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh BIMI counts.', retry: 'Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'BIMI 标志验证',
			guidance: '通过 DMARC 验证是前提条件。标志还需要有效的 VMC 并通过 SVG Tiny PS 检查。',
			dmarcPasses: '满足 DMARC 前提条件的次数',
			expiredVmcRejections: '因 VMC 过期而拒绝的次数',
			ssrfBlocks: '因 SSRF 防护而拦截的标志网址数',
			nonHttpsBlocks: '已拦截的非 HTTPS 标志网址数',
			activeSvgRefusals: '因含有活动内容而拒绝的 SVG Tiny PS 文件数',
			unavailable: '暂时无法获取 BIMI 验证统计。', later: '请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新 BIMI 统计…', requested: '已请求刷新。',
			failed: '无法刷新 BIMI 统计。', retry: '请您重试。'
		},
		de: {
			title: 'BIMI-Logoprüfung',
			guidance: 'Eine bestandene DMARC-Prüfung ist Voraussetzung. Das Logo benötigt außerdem ein gültiges VMC und muss die Prüfung auf SVG Tiny PS bestehen.',
			dmarcPasses: 'DMARC-Voraussetzung erfüllt',
			expiredVmcRejections: 'Abgelehnte abgelaufene VMCs',
			ssrfBlocks: 'Vom SSRF-Schutz blockierte Indikator-URLs',
			nonHttpsBlocks: 'Blockierte Indikator-URLs ohne HTTPS',
			activeSvgRefusals: 'Wegen aktiver Inhalte abgelehnte SVG-Tiny-PS-Dateien',
			unavailable: 'Die BIMI-Prüfzahlen sind nicht verfügbar.', later: 'Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'BIMI-Prüfzahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die BIMI-Prüfzahlen konnten nicht aktualisiert werden.', retry: 'Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws both the counts and the action. */
		report: BimiVmcVerifyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const space = $derived($locale === "zh" ? "" : " ");
	const rows = $derived(readReport(report));
	const display = $derived(rows?.map(({ key, count }) => ({
		key, label: copy[key],
		value: formatNumber(count).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
	})));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new report or callback retires the previous request, even for identical counts.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			const { run } = started;
			await run();
			if (action === started) phase = 'requested';
		} catch {
			if (action === started) phase = 'failed';
		}
	}
</script>

<section class="bimi-verify" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:bimi-verify-warning={!rows || phase === 'failed'}>
		<span class="bimi-verify-dot" aria-hidden="true"></span>
		{#if !rows}{copy.unavailable}{space}{copy.later}
		{:else if phase === 'failed'}{copy.failed}{space}{copy.retry}
		{:else if phase}{copy[phase]}
		{:else}{copy.guidance}{/if}
	</p>
	{#if display}
		<dl>
			{#each display as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.bimi-verify {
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
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.bimi-verify-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.bimi-verify-warning .bimi-verify-dot { background: var(--warning-solid); }
	dl div {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-3);
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.bimi-verify :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.bimi-verify :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.bimi-verify :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.bimi-verify :global(button.sj-btn) { border-color: var(--text-caption); }
		.bimi-verify :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.bimi-verify :global(button.sj-btn[aria-disabled='true']),
		.bimi-verify :global(button.sj-btn[aria-disabled='true']:hover),
		.bimi-verify :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .bimi-verify :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.bimi-verify, .bimi-verify :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.bimi-verify, p, dt { color: CanvasText; }
		dl div { border-color: ButtonBorder; }
		.bimi-verify-dot { border: 1px solid CanvasText; }
		.bimi-verify :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.bimi-verify :global(button.sj-btn[aria-disabled='true']),
		.bimi-verify :global(button.sj-btn[aria-disabled='true']:hover),
		.bimi-verify :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 1;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .bimi-verify :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
