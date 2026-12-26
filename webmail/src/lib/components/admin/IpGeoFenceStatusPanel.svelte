<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Authorized event counts and current rule usage for one scope. */
	export interface IpGeoFenceReport {
		cidrDenyHits: number;
		proxyBlocks: number;
		torBlocks: number;
		impossibleTravelAlerts: number;
		rulesUsed: number;
		ruleCap: number;
	}

	const events = ['cidrDenyHits', 'proxyBlocks', 'torBlocks', 'impossibleTravelAlerts'] as const;
	const fields = [...events, 'rulesUsed', 'ruleCap'] as const;

	function snapshot(report: IpGeoFenceReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)
				|| !fields.every(key => Object.hasOwn(report, key))) return null;
			// Read only the six aggregates, once. Never pass through identity or location metadata.
			const { cidrDenyHits, proxyBlocks, torBlocks, impossibleTravelAlerts, rulesUsed, ruleCap } = report;
			const counts = { cidrDenyHits, proxyBlocks, torBlocks, impossibleTravelAlerts, rulesUsed, ruleCap };
			if (fields.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)
				|| ruleCap === 0 || rulesUsed > ruleCap) return null;
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Conditional access by IP and location',
		cidrDenyHits: 'Explicit CIDR deny hits', proxyBlocks: 'Proxy blocks', torBlocks: 'Tor blocks',
		impossibleTravelAlerts: 'Impossible travel alerts', usage: 'Rules used / limit',
		review: 'Review the impossible travel alerts.', clear: 'No impossible travel alerts.',
		full: 'Rule limit reached.', unavailable: 'Conditional access counts are unavailable.',
		refresh: 'Refresh status', pending: 'Refreshing status…', complete: 'Refresh complete.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '基于 IP 和位置的条件访问',
			cidrDenyHits: 'CIDR 显式拒绝规则命中次数', proxyBlocks: '代理拦截次数', torBlocks: 'Tor 拦截次数',
			impossibleTravelAlerts: '不可能的行程警报数', usage: '已用规则数 / 上限',
			review: '请您查看不可能的行程警报。', clear: '暂无不可能的行程警报。',
			full: '已达到规则数量上限。', unavailable: '暂时无法获取条件访问统计信息。',
			refresh: '刷新状态', pending: '正在刷新状态…', complete: '状态已刷新。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'Bedingter Zugriff nach IP und Standort',
			cidrDenyHits: 'Treffer expliziter CIDR-Sperrregeln', proxyBlocks: 'Proxy-Sperren', torBlocks: 'Tor-Sperren',
			impossibleTravelAlerts: 'Warnungen vor unmöglichen Reisen', usage: 'Verwendete Regeln / Limit',
			review: 'Prüfen Sie die Warnungen vor unmöglichen Reisen.', clear: 'Keine Warnungen vor unmöglichen Reisen.',
			full: 'Regellimit erreicht.', unavailable: 'Die Zahlen zum bedingten Zugriff sind nicht verfügbar.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', complete: 'Status aktualisiert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws the data and refresh action. */
		report: IpGeoFenceReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const percent = $derived(new Intl.NumberFormat($locale, { style: 'percent', maximumFractionDigits: 1 }));
	const view = $derived(snapshot(report));
	const full = $derived(view !== null && view.rulesUsed === view.ruleCap);
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'complete' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.impossibleTravelAlerts ? copy.review : copy.clear,
		full && copy.full,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return clean(numbers.format(n || 0));
	}

	function utilization(used: number, cap: number) {
		// Keep a free slot distinguishable from a full cap even at the safe integer limit.
		const tenths = Number(BigInt(used) * 1000n / BigInt(cap));
		if (used > 0 && !tenths) return '<' + clean(percent.format(0.001));
		return clean(percent.format(tenths / 1000));
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback on either input change and move focus before the button disconnects.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (current === action) phase = 'complete';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="ip-geo-fence" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || view.impossibleTravelAlerts > 0 || full || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl class="events">
			{#each events as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
		<dl class="usage">
			<dt>{copy.usage}</dt>
			<dd><bdi dir="auto">{format(view.rulesUsed)}</bdi> / <bdi dir="auto">{format(view.ruleCap)}</bdi></dd>
			<dd><bdi dir="auto">{utilization(view.rulesUsed, view.ruleCap)}</bdi></dd>
		</dl>
	{/if}
</section>

<style>
	.ip-geo-fence {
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
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	header, .usage {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	header { justify-content: space-between; }
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	dd { font-weight: var(--weight-semibold); }
	.events {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-3);
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-default);
	}
	.events div { display: grid; align-content: space-between; min-width: 0; }
	.events dd { font-size: var(--text-xl); }
	.usage dt { flex: 1 1 20ch; }
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.ip-geo-fence :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
		box-shadow: none;
	}
	.ip-geo-fence :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ip-geo-fence :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ip-geo-fence :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: var(--text-primary); }
		.ip-geo-fence :global(button.sj-btn[aria-disabled='true']),
		.ip-geo-fence :global(button.sj-btn[aria-disabled='true']:hover),
		.ip-geo-fence :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .ip-geo-fence :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ip-geo-fence, .ip-geo-fence :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ip-geo-fence, p, dt, .warning { color: CanvasText; }
		.events { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ip-geo-fence :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: Highlight; }
		.ip-geo-fence :global(button.sj-btn[aria-disabled='true']),
		.ip-geo-fence :global(button.sj-btn[aria-disabled='true']:hover),
		.ip-geo-fence :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ip-geo-fence :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
