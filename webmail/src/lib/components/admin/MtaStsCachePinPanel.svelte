<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['verifiedEnforceHits', null],
		['downgradeBlocks', 'blocked'],
		['mxMismatchDenials', 'mismatch'],
		['expiredCacheFallbacks', 'expired']
	] as const;

	/** Authorized RFC 8461 totals only. Cache entries and delivery decisions stay on the server. */
	export type MtaStsCachePinReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: MtaStsCachePinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, warning: n > 0 ? warning : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'MTA-STS cache enforcement (RFC 8461)',
		verifiedEnforceHits: 'Verified enforce-mode cache hits',
		downgradeBlocks: 'Downgrade blocks',
		mxMismatchDenials: 'MX mismatch denials',
		expiredCacheFallbacks: 'Expired-cache fallbacks',
		blocked: 'MTA-STS blocked downgrade attempts.',
		mismatch: 'Delivery was denied because an MX did not match the policy.',
		expired: 'Expired cache entries triggered fallbacks.',
		clear: 'No downgrade blocks, MX mismatches or expired-cache fallbacks reported.',
		empty: 'No MTA-STS cache activity reported.',
		unavailable: 'MTA-STS cache counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'MTA-STS 缓存策略执行情况（RFC 8461）',
			verifiedEnforceHits: '已验证的强制模式缓存命中次数',
			downgradeBlocks: '降级拦截次数',
			mxMismatchDenials: '因 MX 不匹配而拒绝投递的次数',
			expiredCacheFallbacks: '缓存过期后触发回退的次数',
			blocked: 'MTA-STS 已拦截降级尝试。',
			mismatch: '因 MX 与策略不匹配，部分投递已被拒绝。',
			expired: '缓存过期已触发回退处理。',
			clear: '未报告降级拦截、MX 不匹配或缓存过期回退。',
			empty: '暂无 MTA-STS 缓存活动记录。',
			unavailable: '暂时无法获取 MTA-STS 缓存统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'MTA-STS-Richtlinien im Cache (RFC 8461)',
			verifiedEnforceHits: 'Verifizierte Cachetreffer im Modus „enforce“',
			downgradeBlocks: 'Blockierte Downgrade-Versuche',
			mxMismatchDenials: 'Ablehnungen wegen MX-Abweichungen',
			expiredCacheFallbacks: 'Ersatzverfahren bei abgelaufenen Cacheeinträgen',
			blocked: 'MTA-STS hat Downgrade-Versuche blockiert.',
			mismatch: 'Die Zustellung wurde abgelehnt, weil ein MX nicht der Richtlinie entsprach.',
			expired: 'Abgelaufene Cacheeinträge haben das Ersatzverfahren ausgelöst.',
			clear: 'Keine blockierten Downgrades, MX-Abweichungen oder Ersatzverfahren gemeldet.',
			empty: 'Keine MTA-STS-Cacheaktivität gemeldet.',
			unavailable: 'Die MTA-STS-Cachezahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: MtaStsCachePinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// Retire old feedback and move focus before a withdrawn action leaves the DOM.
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

<section class="sts-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="sts-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="sts-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.sts-pin {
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
	.sts-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.sts-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.sts-spinner { display: inline-flex; }
	.sts-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.sts-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sts-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sts-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.sts-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.sts-pin :global(button.sj-btn[aria-disabled='true']),
		.sts-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.sts-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sts-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sts-pin, .sts-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sts-pin, p, dt { color: CanvasText; }
		.sts-dot { border: 1px solid CanvasText; }
		.sts-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sts-pin :global(button.sj-btn[aria-disabled='true']),
		.sts-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.sts-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sts-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
