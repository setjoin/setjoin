<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['enforcedPolicies', null],
		['downgradeDenials', 'denied'],
		['redirectBlockedFetches', 'redirected'],
		['revokedCacheLatches', 'locked']
	] as const;

	/** Authorized RFC 8461 totals only. Policy content and routing details stay on the server. */
	export type MtaStsPolicyFetchReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: MtaStsPolicyFetchReport | null) {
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
		title: 'MTA-STS policy fetches (RFC 8461)',
		enforcedPolicies: 'Enforced policies',
		downgradeDenials: 'Downgrade denials',
		redirectBlockedFetches: 'Fetches blocked by redirects',
		revokedCacheLatches: 'Revoked-cache latches',
		denied: 'MTA-STS denied policy downgrades.',
		redirected: 'Redirects blocked policy fetches.',
		locked: 'Revoked cache entries were locked against reuse.',
		clear: 'No downgrade denials, blocked redirects or cache locks reported.',
		empty: 'No MTA-STS policy activity reported.',
		unavailable: 'MTA-STS policy counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'MTA-STS 策略获取情况（RFC 8461）',
			enforcedPolicies: '强制执行的策略数',
			downgradeDenials: '拒绝策略降级的次数',
			redirectBlockedFetches: '因重定向而阻止策略获取的次数',
			revokedCacheLatches: '已撤销缓存条目的锁定次数',
			denied: 'MTA-STS 已拒绝策略降级。',
			redirected: '因发生重定向，策略获取已被阻止。',
			locked: '已锁定撤销的缓存条目，防止再次使用。',
			clear: '未报告拒绝降级、拦截重定向或锁定缓存的情况。',
			empty: '暂无 MTA-STS 策略活动记录。',
			unavailable: '暂时无法获取 MTA-STS 策略统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Abruf von MTA-STS-Richtlinien (RFC 8461)',
			enforcedPolicies: 'Durchgesetzte Richtlinien',
			downgradeDenials: 'Abgelehnte Downgrades',
			redirectBlockedFetches: 'Wegen Weiterleitungen blockierte Abrufe',
			revokedCacheLatches: 'Sperren für widerrufene Cacheeinträge',
			denied: 'MTA-STS hat Richtlinien-Downgrades abgelehnt.',
			redirected: 'Weiterleitungen haben den Richtlinienabruf blockiert.',
			locked: 'Widerrufene Cacheeinträge wurden gegen erneute Verwendung gesperrt.',
			clear: 'Keine abgelehnten Downgrades, blockierten Weiterleitungen oder Cache-Sperren gemeldet.',
			empty: 'Keine Aktivität für MTA-STS-Richtlinien gemeldet.',
			unavailable: 'Die Zahlen zu MTA-STS-Richtlinien sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: MtaStsPolicyFetchReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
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
		return copy.numbers.format(n)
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

<section class="sts-fetch" lang={$locale} aria-labelledby="{uid}-title">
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
	.sts-fetch {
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
	.sts-fetch :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.sts-fetch :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sts-fetch :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sts-fetch :global(button.sj-btn) { border-color: var(--text-caption); }
		.sts-fetch :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.sts-fetch :global(button.sj-btn[aria-disabled='true']),
		.sts-fetch :global(button.sj-btn[aria-disabled='true']:hover),
		.sts-fetch :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sts-fetch :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sts-fetch, .sts-fetch :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sts-fetch, p, dt { color: CanvasText; }
		.sts-dot { border: 1px solid CanvasText; }
		.sts-fetch :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sts-fetch :global(button.sj-btn[aria-disabled='true']),
		.sts-fetch :global(button.sj-btn[aria-disabled='true']:hover),
		.sts-fetch :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sts-fetch :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
