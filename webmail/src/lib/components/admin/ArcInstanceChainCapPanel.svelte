<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['verifiedChains', null],
		['cvFailDenials', 'denied'],
		['sequenceGapBlocks', 'gap'],
		['disabledDomainLatches', 'disabled']
	] as const;

	/** RFC 8617 totals for one authorized scope. The verifier owns all chain and domain decisions. */
	export type ArcInstanceChainCapReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: ArcInstanceChainCapReport | null) {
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
		title: 'ARC instance chain integrity (RFC 8617)',
		verifiedChains: 'Verified chains',
		cvFailDenials: 'Chains denied after cv=fail',
		sequenceGapBlocks: 'Chains blocked by gaps in instance numbers',
		disabledDomainLatches: 'Lockouts for disabled domains',
		denied: 'Chains were denied after cv=fail.',
		gap: 'Chains were blocked because instance numbers were missing.',
		disabled: 'ARC was locked for disabled domains.',
		clear: 'Chains verified. No denials, blocks or domain lockouts reported.',
		empty: 'No ARC activity reported.',
		unavailable: 'ARC counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ARC 实例链完整性（RFC 8617）',
			verifiedChains: '通过验证的链数',
			cvFailDenials: '因 cv=fail 而拒绝的链数',
			sequenceGapBlocks: '因实例编号不连续而拦截的链数',
			disabledDomainLatches: '已停用域的锁定次数',
			denied: '部分链因 cv=fail 被拒绝。',
			gap: '部分链因实例编号不连续被拦截。',
			disabled: '已停用域的 ARC 功能已锁定。',
			clear: '链已通过验证。暂无拒绝、拦截或域锁定记录。',
			empty: '暂无 ARC 活动记录。',
			unavailable: '暂时无法获取 ARC 统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Integrität der ARC-Instanzkette (RFC 8617)',
			verifiedChains: 'Verifizierte Ketten',
			cvFailDenials: 'Nach cv=fail abgelehnte Ketten',
			sequenceGapBlocks: 'Wegen Lücken in der Instanznummerierung blockierte Ketten',
			disabledDomainLatches: 'Sperren für deaktivierte Domains',
			denied: 'Nach cv=fail wurden Ketten abgelehnt.',
			gap: 'Ketten mit fehlenden Instanznummern wurden blockiert.',
			disabled: 'Für deaktivierte Domains wurde ARC gesperrt.',
			clear: 'Ketten verifiziert. Keine Ablehnungen, Blockierungen oder Domainsperren gemeldet.',
			empty: 'Keine ARC-Aktivität gemeldet.',
			unavailable: 'Die ARC-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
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
		report: ArcInstanceChainCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	// A new report or handler retires any in-flight refresh, even if the same handler returns.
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
			.replace(/\p{Zs}/gu, '')
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// Move focus while the withdrawn button is still connected.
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

<section class="arc-instance-chain-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="arc-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="arc-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.arc-instance-chain-cap {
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
	.arc-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.arc-dot.warning { background: var(--warning-solid); }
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
	.arc-spinner { display: inline-flex; }
	.arc-instance-chain-cap :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.arc-instance-chain-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.arc-instance-chain-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.arc-instance-chain-cap :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']),
		.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .arc-instance-chain-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.arc-instance-chain-cap, .arc-instance-chain-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.arc-instance-chain-cap, p, dt { color: CanvasText; }
		.arc-dot { border: 1px solid CanvasText; }
		.arc-instance-chain-cap :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']),
		.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-instance-chain-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .arc-instance-chain-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
