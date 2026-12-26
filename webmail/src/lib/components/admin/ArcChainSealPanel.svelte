<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['continuityPasses', 'cvFailRejections', 'tripletMismatches', 'badSignerBlocks'] as const;

	/** Authorized totals. The verifier latches cv=fail per chain and the signer decides whether to seal. */
	export type ArcChainSealReport = Readonly<Record<(typeof metrics)[number], number>>;

	const en = {
		title: 'ARC chain and seal status (RFC 8617)',
		continuityPasses: 'Chains with consecutive instances (i=1..=n)',
		cvFailRejections: 'Chains rejected after cv=fail',
		tripletMismatches: 'ARC triplet mismatches',
		badSignerBlocks: 'Seals blocked by an invalid signer',
		empty: 'No ARC activity reported.',
		continuous: 'Continuity alone does not verify a seal.',
		rejected: 'Once a seal reports cv=fail, later seals cannot restore the chain.',
		mismatch: 'Some ARC sets lack a matching triplet.',
		blocked: 'Please check the ARC signing configuration.',
		unavailable: 'ARC status is unavailable.',
		refresh: 'Refresh status',
		pending: 'Refreshing ARC status…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh ARC status.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'ARC 链和封印状态（RFC 8617）',
			continuityPasses: '实例编号连续的链数（i=1..=n）',
			cvFailRejections: '因 cv=fail 被拒绝的链数',
			tripletMismatches: 'ARC 三元组不匹配次数',
			badSignerBlocks: '因签名者无效而阻止封印的次数',
			empty: '暂无 ARC 活动记录。',
			continuous: '仅凭编号连续无法确认封印有效。',
			rejected: '一旦出现 cv=fail，后续封印也无法恢复该链的有效性。',
			mismatch: '部分 ARC 实例缺少匹配的三元组。',
			blocked: '请您检查 ARC 签名配置。',
			unavailable: '暂时无法获取 ARC 状态。',
			refresh: '刷新状态',
			pending: '正在刷新 ARC 状态…',
			requested: '已请求刷新。',
			failed: '无法刷新 ARC 状态。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Status der ARC-Ketten und Siegel (RFC 8617)',
			continuityPasses: 'Ketten mit lückenloser Nummerierung (i=1..=n)',
			cvFailRejections: 'Nach cv=fail abgelehnte Ketten',
			tripletMismatches: 'Abweichungen in ARC-Tripeln',
			badSignerBlocks: 'Wegen ungültiger Signierer blockierte Siegel',
			empty: 'Keine ARC-Aktivität gemeldet.',
			continuous: 'Eine lückenlose Nummerierung allein bestätigt kein Siegel.',
			rejected: 'Nach cv=fail können spätere Siegel die Kette nicht wieder gültig machen.',
			mismatch: 'Bei einigen ARC-Sätzen fehlt ein passendes Tripel.',
			blocked: 'Prüfen Sie die ARC-Signaturkonfiguration.',
			unavailable: 'Der ARC-Status ist nicht verfügbar.',
			refresh: 'Status aktualisieren',
			pending: 'Der ARC-Status wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der ARC-Status konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(report: ArcChainSealReport | null) {
		// Project only the counters. Never enumerate or retain message or signer metadata.
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)
				|| !metrics.every(key => Object.hasOwn(report, key))) return null;
			const { continuityPasses, cvFailRejections, tripletMismatches, badSignerBlocks } = report;
			const counts = { continuityPasses, cvFailRejections, tripletMismatches, badSignerBlocks };
			return metrics.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0)
				? counts : null;
		} catch {
			return null;
		}
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Null withdraws both totals and refresh. */
		report: ArcChainSealReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.cvFailRejections ? copy.rejected : '',
		view?.tripletMismatches ? copy.mismatch : '',
		view?.badSignerBlocks ? copy.blocked : ''
	].filter(Boolean));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		const summary = findings.join(separator) || (view.continuityPasses ? copy.continuous : copy.empty);
		return [summary, phase && copy[phase], phase === 'failed' && copy.retry].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// A new report or callback retires the old request, even if the callback is later restored.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="arc-chain" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="arc-dot" class:arc-warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.arc-chain {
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
	.arc-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.arc-warning { background: var(--warning-solid); }
	.arc-chain :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.arc-chain :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.arc-chain :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.arc-chain :global(button.sj-btn) { border-color: var(--text-caption); }
		.arc-chain :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.arc-chain :global(button.sj-btn[aria-disabled='true']),
		.arc-chain :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-chain :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .arc-chain :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.arc-chain, .arc-chain :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.arc-chain, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.arc-dot { border: 1px solid CanvasText; }
		.arc-chain :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.arc-chain :global(button.sj-btn[aria-disabled='true']),
		.arc-chain :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-chain :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .arc-chain :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
