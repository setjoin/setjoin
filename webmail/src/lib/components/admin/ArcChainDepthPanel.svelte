<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['verifiedChains', 'brokenCvDenials', 'depthCapRefusals', 'revokedSignerBlocks'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized ARC totals for one scope. Verification and signer trust are separate decisions. */
	export type ArcChainDepthReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ArcChainDepthReport | null): ArcChainDepthReport | null {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Metric, number> = Object.create(null);
			for (const key of metrics) {
				// An earlier getter may have removed this counter. Never fall back to the prototype.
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
		title: 'ARC chain depth (RFC 8617)',
		verifiedChains: 'Verified chains',
		brokenCvDenials: 'Denials for failed chain validation (cv)',
		depthCapRefusals: 'Chains refused for exceeding the depth limit',
		revokedSignerBlocks: 'Blocks for revoked signers',
		empty: 'No ARC activity reported.',
		verified: 'Chains verified. No denials or blocks reported.',
		broken: 'Some chains failed the cv check.',
		depth: 'Some chains exceeded the depth limit.',
		revoked: 'Revoked signers were blocked.',
		unavailable: 'ARC counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing ARC counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh ARC counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ARC 链深度（RFC 8617）',
			verifiedChains: '通过验证的链数',
			brokenCvDenials: '因链验证（cv）失败而被拒绝的链数',
			depthCapRefusals: '因超过深度上限而被拒绝的链数',
			revokedSignerBlocks: '因签名者资格被撤销而拦截的次数',
			empty: '暂无 ARC 活动记录。',
			verified: '链已通过验证。暂无拒绝或拦截记录。',
			broken: '部分链未通过 cv 检查。',
			depth: '部分链超过了深度上限。',
			revoked: '已拦截资格被撤销的签名者。',
			unavailable: '暂时无法获取 ARC 统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新 ARC 统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新 ARC 统计数据。请您重试。'
		},
		de: {
			title: 'Tiefe der ARC-Ketten (RFC 8617)',
			verifiedChains: 'Verifizierte Ketten',
			brokenCvDenials: 'Wegen fehlgeschlagener Kettenprüfung (cv) abgelehnte Ketten',
			depthCapRefusals: 'Wegen Überschreitung der maximalen Tiefe abgelehnte Ketten',
			revokedSignerBlocks: 'Sperren wegen widerrufener Signierberechtigung',
			empty: 'Keine ARC-Aktivität gemeldet.',
			verified: 'Ketten verifiziert. Keine Ablehnungen oder Sperren gemeldet.',
			broken: 'Einige Ketten haben die cv-Prüfung nicht bestanden.',
			depth: 'Einige Ketten haben die maximale Tiefe überschritten.',
			revoked: 'Signierer mit widerrufener Berechtigung wurden blockiert.',
			unavailable: 'Die ARC-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Die ARC-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die ARC-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Null withdraws both counts and refresh. */
		report: ArcChainDepthReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const view = $derived(snapshot(report));
	const rows = $derived(view && metrics.map(key => ({
		key,
		label: copy[key],
		value: formatNumber(view[key]).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
	})));
	const findings = $derived([
		view?.brokenCvDenials ? copy.broken : '',
		view?.depthCapRefusals ? copy.depth : '',
		view?.revokedSignerBlocks ? copy.revoked : ''
	].filter(Boolean));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = findings.join(separator) || (view.verifiedChains ? copy.verified : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback when either input changes, before a focused action disappears.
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

<section class="arc-chain-depth" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="arc-dot" class:arc-warning={!view || findings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.arc-chain-depth {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	p { display: flex; align-items: center; gap: var(--space-2); }
	.arc-dot {
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.arc-warning { background: var(--warning-solid); }
	dl > div {
		align-items: baseline;
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dt { flex: 1 1 24ch; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.arc-spinner { display: inline-flex; }
	.arc-chain-depth :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.arc-chain-depth :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.arc-chain-depth :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.arc-chain-depth :global(button.sj-btn) { border-color: var(--text-caption); }
		.arc-chain-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.arc-chain-depth :global(button.sj-btn[aria-disabled='true']),
		.arc-chain-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-chain-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .arc-chain-depth :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.arc-chain-depth, .arc-chain-depth :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.arc-chain-depth, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.arc-dot { border: 1px solid CanvasText; }
		.arc-chain-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.arc-chain-depth :global(button.sj-btn[aria-disabled='true']),
		.arc-chain-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-chain-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .arc-chain-depth :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
