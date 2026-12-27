<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['contiguousValidations', 'instanceRefusals', 'depthCapDenials', 'cvFailRejections'] as const;
	type Metric = (typeof metrics)[number];

	/** Totals for one authorized scope. Instance refusals include gaps and duplicates. */
	export type ArcSealChainReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ArcSealChainReport | null): ArcSealChainReport | null {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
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
		title: 'ARC chain integrity (RFC 8617)',
		contiguousValidations: 'Chains with consecutive instance numbers',
		instanceRefusals: 'Chains refused for missing or duplicate instances',
		depthCapDenials: 'Chains denied for exceeding the depth limit',
		cvFailRejections: 'Chains rejected after cv=fail',
		empty: 'No ARC activity reported.',
		continuous: 'Instance numbers are consecutive. This alone does not verify seals.',
		instances: 'Some chains have missing or duplicate instances.',
		depth: 'Some chains exceed the depth limit.',
		terminal: 'After cv=fail, later seals cannot restore the chain.',
		unavailable: 'ARC counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing ARC counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh ARC counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ARC 链完整性（RFC 8617）',
			contiguousValidations: '实例编号连续的链数',
			instanceRefusals: '因实例缺失或重复而被拒绝的链数',
			depthCapDenials: '因超过深度上限而被拒绝的链数',
			cvFailRejections: '因 cv=fail 被拒绝的链数',
			empty: '暂无 ARC 活动记录。',
			continuous: '实例编号连续。仅凭这一点无法确认封印有效。',
			instances: '部分链存在实例缺失或重复的情况。',
			depth: '部分链超过了深度上限。',
			terminal: '一旦出现 cv=fail，后续封印也无法恢复该链的有效性。',
			unavailable: '暂时无法获取 ARC 统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新 ARC 统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新 ARC 统计数据。请您重试。'
		},
		de: {
			title: 'Integrität der ARC-Kette (RFC 8617)',
			contiguousValidations: 'Ketten mit fortlaufenden Instanznummern',
			instanceRefusals: 'Wegen fehlender oder doppelter Instanzen abgelehnte Ketten',
			depthCapDenials: 'Wegen Überschreitung der maximalen Tiefe abgelehnte Ketten',
			cvFailRejections: 'Nach cv=fail abgelehnte Ketten',
			empty: 'Keine ARC-Aktivität gemeldet.',
			continuous: 'Die Instanznummern sind fortlaufend. Das allein bestätigt keine Siegel.',
			instances: 'In einigen Ketten fehlen Instanzen oder sie kommen doppelt vor.',
			depth: 'Einige Ketten überschreiten die maximale Tiefe.',
			terminal: 'Nach cv=fail können spätere Siegel die Kette nicht wieder gültig machen.',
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
		report: ArcSealChainReport | null;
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
		view?.instanceRefusals ? copy.instances : '',
		view?.depthCapDenials ? copy.depth : '',
		view?.cvFailRejections ? copy.terminal : ''
	].filter(Boolean));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = findings.join(separator) || (view.contiguousValidations ? copy.continuous : copy.empty);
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

<section class="arc-seal-chain" lang={$locale} aria-labelledby="{uid}-title">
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
	.arc-seal-chain {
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
	.arc-seal-chain :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.arc-seal-chain :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.arc-seal-chain :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.arc-seal-chain :global(button.sj-btn) { border-color: var(--text-caption); }
		.arc-seal-chain :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.arc-seal-chain :global(button.sj-btn[aria-disabled='true']),
		.arc-seal-chain :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-seal-chain :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .arc-seal-chain :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.arc-seal-chain, .arc-seal-chain :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.arc-seal-chain, p, dt { color: CanvasText; }
		dl > div { border-color: ButtonBorder; }
		.arc-dot { border: 1px solid CanvasText; }
		.arc-seal-chain :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.arc-seal-chain :global(button.sj-btn[aria-disabled='true']),
		.arc-seal-chain :global(button.sj-btn[aria-disabled='true']:hover),
		.arc-seal-chain :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .arc-seal-chain :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
