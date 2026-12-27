<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const restrictions = ['hashMismatchDenials', 'partialExportRefusals', 'legalHoldFences'] as const;
	const fields = ['verifiedExports', ...restrictions] as const;
	type Field = (typeof fields)[number];

	/** Authorized counts only. The caller verifies manifests against independently pinned hashes. */
	export type EdiscoveryExportHashReport = Readonly<Record<Field, number>>;

	function snapshot(report: EdiscoveryExportHashReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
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
		title: 'eDiscovery export verification',
		description: 'Verification compares the SHA-256 hash of each export manifest with its pinned hash.',
		verifiedExports: 'Verified exports',
		hashMismatchDenials: 'Exports denied for a hash mismatch',
		partialExportRefusals: 'Partial exports refused',
		legalHoldFences: 'Exports blocked by legal holds',
		warnings: {
			hashMismatchDenials: 'Manifest hash mismatches blocked some exports.',
			partialExportRefusals: 'Partial exports were refused.',
			legalHoldFences: 'Legal holds blocked some exports.'
		},
		clear: 'Exports were verified. No restrictions were reported.',
		empty: 'No export activity was reported.',
		unavailable: 'Export counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '电子取证导出验证',
			description: '验证时，系统会将每份导出清单的 SHA-256 哈希值与预先保存的哈希值进行比对。',
			verifiedExports: '通过验证的导出次数',
			hashMismatchDenials: '因哈希值不匹配被拒的导出次数',
			partialExportRefusals: '因导出不完整被拒的次数',
			legalHoldFences: '因诉讼保留被阻止的导出次数',
			warnings: {
				hashMismatchDenials: '部分导出因清单哈希值不匹配而被拒绝。',
				partialExportRefusals: '系统已拒绝不完整的导出。',
				legalHoldFences: '诉讼保留阻止了部分导出。'
			},
			clear: '导出已通过验证，未报告任何限制。',
			empty: '暂无导出记录。',
			unavailable: '暂时无法获取导出统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Exportprüfung in eDiscovery',
			description: 'Bei der Prüfung wird der SHA-256-Hashwert jedes Exportmanifests mit dem hinterlegten Hashwert verglichen.',
			verifiedExports: 'Verifizierte Exporte',
			hashMismatchDenials: 'Ablehnungen wegen abweichender Hashwerte',
			partialExportRefusals: 'Abgelehnte Teilexporte',
			legalHoldFences: 'Durch Aufbewahrungspflichten blockierte Exporte',
			warnings: {
				hashMismatchDenials: 'Einige Exporte wurden wegen abweichender Manifest-Hashwerte abgelehnt.',
				partialExportRefusals: 'Teilexporte wurden abgelehnt.',
				legalHoldFences: 'Aufbewahrungspflichten blockierten einige Exporte.'
			},
			clear: 'Exporte wurden verifiziert. Es wurden keine Einschränkungen gemeldet.',
			empty: 'Es wurden keine Exporte gemeldet.',
			unavailable: 'Die Exportstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: EdiscoveryExportHashReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(restrictions.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const warning = $derived(!counts || warnings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.verifiedExports ? copy.clear : copy.empty];
		return (phase ? [...notices, copy[phase]] : notices).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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

<section class="ediscovery-export-hash" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
	<p>{copy.description}</p>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ediscovery-export-hash {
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
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.ediscovery-export-hash :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ediscovery-export-hash :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ediscovery-export-hash :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']),
		.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']:hover),
		.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ediscovery-export-hash :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ediscovery-export-hash, .ediscovery-export-hash :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ediscovery-export-hash, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ediscovery-export-hash :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']),
		.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']:hover),
		.ediscovery-export-hash :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ediscovery-export-hash :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
