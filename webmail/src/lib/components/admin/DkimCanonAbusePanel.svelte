<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'lTruncationDenials', 'zCapBlocks', 'signatureCountRefusals', 'missingOversignRejections'
	] as const;
	type Metric = (typeof metrics)[number];
	export type DkimCanonAbuseReport = Readonly<Record<Metric, number>>;

	function snapshot(report: DkimCanonAbuseReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// A getter can delete a later counter. Check ownership immediately before each read.
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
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
		title: 'DKIM signature rejections (RFC 6376)',
		lTruncationDenials: {
			label: 'Body truncation denials (l=)',
			warning: 'The l= tag left part of the body unsigned.'
		},
		zCapBlocks: {
			label: 'Size limit blocks (z=)',
			warning: 'The z= tag exceeded the size limit.'
		},
		signatureCountRefusals: {
			label: 'Signature count refusals',
			warning: 'The signature count exceeded the limit.'
		},
		missingOversignRejections: {
			label: 'Rejections for missing oversigning',
			warning: 'Required oversigning was missing.'
		},
		quiet: 'No DKIM rejections reported.',
		unavailable: 'DKIM counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing DKIM counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh DKIM counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM 签名拒绝统计（RFC 6376）',
			lTruncationDenials: {
				label: '因正文截断而拒绝的次数（l=）',
				warning: 'l= 标签导致部分正文未纳入签名。'
			},
			zCapBlocks: {
				label: '因大小超限而拦截的次数（z=）',
				warning: 'z= 标签大小超出上限。'
			},
			signatureCountRefusals: {
				label: '因签名数量超限而拒绝的次数',
				warning: '签名数量超出上限。'
			},
			missingOversignRejections: {
				label: '因缺少超额签名（Oversigning）而拒绝的次数',
				warning: '未按要求执行超额签名。'
			},
			quiet: '暂无 DKIM 拒绝记录。',
			unavailable: '暂时无法获取 DKIM 统计数据。',
			refresh: '刷新统计',
			pending: '正在刷新 DKIM 统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新 DKIM 统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Abgelehnte DKIM-Signaturen (RFC 6376)',
			lTruncationDenials: {
				label: 'Ablehnungen wegen teilweise unsignierten Nachrichtentextes (l=)',
				warning: 'Durch das l=-Tag blieb ein Teil des Nachrichtentextes unsigniert.'
			},
			zCapBlocks: {
				label: 'Blockierungen wegen Überschreitung des Größenlimits (z=)',
				warning: 'Das z=-Tag überschritt das Größenlimit.'
			},
			signatureCountRefusals: {
				label: 'Ablehnungen wegen zu vieler Signaturen',
				warning: 'Die Anzahl der Signaturen überschritt das Limit.'
			},
			missingOversignRejections: {
				label: 'Ablehnungen wegen fehlenden Oversignings',
				warning: 'Das erforderliche Oversigning fehlte.'
			},
			quiet: 'Keine DKIM-Ablehnungen gemeldet.',
			unavailable: 'Die DKIM-Zahlen sind nicht verfügbar.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Die DKIM-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die DKIM-Zahlen konnten nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: DkimCanonAbuseReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived(metrics.filter(key => view?.[key]).map(key => copy[key].warning));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || copy.quiet,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="dkim-canon" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.dkim-canon {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.dkim-canon :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
	}
	.dkim-canon :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-canon :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-canon :global(button.sj-btn) { border-color: var(--text-caption); }
		.dkim-canon :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-canon :global(button.sj-btn[aria-disabled='true']),
		.dkim-canon :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-canon :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dkim-canon :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-canon, .dkim-canon :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-canon, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.dkim-canon :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-canon :global(button.sj-btn[aria-disabled='true']),
		.dkim-canon :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-canon :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-canon :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
