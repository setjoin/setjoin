<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'validResyncs', 'regressedModseqDenials', 'uidRangeCapRefusals', 'latchedResets'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate RFC 7162 events. Resets cover UIDVALIDITY changes and access revocations. */
	export type QresyncParamCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: QresyncParamCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter may have removed a later own property.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IMAP QRESYNC (RFC 7162)',
		validResyncs: 'Valid resyncs',
		regressedModseqDenials: 'Resyncs denied for MODSEQ regression',
		uidRangeCapRefusals: 'Requests refused for too many UID ranges',
		latchedResets: 'Latched resets after UIDVALIDITY changes or revocation',
		quiet: 'No refusals or resets reported.',
		warnings: {
			regressedModseqDenials: 'MODSEQ regression blocked resyncs.',
			uidRangeCapRefusals: 'Requests were refused because they exceeded the UID range limit.',
			latchedResets: 'Previous sync state remains invalid after a UIDVALIDITY change or access revocation.'
		},
		unavailable: 'QRESYNC counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP QRESYNC（RFC 7162）',
			validResyncs: '有效的重新同步次数',
			regressedModseqDenials: '因 MODSEQ 回退而拒绝的重新同步次数',
			uidRangeCapRefusals: '因 UID 范围数量超限而拒绝的请求数',
			latchedResets: '因 UIDVALIDITY 变更或访问权限撤销而持续生效的重置次数',
			quiet: '未报告请求被拒绝或同步状态被重置的情况。',
			warnings: {
				regressedModseqDenials: '因 MODSEQ 回退，部分重新同步请求被拒绝。',
				uidRangeCapRefusals: '部分请求因 UID 范围数量超限而被拒绝。',
				latchedResets: 'UIDVALIDITY 变更或访问权限撤销后，原同步状态持续失效。'
			},
			unavailable: '暂时无法获取 QRESYNC 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'IMAP QRESYNC (RFC 7162)',
			validResyncs: 'Gültige Neusynchronisierungen',
			regressedModseqDenials: 'Wegen gesunkener MODSEQ abgelehnte Neusynchronisierungen',
			uidRangeCapRefusals: 'Abgelehnte Anfragen mit zu vielen UID-Bereichen',
			latchedResets: 'Dauerhafte Zurücksetzungen nach UIDVALIDITY-Änderung oder Rechteentzug',
			quiet: 'Keine Ablehnungen oder Zurücksetzungen gemeldet.',
			warnings: {
				regressedModseqDenials: 'Eine gesunkene MODSEQ hat Neusynchronisierungen verhindert.',
				uidRangeCapRefusals: 'Anfragen mit zu vielen UID-Bereichen wurden abgelehnt.',
				latchedResets: 'Nach einer UIDVALIDITY-Änderung oder einem Rechteentzug bleibt der alte Synchronisierungsstand ungültig.'
			},
			unavailable: 'Die QRESYNC-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace the authorized report on scope changes. Null withdraws counts and refresh. */
		report: QresyncParamCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'validResyncs' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived(rows ? [
		...(warnings.length ? warnings : [copy.quiet]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new report or callback retires the previous request before the button changes.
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

<section class="qresync-panel" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!rows || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key]}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.qresync-panel {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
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
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.qresync-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--border-hover);
	}
	.qresync-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.qresync-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.qresync-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.qresync-panel :global(button.sj-btn[aria-disabled='true']),
		.qresync-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.qresync-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .qresync-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.qresync-panel, .qresync-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.qresync-panel, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.qresync-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.qresync-panel :global(button.sj-btn[aria-disabled='true']),
		.qresync-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.qresync-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .qresync-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
