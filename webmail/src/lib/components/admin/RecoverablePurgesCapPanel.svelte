<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedMoves', 'quotaCapDenials', 'holdProtectedRefusals', 'immutableMailboxFences'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals across Purges and DiscoveryHolds. Replace on session or scope changes. */
	export type RecoverablePurgesCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: RecoverablePurgesCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const key of metrics) {
				// A getter can delete the next field. Check ownership at each read.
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
		title: 'Recoverable Items moves',
		admittedMoves: 'Moves allowed',
		quotaCapDenials: 'Blocked by quota limits',
		holdProtectedRefusals: 'Blocked by retention holds',
		immutableMailboxFences: 'Blocked by mailbox immutability',
		quota: 'Quota limits blocked moves.',
		hold: 'Retention holds protected items from being moved.',
		immutable: 'Immutable mailboxes blocked moves.',
		quiet: 'No blocked moves reported.',
		unavailable: 'Move counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '可恢复项目移动统计',
			admittedMoves: '允许移动的次数',
			quotaCapDenials: '因配额上限被拒绝的次数',
			holdProtectedRefusals: '因保留措施被拒绝的次数',
			immutableMailboxFences: '因邮箱不可更改被拒绝的次数',
			quota: '配额上限阻止了移动操作。',
			hold: '保留措施阻止了受保护项目的移动。',
			immutable: '邮箱不可更改，已阻止移动操作。',
			quiet: '未报告被阻止的移动操作。',
			unavailable: '暂时无法获取移动统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Verschiebungen wiederherstellbarer Elemente',
			admittedMoves: 'Zugelassene Verschiebungen',
			quotaCapDenials: 'Durch Kontingentgrenzen blockiert',
			holdProtectedRefusals: 'Durch Aufbewahrungspflichten blockiert',
			immutableMailboxFences: 'Durch unveränderliche Postfächer blockiert',
			quota: 'Kontingentgrenzen haben Verschiebungen verhindert.',
			hold: 'Aufbewahrungspflichten haben das Verschieben geschützter Elemente verhindert.',
			immutable: 'Unveränderliche Postfächer haben Verschiebungen verhindert.',
			quiet: 'Keine blockierten Verschiebungen gemeldet.',
			unavailable: 'Die Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: RecoverablePurgesCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const separator = $derived($locale === "zh" ? "" : " ");
	const findings = $derived(counts && [
		counts.quotaCapDenials && copy.quota,
		counts.holdProtectedRefusals && copy.hold,
		counts.immutableMailboxFences && copy.immutable
	].filter(Boolean).join(separator));
	const status = $derived(counts
		? [findings || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator)
		: copy.unavailable);

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire old feedback and move focus while the disappearing button is still connected.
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

<section class="recoverable-purges" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!counts || !!findings || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.recoverable-purges {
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
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
	}
	dl > div {
		display: grid;
		align-content: space-between;
		gap: var(--space-1);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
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
	.recoverable-purges :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		border-color: var(--border-hover);
	}
	.recoverable-purges :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.recoverable-purges :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.recoverable-purges :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.recoverable-purges :global(button.sj-btn[aria-disabled='true']),
		.recoverable-purges :global(button.sj-btn[aria-disabled='true']:hover),
		.recoverable-purges :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .recoverable-purges :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.recoverable-purges, .recoverable-purges :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.recoverable-purges, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.recoverable-purges :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.recoverable-purges :global(button.sj-btn[aria-disabled='true']),
		.recoverable-purges :global(button.sj-btn[aria-disabled='true']:hover),
		.recoverable-purges :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .recoverable-purges :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
