<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedMoves', 'legalHoldVetoes', 'retentionLockBlocks', 'uidValidityMismatchDenials'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals only. Never include UIDs, mailbox names or user details. */
	export type ImapMoveExpungeHoldReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ImapMoveExpungeHoldReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// A previous getter may have removed this field, exposing an inherited value.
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
		title: 'IMAP MOVE/EXPUNGE safeguards',
		admittedMoves: 'Admitted moves',
		legalHoldVetoes: 'Legal hold vetoes',
		retentionLockBlocks: 'Retention lock blocks',
		uidValidityMismatchDenials: 'Denials due to UIDVALIDITY mismatches',
		quiet: 'No vetoes, blocks or denials reported.',
		warnings: {
			legalHoldVetoes: 'Legal holds prevented changes.',
			retentionLockBlocks: 'Retention locks blocked changes.',
			uidValidityMismatchDenials: 'The server denied requests because UIDVALIDITY did not match.'
		},
		unavailable: 'IMAP MOVE/EXPUNGE counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP MOVE/EXPUNGE 保护措施',
			admittedMoves: '获准的移动次数',
			legalHoldVetoes: '因法律保留而否决的请求数',
			retentionLockBlocks: '因保留锁定而拦截的请求数',
			uidValidityMismatchDenials: '因 UIDVALIDITY 不匹配而拒绝的请求数',
			quiet: '未报告请求被否决、拦截或拒绝的情况。',
			warnings: {
				legalHoldVetoes: '法律保留阻止了更改。',
				retentionLockBlocks: '保留锁定阻止了更改。',
				uidValidityMismatchDenials: '服务器因 UIDVALIDITY 不匹配而拒绝了请求。'
			},
			unavailable: '暂时无法获取 IMAP MOVE/EXPUNGE 统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Schutzmaßnahmen für IMAP MOVE/EXPUNGE',
			admittedMoves: 'Zugelassene Verschiebungen',
			legalHoldVetoes: 'Ablehnungen wegen rechtlicher Aufbewahrungspflichten',
			retentionLockBlocks: 'Blockierungen durch Aufbewahrungssperren',
			uidValidityMismatchDenials: 'Ablehnungen wegen abweichender UIDVALIDITY',
			quiet: 'Keine blockierten oder abgelehnten Anfragen gemeldet.',
			warnings: {
				legalHoldVetoes: 'Rechtliche Aufbewahrungspflichten verhinderten Änderungen.',
				retentionLockBlocks: 'Aufbewahrungssperren blockierten Änderungen.',
				uidValidityMismatchDenials: 'Der Server lehnte Anfragen wegen abweichender UIDVALIDITY ab.'
			},
			unavailable: 'Die Statistik für IMAP MOVE/EXPUNGE ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: ImapMoveExpungeHoldReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const id = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');

	const findings = $derived(view?.flatMap(({ key, count }) =>
		key !== 'admittedMoves' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const warning = $derived(!view || findings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		return [findings.join(separator) || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers
			.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback with its report or callback before a focused button disappears.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="imap-move-expunge-hold-panel" lang={$locale} aria-labelledby="{id}-title">
	<header bind:this={header}>
		<h2 id="{id}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{id}-status" onclick={() => void refresh()}>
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
	<p id="{id}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.imap-move-expunge-hold-panel {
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
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.imap-move-expunge-hold-panel :global(button.sj-btn) {
		min-width: var(--control-height);
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.imap-move-expunge-hold-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.imap-move-expunge-hold-panel :global(button.sj-btn) { border-color: var(--text-caption); }
		.imap-move-expunge-hold-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']),
		.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .imap-move-expunge-hold-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.imap-move-expunge-hold-panel, .imap-move-expunge-hold-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.imap-move-expunge-hold-panel, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.imap-move-expunge-hold-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']),
		.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-move-expunge-hold-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .imap-move-expunge-hold-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
