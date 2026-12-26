<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const reasons = ['autoSubmitted', 'precedence', 'mailingList', 'cooldownHits'] as const;
	type Reason = (typeof reasons)[number];
	export type OofLoopGuardSummary = Readonly<Record<Reason, number>>;

	const en = {
		title: 'Out-of-office loop prevention',
		counts: 'Suppressed automatic replies by reason',
		empty: 'No automatic replies were suppressed for these reasons.',
		cooldownHits: 'Cooldown hits',
		unavailable: 'Suppression counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', complete: 'Refresh complete.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '外出自动回复循环防护',
			counts: '按原因统计的自动回复拦截次数',
			empty: '未因以下原因拦截自动回复。',
			cooldownHits: '冷却期内拦截次数',
			unavailable: '暂时无法获取拦截次数。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', complete: '已完成刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Schutz vor Antwortschleifen bei Abwesenheit',
			counts: 'Unterdrückte automatische Antworten nach Grund',
			empty: 'Aus diesen Gründen wurden keine automatischen Antworten unterdrückt.',
			cooldownHits: 'Sperrfrist aktiv',
			unavailable: 'Die Anzahl unterdrückter Antworten ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', complete: 'Aktualisierung abgeschlossen.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function readCounts(summary: OofLoopGuardSummary | null) {
		if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
		// Only project the four counters. Never enumerate or coerce other message fields.
		if (!reasons.every(reason => Object.hasOwn(summary, reason))) return null;
		const rows = reasons.map(reason => ({ reason, count: summary[reason] }));
		return rows.every(({ count }) => Number.isSafeInteger(count) && count >= 0) ? rows : null;
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace the snapshot on scope changes. Null withdraws both counts and actions. */
		summary: OofLoopGuardSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const labels = $derived({
		autoSubmitted: 'Auto-Submitted', precedence: 'Precedence', mailingList: 'Mailing-List',
		cooldownHits: copy.cooldownHits
	});
	const numbers = $derived(new Intl.NumberFormat($locale, { signDisplay: 'never' }));
	const rows = $derived(readCounts(summary));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'complete' | 'failed'>();
	const busy = $derived(phase === 'pending');
	let header: HTMLElement;
	let notice: HTMLParagraphElement;

	$effect.pre(() => {
		// A new snapshot or callback retires the previous request, even if its counts match.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) notice.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			await started.run();
			if (action === started) phase = 'complete';
		} catch {
			if (action === started) phase = 'failed';
		}
	}
</script>

<section class="oof-guard" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p bind:this={notice} id="{uid}-status" role="status" aria-atomic="true" tabindex="-1"
		class:oof-warning={!rows || phase === 'failed'}>
		<span class="oof-dot" aria-hidden="true"></span>
		{#if !rows}{copy.unavailable}
		{:else if phase}{copy[phase]}
		{:else if rows.every(row => row.count === 0)}{copy.empty}
		{:else}{copy.counts}{/if}
	</p>
	{#if rows}
		<dl aria-label={copy.counts}>
			{#each rows as row (row.reason)}
				<div>
					<dt>{labels[row.reason]}</dt>
					<dd><bdi dir="auto">{numbers.format(row.count).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.oof-guard {
		display: grid;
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
	header, p { display: flex; align-items: center; gap: var(--space-2); }
	header { flex-wrap: wrap; justify-content: space-between; }
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.oof-dot {
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.oof-warning .oof-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(18ch, 100%), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.oof-guard :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oof-guard :global(button.sj-btn[aria-disabled='true']),
	.oof-guard :global(button.sj-btn[aria-disabled='true']:hover),
	.oof-guard :global(button.sj-btn[aria-disabled='true']:active) {
		cursor: wait;
		background: var(--surface-disabled);
		border-color: var(--border-active);
		color: var(--text-secondary);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.oof-guard :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		p:focus-visible, .oof-guard :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oof-guard, .oof-guard :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oof-guard, p, dt { color: CanvasText; }
		dl { border-color: ButtonBorder; }
		.oof-dot { border: 1px solid CanvasText; }
		.oof-guard :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oof-guard :global(button.sj-btn[aria-disabled='true']),
		.oof-guard :global(button.sj-btn[aria-disabled='true']:hover),
		.oof-guard :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		p:focus-visible, .oof-guard :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
