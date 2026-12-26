<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'passes', keys: ['spfStrictPasses', 'spfRelaxedPasses', 'dkimStrictPasses', 'dkimRelaxedPasses'] },
		{ title: 'outcomes', keys: ['quarantined', 'rejected', 'invalidPctRefusals', 'multiFromBlocks'] }
	] as const;
	type Metric = (typeof groups)[number]['keys'][number];

	/** Server counts for one authorized scope. SPF and DKIM passes can overlap. */
	export type DmarcAlignPolicySummary = Readonly<Record<Metric, number>>;

	const en = {
		title: 'DMARC alignment and policy',
		passes: 'Alignment passes', outcomes: 'Policy outcomes',
		spfStrictPasses: 'SPF · strict', spfRelaxedPasses: 'SPF · relaxed',
		dkimStrictPasses: 'DKIM · strict', dkimRelaxedPasses: 'DKIM · relaxed',
		quarantined: 'Messages quarantined', rejected: 'Messages rejected',
		invalidPctRefusals: 'Policies refused for invalid pct',
		multiFromBlocks: 'Spoofing attempts blocked for multiple From fields',
		overlap: 'A message can pass both SPF and DKIM alignment.',
		empty: 'No alignment passes or policy actions recorded.',
		unavailable: 'DMARC counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', complete: 'Refresh complete.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DMARC 对齐与策略',
			passes: '对齐通过次数', outcomes: '策略处理结果',
			spfStrictPasses: 'SPF · 严格对齐', spfRelaxedPasses: 'SPF · 宽松对齐',
			dkimStrictPasses: 'DKIM · 严格对齐', dkimRelaxedPasses: 'DKIM · 宽松对齐',
			quarantined: '已隔离邮件数', rejected: '已拒收邮件数',
			invalidPctRefusals: '因 pct 无效而拒绝的策略数',
			multiFromBlocks: '因存在多个 From 字段而拦截的伪造邮件数',
			overlap: '同一封邮件可以同时通过 SPF 和 DKIM 对齐检查。',
			empty: '暂无对齐通过或策略处理记录。',
			unavailable: '暂时无法获取 DMARC 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', complete: '刷新完成。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'DMARC-Abgleich und Richtlinie',
			passes: 'Erfolgreiche Abgleiche', outcomes: 'Richtlinienentscheidungen',
			spfStrictPasses: 'SPF · streng', spfRelaxedPasses: 'SPF · gelockert',
			dkimStrictPasses: 'DKIM · streng', dkimRelaxedPasses: 'DKIM · gelockert',
			quarantined: 'Nachrichten in Quarantäne', rejected: 'Abgewiesene Nachrichten',
			invalidPctRefusals: 'Wegen ungültiger pct-Werte abgelehnte Richtlinien',
			multiFromBlocks: 'Blockierte Täuschungsversuche mit mehreren From-Feldern',
			overlap: 'Eine Nachricht kann sowohl den SPF- als auch den DKIM-Abgleich bestehen.',
			empty: 'Keine erfolgreichen Abgleiche oder Richtlinienmaßnahmen erfasst.',
			unavailable: 'Die DMARC-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			complete: 'Aktualisierung abgeschlossen.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(summary: DmarcAlignPolicySummary | null) {
		if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
		// Never enumerate message metadata or read an inherited count.
		const sections = [];
		let empty = true;
		for (const { title, keys } of groups) {
			const rows = [];
			for (const key of keys) {
				if (!Object.hasOwn(summary, key)) return null;
				const n = summary[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				if (n > 0) empty = false;
				rows.push({ key, count: n || 0 });
			}
			sections.push({ title, rows });
		}
		return { sections, empty };
	}

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws all counts and the refresh action. */
		summary: DmarcAlignPolicySummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(summary));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'complete' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.empty ? copy.empty : copy.overlap,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Each snapshot and callback pair owns its feedback, independent of locale.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (current === action) phase = 'complete';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="dmarc-alignment" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:dmarc-warning={!view || phase === 'failed'}>
		<span class="dmarc-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="dmarc-groups">
			{#each view.sections as group (group.title)}
				<div>
					<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
					<dl aria-labelledby="{uid}-{group.title}">
						{#each group.rows as row (row.key)}
							<div>
								<dt>{copy[row.key]}</dt>
								<dd><bdi dir="auto">{clean(numbers.format(row.count))}</bdi></dd>
							</div>
						{/each}
					</dl>
				</div>
			{/each}
		</div>
	{/if}
</section>

<style>
	.dmarc-alignment {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); padding-block-end: var(--space-2); }
	p, dt { color: var(--text-secondary); }
	.dmarc-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		background: var(--info-solid);
		border-radius: var(--radius-full);
	}
	.dmarc-warning .dmarc-dot { background: var(--warning-solid); }
	.dmarc-groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
		gap: var(--space-4) var(--space-6);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dt { flex: 1 1 16ch; }
	dd {
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
		font-size: var(--text-md);
	}
	.dmarc-alignment :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
		box-shadow: none;
	}
	.dmarc-alignment :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dmarc-alignment :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dmarc-alignment :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dmarc-alignment :global(button.sj-btn[aria-disabled='true']),
		.dmarc-alignment :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-alignment :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .dmarc-alignment :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dmarc-alignment, .dmarc-alignment :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dmarc-alignment, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dmarc-dot { border: 1px solid CanvasText; }
		.dmarc-alignment :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dmarc-alignment :global(button.sj-btn[aria-disabled='true']),
		.dmarc-alignment :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-alignment :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dmarc-alignment :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
