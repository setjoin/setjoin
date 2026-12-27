<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'sampling', keys: ['sampledIn', 'sampledOut'] },
		{ title: 'enforcement', keys: ['rejected', 'quarantined'] },
		{ title: 'exceptions', keys: ['spFallbackHits', 'forgedOverrideRefusals'] }
	] as const;
	type Metric = (typeof groups)[number]['keys'][number];

	/** Aggregate events for one authorized scope. Sampling and policy outcomes can overlap. */
	export type DmarcPctEnforcementSummary = Readonly<Record<Metric, number>>;

	const en = {
		title: 'DMARC sampling and enforcement',
		sampling: 'Sampling (pct)', enforcement: 'Policy actions', exceptions: 'Fallbacks and overrides',
		sampledIn: 'Messages in the sample', sampledOut: 'Messages outside the sample',
		rejected: 'Messages rejected (reject)', quarantined: 'Messages quarantined (quarantine)',
		spFallbackHits: 'Subdomain policy fallbacks (sp)',
		forgedOverrideRefusals: 'Forged overrides refused',
		overlap: 'A message can appear in both the sampling and policy counts.',
		blocked: 'DMARC blocked forged attempts to override the policy.',
		empty: 'No DMARC activity recorded.',
		unavailable: 'DMARC counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', complete: 'Refresh complete.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DMARC 抽样与策略执行',
			sampling: '抽样（pct）', enforcement: '策略执行结果', exceptions: '回退与覆盖',
			sampledIn: '抽中的邮件数', sampledOut: '未抽中的邮件数',
			rejected: '已拒收邮件数（reject）', quarantined: '已隔离邮件数（quarantine）',
			spFallbackHits: '回退至子域策略的次数（sp）',
			forgedOverrideRefusals: '已拒绝的伪造策略覆盖请求数',
			overlap: '同一封邮件可能同时计入抽样和策略执行统计。',
			blocked: 'DMARC 已拦截伪造的策略覆盖请求。',
			empty: '暂无 DMARC 活动记录。',
			unavailable: '暂时无法获取 DMARC 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', complete: '刷新完成。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'DMARC-Stichprobe und Richtliniendurchsetzung',
			sampling: 'Stichprobe (pct)', enforcement: 'Maßnahmen', exceptions: 'Ersatzregeln und Ausnahmen',
			sampledIn: 'Nachrichten in der Stichprobe', sampledOut: 'Nachrichten außerhalb der Stichprobe',
			rejected: 'Abgewiesene Nachrichten (reject)', quarantined: 'Nachrichten in Quarantäne (quarantine)',
			spFallbackHits: 'Rückgriffe auf die Subdomain-Richtlinie (sp)',
			forgedOverrideRefusals: 'Abgelehnte gefälschte Ausnahmeanträge',
			overlap: 'Eine Nachricht kann sowohl in der Stichprobe als auch bei den Maßnahmen gezählt werden.',
			blocked: 'DMARC hat gefälschte Ausnahmeanträge abgewiesen.',
			empty: 'Keine DMARC-Aktivität erfasst.',
			unavailable: 'Die DMARC-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			complete: 'Aktualisierung abgeschlossen.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(summary: DmarcPctEnforcementSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			// Read each allowed count once. Never enumerate or copy message metadata.
			const sections = [];
			let empty = true;
			let blocked = false;
			for (const { title, keys } of groups) {
				const rows = [];
				for (const key of keys) {
					if (!Object.hasOwn(summary, key)) return null;
					const n = summary[key];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					if (n > 0) {
						empty = false;
						if (key === 'forgedOverrideRefusals') blocked = true;
					}
					rows.push({ key, count: n || 0 });
				}
				sections.push({ title, rows });
			}
			return { sections, empty, blocked };
		} catch {
			return null;
		}
	}

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws all counts and the refresh action. */
		summary: DmarcPctEnforcementSummary | null;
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
		view.blocked && copy.blocked,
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

<section class="dmarc-pct" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="dmarc-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:dmarc-warning={!view || view.blocked || phase === 'failed'}>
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
	.dmarc-pct {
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
	.dmarc-spinner { display: inline-flex; }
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
	.dmarc-pct :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
		box-shadow: none;
	}
	.dmarc-pct :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dmarc-pct :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dmarc-pct :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dmarc-pct :global(button.sj-btn[aria-disabled='true']),
		.dmarc-pct :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-pct :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .dmarc-pct :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dmarc-pct, .dmarc-pct :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dmarc-pct, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dmarc-dot { border: 1px solid CanvasText; }
		.dmarc-pct :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dmarc-pct :global(button.sj-btn[aria-disabled='true']),
		.dmarc-pct :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-pct :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dmarc-pct :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
