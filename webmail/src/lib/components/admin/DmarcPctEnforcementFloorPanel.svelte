<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['admittedUpdates', null],
		['downgradeDenials', 'denied'],
		['malformedRecordBlocks', 'blocked'],
		['overrideQuorumUses', 'overridden']
	] as const;
	type Metric = (typeof metrics)[number];

	/** Aggregate policy update counts for one authorized scope. */
	export type DmarcPctEnforcementFloorReport = Readonly<Record<Metric[0], number>>;

	function snapshot(report: DmarcPctEnforcementFloorReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			const notices: NonNullable<Metric[1]>[] = [];
			for (const [key, notice] of metrics) {
				// A getter may delete the next field. Check ownership just before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (n > 0 && notice) notices.push(notice);
			}
			return { rows, notices };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'DMARC enforcement floor (pct, p, sp)',
		admittedUpdates: 'Updates admitted',
		downgradeDenials: 'Downgrades denied',
		malformedRecordBlocks: 'Malformed records blocked',
		overrideQuorumUses: 'Overrides approved by quorum',
		denied: 'Attempts to weaken DMARC enforcement were denied.',
		blocked: 'Malformed DMARC records were blocked.',
		overridden: 'Overrides received the required number of approvals.',
		clear: 'Updates were admitted without blocks, denials or overrides.',
		empty: 'No DMARC update activity reported.',
		unavailable: 'DMARC update counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DMARC 最低执行要求（pct、p、sp）',
			admittedUpdates: '获准更新次数',
			downgradeDenials: '拒绝降级次数',
			malformedRecordBlocks: '拦截格式错误的记录数',
			overrideQuorumUses: '达到审批人数要求的例外放行次数',
			denied: '已拒绝降低 DMARC 执行强度的请求。',
			blocked: '已拦截格式错误的 DMARC 记录。',
			overridden: '例外放行已达到规定的审批人数。',
			clear: '更新已获准，未发生拦截、拒绝或例外放行。',
			empty: '暂无 DMARC 更新活动。',
			unavailable: '暂时无法获取 DMARC 更新统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Mindestanforderungen für die DMARC-Durchsetzung (pct, p, sp)',
			admittedUpdates: 'Zugelassene Änderungen',
			downgradeDenials: 'Abgelehnte Abschwächungen',
			malformedRecordBlocks: 'Blockierte fehlerhafte Einträge',
			overrideQuorumUses: 'Durch Quorum genehmigte Ausnahmen',
			denied: 'Versuche, die DMARC-Durchsetzung abzuschwächen, wurden abgelehnt.',
			blocked: 'Fehlerhafte DMARC-Einträge wurden blockiert.',
			overridden: 'Für Ausnahmen wurde das erforderliche Quorum erreicht.',
			clear: 'Änderungen wurden ohne Sperren, Ablehnungen oder Ausnahmen zugelassen.',
			empty: 'Keine DMARC-Änderungen gemeldet.',
			unavailable: 'Die Zahlen zu DMARC-Änderungen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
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
		/** Replace on session or scope changes. Null withdraws the counts and action. */
		report: DmarcPctEnforcementFloorReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	// Only the current report and callback pair may publish refresh feedback.
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.notices.map(key => copy[key]);
		if (!sentences.length) sentences.push(view.rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement | undefined;
	let heading: HTMLHeadingElement | undefined;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Move focus while the withdrawn button is still connected.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading?.focus();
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

<section class="dmarc-floor" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dmarc-dot" class:warning={!view || view.notices.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.dmarc-floor {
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
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.dmarc-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dmarc-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; gap: var(--space-1); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.dmarc-spinner { display: inline-flex; }
	.dmarc-floor :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.dmarc-floor :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dmarc-floor :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dmarc-floor :global(button.sj-btn) { border-color: var(--text-caption); }
		.dmarc-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dmarc-floor :global(button.sj-btn[aria-disabled='true']),
		.dmarc-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dmarc-floor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dmarc-floor, .dmarc-floor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dmarc-floor, p, dt { color: CanvasText; }
		.dmarc-dot { border: 1px solid CanvasText; }
		.dmarc-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dmarc-floor :global(button.sj-btn[aria-disabled='true']),
		.dmarc-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.dmarc-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dmarc-floor :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
