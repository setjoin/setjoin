<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'strictAlignedPasses', 'relaxedAlignedPasses', 'weakKeyDowngrades',
		'unalignedDowngrades', 'signatureCapDenials'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Aggregate DKIM scoring events for one authorized scope. */
	export type DkimAlignScoreReport = Readonly<Record<Metric, number>>;

	function snapshot(report: DkimAlignScoreReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const values = {} as Record<Metric, number>;
			for (const key of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				values[key] = n || 0;
			}
			return values;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'DKIM alignment scores',
		strictAlignedPasses: 'Strict alignment passes',
		relaxedAlignedPasses: 'Relaxed alignment passes',
		weakKeyDowngrades: 'Downgrades for weak keys',
		unalignedDowngrades: 'Downgrades for unaligned signatures',
		signatureCapDenials: 'Denials for exceeding the signature limit',
		weak: 'Weak keys lowered alignment scores.',
		unaligned: 'Unaligned signatures lowered alignment scores.',
		limit: 'The signature limit was exceeded and checks were denied.',
		empty: 'No DKIM scoring events recorded.',
		clear: 'No downgrades or denials recorded.',
		unavailable: 'DKIM alignment counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM 对齐评分',
			strictAlignedPasses: '严格对齐通过次数',
			relaxedAlignedPasses: '宽松对齐通过次数',
			weakKeyDowngrades: '因密钥过弱而降分的次数',
			unalignedDowngrades: '因签名未对齐而降分的次数',
			signatureCapDenials: '因签名数量超限而拒绝检查的次数',
			weak: '密钥过弱导致对齐评分降低。',
			unaligned: '签名未对齐导致对齐评分降低。',
			limit: '签名数量超过上限，检查已被拒绝。',
			empty: '暂无 DKIM 评分记录。',
			clear: '暂无降分或拒绝检查的记录。',
			unavailable: '暂时无法获取 DKIM 对齐统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Bewertung des DKIM-Abgleichs',
			strictAlignedPasses: 'Erfolgreiche strenge Abgleiche',
			relaxedAlignedPasses: 'Erfolgreiche gelockerte Abgleiche',
			weakKeyDowngrades: 'Abwertungen wegen schwacher Schlüssel',
			unalignedDowngrades: 'Abwertungen wegen fehlender Übereinstimmung',
			signatureCapDenials: 'Ablehnungen wegen zu vieler Signaturen',
			weak: 'Schwache Schlüssel führten zu Abwertungen.',
			unaligned: 'Fehlende Übereinstimmungen beim DKIM-Abgleich führten zu Abwertungen.',
			limit: 'Prüfungen wurden wegen zu vieler Signaturen abgelehnt.',
			empty: 'Keine DKIM-Bewertungen erfasst.',
			clear: 'Keine Abwertungen oder Ablehnungen erfasst.',
			unavailable: 'Die DKIM-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws both counts and refresh. */
		report: DkimAlignScoreReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const space = $derived($locale === "zh" ? "" : " ");
	const warnings = $derived([
		view?.weakKeyDowngrades && copy.weak,
		view?.unalignedDowngrades && copy.unaligned,
		view?.signatureCapDenials && copy.limit
	].filter(Boolean).join(space));
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const summary = warnings || (view.strictAlignedPasses || view.relaxedAlignedPasses ? copy.clear : copy.empty);
		return phase ? copy[phase] + space + summary : summary;
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="dkim-align-score" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!view || !!warnings || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.dkim-align-score {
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
	.dkim-align-score :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.dkim-align-score :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-align-score :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-align-score :global(button.sj-btn) { border-color: var(--text-caption); }
		.dkim-align-score :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-align-score :global(button.sj-btn[aria-disabled='true']),
		.dkim-align-score :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-align-score :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dkim-align-score :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-align-score, .dkim-align-score :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-align-score, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.dkim-align-score :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-align-score :global(button.sj-btn[aria-disabled='true']),
		.dkim-align-score :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-align-score :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-align-score :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
