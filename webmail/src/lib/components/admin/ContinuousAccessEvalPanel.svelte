<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'activeTokens', 'epochMismatchDenials', 'criticalEventRevocations', 'staleEventRefusals'
	] as const;

	/** Authorized aggregates only. Event counts can outlive all active tokens. */
	export type ContinuousAccessEvalReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: ContinuousAccessEvalReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<(typeof metrics)[number], number> = Object.create(null);
			for (const key of metrics) {
				// A getter may remove a later property. Check ownership immediately before each read.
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
		title: 'Continuous Access Evaluation (CAE)',
		activeTokens: 'Active tokens',
		epochMismatchDenials: 'Epoch mismatch denials',
		criticalEventRevocations: 'Critical event revocations',
		staleEventRefusals: 'Stale event refusals',
		denied: 'Access was denied because token epochs did not match.',
		revoked: 'Critical events triggered token revocations.',
		refused: 'Stale events were refused.',
		quiet: 'No denials, revocations or stale events reported.',
		unavailable: 'CAE counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '持续访问评估（CAE）',
			activeTokens: '活跃令牌数',
			epochMismatchDenials: '因令牌版本不匹配而拒绝访问的次数',
			criticalEventRevocations: '关键事件触发的令牌撤销次数',
			staleEventRefusals: '拒绝过期事件的次数',
			denied: '部分访问请求因令牌版本不匹配而被拒绝。',
			revoked: '关键事件触发了令牌撤销。',
			refused: '已拒绝过期事件。',
			quiet: '暂无拒绝访问、撤销令牌或过期事件的记录。',
			unavailable: '暂时无法获取 CAE 统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Kontinuierliche Zugriffsauswertung (CAE)',
			activeTokens: 'Aktive Token',
			epochMismatchDenials: 'Zugriffsverweigerungen bei abweichender Token-Epoche',
			criticalEventRevocations: 'Tokenwiderrufe durch kritische Ereignisse',
			staleEventRefusals: 'Abgelehnte veraltete Ereignisse',
			denied: 'Der Zugriff wurde wegen abweichender Token-Epochen verweigert.',
			revoked: 'Kritische Ereignisse führten zum Widerruf von Token.',
			refused: 'Veraltete Ereignisse wurden abgelehnt.',
			quiet: 'Keine Zugriffsverweigerungen, Widerrufe oder veralteten Ereignisse gemeldet.',
			unavailable: 'Die CAE-Zählerstände sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zählerstände aktualisieren', pending: 'Zählerstände werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zählerstände konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its refresh action. */
		report: ContinuousAccessEvalReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const warnings = $derived.by(() => {
		const notices = [];
		if (counts?.epochMismatchDenials) notices.push(copy.denied);
		if (counts?.criticalEventRevocations) notices.push(copy.revoked);
		if (counts?.staleEventRefusals) notices.push(copy.refused);
		return notices;
	});

	// Each report and handler pair owns its feedback, including after a handler is reinstated.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const request = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const parts = warnings.length ? [...warnings] : [copy.quiet];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!request && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || busy) return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="cae-panel" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="cae-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="cae-dot" class:cae-warning={!counts || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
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
	.cae-panel {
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
	.cae-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.cae-warning { background: var(--warning-solid); }
	.cae-spinner { display: inline-flex; }
	.cae-panel :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.cae-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.cae-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.cae-panel :global(button.sj-btn) { border-color: var(--text-caption); }
		.cae-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.cae-panel :global(button.sj-btn[aria-disabled='true']),
		.cae-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.cae-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .cae-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.cae-panel, .cae-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.cae-panel, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.cae-dot { border: 1px solid CanvasText; }
		.cae-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.cae-panel :global(button.sj-btn[aria-disabled='true']),
		.cae-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.cae-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .cae-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
