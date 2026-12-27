<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'evaluatedRules', 'blockOverridesAllowEnforced', 'stopProcessingRefusals', 'disabledRuleLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	export type DlpActionOrderReport = Readonly<Record<Metric, number>>;

	function snapshot(report: DlpActionOrderReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read only the four totals. An earlier getter can remove a later own property.
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'DLP action order for transport rules',
		evaluatedRules: 'Rules evaluated',
		blockOverridesAllowEnforced: 'Block actions that overrode allow actions',
		stopProcessingRefusals: 'Refused requests to stop processing',
		disabledRuleLatches: 'Rules locked in the disabled state',
		empty: 'No transport rules were evaluated.',
		quiet: 'No action order safeguards were triggered.',
		override: 'Block actions took precedence over allow actions.',
		refusal: 'Requests to stop processing were refused.',
		latch: 'Rules were locked in the disabled state.',
		unavailable: 'The DLP action order report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '传输规则的 DLP 操作顺序',
			evaluatedRules: '已评估的规则数',
			blockOverridesAllowEnforced: '阻止操作优先于允许操作的次数',
			stopProcessingRefusals: '拒绝停止处理请求的次数',
			disabledRuleLatches: '锁定为禁用状态的规则数',
			empty: '尚未评估任何传输规则。',
			quiet: '未触发操作顺序防护措施。',
			override: '已优先执行阻止操作，覆盖了允许操作。',
			refusal: '已拒绝停止处理的请求。',
			latch: '已将规则锁定为禁用状态。',
			unavailable: '暂时无法获取 DLP 操作顺序报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新报告。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Reihenfolge der DLP-Aktionen für Transportregeln',
			evaluatedRules: 'Geprüfte Regeln',
			blockOverridesAllowEnforced: 'Sperren mit Vorrang vor Freigaben',
			stopProcessingRefusals: 'Abgelehnte Anfragen zum Abbruch der Verarbeitung',
			disabledRuleLatches: 'Gegen Reaktivierung gesperrte Regeln',
			empty: 'Es wurden keine Transportregeln geprüft.',
			quiet: 'Die Schutzmaßnahmen für die Aktionsreihenfolge wurden nicht ausgelöst.',
			override: 'Sperren hatten Vorrang vor Freigaben.',
			refusal: 'Anfragen zum Abbruch der Verarbeitung wurden abgelehnt.',
			latch: 'Deaktivierte Regeln wurden gegen Reaktivierung gesperrt.',
			unavailable: 'Der Bericht zur Reihenfolge der DLP-Aktionen ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: DlpActionOrderReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.blockOverridesAllowEnforced ? copy.override : '',
		view?.stopProcessingRefusals ? copy.refusal : '',
		view?.disabledRuleLatches ? copy.latch : ''
	].filter(Boolean));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || (view.evaluatedRules ? copy.quiet : copy.empty),
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="dlp-action-order" lang={$locale} aria-labelledby="{uid}-title">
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
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.dlp-action-order {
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
	.dlp-action-order :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.dlp-action-order :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dlp-action-order :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dlp-action-order :global(button.sj-btn) { border-color: var(--text-caption); }
		.dlp-action-order :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dlp-action-order :global(button.sj-btn[aria-disabled='true']),
		.dlp-action-order :global(button.sj-btn[aria-disabled='true']:hover),
		.dlp-action-order :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dlp-action-order :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dlp-action-order, .dlp-action-order :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dlp-action-order, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.dlp-action-order :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dlp-action-order :global(button.sj-btn[aria-disabled='true']),
		.dlp-action-order :global(button.sj-btn[aria-disabled='true']:hover),
		.dlp-action-order :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dlp-action-order :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
