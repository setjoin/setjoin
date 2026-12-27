<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['hopCap', 'detectedLoopMarkers', 'wallTimeBudgetRefusals'] as const;
	export type MailflowLoopDepthReport = Readonly<Record<(typeof metrics)[number], number>>;

	const en = {
		title: 'Transport rule loop prevention',
		hopCap: 'Hop limit for rule re-evaluation',
		detectedLoopMarkers: 'Loop markers detected',
		wallTimeBudgetRefusals: 'Re-evaluations refused at the wall-clock time limit',
		quiet: 'No loop markers or timeouts reported.',
		markers: 'The guard detected loop markers.',
		timeout: 'The guard refused further evaluation because the time limit expired.',
		unavailable: 'The loop prevention report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '传输规则循环防护',
			hopCap: '重新评估规则的跳数上限',
			detectedLoopMarkers: '检测到的循环标记数',
			wallTimeBudgetRefusals: '因超时而拒绝重新评估的次数',
			quiet: '未检测到循环标记，也未因超时拒绝重新评估。',
			markers: '检测到循环标记。',
			timeout: '因超时已拒绝继续评估规则。',
			unavailable: '暂时无法获取循环防护报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新报告。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Schleifenschutz für Transportregeln',
			hopCap: 'Hop-Limit für die erneute Regelprüfung',
			detectedLoopMarkers: 'Erkannte Schleifenmarkierungen',
			wallTimeBudgetRefusals: 'Abgelehnte Regelprüfungen wegen Zeitüberschreitung',
			quiet: 'Keine Schleifenmarkierungen oder Ablehnungen wegen Zeitüberschreitung gemeldet.',
			markers: 'Der Schleifenschutz hat Schleifenmarkierungen erkannt.',
			timeout: 'Der Schleifenschutz hat weitere Prüfungen wegen Zeitüberschreitung abgelehnt.',
			unavailable: 'Der Bericht zum Schleifenschutz ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(report: MailflowLoopDepthReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		// Read only the three aggregates. Never enumerate message metadata.
		if (!metrics.every(key => Object.hasOwn(report, key))) return null;
		const { hopCap, detectedLoopMarkers, wallTimeBudgetRefusals } = report;
		if (!Number.isSafeInteger(hopCap) || hopCap <= 0 ||
			!Number.isSafeInteger(detectedLoopMarkers) || detectedLoopMarkers < 0 ||
			!Number.isSafeInteger(wallTimeBudgetRefusals) || wallTimeBudgetRefusals < 0) return null;
		return { hopCap, detectedLoopMarkers, wallTimeBudgetRefusals };
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces the authorized snapshot or withdraws it with null. */
		report: MailflowLoopDepthReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.detectedLoopMarkers ? copy.markers : '',
		view?.wallTimeBudgetRefusals ? copy.timeout : ''
	].filter(Boolean));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === 'zh' ? '' : ' ';
		if (!view || phase === 'failed') {
			return (!view ? copy.unavailable : copy.failed) + separator + copy.retry;
		}
		return phase ? copy[phase] : findings.join(separator) || copy.quiet;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	$effect.pre(() => {
		// Each report or callback replacement retires feedback from the previous request.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			await started.run();
			if (action === started) phase = 'requested';
		} catch {
			if (action === started) phase = 'failed';
		}
	}
</script>

<section class="mailflow-loop" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="mailflow-dot" class:mailflow-warning={!view || phase === 'failed' || (!phase && findings.length > 0)}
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
	.mailflow-loop {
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
	.mailflow-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.mailflow-warning { background: var(--warning-solid); }
	.mailflow-loop :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.mailflow-loop :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailflow-loop :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailflow-loop :global(button.sj-btn) { border-color: var(--text-caption); }
		.mailflow-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mailflow-loop :global(button.sj-btn[aria-disabled='true']),
		.mailflow-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.mailflow-loop :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .mailflow-loop :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailflow-loop, .mailflow-loop :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailflow-loop, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.mailflow-dot { border: 1px solid CanvasText; }
		.mailflow-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailflow-loop :global(button.sj-btn[aria-disabled='true']),
		.mailflow-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.mailflow-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
			opacity: 1;
		}
		h2:focus, .mailflow-loop :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
