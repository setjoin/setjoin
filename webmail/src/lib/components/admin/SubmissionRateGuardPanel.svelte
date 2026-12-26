<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'recipientFanoutCap', 'senderIdentityMismatchRefusals', 'futureSendTtlBlocks', 'velocityThrottleHits'
	] as const;
	/** The per-message recipient limit and three independent event counts. */
	export type SubmissionRateGuardReport = Readonly<Record<(typeof metrics)[number], number>>;

	const en = {
		title: 'JMAP EmailSubmission/set limits',
		recipientFanoutCap: 'Maximum recipients per message',
		senderIdentityMismatchRefusals: 'Refusals due to a sender identity mismatch',
		futureSendTtlBlocks: 'Scheduled sends blocked for exceeding the time limit (TTL)',
		velocityThrottleHits: 'Sending rate limit hits',
		quiet: 'No refusals or throttling reported.',
		refused: 'Some submissions were refused.',
		throttled: 'The sending rate limit was reached.',
		unavailable: 'Submission limits are unavailable. Please try again later.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JMAP EmailSubmission/set 提交限制',
			recipientFanoutCap: '每封邮件的收件人数上限',
			senderIdentityMismatchRefusals: '因发件人身份不匹配而拒绝的次数',
			futureSendTtlBlocks: '因超出时限（TTL）而拦截的定时发送次数',
			velocityThrottleHits: '触发发送速率限制的次数',
			quiet: '未报告拒绝提交或限流的情况。',
			refused: '部分提交已被拒绝。',
			throttled: '已触发发送速率限制。',
			unavailable: '暂时无法获取提交限制。请您稍后再试。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'Grenzwerte für JMAP EmailSubmission/set',
			recipientFanoutCap: 'Maximale Empfängerzahl pro Nachricht',
			senderIdentityMismatchRefusals: 'Ablehnungen wegen abweichender Absenderidentität',
			futureSendTtlBlocks: 'Blockierte Versandaufträge wegen Überschreitung der Zeitgrenze (TTL)',
			velocityThrottleHits: 'Überschreitungen der zulässigen Senderate',
			quiet: 'Keine Ablehnungen oder Drosselungen gemeldet.',
			refused: 'Einige Versandaufträge wurden abgelehnt.',
			throttled: 'Die zulässige Senderate wurde erreicht.',
			unavailable: 'Die Grenzwerte sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren',
			pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(report: SubmissionRateGuardReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Check ownership at each read. An earlier getter can remove a later field.
			const read = (key: keyof SubmissionRateGuardReport) => Object.hasOwn(report, key) ? report[key] : NaN;
			const view = {
				recipientFanoutCap: read('recipientFanoutCap'),
				senderIdentityMismatchRefusals: read('senderIdentityMismatchRefusals'),
				futureSendTtlBlocks: read('futureSendTtlBlocks'),
				velocityThrottleHits: read('velocityThrottleHits')
			};
			if (!metrics.every(key => Number.isSafeInteger(view[key]) && view[key] >= 0)) return null;
			return view.recipientFanoutCap > 0 ? view : null;
		} catch {
			return null;
		}
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the report and its action. */
		report: SubmissionRateGuardReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const refused = $derived(view && (view.senderIdentityMismatchRefusals > 0 || view.futureSendTtlBlocks > 0));
	const throttled = $derived(view && view.velocityThrottleHits > 0);
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		!refused && !throttled && copy.quiet,
		refused && copy.refused,
		throttled && copy.throttled,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback on report or callback replacement, before removing a focused button.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="submission-rate" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || refused || throttled || phase === 'failed'}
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
	.submission-rate {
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
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	dl > div {
		border-block-start: 1px solid var(--border-default);
		padding-block: var(--space-2);
	}
	dd {
		margin-inline-start: auto;
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-lg);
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
	.refresh-spinner { display: inline-flex; }
	.submission-rate :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.submission-rate :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.submission-rate :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.submission-rate :global(button.sj-btn) { border-color: var(--text-caption); }
		.submission-rate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.submission-rate :global(button.sj-btn[aria-disabled='true']),
		.submission-rate :global(button.sj-btn[aria-disabled='true']:hover),
		.submission-rate :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .submission-rate :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.submission-rate, .submission-rate :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.submission-rate, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.submission-rate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.submission-rate :global(button.sj-btn[aria-disabled='true']),
		.submission-rate :global(button.sj-btn[aria-disabled='true']:hover),
		.submission-rate :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .submission-rate :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
