<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['allowedReplies', 'headerSuppressedSkips', 'cooldownDedupeBlocks', 'rateCapDenials'] as const;
	type Metric = (typeof metrics)[number];
	export type AutoReplyLoopReport = Readonly<Record<Metric, number>>;

	function snapshot(report: AutoReplyLoopReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Never enumerate message or rule metadata. A getter can remove a later own property.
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
		title: 'Auto-reply loop prevention (RFC 3834)',
		allowedReplies: 'Allowed replies',
		headerSuppressedSkips: 'Replies skipped due to message headers',
		cooldownDedupeBlocks: 'Duplicate replies blocked during cooldown',
		rateCapDenials: 'Replies denied by the rate limit',
		empty: 'No auto-reply activity reported.',
		quiet: 'No replies were suppressed.',
		headers: 'Message headers suppressed replies.',
		cooldown: 'The cooldown blocked duplicate replies.',
		rateLimit: 'The rate limit prevented replies.',
		unavailable: 'The auto-reply report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '自动回复循环防护（RFC 3834）',
			allowedReplies: '允许自动回复的次数',
			headerSuppressedSkips: '因邮件头而跳过回复的次数',
			cooldownDedupeBlocks: '冷却期内拦截重复回复的次数',
			rateCapDenials: '因速率限制而拒绝回复的次数',
			empty: '暂无自动回复记录。',
			quiet: '未拦截任何自动回复。',
			headers: '已根据邮件头跳过自动回复。',
			cooldown: '已在冷却期内拦截重复回复。',
			rateLimit: '已因速率限制拒绝自动回复。',
			unavailable: '暂时无法获取自动回复报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新报告。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Schleifenschutz für automatische Antworten (RFC 3834)',
			allowedReplies: 'Zugelassene Antworten',
			headerSuppressedSkips: 'Aufgrund von Kopfzeilen unterdrückte Antworten',
			cooldownDedupeBlocks: 'Während der Sperrfrist blockierte Mehrfachantworten',
			rateCapDenials: 'Wegen des Versandlimits abgelehnte Antworten',
			empty: 'Keine Aktivität bei automatischen Antworten gemeldet.',
			quiet: 'Keine Antworten wurden unterdrückt.',
			headers: 'Kopfzeilen haben Antworten unterdrückt.',
			cooldown: 'Die Sperrfrist hat Mehrfachantworten blockiert.',
			rateLimit: 'Das Versandlimit hat Antworten verhindert.',
			unavailable: 'Der Bericht zu automatischen Antworten ist nicht verfügbar.',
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
		report: AutoReplyLoopReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.headerSuppressedSkips ? copy.headers : '',
		view?.cooldownDedupeBlocks ? copy.cooldown : '',
		view?.rateCapDenials ? copy.rateLimit : ''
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
			findings.join(separator) || (view.allowedReplies ? copy.quiet : copy.empty),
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

<section class="auto-reply-loop" lang={$locale} aria-labelledby="{uid}-title">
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
	.auto-reply-loop {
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
	.auto-reply-loop :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.auto-reply-loop :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.auto-reply-loop :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.auto-reply-loop :global(button.sj-btn) { border-color: var(--text-caption); }
		.auto-reply-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.auto-reply-loop :global(button.sj-btn[aria-disabled='true']),
		.auto-reply-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.auto-reply-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .auto-reply-loop :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.auto-reply-loop, .auto-reply-loop :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.auto-reply-loop, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.auto-reply-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.auto-reply-loop :global(button.sj-btn[aria-disabled='true']),
		.auto-reply-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.auto-reply-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .auto-reply-loop :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
