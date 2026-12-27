<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedSubscriptions', 'ssrfBlockedTargets', 'capLimitDenials', 'compromisedAccountLatches'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals only. The parent owns the scope and must replace or withdraw the report on change. */
	export type JmapPushSubscriptionPinReport = Readonly<Record<Metric, number>>;

	function snapshot(report: JmapPushSubscriptionPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can remove a later counter. Never inspect unrelated fields.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'JMAP PushSubscription callback pinning',
		verifiedSubscriptions: 'Verified subscriptions',
		ssrfBlockedTargets: 'Callback targets blocked by SSRF protection',
		capLimitDenials: 'Requests denied at the subscription limit',
		compromisedAccountLatches: 'Compromised accounts still blocked',
		empty: 'No verified subscriptions, blocks or denials reported.',
		quiet: 'No blocks or denials reported.',
		warnings: {
			ssrfBlockedTargets: 'SSRF protection blocked unsafe callback targets.',
			capLimitDenials: 'Requests were denied because the subscription limit was reached.',
			compromisedAccountLatches: 'Push delivery remains blocked for compromised accounts.'
		},
		unavailable: 'Push subscription counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JMAP PushSubscription 回调目标绑定',
			verifiedSubscriptions: '已验证的订阅数',
			ssrfBlockedTargets: 'SSRF 防护拦截的回调目标数',
			capLimitDenials: '因达到订阅上限而被拒绝的请求数',
			compromisedAccountLatches: '仍被禁止接收推送的受损账户数',
			empty: '暂无已验证的订阅，也未报告拦截或拒绝情况。',
			quiet: '未报告拦截或拒绝情况。',
			warnings: {
				ssrfBlockedTargets: 'SSRF 防护已拦截不安全的回调目标。',
				capLimitDenials: '部分请求因达到订阅上限而被拒绝。',
				compromisedAccountLatches: '受损账户仍无法接收推送。'
			},
			unavailable: '暂时无法获取推送订阅统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'JMAP PushSubscription – Bindung der Rückrufziele',
			verifiedSubscriptions: 'Verifizierte Abonnements',
			ssrfBlockedTargets: 'Vom SSRF-Schutz blockierte Rückrufziele',
			capLimitDenials: 'Wegen des Abonnementlimits abgelehnte Anfragen',
			compromisedAccountLatches: 'Weiterhin gesperrte kompromittierte Konten',
			empty: 'Keine verifizierten Abonnements, Sperren oder Ablehnungen gemeldet.',
			quiet: 'Keine Sperren oder Ablehnungen gemeldet.',
			warnings: {
				ssrfBlockedTargets: 'Der SSRF-Schutz hat unsichere Rückrufziele blockiert.',
				capLimitDenials: 'Anfragen wurden abgelehnt, weil das Abonnementlimit erreicht war.',
				compromisedAccountLatches: 'Die Push-Zustellung bleibt für kompromittierte Konten gesperrt.'
			},
			unavailable: 'Die Abonnementstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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

	type Refresh = () => void | Promise<void>;
	let { report, onRefresh }: {
		report: JmapPushSubscriptionPinReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));

	// Each report and callback pair owns its own pending state, even if an old request settles later.
	class RefreshAction {
		readonly run: Refresh;
		phase = $state<'pending' | 'requested' | 'failed'>();

		constructor(run: Refresh) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new RefreshAction(run) : null;
	});
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedSubscriptions' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const space = $locale === "zh" ? "" : " ";
		const summary = warnings.join(space) || (rows.some(row => row.count > 0) ? copy.quiet : copy.empty);
		return phase ? summary + space + copy[phase] : summary;
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Move focus before removing the active button so it blurs while connected.
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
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

<section class="jmap-push-subscription-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!rows || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key]}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.jmap-push-subscription-pin {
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
	header {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; flex: none; }
	.jmap-push-subscription-pin :global(button.sj-btn) {
		box-shadow: none;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.jmap-push-subscription-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.jmap-push-subscription-pin :global(button.sj-btn) { border-color: var(--border-active); }
		.jmap-push-subscription-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']),
		.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .jmap-push-subscription-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.jmap-push-subscription-pin, .jmap-push-subscription-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.jmap-push-subscription-pin, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.jmap-push-subscription-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']),
		.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.jmap-push-subscription-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .jmap-push-subscription-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
