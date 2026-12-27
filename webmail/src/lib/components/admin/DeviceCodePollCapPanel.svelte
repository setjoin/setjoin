<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['admittedPolls', 'slowDownBackoffs', 'maxPollRefusals', 'replayBlocks'] as const;

	/** Authorized totals only. Replay blocks cover both expired and already consumed grants. */
	export type DeviceCodePollCapReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: DeviceCodePollCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				// A getter can remove a later field. Never fall back to an inherited count.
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
		title: 'OAuth 2.0 device authorization polling (RFC 8628)',
		admittedPolls: 'Admitted polls',
		slowDownBackoffs: 'Backoffs (slow_down)',
		maxPollRefusals: 'Refusals at the poll limit',
		replayBlocks: 'Blocked replays of expired or consumed codes',
		warnings: {
			slowDownBackoffs: 'Clients were asked to poll less often (slow_down).',
			maxPollRefusals: 'Polls were refused because the limit was reached.',
			replayBlocks: 'Attempts to reuse expired or consumed codes were blocked.'
		},
		quiet: 'No backoffs, refusals or replay blocks reported.',
		unavailable: 'Polling counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OAuth 2.0 设备授权轮询（RFC 8628）',
			admittedPolls: '允许的轮询次数',
			slowDownBackoffs: '要求降低轮询频率的次数（slow_down）',
			maxPollRefusals: '因达到轮询次数上限而拒绝的请求数',
			replayBlocks: '已过期或已使用的设备码重放拦截次数',
			warnings: {
				slowDownBackoffs: '已要求客户端降低轮询频率（slow_down）。',
				maxPollRefusals: '部分请求因达到轮询次数上限而被拒绝。',
				replayBlocks: '已拦截针对过期或已用设备码的重放请求。'
			},
			quiet: '未报告轮询退避、请求拒绝或重放拦截。',
			unavailable: '暂时无法获取轮询统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'OAuth 2.0 – Abfragen zur Geräteautorisierung (RFC 8628)',
			admittedPolls: 'Zugelassene Abfragen',
			slowDownBackoffs: 'Aufforderungen zu längeren Abständen (slow_down)',
			maxPollRefusals: 'Wegen des Abfragelimits abgelehnte Anfragen',
			replayBlocks: 'Blockierte Wiederverwendungen abgelaufener oder bereits genutzter Codes',
			warnings: {
				slowDownBackoffs: 'Clients wurden aufgefordert, seltener abzufragen (slow_down).',
				maxPollRefusals: 'Abfragen wurden abgelehnt, weil das Limit erreicht war.',
				replayBlocks: 'Die erneute Nutzung abgelaufener oder bereits genutzter Codes wurde blockiert.'
			},
			quiet: 'Keine Verzögerungen, Ablehnungen oder blockierten Wiederverwendungen gemeldet.',
			unavailable: 'Die Abfragezahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zählerstände aktualisieren',
			pending: 'Zählerstände werden aktualisiert…',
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
		report: DeviceCodePollCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedPolls' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);

	// A late completion can only update the report and callback pair that started it.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const request = $derived(rows && typeof onRefresh === 'function' ? new Refresh(onRefresh) : null);
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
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

<section class="device-poll" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="poll-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="poll-dot" class:poll-warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.device-poll {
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
	.poll-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.poll-warning { background: var(--warning-solid); }
	.poll-spinner { display: inline-flex; }
	.device-poll :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.device-poll :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.device-poll :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.device-poll :global(button.sj-btn) { border-color: var(--text-caption); }
		.device-poll :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.device-poll :global(button.sj-btn[aria-disabled='true']),
		.device-poll :global(button.sj-btn[aria-disabled='true']:hover),
		.device-poll :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .device-poll :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.device-poll, .device-poll :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.device-poll, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.poll-dot { border: 1px solid CanvasText; }
		.device-poll :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.device-poll :global(button.sj-btn[aria-disabled='true']),
		.device-poll :global(button.sj-btn[aria-disabled='true']:hover),
		.device-poll :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .device-poll :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
