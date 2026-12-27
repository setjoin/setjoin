<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['authorizedFlows', 'killSwitchDenials', 'slowDownThrottles', 'replayCodeBlocks'] as const;

	/** Server-authorized aggregate counts only. Never pass codes or identifiers. */
	export type OauthDeviceCodeCapReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OauthDeviceCodeCapReport | null) {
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
		title: 'OAuth 2.0 device authorization (RFC 8628)',
		authorizedFlows: 'Authorized flows',
		killSwitchDenials: 'Kill switch denials',
		slowDownThrottles: 'Throttled polls (slow_down)',
		replayCodeBlocks: 'Blocked device code replays',
		warnings: {
			killSwitchDenials: 'The kill switch denied device authorization requests.',
			slowDownThrottles: 'Clients were asked to poll less often (slow_down).',
			replayCodeBlocks: 'Attempts to reuse device codes were blocked.'
		},
		quiet: 'No denials, throttling or replay blocks reported.',
		unavailable: 'Device authorization counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OAuth 2.0 设备授权（RFC 8628）',
			authorizedFlows: '授权成功次数',
			killSwitchDenials: '因紧急停用而拒绝的请求数',
			slowDownThrottles: '轮询限流次数（slow_down）',
			replayCodeBlocks: '设备码重放拦截次数',
			warnings: {
				killSwitchDenials: '紧急停用开关已拒绝设备授权请求。',
				slowDownThrottles: '已要求客户端降低轮询频率（slow_down）。',
				replayCodeBlocks: '已拦截重复使用设备码的请求。'
			},
			quiet: '未报告请求拒绝、轮询限流或重放拦截。',
			unavailable: '暂时无法获取设备授权统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'OAuth 2.0 – Geräteautorisierung (RFC 8628)',
			authorizedFlows: 'Autorisierte Vorgänge',
			killSwitchDenials: 'Ablehnungen durch den Notausschalter',
			slowDownThrottles: 'Gedrosselte Abfragen (slow_down)',
			replayCodeBlocks: 'Blockierte Wiederverwendungen von Gerätecodes',
			warnings: {
				killSwitchDenials: 'Der Notausschalter hat Anfragen zur Geräteautorisierung abgewiesen.',
				slowDownThrottles: 'Clients wurden aufgefordert, seltener abzufragen (slow_down).',
				replayCodeBlocks: 'Die erneute Nutzung von Gerätecodes wurde blockiert.'
			},
			quiet: 'Keine Ablehnungen, Drosselungen oder blockierten Wiederverwendungen gemeldet.',
			unavailable: 'Die Zählerstände zur Geräteautorisierung sind nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its refresh action. */
		report: OauthDeviceCodeCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const rows = $derived(snapshot(report));
	const displayRows = $derived(rows?.map(({ key, count }) => ({
		key,
		label: copy[key],
		value: formatNumber(count).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
	})));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'authorizedFlows' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);

	// A late completion can only update the report and callback pair that started it.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const request = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const parts = warnings.length ? [...warnings] : [copy.quiet];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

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

<section class="oauth-device-code" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="device-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="device-dot" class:device-warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if displayRows}
		<dl>
			{#each displayRows as { key, label, value } (key)}
				<div>
					<dt>{label}</dt>
					<dd><bdi dir="auto">{value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.oauth-device-code {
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
	.device-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.device-warning { background: var(--warning-solid); }
	.device-spinner { display: inline-flex; }
	.oauth-device-code :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oauth-device-code :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oauth-device-code :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oauth-device-code :global(button.sj-btn) { border-color: var(--text-caption); }
		.oauth-device-code :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oauth-device-code :global(button.sj-btn[aria-disabled='true']),
		.oauth-device-code :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-device-code :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oauth-device-code :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oauth-device-code, .oauth-device-code :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oauth-device-code, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.device-dot { border: 1px solid CanvasText; }
		.oauth-device-code :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oauth-device-code :global(button.sj-btn[aria-disabled='true']),
		.oauth-device-code :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-device-code :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oauth-device-code :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
