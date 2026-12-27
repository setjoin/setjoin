<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'consumedUris', 'replayDenials', 'ttlExpiredEvictions', 'revokedClientLatches'
	] as const;

	/** Authorized aggregate counts only. The server owns URI consumption, expiry and revocation. */
	export type OauthParRequestUriReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OauthParRequestUriReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				// A getter may remove a later property. Check ownership immediately before each read.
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
		title: 'OAuth PAR request_uri (RFC 9126)',
		consumedUris: { label: 'Consumed request URIs' },
		replayDenials: {
			label: 'Replay denials',
			warning: 'Attempts to reuse consumed request URIs were denied.'
		},
		ttlExpiredEvictions: {
			label: 'Evictions after TTL expiry',
			warning: 'Expired request URIs were removed.'
		},
		revokedClientLatches: {
			label: 'Revoked-client latches',
			warning: 'Revoked clients remain blocked.'
		},
		quiet: 'No replay denials, expiry evictions or revoked-client latches reported.',
		unavailable: 'PAR counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OAuth PAR 请求 URI（request_uri，RFC 9126）',
			consumedUris: { label: '已使用的请求 URI 数' },
			replayDenials: {
				label: '拒绝重放的次数',
				warning: '已拒绝重复使用请求 URI 的尝试。'
			},
			ttlExpiredEvictions: {
				label: '超过有效期（TTL）后清除的请求 URI 数',
				warning: '已清除过期的请求 URI。'
			},
			revokedClientLatches: {
				label: '因撤销而持续锁定的客户端数',
				warning: '已撤销的客户端仍处于锁定状态。'
			},
			quiet: '未报告重放拒绝、过期 URI 清除或已撤销客户端锁定事件。',
			unavailable: '暂时无法获取 PAR 统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'OAuth PAR – Anfrage-URIs (request_uri, RFC 9126)',
			consumedUris: { label: 'Eingelöste Anfrage-URIs' },
			replayDenials: {
				label: 'Abgelehnte Wiederholungen',
				warning: 'Die erneute Nutzung bereits eingelöster Anfrage-URIs wurde abgelehnt.'
			},
			ttlExpiredEvictions: {
				label: 'Nach Ablauf der Gültigkeitsdauer (TTL) entfernte URIs',
				warning: 'Abgelaufene Anfrage-URIs wurden entfernt.'
			},
			revokedClientLatches: {
				label: 'Dauerhafte Sperren für widerrufene Clients',
				warning: 'Widerrufene Clients bleiben gesperrt.'
			},
			quiet: 'Keine abgelehnten Wiederholungen, entfernten URIs oder gesperrten Clients gemeldet.',
			unavailable: 'Die PAR-Zählerstände sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: OauthParRequestUriReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'consumedUris' && count > 0 ? [copy[key].warning] : []
	) ?? []);

	// Each report and handler pair owns its feedback, including after a handler is reinstated.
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
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!request && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="oauth-par-request-uri" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="par-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="par-dot" class:par-warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.oauth-par-request-uri {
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
	.par-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.par-warning { background: var(--warning-solid); }
	.par-spinner { display: inline-flex; }
	.oauth-par-request-uri :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oauth-par-request-uri :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oauth-par-request-uri :global(button.sj-btn) { border-color: var(--text-caption); }
		.oauth-par-request-uri :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']),
		.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oauth-par-request-uri :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oauth-par-request-uri, .oauth-par-request-uri :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oauth-par-request-uri, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.par-dot { border: 1px solid CanvasText; }
		.oauth-par-request-uri :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']),
		.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-par-request-uri :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oauth-par-request-uri :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
