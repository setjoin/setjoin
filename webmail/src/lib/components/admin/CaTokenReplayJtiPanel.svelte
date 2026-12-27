<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['freshTokensAdmitted', 'replayBlocks', 'skewDenials', 'revokedSessionLatches'] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. Only the server evaluates tokens and revokes sessions. */
	export type CaTokenReplayJtiReport = Readonly<Record<Field, number>>;

	function snapshot(report: CaTokenReplayJtiReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter for an earlier count may have removed this own property.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Conditional Access token replay protection (JTI)',
		freshTokensAdmitted: 'Fresh tokens admitted',
		replayBlocks: 'Blocked token replays',
		skewDenials: 'Clock skew denials',
		revokedSessionLatches: 'Revoked sessions still blocked',
		replay: 'Attempts to reuse token IDs were blocked.',
		skew: 'Requests exceeded the allowed clock skew.',
		revoked: 'Revoked sessions remain blocked.',
		clear: 'No replays, clock skew denials or revoked sessions reported.',
		empty: 'No token activity reported.',
		unavailable: 'Token replay counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '条件访问令牌防重放保护（JTI）',
			freshTokensAdmitted: '首次使用且获准通过的令牌数',
			replayBlocks: '令牌重放拦截次数',
			skewDenials: '因时钟偏差而拒绝的请求数',
			revokedSessionLatches: '仍被阻止的已撤销会话数',
			replay: '已拦截重复使用令牌 ID 的请求。',
			skew: '部分请求的时钟偏差超出允许范围。',
			revoked: '已撤销的会话仍被阻止。',
			clear: '未报告令牌重放、因时钟偏差而拒绝的请求或已撤销的会话。',
			empty: '暂无令牌活动记录。',
			unavailable: '暂时无法获取令牌防重放统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Schutz vor Token-Replay beim bedingten Zugriff (JTI)',
			freshTokensAdmitted: 'Erstmals akzeptierte Token',
			replayBlocks: 'Blockierte Replay-Versuche',
			skewDenials: 'Ablehnungen wegen Zeitabweichung',
			revokedSessionLatches: 'Weiterhin gesperrte widerrufene Sitzungen',
			replay: 'Die erneute Verwendung von Token-IDs wurde blockiert.',
			skew: 'Bei einigen Anfragen war die Zeitabweichung zu groß.',
			revoked: 'Widerrufene Sitzungen bleiben gesperrt.',
			clear: 'Keine Replay-Versuche, Ablehnungen wegen Zeitabweichung oder widerrufenen Sitzungen gemeldet.',
			empty: 'Keine Tokenaktivität gemeldet.',
			unavailable: 'Die Statistik zum Replay-Schutz ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws both counts and refresh. */
		report: CaTokenReplayJtiReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));

	// A late completion can only change the phase of its original report and callback.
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
	const critical = $derived(!!counts?.revokedSessionLatches);
	const warning = $derived(!critical && (
		!counts || counts.replayBlocks > 0 || counts.skewDenials > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.replayBlocks) notices.push(copy.replay);
		if (counts.skewDenials) notices.push(copy.skew);
		if (counts.revokedSessionLatches) notices.push(copy.revoked);
		if (!notices.length) notices.push(counts.freshTokensAdmitted ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return copy.numbers.format(n)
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

<section class="ca-token-replay-jti" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
		<span class="dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ca-token-replay-jti {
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
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.spinner { display: inline-flex; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning, .critical { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	.critical .dot { background: var(--danger-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; gap: var(--space-1); }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.ca-token-replay-jti :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--text-caption);
	}
	.ca-token-replay-jti :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ca-token-replay-jti :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']),
		.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ca-token-replay-jti :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ca-token-replay-jti, .ca-token-replay-jti :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ca-token-replay-jti, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.ca-token-replay-jti :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']),
		.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-token-replay-jti :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ca-token-replay-jti :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
