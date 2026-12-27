<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'boundAssertions', warning: null },
		{ key: 'bearerFallbackDenials', warning: 'fallback' },
		{ key: 'jtiReplayRefusals', warning: 'replay' },
		{ key: 'compromisedSessionLatches', warning: 'compromised' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. The server owns proof verification and session latches. */
	export type TokenProtectPopReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: TokenProtectPopReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (warning && n > 0) warnings.push(warning);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Sender-constrained tokens (DPoP/mTLS)',
		boundAssertions: 'Bound assertions',
		bearerFallbackDenials: 'Bearer fallback denials',
		jtiReplayRefusals: 'Blocked proof ID replays (jti)',
		compromisedSessionLatches: 'Compromised sessions still blocked',
		fallback: 'Fallback to bearer tokens was denied.',
		replay: 'Replayed proofs were rejected.',
		compromised: 'Compromised sessions remain blocked.',
		clear: 'No fallback denials, replays or compromised sessions reported.',
		unavailable: 'Token protection counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '发送方绑定令牌（DPoP/mTLS）',
			boundAssertions: '已绑定的断言数',
			bearerFallbackDenials: '拒绝回退到持有者令牌的次数',
			jtiReplayRefusals: '证明 ID 重放拦截次数（jti）',
			compromisedSessionLatches: '仍被锁定的受损会话数',
			fallback: '已拒绝回退到持有者令牌。',
			replay: '已拒绝重放的证明。',
			compromised: '受损会话仍处于锁定状态。',
			clear: '未报告回退被拒、证明重放或会话受损的情况。',
			unavailable: '暂时无法获取令牌保护统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Sendergebundene Token (DPoP/mTLS)',
			boundAssertions: 'Gebundene Assertions',
			bearerFallbackDenials: 'Abgelehnter Rückgriff auf Bearer-Token',
			jtiReplayRefusals: 'Blockierte Wiederverwendungen von Nachweis-IDs (jti)',
			compromisedSessionLatches: 'Weiterhin gesperrte kompromittierte Sitzungen',
			fallback: 'Der Rückgriff auf Bearer-Token wurde abgelehnt.',
			replay: 'Wiederverwendete Nachweise wurden abgelehnt.',
			compromised: 'Kompromittierte Sitzungen bleiben gesperrt.',
			clear: 'Keine abgelehnten Rückgriffe, Wiederverwendungen oder kompromittierten Sitzungen gemeldet.',
			unavailable: 'Die Statistik zum Tokenschutz ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: TokenProtectPopReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.warnings.map(key => copy[key]);
		if (!sentences.length) sentences.push(copy.clear);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/\p{White_Space}/gu, '')
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused button.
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="token-protect-pop" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="pop-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="pop-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.token-protect-pop {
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
	.pop-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.pop-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.pop-spinner { display: inline-flex; }
	.token-protect-pop :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.token-protect-pop :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.token-protect-pop :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.token-protect-pop :global(button.sj-btn) { border-color: var(--text-caption); }
		.token-protect-pop :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.token-protect-pop :global(button.sj-btn[aria-disabled='true']),
		.token-protect-pop :global(button.sj-btn[aria-disabled='true']:hover),
		.token-protect-pop :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .token-protect-pop :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.token-protect-pop, .token-protect-pop :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.token-protect-pop, p, dt { color: CanvasText; }
		.pop-dot { border: 1px solid CanvasText; }
		.token-protect-pop :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.token-protect-pop :global(button.sj-btn[aria-disabled='true']),
		.token-protect-pop :global(button.sj-btn[aria-disabled='true']:hover),
		.token-protect-pop :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .token-protect-pop :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
