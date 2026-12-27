<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const incidents = ['openRedirectBlocks', 'replayDenials', 'revokedSpLatches'] as const;
	const fields = ['verifiedLogins', ...incidents] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. Never pass RelayState values or provider details. */
	export type SamlRelayStatePinReport = Readonly<Record<Field, number>>;

	function snapshot(report: SamlRelayStatePinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SAML 2.0 RelayState pinning',
		verifiedLogins: 'Verified logins',
		openRedirectBlocks: 'Open redirects blocked',
		replayDenials: 'Replay attempts denied',
		revokedSpLatches: 'Revoked service providers still blocked',
		warnings: {
			openRedirectBlocks: 'Redirects to unapproved destinations were blocked.',
			replayDenials: 'Attempts to reuse RelayState were denied.',
			revokedSpLatches: 'Revoked service providers remain blocked.'
		},
		empty: 'No logins or RelayState incidents were reported.',
		clear: 'No RelayState incidents were reported.',
		unavailable: 'RelayState counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SAML 2.0 RelayState 绑定',
			verifiedLogins: '已验证的登录次数',
			openRedirectBlocks: '已拦截的开放重定向次数',
			replayDenials: '已拒绝的重放次数',
			revokedSpLatches: '仍被阻止的已撤销服务提供商数',
			warnings: {
				openRedirectBlocks: '已拦截指向未经批准的目标的重定向。',
				replayDenials: '已拒绝重复使用 RelayState 的请求。',
				revokedSpLatches: '已撤销的服务提供商仍被阻止。'
			},
			empty: '未报告登录或 RelayState 异常。',
			clear: '未报告 RelayState 异常。',
			unavailable: '暂时无法获取 RelayState 统计。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新统计。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'RelayState-Bindung für SAML 2.0',
			verifiedLogins: 'Verifizierte Anmeldungen',
			openRedirectBlocks: 'Blockierte offene Weiterleitungen',
			replayDenials: 'Abgelehnte Replay-Versuche',
			revokedSpLatches: 'Weiterhin gesperrte Dienstanbieter nach Widerruf',
			warnings: {
				openRedirectBlocks: 'Weiterleitungen an nicht genehmigte Ziele wurden blockiert.',
				replayDenials: 'Versuche, RelayState erneut zu verwenden, wurden abgewiesen.',
				revokedSpLatches: 'Dienstanbieter bleiben nach dem Widerruf gesperrt.'
			},
			empty: 'Keine Anmeldungen oder RelayState-Vorfälle gemeldet.',
			clear: 'Keine RelayState-Vorfälle gemeldet.',
			unavailable: 'Die RelayState-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on session or scope changes. Null withdraws both counts and refresh. */
		report: SamlRelayStatePinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(incidents.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.verifiedLogins ? copy.clear : copy.empty];
		return [...notices, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its report or callback, before removing a focused action.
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

<section class="saml-relay-state-pin" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!counts || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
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
	.saml-relay-state-pin {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.saml-relay-state-pin :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.saml-relay-state-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.saml-relay-state-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']),
		.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .saml-relay-state-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.saml-relay-state-pin, .saml-relay-state-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.saml-relay-state-pin, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.saml-relay-state-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']),
		.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.saml-relay-state-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .saml-relay-state-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
