<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'referralChaseBlocks', 'crossForestDowngradeDenials', 'privateIpSsrfRejections', 'latchedConnectorSuspensions'
	] as const;

	/** Authorized event counts and current suspensions. Only the server can lift a suspension. */
	export type ReferralChaseBlockReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: ReferralChaseBlockReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowed field once. Never enumerate or spread directory data.
			const rows = [];
			let blocked = false;
			let suspended = false;
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (key === 'latchedConnectorSuspensions') suspended = n > 0;
				else if (n > 0) blocked = true;
			}
			return { rows, blocked, suspended };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'LDAP referral protection',
		referralChaseBlocks: 'Blocked attempts to follow referrals',
		crossForestDowngradeDenials: 'Cross-forest downgrades denied',
		privateIpSsrfRejections: 'Private IP requests rejected by SSRF protection',
		latchedConnectorSuspensions: 'Connectors still suspended',
		blocked: 'LDAP referrals were blocked.',
		suspended: 'Connector suspensions remain in effect.',
		clear: 'No blocks or suspensions reported.',
		unavailable: 'LDAP referral counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'LDAP 转介防护',
			referralChaseBlocks: '已阻止的转介跟踪次数',
			crossForestDowngradeDenials: '已拒绝的跨林降级次数',
			privateIpSsrfRejections: 'SSRF 防护拒绝的私有 IP 请求数',
			latchedConnectorSuspensions: '仍处于暂停状态的连接器数',
			blocked: '已阻止 LDAP 转介。',
			suspended: '连接器暂停措施仍然生效。',
			clear: '未报告阻止事件或暂停的连接器。',
			unavailable: '暂时无法获取 LDAP 转介统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Schutz bei LDAP-Verweisen',
			referralChaseBlocks: 'Blockierte Versuche, Verweisen zu folgen',
			crossForestDowngradeDenials: 'Abgelehnte Downgrades zwischen Gesamtstrukturen',
			privateIpSsrfRejections: 'Vom SSRF-Schutz abgelehnte Anfragen an private IP-Adressen',
			latchedConnectorSuspensions: 'Weiterhin gesperrte Konnektoren',
			blocked: 'LDAP-Verweise wurden blockiert.',
			suspended: 'Konnektorsperren bleiben aktiv.',
			clear: 'Keine blockierten Verweise oder gesperrten Konnektoren gemeldet.',
			unavailable: 'Die Zahlen zu LDAP-Verweisen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: ReferralChaseBlockReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.blocked && copy.blocked,
		view.suspended && copy.suspended,
		!view.blocked && !view.suspended && copy.clear,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="referral-blocks" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="referral-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="referral-dot" class:warning={!view || view.blocked || view.suspended || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.referral-blocks {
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
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.referral-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.referral-dot.warning { background: var(--warning-solid); }
	.referral-spinner { display: inline-flex; }
	.referral-blocks :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.referral-blocks :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.referral-blocks :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.referral-blocks :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.referral-blocks :global(button.sj-btn[aria-disabled='true']),
		.referral-blocks :global(button.sj-btn[aria-disabled='true']:hover),
		.referral-blocks :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .referral-blocks :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.referral-blocks, .referral-blocks :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.referral-blocks, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.referral-dot { border: 1px solid CanvasText; }
		.referral-blocks :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.referral-blocks :global(button.sj-btn[aria-disabled='true']),
		.referral-blocks :global(button.sj-btn[aria-disabled='true']:hover),
		.referral-blocks :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .referral-blocks :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
