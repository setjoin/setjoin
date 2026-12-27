<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'openRelayDenials', 'unacceptedDomainRefusals', 'partnerTlsDowngrades', 'sourceRoutingBlocks'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized event counts for one scope. Only the server decides whether to relay mail. */
	export type MailRelayPolicyReport = Readonly<Record<Field, number>>;

	function snapshot(report: MailRelayPolicyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { field: Field; count: number }[] = [];
			for (const field of fields) {
				// An earlier getter can remove a later field. Never read through the prototype.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ field, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SMTP relay policy',
		openRelayDenials: 'Open relay attempts denied',
		unacceptedDomainRefusals: 'Refusals for unaccepted domains',
		partnerTlsDowngrades: 'TLS downgrades on partner connections',
		sourceRoutingBlocks: 'Source routing attempts blocked',
		quiet: 'No relay refusals or TLS downgrades reported.',
		refused: 'SMTP relay attempts were blocked.',
		tls: 'Check the TLS requirements for partner connections.',
		unavailable: 'Relay policy status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP 中继策略',
			openRelayDenials: '拒绝开放中继的次数',
			unacceptedDomainRefusals: '因收件域不在接受范围内而拒绝的次数',
			partnerTlsDowngrades: '合作伙伴连接的 TLS 降级次数',
			sourceRoutingBlocks: '阻止源路由的次数',
			quiet: '未报告中继拒绝或 TLS 降级事件。',
			refused: '已阻止 SMTP 中继请求。',
			tls: '请您检查合作伙伴连接的 TLS 要求。',
			unavailable: '暂时无法获取中继策略状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'SMTP-Relay-Richtlinie',
			openRelayDenials: 'Abgelehnte Open-Relay-Versuche',
			unacceptedDomainRefusals: 'Ablehnungen wegen nicht akzeptierter Domänen',
			partnerTlsDowngrades: 'TLS-Downgrades bei Partnerverbindungen',
			sourceRoutingBlocks: 'Blockierte Source-Routing-Versuche',
			quiet: 'Keine Relay-Ablehnungen oder TLS-Downgrades gemeldet.',
			refused: 'SMTP-Relay-Versuche wurden blockiert.',
			tls: 'Prüfen Sie die TLS-Anforderungen für Partnerverbindungen.',
			unavailable: 'Der Status der Relay-Richtlinie ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		report: MailRelayPolicyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const refused = $derived(rows?.some(row => row.field !== 'partnerTlsDowngrades' && row.count > 0));
	const downgrade = $derived(rows?.some(row => row.field === 'partnerTlsDowngrades' && row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows ? [
		!refused && !downgrade && copy.quiet,
		refused && copy.refused,
		downgrade && copy.tls,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback on report or callback replacement, before a focused action disappears.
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

<section class="mail-relay" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}
							<Spinner size={16} label={copy.pending} />
						{:else}
							<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
						{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!rows || refused || downgrade || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { field, count } (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.mail-relay {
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
	.refresh-icon { display: inline-flex; flex: none; }
	.mail-relay :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.mail-relay :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mail-relay :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mail-relay :global(button.sj-btn) { border-color: var(--border-active); }
		.mail-relay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mail-relay :global(button.sj-btn[aria-disabled='true']),
		.mail-relay :global(button.sj-btn[aria-disabled='true']:hover),
		.mail-relay :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mail-relay :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mail-relay, .mail-relay :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mail-relay, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mail-relay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mail-relay :global(button.sj-btn[aria-disabled='true']),
		.mail-relay :global(button.sj-btn[aria-disabled='true']:hover),
		.mail-relay :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mail-relay :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
