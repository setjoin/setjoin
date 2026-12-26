<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const tiers = ['off', 'internal', 'allowlist', 'on'] as const;
	const metrics = ['maxHops', 'externalRefusals', 'hopLimitRefusals', 'cycleRefusals', 'adminOverrides'] as const;

	/** Effective policy and aggregate events only. The parent resolves rule precedence. */
	export type AutoForwardLoopReport = Readonly<{
		tier: (typeof tiers)[number];
		/** Inclusive forwarding limit from the mailbox auto-forward gate. */
		maxHops: number;
		externalRefusals: number;
		hopLimitRefusals: number;
		cycleRefusals: number;
		adminOverrides: number;
	}>;

	function snapshot(report: AutoForwardLoopReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !Object.hasOwn(report, 'tier') || !metrics.every(key => Object.hasOwn(report, key))) return null;
		const { tier } = report;
		if (!tiers.includes(tier)) return null;
		// Never enumerate the source or pass through destinations, trace entries or rule text.
		const rows = metrics.map(key => ({ key, n: report[key] }));
		if (rows.some(({ key, n }) => !Number.isSafeInteger(n)
			|| (key === 'maxHops' ? n < 1 || n > 10 : n < 0))) return null;
		return { tier, rows, overridden: rows.some(row => row.key === 'adminOverrides' && row.n > 0) };
	}

	const en = {
		title: 'Automatic forwarding',
		off: 'Automatic forwarding is disabled for all domains.',
		internal: 'Only internal forwarding is allowed. External forwarding is blocked.',
		allowlist: 'External forwarding is limited to approved domains.',
		on: 'The policy allows forwarding to all external domains.',
		maxHops: 'Maximum hops', externalRefusals: 'External forwards blocked by policy',
		hopLimitRefusals: 'Forwards blocked at the hop limit', cycleRefusals: 'Forwards blocked by cycle detection',
		adminOverrides: 'Admin overrides',
		precedence: 'Admin policy took precedence over user forwarding rules.',
		review: 'Please review the affected rules.',
		unavailable: 'Forwarding status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '自动转发',
			off: '已禁止向所有域自动转发邮件。',
			internal: '仅允许内部转发，禁止向外部域转发邮件。',
			allowlist: '仅允许向已批准的外部域转发邮件。',
			on: '策略允许向所有外部域转发邮件。',
			maxHops: '最大跳数', externalRefusals: '策略拦截的外部转发次数',
			hopLimitRefusals: '达到跳数上限而拦截的转发次数', cycleRefusals: '检测到循环而拦截的转发次数',
			adminOverrides: '管理员策略覆盖次数',
			precedence: '管理员策略已优先于用户转发规则生效。',
			review: '请您检查受影响的规则。',
			unavailable: '暂时无法获取转发状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…',
			failed: '无法刷新转发状态。请您重试。'
		},
		de: {
			title: 'Automatische Weiterleitung',
			off: 'Die automatische Weiterleitung ist für alle Domänen deaktiviert.',
			internal: 'Nur interne Weiterleitungen sind erlaubt. Externe Weiterleitungen sind gesperrt.',
			allowlist: 'Externe Weiterleitungen sind nur an genehmigte Domänen erlaubt.',
			on: 'Die Richtlinie erlaubt Weiterleitungen an alle externen Domänen.',
			maxHops: 'Maximale Anzahl der Weiterleitungsschritte',
			externalRefusals: 'Durch die Richtlinie blockierte externe Weiterleitungen',
			hopLimitRefusals: 'Wegen des Schrittlimits blockierte Weiterleitungen',
			cycleRefusals: 'Wegen einer Schleife blockierte Weiterleitungen',
			adminOverrides: 'Eingriffe durch die Administratorrichtlinie',
			precedence: 'Die Administratorrichtlinie hatte Vorrang vor den Weiterleitungsregeln der Benutzer.',
			review: 'Prüfen Sie die betroffenen Regeln.',
			unavailable: 'Der Weiterleitungsstatus ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the snapshot on scope changes. Null withdraws both data and actions. */
		report: AutoForwardLoopReport | null;
		/** Publish a new report on success and reject on failure. */
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const separator = $derived($locale === 'zh' ? '' : ' ');
	const view = $derived(snapshot(report));
	const rows = $derived(view?.rows.map(({ key, n }) => ({
		key, label: copy[key], value: formatNumber(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
	})));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'failed' | null>(null);
	const busy = $derived(phase === 'pending');
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A replacement report or callback retires the previous request, even for equal counts.
		phase = null;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = null;
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="auto-forward" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" aria-atomic="true" id="{uid}-status" class:auto-forward-warning={!view || phase === 'failed'}>
		{view ? copy[view.tier] : copy.unavailable}{phase ? separator + copy[phase] : ''}
	</p>
	{#if view && rows}
		{#if view.overridden}
			<p role="alert">{copy.precedence}{separator}{copy.review}</p>
		{/if}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.auto-forward {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	[role='status']::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-2);
		background: var(--info-solid);
	}
	.auto-forward-warning::before { background: var(--warning-solid); }
	[role='alert'] {
		padding-inline-start: var(--space-3);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		font-weight: var(--weight-medium);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl > div {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: var(--space-1);
		min-width: 0;
	}
	dt { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.auto-forward :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.auto-forward :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.auto-forward :global(button.sj-btn) { border-color: var(--text-caption); }
		.auto-forward :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.auto-forward :global(button.sj-btn[aria-disabled='true']),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:hover),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:active) {
			cursor: wait;
			background: var(--surface-disabled);
			border-color: var(--border-disabled);
			color: var(--text-secondary);
		}
		h2:focus, .auto-forward :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid var(--accent);
			outline-offset: var(--space-0-5);
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.auto-forward, .auto-forward :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.auto-forward, dt { color: CanvasText; }
		dl, [role='alert'] { border-color: CanvasText; }
		[role='status']::before { border: 1px solid CanvasText; }
		.auto-forward :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.auto-forward :global(button.sj-btn[aria-disabled='true']),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:hover),
		.auto-forward :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .auto-forward :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
