<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedHops', 'scopeWideningBlocks', 'cycleRefusals', 'compromisedChainLatches'] as const;
	type Field = (typeof fields)[number];

	/** Authorized OBO totals only. Chain validation and terminal locks belong to the server. */
	export type AuthzDelegationChainCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuthzDelegationChainCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const field of fields) {
				// A getter can delete a later field and expose a prototype value.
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
		title: 'On-behalf-of (OBO) delegation chains',
		admittedHops: 'Admitted hops',
		scopeWideningBlocks: 'Blocked attempts to expand permissions',
		cycleRefusals: 'Refused delegation cycles',
		compromisedChainLatches: 'Locks on compromised chains',
		empty: 'No delegation activity reported.',
		quiet: 'No blocks, cycle refusals or chain locks reported.',
		scope: 'Requests for broader permissions were blocked.',
		cycle: 'Delegations that would create a cycle were refused.',
		latched: 'Compromised delegation chains remain locked.',
		unavailable: 'Delegation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '代表用户执行操作的委托链（OBO）',
			admittedHops: '允许的委托跳数',
			scopeWideningBlocks: '被拦截的权限扩大请求数',
			cycleRefusals: '因循环委托而拒绝的请求数',
			compromisedChainLatches: '受损委托链锁定次数',
			empty: '暂无委托活动记录。',
			quiet: '未报告权限扩大拦截、循环委托或委托链锁定记录。',
			scope: '扩大权限范围的请求已被拦截。',
			cycle: '会形成循环委托的请求已被拒绝。',
			latched: '受损的委托链仍处于锁定状态。',
			unavailable: '暂时无法获取委托统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Delegationsketten im Benutzerauftrag (OBO)',
			admittedHops: 'Zugelassene Delegationsschritte',
			scopeWideningBlocks: 'Blockierte Erweiterungen von Berechtigungen',
			cycleRefusals: 'Abgelehnte Delegationszyklen',
			compromisedChainLatches: 'Sperren für kompromittierte Ketten',
			empty: 'Keine Delegationsaktivität gemeldet.',
			quiet: 'Keine Blockierungen, zyklischen Delegationen oder Kettensperren gemeldet.',
			scope: 'Anfragen nach erweiterten Rechten wurden blockiert.',
			cycle: 'Zyklische Delegationen wurden abgelehnt.',
			latched: 'Kompromittierte Delegationsketten bleiben gesperrt.',
			unavailable: 'Die Delegationszahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: AuthzDelegationChainCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const warnings = $derived([
		view?.scopeWideningBlocks && copy.scope,
		view?.cycleRefusals && copy.cycle,
		view?.compromisedChainLatches && copy.latched
	].filter(Boolean));

	// A new report or callback gets its own state, so late completions stay with the old action.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (view.admittedHops ? copy.quiet : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || current.phase === 'pending') return;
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

<section class="authz-delegation-chain-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}
							<Spinner size={16} label={copy.pending} />
						{:else}
							<Icon name="RefreshCw" size={16} strokeWidth={1.75} />
						{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.authz-delegation-chain-cap {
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
	.refresh-icon { display: inline-flex; }
	.authz-delegation-chain-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.authz-delegation-chain-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.authz-delegation-chain-cap :global(button.sj-btn) { border-color: var(--border-active); }
		.authz-delegation-chain-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']),
		.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .authz-delegation-chain-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.authz-delegation-chain-cap, .authz-delegation-chain-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.authz-delegation-chain-cap, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.authz-delegation-chain-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']),
		.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .authz-delegation-chain-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
