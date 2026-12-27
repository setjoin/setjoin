<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedHops', 'depthCapDenials', 'scopeWideningRefusals', 'killSwitchLatches'] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals only. The server enforces depth, scope and kill-switch policy. */
	export type AgentDelegationDepthReport = Readonly<Record<Field, number>>;

	function snapshot(report: AgentDelegationDepthReport | null) {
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
		title: 'Agent delegation depth',
		admittedHops: 'Admitted hops',
		depthCapDenials: 'Hops denied at the depth limit',
		scopeWideningRefusals: 'Requests for broader permissions refused',
		killSwitchLatches: 'Kill-switch latches',
		empty: 'No delegation activity reported.',
		quiet: 'No refusals or kill-switch activations reported.',
		depth: 'The depth limit blocked further hops.',
		scope: 'Requests to expand permissions were refused.',
		latched: 'The delegation kill switch was triggered.',
		unavailable: 'Delegation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '智能体委托深度',
			admittedHops: '允许的委托跳数',
			depthCapDenials: '因达到深度上限而拒绝的跳数',
			scopeWideningRefusals: '被拒绝的权限扩大请求数',
			killSwitchLatches: '紧急停用开关锁定次数',
			empty: '暂无委托活动记录。',
			quiet: '未报告委托被拒绝或紧急停用开关被触发的情况。',
			depth: '已达到深度上限，后续委托被拦截。',
			scope: '扩大权限范围的请求已被拒绝。',
			latched: '委托紧急停用开关已触发。',
			unavailable: '暂时无法获取委托统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Delegationstiefe für Agenten',
			admittedHops: 'Zugelassene Delegationsschritte',
			depthCapDenials: 'Wegen der Tiefenbegrenzung abgelehnte Schritte',
			scopeWideningRefusals: 'Abgelehnte Anfragen nach erweiterten Rechten',
			killSwitchLatches: 'Auslösungen des Notausschalters',
			empty: 'Keine Delegationsaktivität gemeldet.',
			quiet: 'Keine Ablehnungen oder Notabschaltungen gemeldet.',
			depth: 'Die maximale Delegationstiefe verhinderte weitere Schritte.',
			scope: 'Anfragen nach erweiterten Rechten wurden abgelehnt.',
			latched: 'Der Notausschalter für Delegationen wurde ausgelöst.',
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
		report: AgentDelegationDepthReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const warnings = $derived([
		view?.depthCapDenials && copy.depth,
		view?.scopeWideningRefusals && copy.scope,
		view?.killSwitchLatches && copy.latched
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

<section class="agent-delegation-depth" lang={$locale} aria-labelledby="{uid}-title">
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
	.agent-delegation-depth {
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
	.agent-delegation-depth :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.agent-delegation-depth :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.agent-delegation-depth :global(button.sj-btn) { border-color: var(--border-active); }
		.agent-delegation-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']),
		.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .agent-delegation-depth :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.agent-delegation-depth, .agent-delegation-depth :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.agent-delegation-depth, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.agent-delegation-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']),
		.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.agent-delegation-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .agent-delegation-depth :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
