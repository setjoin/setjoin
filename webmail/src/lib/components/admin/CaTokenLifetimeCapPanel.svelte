<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'admittedIssuances', 'ttlCapDenials', 'orderingViolationBlocks', 'compromisedPolicyLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. Policy latches can persist across reporting windows. */
	export type CaTokenLifetimeCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: CaTokenLifetimeCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'Conditional Access — Token lifetime cap',
		admittedIssuances: 'Approved token issuances',
		ttlCapDenials: 'Requests denied for exceeding the lifetime cap',
		orderingViolationBlocks: 'Requests blocked for ordering violations',
		compromisedPolicyLatches: 'Compromised policies still blocked',
		overCap: 'Requested token lifetimes exceeded the cap.',
		ordering: 'Ordering violations blocked issuance.',
		compromised: 'Compromised policies remain blocked.',
		clear: 'No denials, ordering violations or compromised policies reported.',
		empty: 'No token issuance activity reported.',
		unavailable: 'Token lifetime counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '条件访问 — 令牌有效期上限',
			admittedIssuances: '获准签发令牌的次数',
			ttlCapDenials: '因有效期超限而被拒绝的请求数',
			orderingViolationBlocks: '因顺序错误而被拦截的请求数',
			compromisedPolicyLatches: '仍被锁定的受损策略数',
			overCap: '请求的令牌有效期超出上限。',
			ordering: '部分签发请求因顺序错误而被拦截。',
			compromised: '受损策略仍处于锁定状态。',
			clear: '未报告请求被拒、顺序错误或策略受损的情况。',
			empty: '暂无令牌签发活动记录。',
			unavailable: '暂时无法获取令牌有效期统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Bedingter Zugriff — Maximale Tokengültigkeit',
			admittedIssuances: 'Genehmigte Tokenausstellungen',
			ttlCapDenials: 'Ablehnungen wegen zu langer Gültigkeitsdauer',
			orderingViolationBlocks: 'Sperren wegen falscher Reihenfolge',
			compromisedPolicyLatches: 'Weiterhin gesperrte kompromittierte Richtlinien',
			overCap: 'Die beantragte Tokengültigkeit überschritt die Obergrenze.',
			ordering: 'Eine falsche Reihenfolge verhinderte die Ausstellung.',
			compromised: 'Kompromittierte Richtlinien bleiben gesperrt.',
			clear: 'Keine Ablehnungen, Reihenfolgefehler oder kompromittierten Richtlinien gemeldet.',
			empty: 'Keine Aktivität bei der Tokenausstellung gemeldet.',
			unavailable: 'Die Statistik zur Tokengültigkeit ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: CaTokenLifetimeCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const critical = $derived(!!counts?.compromisedPolicyLatches);
	const warning = $derived(!critical && (
		!counts || counts.ttlCapDenials > 0 || counts.orderingViolationBlocks > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.ttlCapDenials) notices.push(copy.overCap);
		if (counts.orderingViolationBlocks) notices.push(copy.ordering);
		if (counts.compromisedPolicyLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.admittedIssuances ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback on report or handler replacement, before a focused button disappears.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="ca-token-lifetime-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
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
	.ca-token-lifetime-cap {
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
	.ca-token-lifetime-cap :global(button.sj-btn) {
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
	.ca-token-lifetime-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ca-token-lifetime-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']),
		.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ca-token-lifetime-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ca-token-lifetime-cap, .ca-token-lifetime-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ca-token-lifetime-cap, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.ca-token-lifetime-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']),
		.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-token-lifetime-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ca-token-lifetime-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
