<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['admittedChecks', 'lookupLimitDenials', 'unsafeMacroBlocks', 'disabledDomainLatches'] as const;
	type Metric = (typeof metrics)[number];

	/** Independent event counts for one authorized scope. No SPF inputs or expansions. */
	export type SpfMacroExpansionCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SpfMacroExpansionCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			const warnings: Exclude<Metric, 'admittedChecks'>[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later field and expose its prototype fallback.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (key !== 'admittedChecks' && n > 0) warnings.push(key);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SPF macro expansion (RFC 7208)',
		admittedChecks: 'Admitted checks',
		lookupLimitDenials: 'Checks denied for exceeding the DNS lookup limit',
		unsafeMacroBlocks: 'Unsafe macros blocked',
		disabledDomainLatches: 'Locks on disabled domains',
		warnings: {
			lookupLimitDenials: 'SPF checks exceeded the DNS lookup limit.',
			unsafeMacroBlocks: 'Unsafe macros were blocked.',
			disabledDomainLatches: 'Locks were recorded for disabled domains.'
		},
		clear: 'No SPF denials, blocks or domain locks reported.',
		unavailable: 'SPF counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing SPF counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh SPF counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SPF 宏展开（RFC 7208）',
			admittedChecks: '获准的检查次数',
			lookupLimitDenials: '因超出 DNS 查询上限而拒绝的检查次数',
			unsafeMacroBlocks: '不安全宏拦截次数',
			disabledDomainLatches: '已停用域的锁定次数',
			warnings: {
				lookupLimitDenials: 'SPF 检查超出了 DNS 查询上限。',
				unsafeMacroBlocks: '已拦截不安全的宏。',
				disabledDomainLatches: '已记录对停用域的锁定。'
			},
			clear: '未报告 SPF 拒绝、拦截或域锁定事件。',
			unavailable: '暂时无法获取 SPF 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新 SPF 统计数据…', requested: '已请求刷新。',
			failed: '无法刷新 SPF 统计数据。请您重试。'
		},
		de: {
			title: 'SPF-Makroerweiterung (RFC 7208)',
			admittedChecks: 'Zugelassene Prüfungen',
			lookupLimitDenials: 'Ablehnungen wegen Überschreitung des DNS-Abfragelimits',
			unsafeMacroBlocks: 'Blockierte unsichere Makros',
			disabledDomainLatches: 'Sperren für deaktivierte Domains',
			warnings: {
				lookupLimitDenials: 'SPF-Prüfungen haben das DNS-Abfragelimit überschritten.',
				unsafeMacroBlocks: 'Unsichere Makros wurden blockiert.',
				disabledDomainLatches: 'Sperren für deaktivierte Domains wurden erfasst.'
			},
			clear: 'Keine SPF-Ablehnungen, Blockierungen oder Domainsperren gemeldet.',
			unavailable: 'Die SPF-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'SPF-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die SPF-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: SpfMacroExpansionCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		const run = onRefresh;
		return view && typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.warnings.map(key => copy.warnings[key]);
		if (!sentences.length) sentences.push(copy.clear);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers
			.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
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

<section class="spf-macro-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spf-macro-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="spf-macro-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.spf-macro-cap {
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
	.spf-macro-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.spf-macro-dot.warning { background: var(--warning-solid); }
	.spf-macro-spinner { display: inline-flex; }
	.spf-macro-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.spf-macro-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.spf-macro-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.spf-macro-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.spf-macro-cap :global(button.sj-btn[aria-disabled='true']),
		.spf-macro-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-macro-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .spf-macro-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.spf-macro-cap, .spf-macro-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.spf-macro-cap, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.spf-macro-dot { border: 1px solid CanvasText; }
		.spf-macro-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.spf-macro-cap :global(button.sj-btn[aria-disabled='true']),
		.spf-macro-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.spf-macro-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .spf-macro-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
