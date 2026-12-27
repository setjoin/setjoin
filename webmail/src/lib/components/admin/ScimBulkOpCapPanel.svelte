<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedBatches', warning: null },
		{ key: 'opCapDenials', warning: 'overLimit' },
		{ key: 'cycleRefRefusals', warning: 'cycle' },
		{ key: 'suspendedConnectorBlocks', warning: 'suspended' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Aggregate RFC 7644 /Bulk guard decisions for one authorized scope. */
	export type ScimBulkOpCapReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: ScimBulkOpCapReport | null) {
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
		title: 'SCIM /Bulk requests (RFC 7644)',
		admittedBatches: 'Batches admitted',
		opCapDenials: 'Requests denied for exceeding the operation limit',
		cycleRefRefusals: 'Circular references refused',
		suspendedConnectorBlocks: 'Requests blocked from suspended connectors',
		overLimit: 'Requests exceeded the operation limit and were denied.',
		cycle: 'Circular references were refused.',
		suspended: 'Requests from suspended connectors were blocked.',
		clear: 'No denials, refusals or blocks reported.',
		unavailable: 'Bulk request counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SCIM /Bulk 批量请求（RFC 7644）',
			admittedBatches: '已接受的批次数',
			opCapDenials: '因操作数超限而拒绝的请求数',
			cycleRefRefusals: '已拒绝的循环引用数',
			suspendedConnectorBlocks: '因连接器已暂停而拦截的请求数',
			overLimit: '部分请求因操作数超限而被拒绝。',
			cycle: '已拒绝循环引用。',
			suspended: '已拦截来自已暂停连接器的请求。',
			clear: '未报告拒绝或拦截事件。',
			unavailable: '暂时无法获取批量请求统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'SCIM /Bulk-Anfragen (RFC 7644)',
			admittedBatches: 'Zugelassene Stapel',
			opCapDenials: 'Wegen zu vieler Operationen abgelehnte Anfragen',
			cycleRefRefusals: 'Abgelehnte zyklische Verweise',
			suspendedConnectorBlocks: 'Blockierte Anfragen von pausierten Konnektoren',
			overLimit: 'Anfragen mit zu vielen Operationen wurden abgelehnt.',
			cycle: 'Zyklische Verweise wurden abgelehnt.',
			suspended: 'Anfragen von pausierten Konnektoren wurden blockiert.',
			clear: 'Keine Ablehnungen oder Blockierungen gemeldet.',
			unavailable: 'Die Statistik zu Stapelanfragen ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: ScimBulkOpCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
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
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="scim-bulk" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="scim-bulk-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="scim-bulk-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.scim-bulk {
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
	.scim-bulk-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.scim-bulk-dot.warning { background: var(--warning-solid); }
	.scim-bulk-spinner { display: inline-flex; }
	.scim-bulk :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.scim-bulk :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.scim-bulk :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.scim-bulk :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.scim-bulk :global(button.sj-btn[aria-disabled='true']),
		.scim-bulk :global(button.sj-btn[aria-disabled='true']:hover),
		.scim-bulk :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .scim-bulk :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.scim-bulk, .scim-bulk :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.scim-bulk, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.scim-bulk-dot { border: 1px solid CanvasText; }
		.scim-bulk :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.scim-bulk :global(button.sj-btn[aria-disabled='true']),
		.scim-bulk :global(button.sj-btn[aria-disabled='true']:hover),
		.scim-bulk :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .scim-bulk :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
