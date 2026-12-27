<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedFetches', 'rangeCapDenials', 'drmExportRefusals', 'latchedWipeFences'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Server aggregates for one authorized scope. The server owns the wipe latches. */
	export type EasItemOpsCapSummary = Readonly<Record<Metric, number>>;

	function snapshot(summary: EasItemOpsCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter may have removed a later own property.
				if (!Object.hasOwn(summary, key)) return null;
				const n = summary[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'ActiveSync ItemOperations',
		admittedFetches: 'Admitted fetches',
		rangeCapDenials: 'Fetches denied by the range limit',
		drmExportRefusals: 'DRM export refusals',
		latchedWipeFences: 'Active remote wipe blocks',
		quiet: 'No fetch denials, export refusals or wipe blocks reported.',
		warnings: {
			rangeCapDenials: 'Requested byte ranges exceeded the limit.',
			drmExportRefusals: 'DRM rules blocked exports.',
			latchedWipeFences: 'Remote wipe blocks remain in effect.'
		},
		unavailable: 'ItemOperations counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync ItemOperations',
			admittedFetches: '已允许的提取请求数',
			rangeCapDenials: '因字节范围超限而拒绝的提取请求数',
			drmExportRefusals: '因 DRM 限制而拒绝的导出次数',
			latchedWipeFences: '仍生效的远程擦除访问限制数',
			quiet: '暂无提取或导出被拒绝的记录，也没有生效的远程擦除访问限制。',
			warnings: {
				rangeCapDenials: '请求的字节范围超过上限。',
				drmExportRefusals: 'DRM 规则已阻止导出。',
				latchedWipeFences: '远程擦除访问限制仍然生效。'
			},
			unavailable: '暂时无法获取 ItemOperations 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync ItemOperations',
			admittedFetches: 'Zugelassene Abrufe',
			rangeCapDenials: 'Wegen zu großer Bytebereiche abgelehnte Abrufe',
			drmExportRefusals: 'Durch DRM abgelehnte Exporte',
			latchedWipeFences: 'Aktive Sperren durch Fernlöschung',
			quiet: 'Keine abgelehnten Abrufe oder Exporte und keine Sperren durch Fernlöschung gemeldet.',
			warnings: {
				rangeCapDenials: 'Angeforderte Bytebereiche überschritten das Limit.',
				drmExportRefusals: 'DRM-Regeln haben Exporte blockiert.',
				latchedWipeFences: 'Sperren durch Fernlöschung bleiben aktiv.'
			},
			unavailable: 'Die ItemOperations-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace the authorized summary on scope changes. Null withdraws counts and refresh. */
		summary: EasItemOpsCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const { copy, numbers } = $derived({
		copy: messages[$locale],
		numbers: new Intl.NumberFormat(localeCode())
	});
	const rows = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedFetches' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived(rows ? [
		...(warnings.length ? warnings : [copy.quiet]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new summary or callback retires the previous request before the button changes.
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

<section class="eas-item-ops" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!rows || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key]}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.eas-item-ops {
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
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; flex: none; }
	.eas-item-ops :global(button.sj-btn) {
		box-shadow: none;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.eas-item-ops :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.eas-item-ops :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.eas-item-ops :global(button.sj-btn) { border-color: var(--border-active); }
		.eas-item-ops :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.eas-item-ops :global(button.sj-btn[aria-disabled='true']),
		.eas-item-ops :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-item-ops :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .eas-item-ops :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.eas-item-ops, .eas-item-ops :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.eas-item-ops, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.eas-item-ops :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.eas-item-ops :global(button.sj-btn[aria-disabled='true']),
		.eas-item-ops :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-item-ops :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .eas-item-ops :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
