<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'admittedRuns', warning: null },
		{ key: 'thresholdTrips', warning: 'threshold' },
		{ key: 'breakGlassBlocks', warning: 'blocked' },
		{ key: 'openCircuitLatches', warning: 'latched' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Independent circuit-breaker counters for one authorized directory sync scope. */
	export type DirsyncSoftDeleteCapReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: DirsyncSoftDeleteCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric['key']; count: number }[] = [];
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
		title: 'Directory sync mass-deletion protection',
		admittedRuns: 'Admitted sync runs',
		thresholdTrips: 'Deletion threshold trips',
		breakGlassBlocks: 'Break-glass blocks',
		openCircuitLatches: 'Circuit breakers latched open',
		threshold: 'The deletion threshold was exceeded.',
		blocked: 'Break-glass protection blocked deletions.',
		latched: 'Circuit breakers latched open to stop further deletions.',
		clear: 'No threshold trips, break-glass blocks or open circuits reported.',
		unavailable: 'Directory sync counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '目录同步批量删除防护',
			admittedRuns: '允许执行的同步次数',
			thresholdTrips: '触发删除阈值的次数',
			breakGlassBlocks: '应急保护拦截次数',
			openCircuitLatches: '熔断器锁定在断开状态的次数',
			threshold: '删除数量或比例超出阈值。',
			blocked: '应急保护机制已拦截删除操作。',
			latched: '熔断器已锁定在断开状态，阻止后续删除操作。',
			clear: '未报告删除超限、应急保护拦截或熔断事件。',
			unavailable: '暂时无法获取目录同步统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Schutz vor Massenlöschungen bei der Verzeichnissynchronisierung',
			admittedRuns: 'Zugelassene Synchronisierungsläufe',
			thresholdTrips: 'Überschreitungen des Löschgrenzwerts',
			breakGlassBlocks: 'Sperren durch den Notfallschutz',
			openCircuitLatches: 'In offener Stellung verriegelte Schutzschalter',
			threshold: 'Der Löschgrenzwert wurde überschritten.',
			blocked: 'Der Notfallschutz hat Löschungen blockiert.',
			latched: 'Schutzschalter wurden in offener Stellung verriegelt, um weitere Löschungen zu verhindern.',
			clear: 'Keine Grenzwertüberschreitungen, Notfallsperren oder offenen Schutzschalter gemeldet.',
			unavailable: 'Die Statistik zur Verzeichnissynchronisierung ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: DirsyncSoftDeleteCapReport | null;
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
		const sentences = view.warnings.map(key => copy[key]);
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

<section class="dirsync-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="dirsync-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dirsync-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.dirsync-cap {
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
	.dirsync-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dirsync-dot.warning { background: var(--warning-solid); }
	.dirsync-spinner { display: inline-flex; }
	.dirsync-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.dirsync-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.dirsync-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dirsync-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dirsync-cap :global(button.sj-btn[aria-disabled='true']),
		.dirsync-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.dirsync-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dirsync-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dirsync-cap, .dirsync-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dirsync-cap, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dirsync-dot { border: 1px solid CanvasText; }
		.dirsync-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dirsync-cap :global(button.sj-btn[aria-disabled='true']),
		.dirsync-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.dirsync-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dirsync-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
