<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedPings', 'boundsDenials', 'concurrentCapBlocks', 'wipePendingLatches'] as const;
	type Field = (typeof fields)[number];

	/** Three request counts and the number of active wipe blocks for one authorized scope. */
	export type EasSyncHeartBeatCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasSyncHeartBeatCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const rows: { field: Field; count: number }[] = [];
			for (const field of fields) {
				// An earlier getter can remove a later counter. Check ownership just before reading.
				if (!Object.hasOwn(summary, field)) return null;
				const n = summary[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ field, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'ActiveSync Ping/Sync heartbeat limits',
		admittedPings: { label: 'Admitted pings' },
		boundsDenials: {
			label: 'Requests denied for out-of-range heartbeats',
			warning: 'ActiveSync rejected heartbeat intervals outside the allowed range.'
		},
		concurrentCapBlocks: {
			label: 'Requests blocked by the concurrency limit',
			warning: 'Too many requests were active at once.'
		},
		wipePendingLatches: {
			label: 'Active blocks pending remote wipe',
			warning: 'Pending remote wipes still block some requests.'
		},
		empty: 'No heartbeat activity reported.',
		clear: 'Pings admitted. No denials or blocks reported.',
		unavailable: 'Heartbeat counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync Ping/Sync 心跳限制',
			admittedPings: { label: '获准的 Ping 请求数' },
			boundsDenials: {
				label: '因心跳间隔超出范围而被拒绝的请求数',
				warning: 'ActiveSync 已拒绝心跳间隔超出允许范围的请求。'
			},
			concurrentCapBlocks: {
				label: '因达到并发上限而被拦截的请求数',
				warning: '部分请求因达到并发上限而被拦截。'
			},
			wipePendingLatches: {
				label: '等待远程擦除期间生效的限制数',
				warning: '等待远程擦除期间，相关请求仍会被拦截。'
			},
			empty: '暂无心跳活动记录。',
			clear: '已有 Ping 请求获准。暂无拒绝或拦截记录。',
			unavailable: '暂时无法获取心跳统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync Ping/Sync – Grenzen für Heartbeat-Intervalle',
			admittedPings: { label: 'Zugelassene Pings' },
			boundsDenials: {
				label: 'Ablehnungen wegen ungültiger Heartbeat-Intervalle',
				warning: 'ActiveSync hat Anfragen mit zu kurzen oder zu langen Heartbeat-Intervallen abgelehnt.'
			},
			concurrentCapBlocks: {
				label: 'Sperren wegen zu vieler gleichzeitiger Anfragen',
				warning: 'Zu viele Anfragen waren gleichzeitig aktiv.'
			},
			wipePendingLatches: {
				label: 'Aktive Sperren bei ausstehender Fernlöschung',
				warning: 'Solange die Fernlöschung aussteht, bleiben die betroffenen Anfragen gesperrt.'
			},
			empty: 'Keine Heartbeat-Aktivität gemeldet.',
			clear: 'Pings zugelassen. Keine Ablehnungen oder Sperren gemeldet.',
			unavailable: 'Die Heartbeat-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: EasSyncHeartBeatCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!rows) return [copy.unavailable];
		const notices = [];
		for (const { field, count } of rows) {
			if (field !== 'admittedPings' && count > 0) notices.push(copy[field].warning);
		}
		return notices;
	});
	const status = $derived.by(() => {
		const parts = [...warnings];
		if (!parts.length) parts.push(rows?.some(row => row.count > 0) ? copy.clear : copy.empty);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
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
		// Retire feedback on scope or callback changes, before removing a focused action.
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

<section class="sync-heartbeat" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-icon" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.field)}
				<div>
					<dt>{copy[row.field].label}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.sync-heartbeat {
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
	.refresh-icon { display: inline-flex; flex: none; }
	.sync-heartbeat :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.sync-heartbeat :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sync-heartbeat :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sync-heartbeat :global(button.sj-btn) { border-color: var(--border-active); }
		.sync-heartbeat :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.sync-heartbeat :global(button.sj-btn[aria-disabled='true']),
		.sync-heartbeat :global(button.sj-btn[aria-disabled='true']:hover),
		.sync-heartbeat :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sync-heartbeat :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sync-heartbeat, .sync-heartbeat :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sync-heartbeat, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.sync-heartbeat :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sync-heartbeat :global(button.sj-btn[aria-disabled='true']),
		.sync-heartbeat :global(button.sj-btn[aria-disabled='true']:hover),
		.sync-heartbeat :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sync-heartbeat :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
