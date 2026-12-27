<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedForwards', 'loopDenials', 'rateLimitBlocks', 'wipePendingLatches'] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for one authorized scope. An admitted forward may still fail delivery. */
	export type EasSmartFwdLoopCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasSmartFwdLoopCapSummary | null) {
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
		title: 'ActiveSync SmartForward loop protection',
		admittedForwards: { label: 'Admitted forwards' },
		loopDenials: {
			label: 'Loop denials',
			warning: 'ActiveSync denied forwards to prevent loops.'
		},
		rateLimitBlocks: {
			label: 'Rate-limit blocks',
			warning: 'The rate limit blocked forwards.'
		},
		wipePendingLatches: {
			label: 'Active blocks pending remote wipe',
			warning: 'Forwarding remains blocked while remote wipes are pending.'
		},
		empty: 'No forwarding activity reported.',
		clear: 'Forwards admitted. No blocks reported.',
		unavailable: 'SmartForward counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync SmartForward 转发循环防护',
			admittedForwards: { label: '获准转发次数' },
			loopDenials: {
				label: '因转发循环被拒绝的次数',
				warning: 'ActiveSync 已拒绝可能造成循环的转发请求。'
			},
			rateLimitBlocks: {
				label: '因频率超限被拦截的次数',
				warning: '转发请求因频率超限而被拦截。'
			},
			wipePendingLatches: {
				label: '等待远程擦除期间生效的转发限制数',
				warning: '等待远程擦除的设备仍无法转发邮件。'
			},
			empty: '暂无转发活动记录。',
			clear: '已有转发获准。暂无拦截记录。',
			unavailable: '暂时无法获取 SmartForward 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync SmartForward – Schutz vor Weiterleitungsschleifen',
			admittedForwards: { label: 'Zugelassene Weiterleitungen' },
			loopDenials: {
				label: 'Wegen Schleifengefahr abgelehnte Weiterleitungen',
				warning: 'ActiveSync hat Weiterleitungen abgelehnt, um Schleifen zu verhindern.'
			},
			rateLimitBlocks: {
				label: 'Wegen Ratenbegrenzung blockierte Weiterleitungen',
				warning: 'Die Ratenbegrenzung hat Weiterleitungen blockiert.'
			},
			wipePendingLatches: {
				label: 'Aktive Sperren bei ausstehender Fernlöschung',
				warning: 'Bis zur Fernlöschung bleibt die Weiterleitung gesperrt.'
			},
			empty: 'Keine Weiterleitungsaktivität gemeldet.',
			clear: 'Weiterleitungen zugelassen. Keine Sperren gemeldet.',
			unavailable: 'Die Zahlen für SmartForward sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: EasSmartFwdLoopCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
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
			if (field !== 'admittedForwards' && count > 0) notices.push(copy[field].warning);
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
		return numbers.format(n)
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

<section class="smartforward-loop" lang={$locale} aria-labelledby="{uid}-title">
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
	.smartforward-loop {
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
	.smartforward-loop :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.smartforward-loop :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smartforward-loop :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smartforward-loop :global(button.sj-btn) { border-color: var(--border-active); }
		.smartforward-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smartforward-loop :global(button.sj-btn[aria-disabled='true']),
		.smartforward-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.smartforward-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smartforward-loop :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smartforward-loop, .smartforward-loop :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smartforward-loop, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smartforward-loop :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smartforward-loop :global(button.sj-btn[aria-disabled='true']),
		.smartforward-loop :global(button.sj-btn[aria-disabled='true']:hover),
		.smartforward-loop :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smartforward-loop :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
