<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedResponses', 'batchCapDenials', 'delegateRefusalBlocks', 'wipeFencedLatches'] as const;
	type Field = (typeof fields)[number];

	/** Aggregate RSVP counts for one authorized scope. Admission includes declines and tentative replies. */
	export type EasMeetingRespCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasMeetingRespCapSummary | null) {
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
		title: 'ActiveSync MeetingResponse',
		admittedResponses: { label: 'Admitted meeting responses' },
		batchCapDenials: {
			label: 'Batches denied for too many responses',
			warning: 'ActiveSync denied batches that exceeded the response limit.'
		},
		delegateRefusalBlocks: {
			label: 'Blocked delegate responses',
			warning: 'ActiveSync blocked responses sent on behalf of others.'
		},
		wipeFencedLatches: {
			label: 'Active remote wipe blocks',
			warning: 'Remote wipe requests continue to block responses from affected devices.'
		},
		empty: 'No meeting responses or blocks reported.',
		clear: 'Meeting responses admitted. No blocks reported.',
		unavailable: 'MeetingResponse counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync 会议答复（MeetingResponse）',
			admittedResponses: { label: '获准的会议答复数' },
			batchCapDenials: {
				label: '因答复数量超限而拒绝的批次数',
				warning: 'ActiveSync 已拒绝答复数量超限的批次。'
			},
			delegateRefusalBlocks: {
				label: '已拦截的代理答复数',
				warning: 'ActiveSync 已拦截代他人提交的会议答复。'
			},
			wipeFencedLatches: {
				label: '远程擦除后仍生效的限制数',
				warning: '因已请求远程擦除，受影响的设备仍无法提交会议答复。'
			},
			empty: '暂无会议答复或拦截记录。',
			clear: '已有会议答复获准。暂无拦截记录。',
			unavailable: '暂时无法获取会议答复统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync-Besprechungsantworten (MeetingResponse)',
			admittedResponses: { label: 'Zugelassene Besprechungsantworten' },
			batchCapDenials: {
				label: 'Abgelehnte Stapel mit zu vielen Antworten',
				warning: 'ActiveSync hat Stapel mit zu vielen Antworten abgelehnt.'
			},
			delegateRefusalBlocks: {
				label: 'Blockierte Antworten von Stellvertretungen',
				warning: 'ActiveSync hat Antworten im Namen anderer Personen blockiert.'
			},
			wipeFencedLatches: {
				label: 'Aktive Sperren durch Fernlöschung',
				warning: 'Angeforderte Fernlöschungen blockieren weiterhin Antworten der betroffenen Geräte.'
			},
			empty: 'Keine Besprechungsantworten oder Sperren gemeldet.',
			clear: 'Besprechungsantworten zugelassen. Keine Sperren gemeldet.',
			unavailable: 'Die Zahlen für MeetingResponse sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		summary: EasMeetingRespCapSummary | null;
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
	const status = $derived.by(() => {
		if (!rows) return { warning: true, text: copy.unavailable };

		const parts: string[] = [];
		let baseline = copy.empty;
		for (const { field, count } of rows) {
			if (!count) continue;
			if (field === 'admittedResponses') baseline = copy.clear;
			else parts.push(copy[field].warning);
		}
		const warning = parts.length > 0 || phase === 'failed';
		if (!parts.length) parts.push(baseline);
		if (phase) parts.push(copy[phase]);
		return { warning, text: parts.join($locale === "zh" ? "" : " ") };
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="meeting-response" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.pending} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={status.warning}>
		<span class="status-dot" aria-hidden="true"></span>{status.text}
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
	.meeting-response {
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
	.meeting-response :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.meeting-response :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.meeting-response :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.meeting-response :global(button.sj-btn) { border-color: var(--border-active); }
		.meeting-response :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.meeting-response :global(button.sj-btn[aria-disabled='true']),
		.meeting-response :global(button.sj-btn[aria-disabled='true']:hover),
		.meeting-response :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .meeting-response :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.meeting-response, .meeting-response :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.meeting-response, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.meeting-response :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.meeting-response :global(button.sj-btn[aria-disabled='true']),
		.meeting-response :global(button.sj-btn[aria-disabled='true']:hover),
		.meeting-response :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .meeting-response :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
