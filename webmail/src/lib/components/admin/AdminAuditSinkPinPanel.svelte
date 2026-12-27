<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const incidents = ['pinMismatchDenials', 'disableAttemptBlocks', 'compromisedSinkLatches'] as const;
	const fields = ['chainedRecords', ...incidents] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates only. Incidents can occur even when no records were chained. */
	export type AdminAuditSinkPinReport = Readonly<Record<Field, number>>;

	function snapshot(report: AdminAuditSinkPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Audit sink pinning',
		chainedRecords: 'Chained records',
		pinMismatchDenials: 'Pin mismatch denials',
		disableAttemptBlocks: 'Blocked disable attempts',
		compromisedSinkLatches: 'Compromised sink latches',
		warnings: {
			pinMismatchDenials: 'Writes were denied because the audit sink did not match its pin.',
			disableAttemptBlocks: 'Attempts to disable the audit sink were blocked.',
			compromisedSinkLatches: 'The audit sink was locked after a compromise was detected.'
		},
		clear: 'Audit records were chained. No pinning incidents were reported.',
		empty: 'No chained records or pinning incidents were reported.',
		unavailable: 'Audit sink counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '审计日志接收端固定',
			chainedRecords: '已入链的审计记录数',
			pinMismatchDenials: '因接收端与固定值不符而拒绝写入的次数',
			disableAttemptBlocks: '阻止停用接收端的次数',
			compromisedSinkLatches: '因接收端受损而锁定的次数',
			warnings: {
				pinMismatchDenials: '审计日志接收端与固定值不符，已拒绝写入。',
				disableAttemptBlocks: '已阻止停用审计日志接收端的尝试。',
				compromisedSinkLatches: '检测到审计日志接收端受损，已将其锁定。'
			},
			clear: '审计记录已入链，未报告接收端固定异常。',
			empty: '暂无审计记录入链，也未报告接收端固定异常。',
			unavailable: '暂时无法获取审计日志接收端统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Pinning des Auditprotokollziels',
			chainedRecords: 'Verkettete Einträge',
			pinMismatchDenials: 'Ablehnungen wegen abweichender Pins',
			disableAttemptBlocks: 'Blockierte Deaktivierungsversuche',
			compromisedSinkLatches: 'Sperren wegen kompromittierter Protokollziele',
			warnings: {
				pinMismatchDenials: 'Schreibvorgänge wurden wegen eines abweichenden Pins abgelehnt.',
				disableAttemptBlocks: 'Versuche, das Protokollziel zu deaktivieren, wurden blockiert.',
				compromisedSinkLatches: 'Das Protokollziel wurde nach einer erkannten Kompromittierung gesperrt.'
			},
			clear: 'Auditprotokolleinträge wurden verkettet. Es wurden keine Pinning-Vorfälle gemeldet.',
			empty: 'Es wurden weder verkettete Einträge noch Pinning-Vorfälle gemeldet.',
			unavailable: 'Die Zahlen zum Protokollziel sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on session or scope changes. Null withdraws both counts and refresh. */
		report: AdminAuditSinkPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(incidents.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.chainedRecords ? copy.clear : copy.empty];
		return [...notices, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ");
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
		// Retire feedback with its report or callback, before removing a focused action.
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

<section class="admin-audit-sink-pin" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!counts || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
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
	.admin-audit-sink-pin {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.admin-audit-sink-pin :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.admin-audit-sink-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.admin-audit-sink-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']),
		.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .admin-audit-sink-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.admin-audit-sink-pin, .admin-audit-sink-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.admin-audit-sink-pin, p, dt { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.admin-audit-sink-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']),
		.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.admin-audit-sink-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .admin-audit-sink-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
