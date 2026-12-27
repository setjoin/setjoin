<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const refusals = ['sodClassRefusals', 'windowCeilingDenials', 'rowCeilingDenials', 'legalHoldBlocks'] as const;
	const fields = ['admittedExports', ...refusals] as const;
	type Field = (typeof fields)[number];

	/** Authorized counts for one scope. Admission does not imply a completed export. */
	export type AuditExportScopeReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuditExportScopeReport | null) {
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
		title: 'Audit log exports',
		admittedExports: 'Exports admitted',
		sodClassRefusals: 'Refusals by separation-of-duties class',
		windowCeilingDenials: 'Time window denials',
		rowCeilingDenials: 'Row limit denials',
		legalHoldBlocks: 'Legal hold blocks',
		warnings: {
			sodClassRefusals: 'The separation-of-duties class did not permit export.',
			windowCeilingDenials: 'The requested time window exceeded the limit.',
			rowCeilingDenials: 'The requested row count exceeded the limit.',
			legalHoldBlocks: 'Legal holds blocked export to preserve audit records.'
		},
		clear: 'Exports were admitted. No denials were reported.',
		empty: 'No export requests were reported.',
		unavailable: 'Audit export counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '审计日志导出',
			admittedExports: '获准导出次数',
			sodClassRefusals: '因职责分离类别不符被拒次数',
			windowCeilingDenials: '因时间范围超限被拒次数',
			rowCeilingDenials: '因行数超限被拒次数',
			legalHoldBlocks: '因诉讼保留被阻止次数',
			warnings: {
				sodClassRefusals: '职责分离类别不允许导出。',
				windowCeilingDenials: '请求的时间范围超过上限。',
				rowCeilingDenials: '请求的行数超过上限。',
				legalHoldBlocks: '为保全审计记录，诉讼保留措施已阻止导出。'
			},
			clear: '已有导出请求获准，未报告被拒的请求。',
			empty: '暂无导出请求记录。',
			unavailable: '暂时无法获取审计日志导出统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Exporte des Auditprotokolls',
			admittedExports: 'Zugelassene Exporte',
			sodClassRefusals: 'Ablehnungen wegen Funktionstrennung',
			windowCeilingDenials: 'Ablehnungen wegen zu langer Zeiträume',
			rowCeilingDenials: 'Ablehnungen wegen zu vieler Zeilen',
			legalHoldBlocks: 'Sperren wegen Aufbewahrungspflicht',
			warnings: {
				sodClassRefusals: 'Die Berechtigungsklasse ließ den Export aufgrund der Funktionstrennung nicht zu.',
				windowCeilingDenials: 'Der angeforderte Zeitraum war zu lang.',
				rowCeilingDenials: 'Die angeforderte Zeilenzahl überschritt die Obergrenze.',
				legalHoldBlocks: 'Aufbewahrungspflichten verhinderten den Export zum Schutz der Auditdaten.'
			},
			clear: 'Exporte wurden zugelassen. Es wurden keine Ablehnungen gemeldet.',
			empty: 'Es wurden keine Exportanfragen gemeldet.',
			unavailable: 'Die Exportstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: AuditExportScopeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(refusals.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.admittedExports ? copy.clear : copy.empty];
		return [...notices, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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

<section class="audit-export-scope" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.audit-export-scope {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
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
	.refresh-spinner { display: inline-flex; }
	.audit-export-scope :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.audit-export-scope :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.audit-export-scope :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.audit-export-scope :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.audit-export-scope :global(button.sj-btn[aria-disabled='true']),
		.audit-export-scope :global(button.sj-btn[aria-disabled='true']:hover),
		.audit-export-scope :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .audit-export-scope :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.audit-export-scope, .audit-export-scope :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.audit-export-scope, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.audit-export-scope :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.audit-export-scope :global(button.sj-btn[aria-disabled='true']),
		.audit-export-scope :global(button.sj-btn[aria-disabled='true']:hover),
		.audit-export-scope :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .audit-export-scope :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
