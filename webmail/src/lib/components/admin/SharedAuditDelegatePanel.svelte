<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const guards = ['missingAuditDenials', 'disableBlockedAttempts', 'legalHoldFences'] as const;
	const fields = ['auditedMutations', ...guards] as const;
	type Field = (typeof fields)[number];

	/** Aggregate counts for one authorized scope. Restrictions can overlap. */
	export type SharedAuditDelegateReport = Readonly<Record<Field, number>>;

	function snapshot(report: SharedAuditDelegateReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A preceding getter could have removed this own property.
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
		title: 'Shared mailbox delegate audit',
		auditedMutations: 'Audited changes by delegates',
		missingAuditDenials: 'Changes denied without an audit record',
		disableBlockedAttempts: 'Blocked attempts to disable auditing',
		legalHoldFences: 'Legal hold restrictions',
		warnings: {
			missingAuditDenials: 'Changes were denied because audit records were missing.',
			disableBlockedAttempts: 'Attempts to disable auditing were blocked.',
			legalHoldFences: 'Legal holds restricted changes.'
		},
		clear: 'No blocked attempts or restrictions reported.',
		unavailable: 'Audit counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		refreshing: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '共享邮箱代理操作审计',
			auditedMutations: '已审计的代理更改次数',
			missingAuditDenials: '因缺少审计记录而拒绝的更改次数',
			disableBlockedAttempts: '拦截停用审计尝试的次数',
			legalHoldFences: '因法律保留而受限的次数',
			warnings: {
				missingAuditDenials: '部分更改因缺少审计记录而被拒绝。',
				disableBlockedAttempts: '已拦截停用审计的尝试。',
				legalHoldFences: '法律保留限制了部分更改。'
			},
			clear: '暂无拦截或限制记录。',
			unavailable: '暂时无法获取审计统计。请您稍后再试。',
			refresh: '刷新统计',
			refreshing: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Überwachung von Stellvertreteraktionen in freigegebenen Postfächern',
			auditedMutations: 'Protokollierte Änderungen durch Stellvertreter',
			missingAuditDenials: 'Abgelehnte Änderungen ohne Protokolleintrag',
			disableBlockedAttempts: 'Blockierte Versuche, die Überwachung zu deaktivieren',
			legalHoldFences: 'Einschränkungen durch rechtliche Aufbewahrungspflichten',
			warnings: {
				missingAuditDenials: 'Änderungen wurden wegen fehlender Protokolleinträge abgelehnt.',
				disableBlockedAttempts: 'Versuche, die Überwachung zu deaktivieren, wurden blockiert.',
				legalHoldFences: 'Rechtliche Aufbewahrungspflichten schränkten Änderungen ein.'
			},
			clear: 'Keine blockierten Versuche oder Einschränkungen gemeldet.',
			unavailable: 'Die Überwachungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			refreshing: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: SharedAuditDelegateReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const warnings = $derived(view ? guards.filter(key => view[key] > 0).map(key => copy.warnings[key]) : []);
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const parts = warnings.length ? [...warnings] : [copy.clear];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A new snapshot or callback retires the previous request and its feedback.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="shared-audit-delegate" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.refreshing} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.shared-audit-delegate {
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
	.shared-audit-delegate :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.shared-audit-delegate :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.shared-audit-delegate :global(button.sj-btn) { border-color: var(--border-active); }
		.shared-audit-delegate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']),
		.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .shared-audit-delegate :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.shared-audit-delegate, .shared-audit-delegate :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.shared-audit-delegate, dt, p, .warning { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.shared-audit-delegate :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']),
		.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-audit-delegate :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .shared-audit-delegate :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
