<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'allowedUpdates', 'overflowDenials', 'crossTenantBlocks', 'revokedSessionLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate QUOTAROOT counters for one authorized scope. No identifiers. */
	export type ImapQuotaRootBoundReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ImapQuotaRootBoundReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter may have removed a later own property.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IMAP QUOTAROOT limits',
		allowedUpdates: 'Allowed updates',
		overflowDenials: 'Updates denied due to overflow',
		crossTenantBlocks: 'Cross-tenant updates blocked',
		revokedSessionLatches: 'Locks retained after session revocation',
		empty: 'No QUOTAROOT activity reported.',
		quiet: 'No denials, blocks or session locks reported.',
		warnings: {
			overflowDenials: 'The server denied updates that would cause an overflow.',
			crossTenantBlocks: 'The server blocked updates across tenant boundaries.',
			revokedSessionLatches: 'Revoked sessions remain locked.'
		},
		unavailable: 'QUOTAROOT counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP QUOTAROOT 限制',
			allowedUpdates: '允许的更新次数',
			overflowDenials: '因溢出而拒绝的更新次数',
			crossTenantBlocks: '拦截的跨租户更新次数',
			revokedSessionLatches: '会话撤销后仍生效的锁定数',
			empty: '暂无 QUOTAROOT 活动记录。',
			quiet: '未报告更新被拒绝、跨租户更新被拦截或会话被锁定的情况。',
			warnings: {
				overflowDenials: '服务器已拒绝会导致溢出的更新。',
				crossTenantBlocks: '服务器已拦截跨租户更新。',
				revokedSessionLatches: '已撤销的会话仍处于锁定状态。'
			},
			unavailable: '暂时无法获取 QUOTAROOT 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'IMAP QUOTAROOT – Grenzwerte',
			allowedUpdates: 'Zugelassene Aktualisierungen',
			overflowDenials: 'Wegen Überlauf abgelehnte Aktualisierungen',
			crossTenantBlocks: 'Blockierte mandantenübergreifende Aktualisierungen',
			revokedSessionLatches: 'Fortbestehende Sperren nach Sitzungswiderruf',
			empty: 'Keine QUOTAROOT-Aktivität gemeldet.',
			quiet: 'Keine Ablehnungen, Blockierungen oder Sitzungssperren gemeldet.',
			warnings: {
				overflowDenials: 'Der Server hat Aktualisierungen abgelehnt, die einen Überlauf verursacht hätten.',
				crossTenantBlocks: 'Der Server hat mandantenübergreifende Aktualisierungen blockiert.',
				revokedSessionLatches: 'Widerrufene Sitzungen bleiben gesperrt.'
			},
			unavailable: 'Die QUOTAROOT-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace the authorized report on scope changes. Null withdraws counts and refresh. */
		report: ImapQuotaRootBoundReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'allowedUpdates' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const parts = [...warnings];
		if (!parts.length) parts.push(rows.some(row => row.count > 0) ? copy.quiet : copy.empty);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new report or callback retires the previous request before the button changes.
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

<section class="imap-quota-root-bound" lang={$locale} aria-labelledby="{uid}-title">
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
	.imap-quota-root-bound {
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
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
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
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.imap-quota-root-bound :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--border-active);
	}
	.imap-quota-root-bound :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.imap-quota-root-bound :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']),
		.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .imap-quota-root-bound :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.imap-quota-root-bound, .imap-quota-root-bound :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.imap-quota-root-bound, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.imap-quota-root-bound :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']),
		.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-quota-root-bound :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .imap-quota-root-bound :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
