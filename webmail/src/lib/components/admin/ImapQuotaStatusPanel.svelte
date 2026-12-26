<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** GETQUOTA STORAGE units. Use canonical decimal strings beyond JS safe integers. */
	export interface ImapQuotaRoot {
		usedKiB: number | string;
		limitKiB: number | string;
	}

	/** One authorized snapshot. Event counts are independent of the current roots. */
	export interface ImapQuotaReport {
		roots: readonly ImapQuotaRoot[];
		deniedUserSetQuota: number;
		crossTenantBlocks: number;
		i64CeilingWarnings: number;
	}

	const en = {
		title: 'IMAP quota status', storage: 'GETQUOTA storage used / limit (KiB)', root: 'Quota root',
		deniedUserSetQuota: 'Denied user SETQUOTA attempts', crossTenantBlocks: 'Blocked cross-tenant requests',
		i64CeilingWarnings: 'i64::MAX warnings', ceiling: 'At i64::MAX', over: 'Over quota', zero: 'Zero limit',
		empty: 'No quota roots.', available: 'All roots are below quota.', full: 'At least one root is at or over quota.',
		review: 'Please check the storage values for possible overflow at i64::MAX.',
		unavailable: 'IMAP quota status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', complete: 'Refresh complete.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP 配额状态', storage: 'GETQUOTA 已用存储空间 / 上限（KiB）', root: '配额根',
			deniedUserSetQuota: '已拒绝的用户 SETQUOTA 请求数', crossTenantBlocks: '已拦截的跨租户请求数',
			i64CeilingWarnings: 'i64::MAX 警告次数', ceiling: '已达到 i64::MAX', over: '超出配额', zero: '上限为零',
			empty: '暂无配额根。', available: '所有配额根的使用量均低于上限。', full: '至少一个配额根的使用量已达到或超出上限。',
			review: '请您检查存储数值是否存在达到 i64::MAX 后溢出的风险。',
			unavailable: '暂时无法获取 IMAP 配额状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', complete: '已刷新状态。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'IMAP-Kontingentstatus', storage: 'GETQUOTA-Speicherbelegung / Limit (KiB)', root: 'Kontingentwurzel',
			deniedUserSetQuota: 'Abgelehnte SETQUOTA-Versuche von Benutzern', crossTenantBlocks: 'Blockierte mandantenübergreifende Anfragen',
			i64CeilingWarnings: 'Warnungen zu i64::MAX', ceiling: 'i64::MAX erreicht', over: 'Limit überschritten', zero: 'Limit ist null',
			empty: 'Keine Kontingentwurzeln.', available: 'Alle Kontingentwurzeln liegen unter ihrem Limit.',
			full: 'Mindestens eine Kontingentwurzel hat ihr Limit erreicht oder überschritten.',
			review: 'Prüfen Sie die Speicherwerte auf einen möglichen Überlauf bei i64::MAX.',
			unavailable: 'Der IMAP-Kontingentstatus ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', complete: 'Aktualisierung abgeschlossen.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	const counters = ['deniedUserSetQuota', 'crossTenantBlocks', 'i64CeilingWarnings'] as const;
	const maxRoots = 64; // quota_root_guard::MAX_ROOTS
	const i64Max = 9223372036854775807n;

	function storageValue(n: number | string) {
		if (typeof n === 'number') return Number.isSafeInteger(n) && n >= 0 ? BigInt(n || 0) : null;
		if (typeof n !== 'string' || n.length > 19 || !/^(0|[1-9][0-9]*)$/.test(n)) return null;
		const value = BigInt(n);
		return value <= i64Max ? value : null;
	}

	function snapshot(report: ImapQuotaReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report) || !Object.hasOwn(report, 'roots')
			|| !counters.every(key => Object.hasOwn(report, key))) return null;
		const { roots, deniedUserSetQuota, crossTenantBlocks, i64CeilingWarnings } = report;
		const counts = { deniedUserSetQuota, crossTenantBlocks, i64CeilingWarnings };
		if (!Array.isArray(roots) || roots.length > maxRoots
			|| counters.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)) return null;

		// Root names can identify mailboxes. Only project storage values and local ordinals.
		const rows = [];
		for (let i = 0; i < roots.length; i++) {
			if (!Object.hasOwn(roots, i)) return null;
			const root: ImapQuotaRoot = roots[i];
			if (!root || typeof root !== 'object' || Array.isArray(root)
				|| !Object.hasOwn(root, 'usedKiB') || !Object.hasOwn(root, 'limitKiB')) return null;
			const used = storageValue(root.usedKiB);
			const limit = storageValue(root.limitKiB);
			if (used === null || limit === null) return null;
			rows.push({ ordinal: i + 1, used, limit, ceiling: used === i64Max || limit === i64Max });
		}
		return {
			counts, rows, full: rows.some(row => row.used >= row.limit),
			warn: i64CeilingWarnings > 0 || rows.some(row => row.ceiling)
		};
	}

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the snapshot and action. */
		report: ImapQuotaReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const percentages = $derived(new Intl.NumberFormat($locale, { style: 'percent', maximumFractionDigits: 1 }));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'complete' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		!view.rows.length ? copy.empty : view.full ? copy.full : copy.available,
		view.warn && copy.review,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function utilization(used: bigint, limit: bigint) {
		if (used > limit) return copy.over;
		if (limit === 0n) return copy.zero;
		// Round down before converting to a number so one free KiB never displays as full.
		const tenths = Number(used * 1000n / limit);
		if (used > 0n && !tenths) return '<' + clean(percentages.format(0.001));
		return clean(percentages.format(tenths / 1000));
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// A new snapshot or callback retires the previous request before DOM changes.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (current === action) phase = 'complete';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="imap-quota" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:quota-warning={!view || view.full || view.warn || phase === 'failed'}>
		<span class="quota-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl class="quota-events">
			{#each counters as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{clean(numbers.format(view.counts[key] || 0))}</bdi></dd>
				</div>
			{/each}
		</dl>
		{#if view.rows.length}
			<h3 id="{uid}-storage">{copy.storage}</h3>
			<dl class="quota-roots" aria-labelledby="{uid}-storage">
				{#each view.rows as row (row.ordinal)}
					<div>
						<dt>{copy.root} <bdi dir="auto">{clean(numbers.format(row.ordinal))}</bdi></dt>
						<dd><bdi dir="auto">{clean(numbers.format(row.used))}</bdi> / <bdi dir="auto">{clean(numbers.format(row.limit))}</bdi></dd>
						<dd class:quota-warning={row.used >= row.limit}><bdi dir="auto">{utilization(row.used, row.limit)}</bdi></dd>
						{#if row.ceiling}<dd class="quota-warning">{copy.ceiling}</dd>{/if}
					</div>
				{/each}
			</dl>
		{/if}
	{/if}
</section>

<style>
	.imap-quota {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	header, .quota-roots div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	header { justify-content: space-between; }
	h2, h3, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	p, dt { color: var(--text-secondary); }
	.quota-events {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-default);
	}
	.quota-events div { display: grid; align-content: space-between; min-width: 0; }
	.quota-events dd { font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	.quota-roots div { padding-block: var(--space-2); border-bottom: 1px solid var(--border-default); }
	.quota-roots dt { flex: 1 1 18ch; }
	.quota-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.quota-warning { color: var(--text-primary); font-weight: var(--weight-semibold); }
	.quota-warning .quota-dot { background: var(--warning-solid); }
	.imap-quota :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
		box-shadow: none;
	}
	.imap-quota :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.imap-quota :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.imap-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: var(--text-primary); }
		.imap-quota :global(button.sj-btn[aria-disabled='true']),
		.imap-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-quota :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .imap-quota :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.imap-quota, .imap-quota :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.imap-quota, p, dt, .quota-warning { color: CanvasText; }
		.quota-events, .quota-roots div { border-color: CanvasText; }
		.quota-dot { border: 1px solid CanvasText; }
		.imap-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: Highlight; }
		.imap-quota :global(button.sj-btn[aria-disabled='true']),
		.imap-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-quota :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 1;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .imap-quota :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
