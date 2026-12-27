<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['monotonicSyncs', null],
		['rollbackDenials', 'rollback'],
		['vanishedCapBlocks', 'cap'],
		['revokedMailboxLatches', 'revoked']
	] as const;
	type Metric = (typeof metrics)[number][0];

	/** Authorized totals only. Never pass mailbox identifiers or synchronization checkpoints. */
	export type ImapCondstoreModseqReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ImapCondstoreModseqReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// An earlier getter may have removed a later own property.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, warning: n > 0 ? warning : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IMAP CONDSTORE/QRESYNC (RFC 7162)',
		monotonicSyncs: 'Syncs with nondecreasing MODSEQ',
		rollbackDenials: 'Syncs denied for MODSEQ rollback',
		vanishedCapBlocks: 'Syncs blocked by the VANISHED limit',
		revokedMailboxLatches: 'Latched mailbox revocations',
		quiet: 'No sync denials, blocks or mailbox revocations reported.',
		rollback: 'The server denied syncs because MODSEQ decreased.',
		cap: 'The server blocked syncs that exceeded the VANISHED limit.',
		revoked: 'Mailbox access remains blocked after revocation.',
		unavailable: 'IMAP sync counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP CONDSTORE/QRESYNC（RFC 7162）',
			monotonicSyncs: 'MODSEQ 未回退的同步次数',
			rollbackDenials: '因 MODSEQ 回退而拒绝的同步次数',
			vanishedCapBlocks: '因 VANISHED 超限而拦截的同步次数',
			revokedMailboxLatches: '访问权限撤销后持续锁定的邮箱数',
			quiet: '暂无同步被拒绝、被拦截或邮箱访问权限被撤销的记录。',
			rollback: '服务器已拒绝 MODSEQ 回退的同步请求。',
			cap: '服务器已拦截 VANISHED 超限的同步请求。',
			revoked: '邮箱访问权限撤销后，服务器仍会阻止访问。',
			unavailable: '暂时无法获取 IMAP 同步统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'IMAP CONDSTORE/QRESYNC (RFC 7162)',
			monotonicSyncs: 'Synchronisierungen mit gleichbleibendem oder steigendem MODSEQ',
			rollbackDenials: 'Wegen gesunkenem MODSEQ abgelehnte Synchronisierungen',
			vanishedCapBlocks: 'Durch das VANISHED-Limit blockierte Synchronisierungen',
			revokedMailboxLatches: 'Fortbestehende Sperren nach Entzug des Postfachzugriffs',
			quiet: 'Keine abgelehnten oder blockierten Synchronisierungen und keine Zugriffsentzüge gemeldet.',
			rollback: 'Der Server hat Synchronisierungen wegen eines gesunkenen MODSEQ abgelehnt.',
			cap: 'Der Server hat Synchronisierungen blockiert, die das VANISHED-Limit überschritten haben.',
			revoked: 'Der Postfachzugriff bleibt nach dem Entzug gesperrt.',
			unavailable: 'Die IMAP-Synchronisierungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report on scope changes. Null withdraws counts and refresh. */
		report: ImapCondstoreModseqReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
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

<section class="imap-condstore-modseq-panel" lang={$locale} aria-labelledby="{uid}-title">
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
	.imap-condstore-modseq-panel {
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
	.imap-condstore-modseq-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--border-hover);
	}
	.imap-condstore-modseq-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.imap-condstore-modseq-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']),
		.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .imap-condstore-modseq-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.imap-condstore-modseq-panel, .imap-condstore-modseq-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.imap-condstore-modseq-panel, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.imap-condstore-modseq-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']),
		.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-condstore-modseq-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .imap-condstore-modseq-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
