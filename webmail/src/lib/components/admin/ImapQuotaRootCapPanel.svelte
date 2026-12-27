<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedChecks', 'storageCapDenials', 'aliasRefusalBlocks', 'revokedMailboxLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Authorized RFC 9208 counters only. Never include mailbox, root or account identifiers. */
	export type ImapQuotaRootCapReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ImapQuotaRootCapReport | null) {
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
		title: 'IMAP QUOTA / SETQUOTA (RFC 9208)',
		admittedChecks: 'Admitted checks',
		storageCapDenials: 'Requests denied by the storage limit',
		aliasRefusalBlocks: 'Requests blocked for using aliases',
		revokedMailboxLatches: 'Locks retained after mailbox revocation',
		quiet: 'No blocked requests or revocation locks reported.',
		warnings: {
			storageCapDenials: 'The server denied requests that exceeded the storage limit.',
			aliasRefusalBlocks: 'The server blocked requests that used aliases.',
			revokedMailboxLatches: 'Mailbox access remains blocked after revocation.'
		},
		unavailable: 'IMAP quota counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP QUOTA / SETQUOTA（RFC 9208）',
			admittedChecks: '获准的检查次数',
			storageCapDenials: '因存储空间超限而拒绝的请求数',
			aliasRefusalBlocks: '因使用别名而拦截的请求数',
			revokedMailboxLatches: '邮箱访问权限撤销后仍生效的锁定数',
			quiet: '未报告请求被拦截或邮箱访问权限撤销后仍锁定的情况。',
			warnings: {
				storageCapDenials: '服务器已拒绝超出存储空间上限的请求。',
				aliasRefusalBlocks: '服务器已拦截使用别名的请求。',
				revokedMailboxLatches: '邮箱访问权限撤销后，访问仍被阻止。'
			},
			unavailable: '暂时无法获取 IMAP 配额统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'IMAP QUOTA / SETQUOTA (RFC 9208)',
			admittedChecks: 'Zugelassene Prüfungen',
			storageCapDenials: 'Wegen des Speicherlimits abgelehnte Anfragen',
			aliasRefusalBlocks: 'Wegen Aliasnamen blockierte Anfragen',
			revokedMailboxLatches: 'Sperren nach Entzug des Postfachzugriffs',
			quiet: 'Keine blockierten Anfragen oder Zugriffssperren gemeldet.',
			warnings: {
				storageCapDenials: 'Der Server hat Anfragen abgelehnt, die das Speicherlimit überschritten.',
				aliasRefusalBlocks: 'Der Server hat Anfragen mit Aliasnamen blockiert.',
				revokedMailboxLatches: 'Der Postfachzugriff bleibt nach dem Rechteentzug gesperrt.'
			},
			unavailable: 'Die IMAP-Kontingentstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: ImapQuotaRootCapReport | null;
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
		key !== 'admittedChecks' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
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

<section class="imap-quota-root-panel" lang={$locale} aria-labelledby="{uid}-title">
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
	.imap-quota-root-panel {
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
	.imap-quota-root-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--border-hover);
	}
	.imap-quota-root-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.imap-quota-root-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']),
		.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .imap-quota-root-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.imap-quota-root-panel, .imap-quota-root-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.imap-quota-root-panel, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.imap-quota-root-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']),
		.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.imap-quota-root-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .imap-quota-root-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
