<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedParams', 'xtextSyntaxDenials', 'notifyConflictRefusals', 'bounceCapDrops'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate RFC 3461 counts only. Envelope and bounce data stay with the caller. */
	export type SmtpDsnEnvidReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SmtpDsnEnvidReport | null) {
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
		title: 'SMTP DSN parameters (RFC 3461)',
		admittedParams: 'ENVID and ORCPT parameters admitted',
		xtextSyntaxDenials: 'Parameters denied for invalid xtext syntax',
		notifyConflictRefusals: 'Requests refused for conflicting NOTIFY options',
		bounceCapDrops: 'Bounces dropped at the limit',
		quiet: 'No denials, refusals or dropped bounces reported.',
		warnings: {
			xtextSyntaxDenials: 'The server denied parameters with invalid xtext syntax.',
			notifyConflictRefusals: 'The server refused requests with conflicting NOTIFY options.',
			bounceCapDrops: 'The server dropped bounces after reaching the limit.'
		},
		unavailable: 'SMTP DSN counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP DSN 参数（RFC 3461）',
			admittedParams: '已接受的 ENVID 和 ORCPT 参数数量',
			xtextSyntaxDenials: '因 xtext 语法错误而被拒绝的参数数量',
			notifyConflictRefusals: '因 NOTIFY 选项冲突而被拒绝的请求数',
			bounceCapDrops: '达到上限后丢弃的退信数',
			quiet: '未报告参数或请求被拒绝，也未报告退信被丢弃。',
			warnings: {
				xtextSyntaxDenials: '部分参数因 xtext 语法错误而被拒绝。',
				notifyConflictRefusals: '部分请求因 NOTIFY 选项冲突而被拒绝。',
				bounceCapDrops: '达到上限后，服务器丢弃了部分退信。'
			},
			unavailable: '暂时无法获取 SMTP DSN 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'SMTP-DSN-Parameter (RFC 3461)',
			admittedParams: 'Akzeptierte ENVID- und ORCPT-Parameter',
			xtextSyntaxDenials: 'Wegen ungültiger xtext-Syntax abgelehnte Parameter',
			notifyConflictRefusals: 'Wegen widersprüchlicher NOTIFY-Optionen abgelehnte Anfragen',
			bounceCapDrops: 'Nach Erreichen des Limits verworfene Unzustellbarkeitsmeldungen',
			quiet: 'Keine Ablehnungen oder verworfenen Unzustellbarkeitsmeldungen gemeldet.',
			warnings: {
				xtextSyntaxDenials: 'Der Server hat Parameter wegen ungültiger xtext-Syntax abgelehnt.',
				notifyConflictRefusals: 'Der Server hat Anfragen wegen widersprüchlicher NOTIFY-Optionen abgelehnt.',
				bounceCapDrops: 'Nach Erreichen des Limits hat der Server Unzustellbarkeitsmeldungen verworfen.'
			},
			unavailable: 'Die SMTP-DSN-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: SmtpDsnEnvidReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'admittedParams' && count > 0 ? [copy.warnings[key]] : []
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

<section class="smtp-dsn-panel" lang={$locale} aria-labelledby="{uid}-title">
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
	.smtp-dsn-panel {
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
	.smtp-dsn-panel :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--border-hover);
	}
	.smtp-dsn-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-dsn-panel :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']),
		.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-dsn-panel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-dsn-panel, .smtp-dsn-panel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-dsn-panel, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-dsn-panel :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']),
		.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-dsn-panel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-dsn-panel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
