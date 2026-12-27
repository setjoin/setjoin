<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedSessions', 'earlyTalkerDrops', 'bareLfBlocks', 'abortedConnectionLatches'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Aggregate RFC 2920 guard outcomes for one authorized reporting window. */
	export type SmtpPipeliningSyncBanReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SmtpPipeliningSyncBanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can delete a later field and expose its prototype value.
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
		title: 'SMTP PIPELINING smuggling protection (RFC 2920)',
		admittedSessions: 'Admitted sessions',
		earlyTalkerDrops: 'Early-talker drops',
		bareLfBlocks: 'Bare LF blocks',
		abortedConnectionLatches: 'Connections blocked after an abort',
		quiet: 'No early-talker drops, bare LF blocks or connection aborts reported.',
		warnings: {
			earlyTalkerDrops: 'The server dropped connections that sent data before the greeting.',
			bareLfBlocks: 'The server blocked lines ending in LF without CR.',
			abortedConnectionLatches: 'Aborted connections remain blocked.',
		},
		unavailable: 'The SMTP PIPELINING report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP PIPELINING 走私防护（RFC 2920）',
			admittedSessions: '已接受的会话数',
			earlyTalkerDrops: '因提前发送数据而断开的连接数',
			bareLfBlocks: '拦截孤立 LF 的次数',
			abortedConnectionLatches: '中止后仍被阻止的连接数',
			quiet: '未报告提前发送数据、拦截孤立 LF 或中止连接的情况。',
			warnings: {
				earlyTalkerDrops: '服务器已断开在问候语发出前就发送数据的连接。',
				bareLfBlocks: '服务器已拦截以 LF 结尾且 LF 前缺少 CR 的行。',
				abortedConnectionLatches: '已中止的连接仍被阻止。',
			},
			unavailable: '暂时无法获取 SMTP PIPELINING 报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Schutz vor SMTP-Smuggling bei PIPELINING (RFC 2920)',
			admittedSessions: 'Zugelassene Sitzungen',
			earlyTalkerDrops: 'Verbindungsabbrüche wegen vorzeitiger Datenübertragung',
			bareLfBlocks: 'Blockierte Zeilen mit LF ohne CR',
			abortedConnectionLatches: 'Nach Abbruch gesperrte Verbindungen',
			quiet: 'Keine vorzeitigen Übertragungen, blockierten Zeilen oder abgebrochenen Verbindungen gemeldet.',
			warnings: {
				earlyTalkerDrops: 'Der Server hat Verbindungen mit Datenübertragung vor der Begrüßung getrennt.',
				bareLfBlocks: 'Der Server hat Zeilen mit LF ohne vorangestelltes CR blockiert.',
				abortedConnectionLatches: 'Abgebrochene Verbindungen bleiben gesperrt.',
			},
			unavailable: 'Der Bericht zu SMTP PIPELINING ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: SmtpPipeliningSyncBanReport | null;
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
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return { warning: true, text: copy.unavailable + separator + copy.retry };

		const findings = view.flatMap(({ key, count }) =>
			count > 0 && key !== 'admittedSessions' ? [copy.warnings[key]] : []
		);
		const text = [
			findings.join(separator) || copy.quiet,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
		return { warning: findings.length > 0 || phase === 'failed', text };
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
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="smtp-pipelining-sync-ban" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}
							<Spinner size={16} label={copy.pending} />
						{:else}
							<Icon name="RefreshCw" size={16} strokeWidth={1.75} />
						{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={status.warning} aria-hidden="true"></span>{status.text}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.smtp-pipelining-sync-ban {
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
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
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
	dd {
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.smtp-pipelining-sync-ban :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.smtp-pipelining-sync-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.smtp-pipelining-sync-ban :global(button.sj-btn) { border-color: var(--text-caption); }
		.smtp-pipelining-sync-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']),
		.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .smtp-pipelining-sync-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.smtp-pipelining-sync-ban, .smtp-pipelining-sync-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.smtp-pipelining-sync-ban, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.smtp-pipelining-sync-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']),
		.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.smtp-pipelining-sync-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .smtp-pipelining-sync-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
