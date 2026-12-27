<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'chunkCountCapDenials', 'aggregateMessageByteRefusals', 'missingLastFlagAborts', 'smugglingRejections'
	] as const;
	type Metric = (typeof metrics)[number];
	/** RFC 3030 event counts. The size counter counts refusals, not bytes. */
	export type ChunkingBdatSizeReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ChunkingBdatSizeReport | null) {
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
		title: 'SMTP BDAT chunking (RFC 3030)',
		chunkCountCapDenials: {
			label: 'Transfers denied for too many chunks',
			finding: 'Chunk count limit exceeded.'
		},
		aggregateMessageByteRefusals: {
			label: 'Messages refused for exceeding the total byte limit',
			finding: 'Message size limit exceeded.'
		},
		missingLastFlagAborts: {
			label: 'Transfers aborted without the LAST flag',
			finding: 'Missing LAST flag.'
		},
		smugglingRejections: {
			label: 'SMTP smuggling attempts rejected',
			finding: 'SMTP smuggling blocked.'
		},
		quiet: 'No BDAT rejections or aborts reported.',
		unavailable: 'The BDAT report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP BDAT 分块传输（RFC 3030）',
			chunkCountCapDenials: {
				label: '因分块数量超限而拒绝的传输次数',
				finding: '分块数量超出上限。'
			},
			aggregateMessageByteRefusals: {
				label: '因总字节数超限而拒绝的邮件数',
				finding: '邮件总大小超出上限。'
			},
			missingLastFlagAborts: {
				label: '因缺少 LAST 标志而中止的传输次数',
				finding: '缺少 LAST 标志。'
			},
			smugglingRejections: {
				label: '拦截 SMTP 走私的次数',
				finding: '已拦截 SMTP 走私。'
			},
			quiet: '暂无 BDAT 传输被拒绝或中止的记录。',
			unavailable: '暂时无法获取 BDAT 报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'SMTP-BDAT-Übertragung in Blöcken (RFC 3030)',
			chunkCountCapDenials: {
				label: 'Wegen zu vieler Blöcke abgelehnte Übertragungen',
				finding: 'Maximale Blockanzahl überschritten.'
			},
			aggregateMessageByteRefusals: {
				label: 'Abgelehnte Nachrichten über dem Byte-Limit',
				finding: 'Maximale Nachrichtengröße überschritten.'
			},
			missingLastFlagAborts: {
				label: 'Abgebrochene Übertragungen ohne LAST-Markierung',
				finding: 'LAST-Markierung fehlt.'
			},
			smugglingRejections: {
				label: 'Abgewehrte SMTP-Smuggling-Versuche',
				finding: 'SMTP-Smuggling blockiert.'
			},
			quiet: 'Keine abgelehnten oder abgebrochenen BDAT-Übertragungen gemeldet.',
			unavailable: 'Der BDAT-Bericht ist nicht verfügbar.',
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
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: ChunkingBdatSizeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived(view?.filter(row => row.count > 0).map(row => copy[row.key].finding) ?? []);
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || copy.quiet,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="chunking-bdat" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.chunking-bdat {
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
	.chunking-bdat :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.chunking-bdat :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.chunking-bdat :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.chunking-bdat :global(button.sj-btn) { border-color: var(--text-caption); }
		.chunking-bdat :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.chunking-bdat :global(button.sj-btn[aria-disabled='true']),
		.chunking-bdat :global(button.sj-btn[aria-disabled='true']:hover),
		.chunking-bdat :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .chunking-bdat :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.chunking-bdat, .chunking-bdat :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.chunking-bdat, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.chunking-bdat :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.chunking-bdat :global(button.sj-btn[aria-disabled='true']),
		.chunking-bdat :global(button.sj-btn[aria-disabled='true']:hover),
		.chunking-bdat :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .chunking-bdat :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
