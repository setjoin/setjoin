<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'scannedAttachments', 'scriptActionBlocks', 'hexEscapeObfuscationHits', 'nestingXrefDenials'
	] as const;

	/** Authorized aggregate counters. A single attachment can contribute multiple findings. */
	export type PdfJsActionReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: PdfJsActionReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				// A getter can delete a later field. Check ownership immediately before each read.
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
		title: 'PDF attachment checks',
		scannedAttachments: 'Attachments scanned',
		scriptActionBlocks: 'JavaScript or other actions blocked',
		hexEscapeObfuscationHits: 'Hex escape obfuscation detected',
		nestingXrefDenials: 'Nesting or cross-reference (xref) denials',
		warnings: {
			scriptActionBlocks: 'The scanner blocked JavaScript or other PDF actions.',
			hexEscapeObfuscationHits: 'The scanner detected obfuscation using hex escapes.',
			nestingXrefDenials: 'Nesting or cross-reference checks rejected attachments.'
		},
		empty: 'No PDF attachments scanned.',
		quiet: 'No findings reported.',
		unavailable: 'The PDF attachment report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};

	const messages = {
		en,
		zh: {
			title: 'PDF 附件检查',
			scannedAttachments: '已扫描的附件数',
			scriptActionBlocks: 'JavaScript 或其他操作拦截次数',
			hexEscapeObfuscationHits: '十六进制转义混淆检出次数',
			nestingXrefDenials: '嵌套或交叉引用（xref）检查拒绝次数',
			warnings: {
				scriptActionBlocks: '已拦截 JavaScript 或其他 PDF 操作。',
				hexEscapeObfuscationHits: '检测到使用十六进制转义的混淆内容。',
				nestingXrefDenials: '部分附件未通过嵌套或交叉引用检查。'
			},
			empty: '尚未扫描 PDF 附件。',
			quiet: '未报告异常。',
			unavailable: '暂时无法获取 PDF 附件检查报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Prüfung von PDF-Anhängen',
			scannedAttachments: 'Geprüfte Anhänge',
			scriptActionBlocks: 'Blockiertes JavaScript oder andere blockierte Aktionen',
			hexEscapeObfuscationHits: 'Erkannte Verschleierungen durch hexadezimale Escape-Sequenzen',
			nestingXrefDenials: 'Ablehnungen wegen Verschachtelung oder Querverweisen (xref)',
			warnings: {
				scriptActionBlocks: 'Der Scanner hat JavaScript oder andere PDF-Aktionen blockiert.',
				hexEscapeObfuscationHits: 'Der Scanner hat Verschleierung durch hexadezimale Escape-Sequenzen erkannt.',
				nestingXrefDenials: 'Die Prüfung der Verschachtelung oder der Querverweise hat Anhänge abgewiesen.'
			},
			empty: 'Keine PDF-Anhänge geprüft.',
			quiet: 'Keine Auffälligkeiten gemeldet.',
			unavailable: 'Der Bericht zu PDF-Anhängen ist nicht verfügbar.',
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
		/** Replace the report on scope changes. Pass null to withdraw counts and refresh. */
		report: PdfJsActionReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const findings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'scannedAttachments' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || (rows.some(row => row.count > 0) ? copy.quiet : copy.empty),
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="pdf-js-action" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!rows || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.pdf-js-action {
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
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.pdf-js-action :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.pdf-js-action :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.pdf-js-action :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.pdf-js-action :global(button.sj-btn) { border-color: var(--text-caption); }
		.pdf-js-action :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.pdf-js-action :global(button.sj-btn[aria-disabled='true']),
		.pdf-js-action :global(button.sj-btn[aria-disabled='true']:hover),
		.pdf-js-action :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .pdf-js-action :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.pdf-js-action, .pdf-js-action :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.pdf-js-action, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.pdf-js-action :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.pdf-js-action :global(button.sj-btn[aria-disabled='true']),
		.pdf-js-action :global(button.sj-btn[aria-disabled='true']:hover),
		.pdf-js-action :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .pdf-js-action :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
