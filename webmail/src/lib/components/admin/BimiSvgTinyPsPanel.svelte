<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = ['verifiedLogos', 'activeMarkupDenials', 'vmcPinFailures', 'oversizedSvgRefusals'] as const;
	type Counter = (typeof counters)[number];

	/** Authorized aggregate counts only. No logo, certificate or sender details. */
	export type BimiSvgTinyPsReport = Readonly<Record<Counter, number>>;

	function snapshot(report: BimiSvgTinyPsReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Counter; count: number }[] = [];
			for (const key of counters) {
				// A getter may remove the next field and expose a prototype value.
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
		title: 'BIMI SVG Tiny PS checks',
		verifiedLogos: 'Verified logos',
		activeMarkupDenials: 'Logos blocked for active markup',
		vmcPinFailures: 'VMC pin failures',
		oversizedSvgRefusals: 'Oversized SVG files refused',
		warnings: {
			activeMarkupDenials: 'Logos containing active markup were blocked.',
			vmcPinFailures: 'VMC pin checks failed.',
			oversizedSvgRefusals: 'Oversized SVG files were refused.'
		},
		empty: 'No BIMI checks reported.',
		quiet: 'Logos verified. No issues reported.',
		unavailable: 'BIMI counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing BIMI counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh BIMI counts.',
		retry: 'Please try again later.'
	};

	const messages = {
		en,
		zh: {
			title: 'BIMI SVG Tiny PS 检查',
			verifiedLogos: '已通过验证的标志数',
			activeMarkupDenials: '因含有活动标记而被拦截的标志数',
			vmcPinFailures: 'VMC 证书固定校验失败次数',
			oversizedSvgRefusals: '因超出大小限制而被拒绝的 SVG 文件数',
			warnings: {
				activeMarkupDenials: '已拦截含有活动标记的标志。',
				vmcPinFailures: 'VMC 证书固定校验失败。',
				oversizedSvgRefusals: '已拒绝超出大小限制的 SVG 文件。'
			},
			empty: '暂无 BIMI 检查记录。',
			quiet: '标志已通过验证，未报告异常。',
			unavailable: '暂时无法获取 BIMI 统计。',
			refresh: '刷新统计',
			pending: '正在刷新 BIMI 统计…',
			requested: '已请求刷新。',
			failed: '无法刷新 BIMI 统计。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'BIMI-Prüfungen für SVG Tiny PS',
			verifiedLogos: 'Verifizierte Logos',
			activeMarkupDenials: 'Wegen aktiver Auszeichnungselemente blockierte Logos',
			vmcPinFailures: 'Fehlgeschlagene VMC-Pin-Prüfungen',
			oversizedSvgRefusals: 'Abgelehnte übergroße SVG-Dateien',
			warnings: {
				activeMarkupDenials: 'Logos mit aktiven Auszeichnungselementen wurden blockiert.',
				vmcPinFailures: 'VMC-Pin-Prüfungen sind fehlgeschlagen.',
				oversizedSvgRefusals: 'Zu große SVG-Dateien wurden abgelehnt.'
			},
			empty: 'Keine BIMI-Prüfungen gemeldet.',
			quiet: 'Logos verifiziert. Keine Probleme gemeldet.',
			unavailable: 'Die BIMI-Prüfzahlen sind nicht verfügbar.',
			refresh: 'Zahlen aktualisieren',
			pending: 'BIMI-Prüfzahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die BIMI-Prüfzahlen konnten nicht aktualisiert werden.',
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
		report: BimiSvgTinyPsReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const findings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedLogos' && count > 0 ? [copy.warnings[key]] : []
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

<section class="bimi-svg-tiny-ps" lang={$locale} aria-labelledby="{uid}-title">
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
	.bimi-svg-tiny-ps {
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
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.bimi-svg-tiny-ps :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.bimi-svg-tiny-ps :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.bimi-svg-tiny-ps :global(button.sj-btn) { border-color: var(--text-caption); }
		.bimi-svg-tiny-ps :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']),
		.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']:hover),
		.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .bimi-svg-tiny-ps :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.bimi-svg-tiny-ps, .bimi-svg-tiny-ps :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.bimi-svg-tiny-ps, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.bimi-svg-tiny-ps :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']),
		.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']:hover),
		.bimi-svg-tiny-ps :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .bimi-svg-tiny-ps :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
