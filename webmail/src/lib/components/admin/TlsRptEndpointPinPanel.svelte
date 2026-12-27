<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['verifiedEndpoints', null],
		['ssrfBlockDenials', 'blocked'],
		['sizeCapRefusals', 'oversize'],
		['disabledDomainLatches', 'disabled']
	] as const;

	/** Authorized RFC 8460 counters only. Endpoint identities and report bodies stay on the server. */
	export type TlsRptEndpointPinReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: TlsRptEndpointPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'SMTP TLS-RPT endpoint pinning (RFC 8460)',
		verifiedEndpoints: 'Verified endpoints',
		ssrfBlockDenials: 'Requests blocked by SSRF protection',
		sizeCapRefusals: 'Reports refused for exceeding the size limit',
		disabledDomainLatches: 'Disabled-domain lockouts',
		blocked: 'SSRF protection blocked endpoint requests.',
		oversize: 'Reports exceeded the size limit and were refused.',
		disabled: 'Reporting was locked out for disabled domains.',
		clear: 'No SSRF blocks, size refusals or domain lockouts reported.',
		empty: 'No TLS-RPT endpoint activity reported.',
		unavailable: 'TLS-RPT endpoint counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP TLS-RPT 端点固定（RFC 8460）',
			verifiedEndpoints: '已验证的端点数',
			ssrfBlockDenials: 'SSRF 防护拦截的请求数',
			sizeCapRefusals: '因超出大小限制而拒绝的报告数',
			disabledDomainLatches: '已停用域的锁定次数',
			blocked: 'SSRF 防护已拦截端点请求。',
			oversize: '部分报告因超出大小限制而被拒绝。',
			disabled: '已锁定停用域的报告发送功能。',
			clear: '暂无 SSRF 拦截、报告超限被拒或域锁定记录。',
			empty: '暂无 TLS-RPT 端点活动记录。',
			unavailable: '暂时无法获取 TLS-RPT 端点统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Endpunktbindung für SMTP TLS-RPT (RFC 8460)',
			verifiedEndpoints: 'Verifizierte Endpunkte',
			ssrfBlockDenials: 'Vom SSRF-Schutz blockierte Anfragen',
			sizeCapRefusals: 'Wegen ihrer Größe abgelehnte Berichte',
			disabledDomainLatches: 'Sperren für deaktivierte Domains',
			blocked: 'Der SSRF-Schutz hat Anfragen an Endpunkte blockiert.',
			oversize: 'Zu große Berichte wurden abgelehnt.',
			disabled: 'Für deaktivierte Domains wurde der Berichtsversand gesperrt.',
			clear: 'Keine SSRF-Blockierungen, Ablehnungen wegen der Größe oder Domainsperren gemeldet.',
			empty: 'Keine Aktivität an TLS-RPT-Endpunkten gemeldet.',
			unavailable: 'Die Zahlen zu TLS-RPT-Endpunkten sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: TlsRptEndpointPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	// A new report or handler retires any in-flight refresh, even if the same handler returns.
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/\p{Zs}/gu, '')
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// Move focus while the withdrawn button is still connected.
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="tls-rpt-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="tls-rpt-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="tls-rpt-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.tls-rpt-pin {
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
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.tls-rpt-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.tls-rpt-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.tls-rpt-spinner { display: inline-flex; }
	.tls-rpt-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.tls-rpt-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tls-rpt-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.tls-rpt-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']),
		.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .tls-rpt-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tls-rpt-pin, .tls-rpt-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.tls-rpt-pin, p, dt { color: CanvasText; }
		.tls-rpt-dot { border: 1px solid CanvasText; }
		.tls-rpt-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']),
		.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.tls-rpt-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .tls-rpt-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
