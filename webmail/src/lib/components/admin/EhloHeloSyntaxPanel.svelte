<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'malformedHostnameRefusals', 'bareIpLiteralBlocks', 'crlfSmugglingDenials', 'selfDomainSpoofRejections'
	] as const;
	type Metric = (typeof metrics)[number];
	export type EhloHeloSyntaxReport = Readonly<Record<Metric, number>>;

	function snapshot(report: EhloHeloSyntaxReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each counter once. Never enumerate or copy SMTP session details.
			if (!metrics.every(key => Object.hasOwn(report, key))) return null;
			const { malformedHostnameRefusals, bareIpLiteralBlocks, crlfSmugglingDenials, selfDomainSpoofRejections } = report;
			const counts = { malformedHostnameRefusals, bareIpLiteralBlocks, crlfSmugglingDenials, selfDomainSpoofRejections };
			return metrics.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0)
				? counts : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SMTP EHLO/HELO rejections',
		malformedHostnameRefusals: 'Malformed hostnames refused',
		bareIpLiteralBlocks: 'Bare IP literals blocked',
		crlfSmugglingDenials: 'CRLF injection or SMTP smuggling attempts denied',
		selfDomainSpoofRejections: 'Attempts to spoof your own domain rejected',
		quiet: 'No greeting rejections reported.',
		syntax: 'Invalid greeting syntax detected.',
		smuggling: 'CRLF injection or SMTP smuggling blocked.',
		spoof: 'Domain spoofing blocked.',
		unavailable: 'The greeting report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP EHLO/HELO 拒绝统计',
			malformedHostnameRefusals: '因主机名格式错误而拒绝的次数',
			bareIpLiteralBlocks: '拦截未加方括号的 IP 地址的次数',
			crlfSmugglingDenials: '拦截 CRLF 注入或 SMTP 走私的次数',
			selfDomainSpoofRejections: '拒绝冒用本域的次数',
			quiet: '暂无拒绝问候命令的记录。',
			syntax: '服务器已拒绝语法错误的问候命令。',
			smuggling: '服务器已拦截 CRLF 注入或 SMTP 走私。',
			spoof: '服务器已拦截冒用您所在域的尝试。',
			unavailable: '暂时无法获取问候命令报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Abgelehnte SMTP-Befehle EHLO/HELO',
			malformedHostnameRefusals: 'Abgelehnte fehlerhafte Hostnamen',
			bareIpLiteralBlocks: 'Blockierte IP-Adressen ohne eckige Klammern',
			crlfSmugglingDenials: 'Abgewehrte Versuche von CRLF-Injektion oder SMTP-Smuggling',
			selfDomainSpoofRejections: 'Abgewehrte Versuche, die eigene Domain vorzutäuschen',
			quiet: 'Keine abgelehnten Begrüßungen gemeldet.',
			syntax: 'Der Server hat Begrüßungen mit ungültiger Syntax abgelehnt.',
			smuggling: 'Der Server hat CRLF-Injektion oder SMTP-Smuggling blockiert.',
			spoof: 'Der Server hat Versuche blockiert, Ihre Domain vorzutäuschen.',
			unavailable: 'Der Bericht zu SMTP-Begrüßungen ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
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
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: EhloHeloSyntaxReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.malformedHostnameRefusals || view?.bareIpLiteralBlocks ? copy.syntax : '',
		view?.crlfSmugglingDenials ? copy.smuggling : '',
		view?.selfDomainSpoofRejections ? copy.spoof : ''
	].filter(Boolean));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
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
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="ehlo-helo" lang={$locale} aria-labelledby="{uid}-title">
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
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ehlo-helo {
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
	.ehlo-helo :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.ehlo-helo :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ehlo-helo :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ehlo-helo :global(button.sj-btn) { border-color: var(--text-caption); }
		.ehlo-helo :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ehlo-helo :global(button.sj-btn[aria-disabled='true']),
		.ehlo-helo :global(button.sj-btn[aria-disabled='true']:hover),
		.ehlo-helo :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ehlo-helo :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ehlo-helo, .ehlo-helo :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ehlo-helo, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.ehlo-helo :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ehlo-helo :global(button.sj-btn[aria-disabled='true']),
		.ehlo-helo :global(button.sj-btn[aria-disabled='true']:hover),
		.ehlo-helo :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ehlo-helo :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
