<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['cleanChecks', null],
		['punycodeConfusables', 'lookalike'],
		['displayNameSpoofs', 'spoof'],
		['dmarcFailFlags', 'dmarc']
	] as const;

	/** Aggregate transport-rule counts for one authorized scope. Findings can overlap. */
	export type SenderDomainSpoofReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: SenderDomainSpoofReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, finding] of metrics) {
				// An earlier getter can delete a later count and expose an inherited value.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, finding: n > 0 ? finding : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Sender domain spoofing checks',
		cleanChecks: 'Clean checks',
		punycodeConfusables: 'Punycode lookalikes',
		displayNameSpoofs: 'Display name spoofs',
		dmarcFailFlags: 'DMARC failure flags',
		lookalike: 'Transport rules flagged lookalike Punycode domains.',
		spoof: 'Transport rules flagged suspected display name spoofing.',
		dmarc: 'Transport rules flagged DMARC failures.',
		empty: 'No checks recorded.',
		quiet: 'Transport rules reported no spoofing indicators or DMARC failures.',
		unavailable: 'Sender spoofing counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '发件人域名仿冒检查',
			cleanChecks: '未发现异常的检查次数',
			punycodeConfusables: '易混淆的 Punycode 域名数',
			displayNameSpoofs: '显示名称仿冒次数',
			dmarcFailFlags: 'DMARC 验证失败标记数',
			lookalike: '传输规则已标记易混淆的 Punycode 域名。',
			spoof: '传输规则已标记疑似仿冒显示名称的邮件。',
			dmarc: '传输规则已标记 DMARC 验证失败的邮件。',
			empty: '暂无检查记录。',
			quiet: '传输规则未发现仿冒迹象或 DMARC 验证失败的情况。',
			unavailable: '暂时无法获取发件人仿冒统计数据。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Prüfung auf gefälschte Absenderdomains',
			cleanChecks: 'Prüfungen ohne Befund',
			punycodeConfusables: 'Verwechslungsähnliche Punycode-Domains',
			displayNameSpoofs: 'Gefälschte Anzeigenamen',
			dmarcFailFlags: 'Markierte DMARC-Fehlschläge',
			lookalike: 'Transportregeln haben leicht verwechselbare Punycode-Domains markiert.',
			spoof: 'Transportregeln haben möglicherweise gefälschte Anzeigenamen markiert.',
			dmarc: 'Transportregeln haben fehlgeschlagene DMARC-Prüfungen markiert.',
			empty: 'Keine Prüfungen erfasst.',
			quiet: 'Die Transportregeln meldeten weder Hinweise auf Spoofing noch DMARC-Fehlschläge.',
			unavailable: 'Die Zahlen zum Absender-Spoofing sind nicht verfügbar.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden.',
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
		report: SenderDomainSpoofReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived(view?.flatMap(row => row.finding ? [copy[row.finding]] : []) ?? []);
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
			findings.join(separator) || (view.some(row => row.count > 0) ? copy.quiet : copy.empty),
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
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="sender-domain-spoof" lang={$locale} aria-labelledby="{uid}-title">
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
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.sender-domain-spoof {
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
	.sender-domain-spoof :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sender-domain-spoof :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sender-domain-spoof :global(button.sj-btn) { border-color: var(--text-caption); }
		.sender-domain-spoof :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']),
		.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']:hover),
		.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sender-domain-spoof :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sender-domain-spoof, .sender-domain-spoof :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sender-domain-spoof, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.sender-domain-spoof :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']),
		.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']:hover),
		.sender-domain-spoof :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sender-domain-spoof :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
