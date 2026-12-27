<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['verifiedSignatures', 'sha1Denials', 'weakKeyRefusals', 'disabledDomainLatches'] as const;
	type Metric = (typeof metrics)[number];
	export type DkimRsaSha1BanReport = Readonly<Record<Metric, number>>;

	function snapshot(report: DkimRsaSha1BanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// A getter can delete a later counter. Check ownership immediately before each read.
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'DKIM rsa-sha1 ban and RSA key length (RFC 8301)',
		verifiedSignatures: 'Verified signatures',
		sha1Denials: 'Signatures rejected for rsa-sha1',
		weakKeyRefusals: 'Signatures rejected for short RSA keys',
		disabledDomainLatches: 'Domains locked in the disabled state',
		sha1: 'The rsa-sha1 ban blocked signatures.',
		weak: 'RSA keys below the minimum bit length were rejected.',
		disabled: 'Domains remain disabled.',
		empty: 'No DKIM events reported.',
		clear: 'No signature rejections or disabled domains reported.',
		unavailable: 'DKIM counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing DKIM counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh DKIM counts. Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM rsa-sha1 禁令和 RSA 密钥长度（RFC 8301）',
			verifiedSignatures: '验证通过的签名数',
			sha1Denials: '因使用 rsa-sha1 被拒绝的签名数',
			weakKeyRefusals: '因 RSA 密钥过短被拒绝的签名数',
			disabledDomainLatches: '锁定为停用状态的域名数',
			sha1: '使用 rsa-sha1 的签名已被拒绝。',
			weak: '低于最低位数要求的 RSA 密钥已被拒绝。',
			disabled: '有域名仍处于停用状态。',
			empty: '暂无 DKIM 事件记录。',
			clear: '未报告签名被拒或域名停用的情况。',
			unavailable: '暂时无法获取 DKIM 统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新 DKIM 统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新 DKIM 统计数据。请您稍后再试。'
		},
		de: {
			title: 'DKIM: Verbot von rsa-sha1 und RSA-Schlüssellänge (RFC 8301)',
			verifiedSignatures: 'Verifizierte Signaturen',
			sha1Denials: 'Wegen rsa-sha1 abgelehnte Signaturen',
			weakKeyRefusals: 'Wegen zu kurzer RSA-Schlüssel abgelehnte Signaturen',
			disabledDomainLatches: 'Gegen Reaktivierung gesperrte Domains',
			sha1: 'Signaturen mit rsa-sha1 wurden abgelehnt.',
			weak: 'RSA-Schlüssel unter der Mindestlänge wurden abgelehnt.',
			disabled: 'Domains bleiben deaktiviert.',
			empty: 'Keine DKIM-Ereignisse gemeldet.',
			clear: 'Keine abgelehnten Signaturen oder deaktivierten Domains gemeldet.',
			unavailable: 'Die DKIM-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Die DKIM-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die DKIM-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: DkimRsaSha1BanReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const separator = $derived($locale === "zh" ? "" : " ");
	const warnings = $derived([
		view?.sha1Denials && copy.sha1,
		view?.weakKeyRefusals && copy.weak,
		view?.disabledDomainLatches && copy.disabled
	].filter(Boolean).join(separator));

	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const summary = warnings || (view.verifiedSignatures ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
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

<section class="dkim-rsa-sha1" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!view || warnings.length > 0 || phase === 'failed'}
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
	.dkim-rsa-sha1 {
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
	.dkim-rsa-sha1 :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
	}
	.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-rsa-sha1 :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-rsa-sha1 :global(button.sj-btn) { border-color: var(--text-caption); }
		.dkim-rsa-sha1 :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']),
		.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dkim-rsa-sha1 :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-rsa-sha1, .dkim-rsa-sha1 :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-rsa-sha1, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.dkim-rsa-sha1 :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']),
		.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-rsa-sha1 :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-rsa-sha1 :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
