<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['verifiedCrls', 'staleCrlDenials', 'pinMismatchRefusals', 'compromisedCaLatches'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals only. The verifier owns issuer pin checks and persistent CA blocks. */
	export type CrlIssuerPinReport = Readonly<Record<Metric, number>>;

	function snapshot(report: CrlIssuerPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Metric, number> = Object.create(null);
			for (const key of metrics) {
				// Each getter can remove a later field. Never enumerate the rest of the report.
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
		title: 'Issuer pinning for RFC 5280 CRLs',
		verifiedCrls: 'Verified CRLs',
		staleCrlDenials: 'Denials due to stale CRLs',
		pinMismatchRefusals: 'Refusals due to issuer pin mismatches',
		compromisedCaLatches: 'Compromised CAs still blocked',
		empty: 'No CRL checks reported.',
		verified: 'CRLs verified without reported denials or blocks.',
		stale: 'Stale CRLs were rejected.',
		mismatch: 'Some CRL issuers did not match the configured pin.',
		compromised: 'Compromised certificate authorities remain blocked.',
		unavailable: 'CRL counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'RFC 5280 证书吊销列表（CRL）签发者固定',
			verifiedCrls: '已验证的 CRL 数量',
			staleCrlDenials: '因 CRL 过期而拒绝的次数',
			pinMismatchRefusals: '因签发者与固定值不匹配而拒绝的次数',
			compromisedCaLatches: '持续被阻止的受损证书颁发机构数',
			empty: '暂无 CRL 检查记录。',
			verified: 'CRL 已通过验证，未报告拒绝或阻止记录。',
			stale: '已拒绝过期的 CRL。',
			mismatch: '部分 CRL 签发者与配置的固定值不匹配。',
			compromised: '受损的证书颁发机构仍被阻止。',
			unavailable: '暂时无法获取 CRL 统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Ausstellerbindung für CRLs nach RFC 5280',
			verifiedCrls: 'Verifizierte Sperrlisten',
			staleCrlDenials: 'Ablehnungen wegen veralteter Sperrlisten',
			pinMismatchRefusals: 'Ablehnungen wegen abweichender Aussteller-Pins',
			compromisedCaLatches: 'Weiterhin gesperrte kompromittierte Zertifizierungsstellen',
			empty: 'Keine CRL-Prüfungen gemeldet.',
			verified: 'Sperrlisten verifiziert. Keine Ablehnungen oder Sperren gemeldet.',
			stale: 'Veraltete Sperrlisten wurden abgelehnt.',
			mismatch: 'Einige CRL-Aussteller stimmten nicht mit dem hinterlegten Pin überein.',
			compromised: 'Kompromittierte Zertifizierungsstellen bleiben gesperrt.',
			unavailable: 'Die CRL-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action together. */
		report: CrlIssuerPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.staleCrlDenials > 0 && copy.stale,
		counts.pinMismatchRefusals > 0 && copy.mismatch,
		counts.compromisedCaLatches > 0 && copy.compromised
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		const summary = warnings.join(space) || (counts?.verifiedCrls ? copy.verified : copy.empty);
		return phase ? summary + space + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Feedback belongs to one report and callback. Move focus before removing the button.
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

<section class="crl-issuer-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.crl-issuer-pin {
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
	.refresh-spinner { display: inline-flex; }
	.crl-issuer-pin :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.crl-issuer-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.crl-issuer-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.crl-issuer-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']),
		.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .crl-issuer-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.crl-issuer-pin, .crl-issuer-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.crl-issuer-pin, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.crl-issuer-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']),
		.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.crl-issuer-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .crl-issuer-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
