<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'verifiedSans', warning: null },
		{ key: 'wildcardCapDenials', warning: 'wildcard' },
		{ key: 'cnFallbackRefusals', warning: 'fallback' },
		{ key: 'compromisedCaLatches', warning: 'compromised' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. The verifier owns identity checks and CA compromise latches. */
	export type X509SanDnsPinReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: X509SanDnsPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric['key']; count: number }[] = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (warning && n > 0) warnings.push(warning);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'X.509 SAN DNS pinning (RFC 6125 and RFC 9525)',
		verifiedSans: 'Verified DNS names in SANs',
		wildcardCapDenials: 'Wildcard limit denials',
		cnFallbackRefusals: 'Common name (CN) fallback refusals',
		compromisedCaLatches: 'Compromised CAs still blocked',
		wildcard: 'The wildcard limit blocked some matches.',
		fallback: 'Fallback to the common name (CN) was refused.',
		compromised: 'Compromised certificate authorities remain blocked.',
		clear: 'No wildcard denials, CN fallback refusals or compromised CAs reported.',
		unavailable: 'DNS pinning counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'X.509 SAN 中的 DNS 名称固定（RFC 6125 和 RFC 9525）',
			verifiedSans: '已验证的 SAN 中的 DNS 名称数',
			wildcardCapDenials: '因通配符达到上限而拒绝匹配的次数',
			cnFallbackRefusals: '拒绝回退到通用名称（CN）的次数',
			compromisedCaLatches: '仍被阻止的失陷 CA 数量',
			wildcard: '因通配符达到上限，部分匹配已被拒绝。',
			fallback: '已拒绝回退到通用名称（CN）。',
			compromised: '已失陷的证书颁发机构仍被阻止。',
			clear: '暂无因通配符限制而拒绝匹配、拒绝回退到 CN 或 CA 失陷的记录。',
			unavailable: '暂时无法获取 DNS 名称固定统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'X.509-Bindung an DNS-Namen im SAN (RFC 6125 und RFC 9525)',
			verifiedSans: 'Verifizierte DNS-Namen im SAN',
			wildcardCapDenials: 'Ablehnungen wegen des Platzhalterlimits',
			cnFallbackRefusals: 'Abgelehnte Rückgriffe auf den Common Name (CN)',
			compromisedCaLatches: 'Weiterhin gesperrte kompromittierte CAs',
			wildcard: 'Das Platzhalterlimit hat einige Übereinstimmungen verhindert.',
			fallback: 'Der Rückgriff auf den Common Name (CN) wurde abgelehnt.',
			compromised: 'Kompromittierte Zertifizierungsstellen bleiben gesperrt.',
			clear: 'Keine Ablehnungen wegen Platzhaltern oder CN-Rückgriff und keine kompromittierten CAs gemeldet.',
			unavailable: 'Die Statistik zur DNS-Bindung ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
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
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: X509SanDnsPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	// A replaced report or handler gets fresh feedback, even if an older request settles later.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived(view && typeof onRefresh === 'function' ? new Refresh(onRefresh) : null);
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const sentences = view.warnings.map(key => copy[key]);
		if (!sentences.length) sentences.push(copy.clear);
		if (phase) sentences.push(copy[phase]);
		return sentences.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || current.phase === 'pending') return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="x509-san-dns-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="pin-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="pin-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.x509-san-dns-pin {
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
	.pin-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.pin-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.pin-spinner { display: inline-flex; }
	.x509-san-dns-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.x509-san-dns-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.x509-san-dns-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.x509-san-dns-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']),
		.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .x509-san-dns-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.x509-san-dns-pin, .x509-san-dns-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.x509-san-dns-pin, p, dt { color: CanvasText; }
		.pin-dot { border: 1px solid CanvasText; }
		.x509-san-dns-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']),
		.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.x509-san-dns-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .x509-san-dns-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
