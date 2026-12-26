<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'missingSniRefusals', 'ipLiteralDenials', 'wildcardDenials',
		'crossTenantSanMismatches', 'rejectedAlpnOffers'
	] as const;

	/** Server-reported counts for one authorized scope. Do not sum overlapping findings. */
	export type SniHostnamePolicySummary = Readonly<Record<(typeof fields)[number], number>>;

	function snapshot(summary: SniHostnamePolicySummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			if (!fields.every(key => Object.hasOwn(summary, key))) return null;
			// Read each allowed value once. Never enumerate handshake metadata.
			const { missingSniRefusals, ipLiteralDenials, wildcardDenials, crossTenantSanMismatches, rejectedAlpnOffers } = summary;
			const counts = { missingSniRefusals, ipLiteralDenials, wildcardDenials, crossTenantSanMismatches, rejectedAlpnOffers };
			return fields.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0) ? counts : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'TLS hostname policy (SNI) and ALPN',
		missingSniRefusals: 'Connections refused for missing SNI',
		ipLiteralDenials: 'IP literals denied in SNI',
		wildcardDenials: 'Wildcards denied in SNI',
		crossTenantSanMismatches: 'Cross-tenant SAN mismatches',
		rejectedAlpnOffers: 'Rejected ALPN offers',
		tenant: 'Check which tenant owns each certificate name.',
		sni: 'Check that clients send a DNS hostname in SNI.',
		alpn: 'Check that clients offer a protocol the server supports.',
		empty: 'No TLS policy violations reported.',
		unavailable: 'TLS policy counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TLS 主机名策略（SNI）与 ALPN',
			missingSniRefusals: '因缺少 SNI 而被拒绝的连接数',
			ipLiteralDenials: '因 SNI 使用 IP 地址而被拒绝的次数',
			wildcardDenials: '因 SNI 使用通配符而被拒绝的次数',
			crossTenantSanMismatches: '跨租户 SAN 不匹配次数',
			rejectedAlpnOffers: '被拒绝的 ALPN 提议数',
			tenant: '请您核对证书中各个名称所属的租户。',
			sni: '请您确认客户端在 SNI 中发送了 DNS 主机名。',
			alpn: '请您确认客户端提供的协议受服务器支持。',
			empty: '暂无违反 TLS 策略的记录。',
			unavailable: '暂时无法获取 TLS 策略统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'TLS-Hostnamenrichtlinie (SNI) und ALPN',
			missingSniRefusals: 'Wegen fehlender SNI abgelehnte Verbindungen',
			ipLiteralDenials: 'Abgelehnte IP-Adressen in der SNI',
			wildcardDenials: 'Abgelehnte Platzhalter in der SNI',
			crossTenantSanMismatches: 'Mandantenübergreifende SAN-Abweichungen',
			rejectedAlpnOffers: 'Abgelehnte ALPN-Angebote',
			tenant: 'Prüfen Sie die Mandantenzuordnung der Namen im Zertifikat.',
			sni: 'Prüfen Sie, ob die Clients einen DNS-Hostnamen per SNI senden.',
			alpn: 'Prüfen Sie, ob die Clients ein vom Server unterstütztes Protokoll anbieten.',
			empty: 'Keine Verstöße gegen die TLS-Richtlinie gemeldet.',
			unavailable: 'Die TLS-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws counts and the refresh action. */
		summary: SniHostnamePolicySummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(summary));
	const findings = $derived([
		counts?.crossTenantSanMismatches ? copy.tenant : '',
		counts?.missingSniRefusals || counts?.ipLiteralDenials || counts?.wildcardDenials ? copy.sni : '',
		counts?.rejectedAlpnOffers ? copy.alpn : ''
	].filter(Boolean));

	// A replacement summary or callback owns fresh feedback, even during an earlier refresh.
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const guidance = findings.join(separator) || copy.empty;
		return phase ? guidance + separator + copy[phase] : guidance;
	});

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="sni-policy" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="sni-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="sni-dot" class:warning={!counts || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.sni-policy {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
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
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-lg);
	}
	.sni-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.sni-dot.warning { background: var(--warning-solid); }
	.sni-spinner { display: inline-flex; }
	.sni-policy :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.sni-policy :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.sni-policy :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sni-policy :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sni-policy :global(button.sj-btn[aria-disabled='true']),
		.sni-policy :global(button.sj-btn[aria-disabled='true']:hover),
		.sni-policy :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .sni-policy :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sni-policy, .sni-policy :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sni-policy, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.sni-dot { border: 1px solid CanvasText; }
		.sni-policy :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sni-policy :global(button.sj-btn[aria-disabled='true']),
		.sni-policy :global(button.sj-btn[aria-disabled='true']:hover),
		.sni-policy :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sni-policy :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
