<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'missingClientAuthEkuBlocks', 'crossTenantCaPinRefusals', 'sanMismatchDenials', 'revokedLeafSpkiLatches'
	] as const;

	/** Authorized aggregates only. The verifier owns revocation state across connections. */
	export type MtlsClientSanReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: MtlsClientSanReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)
				|| !metrics.every(key => Object.hasOwn(report, key))) return null;
			// Read each allowed field once without enumerating certificate metadata.
			const { missingClientAuthEkuBlocks, crossTenantCaPinRefusals, sanMismatchDenials, revokedLeafSpkiLatches } = report;
			const counts = { missingClientAuthEkuBlocks, crossTenantCaPinRefusals, sanMismatchDenials, revokedLeafSpkiLatches };
			return metrics.every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0) ? counts : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'mTLS client certificate denials',
		missingClientAuthEkuBlocks: 'Connections blocked for missing clientAuth EKU',
		crossTenantCaPinRefusals: 'Connections refused for using another tenant’s CA pin',
		sanMismatchDenials: 'Connections denied for a SAN mismatch',
		revokedLeafSpkiLatches: 'Revoked leaf public keys (SPKI) kept blocked',
		empty: 'No denials or revoked keys reported.',
		denied: 'Please review the client certificate requirements for this tenant.',
		revoked: 'Reissuing a certificate with the same public key does not lift the block.',
		unavailable: 'mTLS counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing mTLS counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh mTLS counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'mTLS 客户端证书拒绝记录',
			missingClientAuthEkuBlocks: '因缺少 clientAuth 扩展密钥用法（EKU）而拦截的连接数',
			crossTenantCaPinRefusals: '因使用其他租户的 CA 固定值而拒绝的连接数',
			sanMismatchDenials: '因主题备用名称（SAN）不匹配而拒绝的连接数',
			revokedLeafSpkiLatches: '持续封禁的已吊销叶证书公钥（SPKI）数',
			empty: '暂无连接被拒绝或公钥被吊销的记录。',
			denied: '请您检查此租户的客户端证书要求。',
			revoked: '使用同一公钥重新签发证书无法解除封禁。',
			unavailable: '暂时无法获取 mTLS 统计。',
			refresh: '刷新统计',
			pending: '正在刷新 mTLS 统计…',
			requested: '已请求刷新。',
			failed: '无法刷新 mTLS 统计。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Abgelehnte mTLS-Clientzertifikate',
			missingClientAuthEkuBlocks: 'Blockierte Verbindungen wegen fehlender EKU clientAuth',
			crossTenantCaPinRefusals: 'Abgelehnte Verbindungen wegen eines CA-Pins eines anderen Mandanten',
			sanMismatchDenials: 'Abgelehnte Verbindungen wegen abweichendem SAN',
			revokedLeafSpkiLatches: 'Dauerhaft gesperrte öffentliche Schlüssel widerrufener Endzertifikate (SPKI)',
			empty: 'Keine Ablehnungen oder widerrufenen Schlüssel gemeldet.',
			denied: 'Prüfen Sie die Anforderungen dieses Mandanten an Clientzertifikate.',
			revoked: 'Ein neues Zertifikat mit demselben öffentlichen Schlüssel hebt die Sperre nicht auf.',
			unavailable: 'Die mTLS-Statistik ist nicht verfügbar.',
			refresh: 'Statistik aktualisieren',
			pending: 'Die mTLS-Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die mTLS-Statistik konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		report: MtlsClientSanReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const denied = $derived(counts && (counts.missingClientAuthEkuBlocks || counts.crossTenantCaPinRefusals || counts.sanMismatchDenials));
	const revoked = $derived(counts?.revokedLeafSpkiLatches);

	// Each report and callback pair owns its feedback, even when an older request settles late.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
	}
	const action = $derived(counts && typeof onRefresh === 'function' ? new Refresh() : null);
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!counts) return copy.unavailable + space + copy.retry;
		return [
			denied ? copy.denied : '',
			revoked ? copy.revoked : '',
			!denied && !revoked ? copy.empty : '',
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(space);
	});

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy || typeof onRefresh !== 'function') return;
		current.phase = 'pending';
		try {
			await onRefresh();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="mtls-client-san" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="mtls-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="mtls-dot" class:mtls-warning={!counts || !!denied || !!revoked || phase === 'failed'}
			aria-hidden="true"></span>{status}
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
	.mtls-client-san {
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
	.mtls-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.mtls-warning { background: var(--warning-solid); }
	.mtls-spinner { display: inline-flex; }
	.mtls-client-san :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.mtls-client-san :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mtls-client-san :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mtls-client-san :global(button.sj-btn) { border-color: var(--text-caption); }
		.mtls-client-san :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mtls-client-san :global(button.sj-btn[aria-disabled='true']),
		.mtls-client-san :global(button.sj-btn[aria-disabled='true']:hover),
		.mtls-client-san :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mtls-client-san :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mtls-client-san, .mtls-client-san :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mtls-client-san, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.mtls-dot { border: 1px solid CanvasText; }
		.mtls-client-san :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mtls-client-san :global(button.sj-btn[aria-disabled='true']),
		.mtls-client-san :global(button.sj-btn[aria-disabled='true']:hover),
		.mtls-client-san :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mtls-client-san :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
