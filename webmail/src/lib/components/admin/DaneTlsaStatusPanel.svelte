<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** TLSA parameter bytes only. Association data stays with the verifier. */
	export interface TlsaRecordSummary {
		usage: number;
		selector: number;
		matching: number;
	}

	export interface DaneTlsaEntry {
		domain: string;
		dnssecAd: boolean;
		/** Server-confirmed certificate match, independent of the DNS answer's AD bit. */
		pinned: boolean;
		downgradeRefused: boolean;
		records: readonly TlsaRecordSummary[];
	}

	const usages = ['PKIX-TA', 'PKIX-EE', 'DANE-TA', 'DANE-EE'];
	const en = {
		title: 'DANE/TLSA pinning', verified: 'Domains with verified pins',
		guidance: 'The AD bit reports DNSSEC validation of the DNS answer. To verify a pin, also check the certificate match (RFC 7672).',
		unavailable: 'DANE/TLSA status is unavailable.', empty: 'No domains to display.',
		refresh: 'Refresh status', pending: 'Refreshing DANE/TLSA status…',
		failed: 'Could not refresh the status. Please try again.',
		authentic: 'DNSSEC AD set', unauthenticated: 'DNSSEC AD not set',
		pinned: 'Pin verified', unverified: 'Pin not verified', absent: 'No TLSA records',
		usage: 'Usage', selector: 'Selector', matching: 'Matching type',
		certificate: 'Full certificate', exact: 'Exact match', unsupported: 'Unsupported',
		refused: 'TLS downgrade refused. Please check the TLSA records and the mail server certificate.'
	};
	const messages = {
		en,
		zh: {
			title: 'DANE/TLSA 证书固定', verified: '已验证证书固定的域名数',
			guidance: 'AD 位表示 DNS 应答是否通过 DNSSEC 验证。请您同时确认服务器证书是否与 TLSA 记录匹配（RFC 7672）。',
			unavailable: '暂时无法获取 DANE/TLSA 状态。', empty: '暂无可显示的域名。',
			refresh: '刷新状态', pending: '正在刷新 DANE/TLSA 状态…',
			failed: '无法刷新状态，请您重试。',
			authentic: 'DNSSEC AD 位已设置', unauthenticated: 'DNSSEC AD 位未设置',
			pinned: '证书固定已验证', unverified: '证书固定未验证', absent: '无 TLSA 记录',
			usage: '证书用途', selector: '选择器', matching: '匹配类型',
			certificate: '完整证书', exact: '精确匹配', unsupported: '不支持',
			refused: '已拒绝 TLS 降级。请您检查 TLSA 记录和邮件服务器证书。'
		},
		de: {
			title: 'DANE/TLSA-Pinning', verified: 'Domains mit bestätigten Pins',
			guidance: 'Das AD-Bit zeigt an, ob die DNS-Antwort per DNSSEC validiert wurde. Prüfen Sie auch, ob das Zertifikat zum TLSA-Eintrag passt (RFC 7672).',
			unavailable: 'Der DANE/TLSA-Status ist nicht verfügbar.', empty: 'Keine Domains vorhanden.',
			refresh: 'Status aktualisieren', pending: 'Der DANE/TLSA-Status wird aktualisiert…',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
			authentic: 'DNSSEC-AD-Bit gesetzt', unauthenticated: 'DNSSEC-AD-Bit nicht gesetzt',
			pinned: 'Pin bestätigt', unverified: 'Pin nicht bestätigt', absent: 'Keine TLSA-Einträge',
			usage: 'Verwendungszweck', selector: 'Selektor', matching: 'Abgleichverfahren',
			certificate: 'Vollständiges Zertifikat', exact: 'Exakter Abgleich', unsupported: 'Nicht unterstützt',
			refused: 'TLS-Downgrade abgelehnt. Prüfen Sie die TLSA-Einträge und das Zertifikat des Mailservers.'
		}
	} satisfies Record<Locale, typeof en>;

	function byte(value: number) {
		return Number.isInteger(value) && value >= 0 && value <= 255;
	}

	function boundedList<T>(values: readonly T[] | null, limit: number): values is readonly T[] {
		return Array.isArray(values) && values.length <= limit;
	}

	// Reject incomplete snapshots instead of truncating away a possible refusal.
	function readEntries(entries: readonly DaneTlsaEntry[] | null): DaneTlsaEntry[] | null {
		if (!boundedList(entries, 200)) return null;
		const rows: DaneTlsaEntry[] = [];
		for (const entry of entries) {
			if (typeof entry?.domain !== 'string' || entry.domain.length > 253 ||
				typeof entry.dnssecAd !== 'boolean' || typeof entry.pinned !== 'boolean' ||
				typeof entry.downgradeRefused !== 'boolean' || !boundedList(entry.records, 64)) return null;
			const domain = entry.domain.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
			if (!domain.includes('.') || !domain.split('.').every(label =>
				/^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])?$/u.test(label))) return null;

			const records: TlsaRecordSummary[] = [];
			for (const record of entry.records) {
				if (!byte(record?.usage) || !byte(record.selector) || !byte(record.matching)) return null;
				const { usage, selector, matching } = record;
				records.push({ usage, selector, matching });
			}
			const { dnssecAd, downgradeRefused } = entry;
			// Never transfer a positive verdict to a name changed by display sanitization.
			const pinned = domain === entry.domain && entry.pinned && dnssecAd && !downgradeRefused &&
				records.some(r => r.usage < usages.length && r.selector <= 1 && r.matching <= 2);
			rows.push({ domain, dnssecAd, pinned, downgradeRefused, records });
		}
		return rows;
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { entries, onRefresh }: {
		/** One authorized snapshot, up to 200 domains with 64 record summaries each. */
		entries: readonly DaneTlsaEntry[] | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const selectors = $derived([copy.certificate, 'SPKI']);
	const matchingTypes = $derived([copy.exact, 'SHA-256', 'SHA-512']);
	const rows = $derived(readEntries(entries));
	const snapshot = $derived({ rows, onRefresh });
	let pending = $state.raw<typeof snapshot>();
	let failed = $state.raw<typeof snapshot>();
	const canRefresh = $derived(rows !== null && typeof onRefresh === 'function');
	const busy = $derived(pending === snapshot);
	let heading: HTMLHeadingElement;
	let actions: HTMLDivElement;

	$effect.pre(() => {
		if ((!canRefresh || busy) && actions?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		if (!canRefresh || busy || !onRefresh) return;
		const current = snapshot;
		pending = current;
		failed = undefined;
		try {
			await onRefresh();
		} catch {
			if (snapshot === current) failed = current;
		} finally {
			if (pending === current) pending = undefined;
		}
	}
</script>

<section class="dane-panel" lang={$locale} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
		<div class="dane-actions" bind:this={actions}>
			{#if canRefresh}
				<Button variant="secondary" disabled={busy} onclick={() => void refresh()}>{copy.refresh}</Button>
			{/if}
		</div>
	</header>
	<p role="status" aria-atomic="true">
		{#if !rows}{copy.unavailable}
		{:else if busy}{copy.pending}
		{:else if failed === snapshot}{copy.failed}
		{:else if !rows.length}{copy.empty}
		{:else}{copy.verified} · {rows.filter(row => row.pinned).length} / {rows.length}{/if}
	</p>
	{#if rows?.length}
		<p class="dane-guidance">{copy.guidance}</p>
		<ul>
			{#each rows as row, index (index)}
				<li>
					<div class="dane-domain">
						<h3><bdi dir="auto">{row.domain}</bdi></h3>
						<span class="dane-ad" class:dane-authenticated={row.dnssecAd}>
							{row.dnssecAd ? copy.authentic : copy.unauthenticated}
						</span>
						<strong>{row.pinned ? copy.pinned : row.records.length ? copy.unverified : copy.absent}</strong>
					</div>
					{#if row.downgradeRefused}
						<p role="alert"><bdi dir="auto">{row.domain}</bdi> · {copy.refused}</p>
					{/if}
					{#each row.records as record, position (position)}
						<dl>
							<div>
								<dt>{copy.usage}</dt>
								<dd>{record.usage} · {usages[record.usage] ?? copy.unsupported}</dd>
							</div>
							<div>
								<dt>{copy.selector}</dt>
								<dd>{record.selector} · {selectors[record.selector] ?? copy.unsupported}</dd>
							</div>
							<div>
								<dt>{copy.matching}</dt>
								<dd>{record.matching} · {matchingTypes[record.matching] ?? copy.unsupported}</dd>
							</div>
						</dl>
					{/each}
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	.dane-panel {
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .dane-domain, dl {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-3);
	}
	header { justify-content: space-between; }
	h2, h3, p, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	dt, .dane-guidance { color: var(--text-secondary); }
	[role="status"], .dane-guidance, dl { margin-top: var(--space-2); }
	ul { list-style: none; padding: 0; }
	li {
		margin-top: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	dl div { flex: 1 1 18ch; }
	dd { font-variant-numeric: tabular-nums; font-weight: var(--weight-medium); }
	.dane-ad {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
	}
	.dane-ad::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	.dane-ad.dane-authenticated { background: var(--success-bg); }
	.dane-ad.dane-authenticated::before { background: var(--success-solid); }
	[role="alert"] {
		margin-top: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border-inline-start: var(--space-1) solid var(--danger-solid);
		background: var(--danger-bg);
	}
	.dane-actions { max-width: 100%; }
	.dane-actions :global(button) {
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.dane-actions :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, .dane-actions :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dane-panel, .dane-ad, [role="alert"] {
			border: 1px solid ButtonBorder;
			color: CanvasText;
			box-shadow: none;
		}
		.dane-ad::before { border: 1px solid CanvasText; }
		li { border-color: ButtonBorder; }
		.dane-actions :global(button) {
			border: 1px solid ButtonBorder;
			color: ButtonText;
			box-shadow: none;
		}
		.dane-actions :global(button:disabled) { color: GrayText; border-color: GrayText; }
		h2:focus-visible, .dane-actions :global(button:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
