<svelte:options runes={true} />

<script lang="ts">
	import { SvelteURL } from 'svelte/reactivity';
	import { Avatar, Button, Dialog, Drawer } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import type { ContactCard } from '$lib/types/jmap';
	import { hasVisibleText, isValidPostalAddress } from './vcard/preview';

	type ExportAction = (text: string) => void | Promise<void>;
	type ExportPhase = 'copying' | 'downloading' | 'copied' | 'downloaded' | 'failed';

	let {
		open = true,
		contact,
		vCardText: rawVCardText,
		mapProviderUrl,
		onCopy,
		onDownload,
		onClose,
	}: {
		open?: boolean;
		// ContactCard.addresses contains directory email aliases, never postal data.
		contact: ContactCard & { postalAddresses?: readonly string[] };
		vCardText: string;
		/** Organization search endpoint. The selected address is passed as the q parameter. */
		mapProviderUrl?: string | null;
		onCopy: ExportAction;
		onDownload: ExportAction;
		onClose: () => void;
	} = $props();

	const labels = $derived({
		en: {
			preview: 'vCard preview', raw: 'Raw vCard', unnamed: 'Unnamed contact',
			postal: 'Postal addresses', map: 'View map', confirm: 'Share this address?',
			share: 'Open a new tab and send this address to', launch: 'Open map',
			mapFailed: 'Couldn’t open the map. Check your connection and try again.',
			noMap: 'Your organization hasn’t configured a valid HTTPS map provider.',
			empty: 'No vCard available.', copy: 'Copy vCard', download: 'Download vCard',
			copying: 'Copying…', downloading: 'Preparing download…', copied: 'vCard copied.',
			downloaded: 'Download requested.', failed: 'Couldn’t export this vCard. Try again.',
		},
		zh: {
			preview: 'vCard 预览', raw: 'vCard 原文', unnamed: '未命名联系人',
			postal: '邮寄地址', map: '查看地图', confirm: '共享此地址？',
			share: '在新标签页中打开地图并将此地址发送至', launch: '打开地图',
			mapFailed: '无法打开地图。请检查网络连接后重试。',
			noMap: '你的组织尚未配置有效的 HTTPS 地图服务。',
			empty: '没有可用的 vCard。', copy: '复制 vCard', download: '下载 vCard',
			copying: '正在复制…', downloading: '正在准备下载…', copied: '已复制 vCard。',
			downloaded: '已请求下载。', failed: '无法导出此 vCard，请重试。',
		},
		de: {
			preview: 'vCard-Vorschau', raw: 'vCard-Quelltext', unnamed: 'Unbenannter Kontakt',
			postal: 'Postanschriften', map: 'Karte anzeigen', confirm: 'Adresse teilen?',
			share: 'Neuen Tab öffnen und diese Adresse senden an', launch: 'Karte öffnen',
			mapFailed: 'Karte konnte nicht geöffnet werden. Prüfen Sie Ihre Verbindung und versuchen Sie es erneut.',
			noMap: 'Ihre Organisation hat keinen gültigen HTTPS-Kartendienst eingerichtet.',
			empty: 'Keine vCard verfügbar.', copy: 'vCard kopieren', download: 'vCard herunterladen',
			copying: 'Wird kopiert…', downloading: 'Download wird vorbereitet…', copied: 'vCard kopiert.',
			downloaded: 'Download angefordert.', failed: 'Export fehlgeschlagen. Bitte erneut versuchen.',
		},
	}[$locale]);

	function parseProvider(value?: string | null) {
		if (typeof value !== 'string' || !/^https:\/\/[^/?#@]+(?:[/?#]|$)/i.test(value) ||
			/[\s\\\p{Cc}\p{Cs}\p{Bidi_Control}]/u.test(value) || /%(?![a-f0-9]{2})/i.test(value)) return null;
		try {
			const url = new SvelteURL(value);
			if (url.protocol !== 'https:' || url.username || url.password) return null;
			const host = url.hostname.replace(/\.$/, '');
			const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
			if (host.length > 253 || (!host.startsWith('[') && !host.split('.').every((label) => dnsLabel.test(label)))) return null;
			// Setting q would silently rewrite malformed escapes or invalid UTF-8 in other parameters.
			decodeURIComponent(url.search);
			return url;
		} catch {
			return null;
		}
	}

	const uid = $props.id();
	const name = $derived(typeof contact.displayName === 'string' && hasVisibleText(contact.displayName)
		? contact.displayName.trim()
		: [contact.firstName, contact.lastName]
			.filter((part) => typeof part === 'string' && hasVisibleText(part))
			.join(' ').trim() || labels.unnamed);
	const emails = $derived.by(() => {
		const entries = Array.isArray(contact.emails)
			? contact.emails.filter((email) => hasVisibleText(email?.address)) : [];
		if (entries.length) return entries;
		return hasVisibleText(contact.email) ? [{ type: '', address: contact.email }] : [];
	});
	const phones = $derived(Array.isArray(contact.phones)
		? contact.phones.filter((phone) => hasVisibleText(phone?.number)) : []);
	const addresses = $derived(Array.isArray(contact.postalAddresses)
		? contact.postalAddresses.filter(isValidPostalAddress) : []);
	const provider = $derived(parseProvider(mapProviderUrl));
	// A refreshed contact object with the same ID must not release an in-flight export.
	const contactId = $derived(contact.id);
	const vCardText = $derived(typeof rawVCardText === 'string' ? rawVCardText : '');
	const cardKey = $derived(JSON.stringify([open, contactId, vCardText]));
	const hasText = $derived(hasVisibleText(vCardText) && !/\p{Cs}/u.test(vCardText));
	let currentExport = $state.raw<{ phase: ExportPhase } | null>(null);
	const exportPhase = $derived(currentExport?.phase);
	const busy = $derived(exportPhase === 'copying' || exportPhase === 'downloading');
	let pending = $state.raw<{ id: string; address: string; endpoint: string; failed?: boolean } | null>(null);

	let prevCardKey: string | undefined;
	$effect(() => {
		const key = cardKey;
		if (prevCardKey !== undefined && key !== prevCardKey) {
			currentExport = null;
			pending = null;
		}
		prevCardKey = key;
	});
	$effect(() => () => {
		currentExport = null;
		pending = null;
	});

	async function exportCard(action: 'copy' | 'download') {
		if (!open || busy || !hasText) return;
		const request = { phase: action === 'copy' ? 'copying' : 'downloading' } as const;
		const originalText = vCardText;
		currentExport = request;
		try {
			await (action === 'copy' ? onCopy : onDownload)(originalText);
			if (currentExport === request) currentExport = { phase: action === 'copy' ? 'copied' : 'downloaded' };
		} catch {
			if (currentExport === request) currentExport = { phase: 'failed' };
		}
	}

	// Consent is valid for exactly one contact, postal address and endpoint.
	const canShare = $derived(open && pending !== null && pending.id === contact.id
		&& pending.endpoint === provider?.href && addresses.includes(pending.address));
	$effect(() => {
		if (!canShare) pending = null;
	});

	function launchMap() {
		if (!canShare || !pending || !provider) return;
		if (!navigator.onLine) {
			pending = { ...pending, failed: true };
			return;
		}
		try {
			const target = new SvelteURL(provider.href);
			target.searchParams.set('q', pending.address);
			window.open(target.href, '_blank', 'noopener,noreferrer');
		} catch {
			pending = { ...pending, failed: true };
			return;
		}
		pending = null;
	}
</script>

<Drawer {open} title={labels.preview} mode="overlay" size="wide" {onClose}>
	<div class="identity">
		<span aria-hidden="true"><Avatar {name} size="lg" /></span>
		<div>
			<h2 dir="auto">{name}</h2>
			{#if contact.jobTitle || contact.company}
				<p dir="auto">{[contact.jobTitle, contact.company].filter(Boolean).join(' · ')}</p>
			{/if}
		</div>
	</div>

	{#if emails.length || phones.length || addresses.length}
		<dl>
			{#if emails.length}
				<dt>{t('contacts.editor.emails')}</dt>
				{#each emails as email, i (i)}
					<dd><bdi>{email.address}</bdi> <span>{email.type}</span></dd>
				{/each}
			{/if}
			{#if phones.length}
				<dt>{t('contacts.editor.phones')}</dt>
				{#each phones as phone, i (i)}
					<dd><bdi>{phone.number}</bdi> <span>{phone.type}</span></dd>
				{/each}
			{/if}
			{#if addresses.length}
				<dt>{labels.postal}</dt>
				{#each addresses as address, i (i)}
					<dd class="postal">
						<bdi>{address}</bdi>
						<Button
							variant="secondary"
							disabled={!provider}
							aria-haspopup="dialog"
							aria-label={`${labels.map} — ${address}`}
							aria-describedby={provider ? undefined : `${uid}-map-hint`}
							onclick={() => {
								if (provider) pending = { id: contact.id, address, endpoint: provider.href };
							}}
						>
							<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75">
								<path d="M20 10c0 5-8 12-8 12S4 15 4 10a8 8 0 1 1 16 0Z" />
								<circle cx="12" cy="10" r="3" />
							</svg>
							{labels.map}
						</Button>
					</dd>
				{/each}
				{#if !provider}
					<dd class="hint" id="{uid}-map-hint">{labels.noMap}</dd>
				{/if}
			{/if}
		</dl>
	{/if}

	<details open>
		<summary tabindex="0" id="{uid}-raw">{labels.raw}</summary>
		{#if hasText}
			<pre aria-labelledby="{uid}-raw">{vCardText}</pre>
		{:else}
			<p>{labels.empty}</p>
		{/if}
	</details>

	{#snippet footer()}
		<div class="actions">
			<p role="status" aria-live="polite" class:failed={exportPhase === 'failed'}>
				{exportPhase ? labels[exportPhase] : ''}
			</p>
			<Button variant="secondary" disabled={!hasText || busy} onclick={() => void exportCard('copy')}>
				{labels.copy}
			</Button>
			<Button disabled={!hasText || busy} onclick={() => void exportCard('download')}>
				<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
					<path d="M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5" />
				</svg>
				{labels.download}
			</Button>
		</div>
	{/snippet}
</Drawer>

{#if canShare && pending && provider}
	<Dialog open title={labels.confirm} onClose={() => pending = null} focusableBody>
		<p>{labels.share} <strong><bdi>{provider.host}</bdi></strong></p>
		<p class="destination" dir="auto">{pending.address}</p>
		{#if pending.failed}
			<p class="failed" role="alert">{labels.mapFailed}</p>
		{/if}
		{#snippet footer()}
			<Button variant="secondary" onclick={() => pending = null}>{t('common.cancel')}</Button>
			<Button onclick={launchMap}>{labels.launch}</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.identity, .postal, .actions {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}

	.identity {
		gap: var(--space-3);
		padding-block: var(--space-2) var(--space-4);
		border-bottom: 1px solid var(--border-subtle);
	}

	h2, p, dl, dd, pre {
		margin: 0;
		overflow-wrap: anywhere;
	}

	h2 {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
	}

	summary, dt {
		margin-block: var(--space-4) var(--space-1);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-secondary);
	}

	summary {
		cursor: pointer;
		line-height: var(--control-height);
	}

	summary:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 1px;
	}

	@media (max-width: 767px), (pointer: coarse) {
		summary {
			line-height: var(--touch-target-min);
		}
	}

	dd, .destination {
		font-size: var(--text-md);
		padding-block: var(--space-1);
	}

	p, dd span, .hint {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.postal {
		flex-wrap: wrap;
		justify-content: space-between;
	}

	.postal bdi, .destination, pre {
		white-space: pre-wrap;
	}

	.destination, pre {
		margin-top: var(--space-2);
		padding: var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		background: var(--surface-page);
		color: var(--text-primary);
	}

	pre {
		font: var(--text-sm)/1.5 var(--font-mono);
	}

	.actions {
		width: 100%;
		flex-wrap: wrap;
		justify-content: flex-end;
	}

	.actions p {
		margin-inline-end: auto;
	}

	.failed {
		color: var(--danger-fg);
	}
</style>
