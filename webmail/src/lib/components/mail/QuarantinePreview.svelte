<svelte:options runes={true} />

<script lang="ts">
	import { onMount, type Snippet } from 'svelte';
	import { Button, Drawer, Spinner } from '$lib/components/ui';
	import { t, locale, localeCode } from '$lib/i18n';
	import { sanitizeHTML } from '$lib/sanitize';
	import { previewContent, responseStatus, type QuarantineItem } from '$lib/mail/quarantine';

	let { item, read, onClose, onBusy, actions }: {
		item: QuarantineItem;
		read: (signal: AbortSignal) => Promise<unknown>;
		onClose: () => void;
		onBusy?: (busy: boolean) => void;
		actions?: Snippet;
	} = $props();

	// Restrict every network resource, including images and tracking pixels.
	// DOMPurify removes meta tags, so prepend the CSP only after sanitizing.
	const PREVIEW_CSP =
		'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">';
	const date = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'short', hour12: false });
	});
	let source = $state(false);
	let raw = $state('');
	let html = $state('');
	let loading = $state(true);
	let failed = $state<'unavailable' | 'denied' | 'previewFailed' | null>(null);
	let controller: AbortController | undefined;

	async function load() {
		controller?.abort();
		const request = new AbortController();
		controller = request;
		loading = true;
		onBusy?.(true);
		failed = null;
		source = false;
		raw = '';
		html = '';
		try {
			const data = await read(request.signal);
			if (request.signal.aborted) return;
			raw = previewContent(data, item);
			html = PREVIEW_CSP + sanitizeHTML(raw);
		} catch (error) {
			if (request.signal.aborted) return;
			const status = responseStatus(error);
			failed = status === 403 ? 'denied' :
				status === 404 || status === 405 || status === 501 ? 'unavailable' : 'previewFailed';
		} finally {
			if (!request.signal.aborted) {
				loading = false;
				onBusy?.(false);
			}
		}
	}

	onMount(() => {
		void load();
		return () => controller?.abort();
	});
</script>

<div class="preview-layer">
<Drawer open mode="overlay" size="wide" title={t('quarantine.previewTitle')} {onClose}>
	{#snippet children()}
		<div class="preview">
			<h2><bdi>{item.subject || t('quarantine.noSubject')}</bdi></h2>
			<dl>
				<dt>{t('quarantine.from')}</dt><dd><bdi>{item.fromAddr || t('quarantine.unknown')}</bdi></dd>
				{#if item.recipient !== undefined}
					<dt>{t('quarantine.recipient')}</dt><dd><bdi>{item.recipient || t('quarantine.unknown')}</bdi></dd>
				{/if}
				<dt>{t('quarantine.reason')}</dt><dd><bdi>{item.reason}</bdi> {item.virusName || ''}</dd>
				<dt>{t('quarantine.held')}</dt><dd>{date.format(Date.parse(item.quarantinedAt))}</dd>
			</dl>
			{#if loading}
				<Spinner label={t('quarantine.loadingPreview')} />
			{:else if failed}
				<div role="alert">
					<p>{t('quarantine.' + failed)}</p>
					{#if failed === 'previewFailed'}
						<Button variant="secondary" onclick={load}>{t('common.retry')}</Button>
					{/if}
				</div>
			{:else}
				{#if actions}
					<Button variant="secondary" onclick={() => { source = !source; }}>
						{t(source ? 'quarantine.rendered' : 'quarantine.source')}
					</Button>
				{/if}
				{#if source}
					<pre class="sj-preview-source">{raw}</pre>
				{:else}
					<iframe sandbox="" srcdoc={html} title={t('quarantine.previewTitle')}></iframe>
				{/if}
			{/if}
		</div>
	{/snippet}
	{#snippet footer()}
		{#if !loading && !failed && actions}
			<div class="actions">{@render actions()}</div>
		{/if}
	{/snippet}
</Drawer>
</div>

<style>
	/* The admin navigation trigger sits one level above the standard drawer.
	   Keep this inspection surface and its scrim below the decision dialog. */
	.preview-layer { display: contents; }
	.preview-layer :global(.sj-drawer--overlay), .preview-layer :global(.sj-drawer-scrim) {
		z-index: calc(var(--z-drawer) + 2);
	}
	.preview { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-3); overflow-wrap: anywhere; }
	h2 { font-size: var(--text-lg); margin: 0; }
	dl { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: var(--space-2); margin: 0; }
	dd { margin: 0; }
	dt { color: var(--text-secondary); }
	iframe, pre { width: 100%; min-height: 48vh; border: 1px solid var(--border-default); }
	pre { padding: var(--space-2); white-space: pre-wrap; font: inherit; font-family: var(--font-mono); }
	.actions { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); }

	@media (max-width: 767px) {
		dl { grid-template-columns: minmax(0, 1fr); }
	}
</style>
