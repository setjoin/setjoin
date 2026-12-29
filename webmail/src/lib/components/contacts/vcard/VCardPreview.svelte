<svelte:options runes={true} />

<script lang="ts">
	import { Avatar, Button, Dialog } from '$lib/components/ui';
	import type { AddressMapReview, MapContext, MapLocation } from '$lib/contacts/orgAddressMap';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { reviewAddressMap, sanitizeVCard } from './preview';

	type ExportAction = (wire: string) => void | Promise<void>;
	type Status = 'busy' | 'copied' | 'downloaded' | 'addressCopied' | 'failed';

	let {
		vCardText, mimeType, location, mapContext, onCopy, onDownload
	}: {
		vCardText: string;
		mimeType: string;
		/** Separate postal selection, never the directory's email aliases. */
		location?: MapLocation;
		mapContext?: MapContext | null;
		onCopy: ExportAction;
		onDownload: ExportAction;
	} = $props();

	const labels = $derived(copy[$locale]);
	const card = $derived(sanitizeVCard(vCardText, mimeType));
	const cardKey = $derived(card.kind === 'ready' ? vCardText : null);
	const selectedLocation = $derived(location);
	const policy = $derived(mapContext);
	const map = $derived(cardKey !== null && selectedLocation ? reviewAddressMap(selectedLocation, policy) : null);
	const address = $derived(map?.copyText);
	const scalarKeys = ['jobTitle', 'company', 'department', 'photoUrl'] as const;
	const listKeys = ['emails', 'phones', 'urls'] as const;
	let receipt = $state.raw<ReturnType<typeof makeReceipt> | null>(null);
	const status = $derived(receipt?.status);
	const busy = $derived(status === 'busy');
	let pending = $state.raw<AddressMapReview | null>(null);

	function makeReceipt(status: Status, postalAddress?: string) {
		return { address: postalAddress, status };
	}

	// Equivalent accepted MIME types and map policy refreshes keep the same export selection.
	let prevKey: string | null = null;
	$effect.pre(() => {
		const key = cardKey;
		if (receipt && (key !== prevKey || (receipt.address !== undefined && receipt.address !== address))) {
			receipt = null;
		}
		prevKey = key;
	});

	async function exchange(action: 'copy' | 'download' | 'copyAddress') {
		if (busy || card.kind !== 'ready') return;
		const value = action === 'copyAddress' ? address : card.wire;
		if (!value) return;
		const request = makeReceipt('busy', action === 'copyAddress' ? value : undefined);
		receipt = request;
		try {
			if (action === 'copyAddress') await navigator.clipboard.writeText(value);
			else if (action === 'copy') await onCopy(value);
			else await onDownload(value);
			const result = action === 'copyAddress' ? 'addressCopied' : action === 'copy' ? 'copied' : 'downloaded';
			if (receipt === request) receipt = { ...request, status: result };
		} catch {
			if (receipt === request) receipt = { ...request, status: 'failed' };
		}
	}

	function openMap() {
		const review = pending;
		pending = null;
		if (busy || review?.kind !== 'confirm' || review !== map || !mapContext) return;
		try {
			const link = navigator.onLine && review.decide('open', mapContext);
			if (link) window.open(link.href, '_blank', 'noopener,noreferrer');
			receipt = link ? null : makeReceipt('failed', review.copyText);
		} catch {
			receipt = makeReceipt('failed', review.copyText);
		}
	}
</script>

<section aria-label={labels.preview}>
	{#if card.kind !== 'ready'}
		<p class="error" role="alert">{labels[card.kind]}</p>
	{:else}
		{@const fields = card.preview.fields}
		{@const name = [fields.prefix, fields.firstName, fields.additionalName, fields.lastName, fields.suffix].filter(Boolean).join(' ')}
		<header>
			<span aria-hidden="true"><Avatar name={fields.displayName} size="lg" /></span>
			<h2 dir="auto">{fields.displayName}</h2>
		</header>
		<dl>
			{#if name && name !== fields.displayName}
				<dt>{labels.name}</dt>
				<dd dir="auto">{name}</dd>
			{/if}
			{#each scalarKeys as field (field)}
				{#if fields[field]}
					<dt>{labels[field]}</dt>
					<dd dir="auto">{fields[field]}</dd>
				{/if}
			{/each}
			{#each listKeys as field (field)}
				{#if fields[field].length}
					<dt>{labels[field]}</dt>
					{#each fields[field] as value (value)}
						<dd dir="auto">{value}</dd>
					{/each}
				{/if}
			{/each}
		</dl>
		{#if card.preview.omitted || card.preview.duplicates.length}
			<p>{labels.omitted}</p>
		{/if}
		<div class="actions">
			<Button variant="secondary" disabled={busy} onclick={() => void exchange('copy')}>{labels.copy}</Button>
			<Button disabled={busy} onclick={() => void exchange('download')}>{labels.download}</Button>
		</div>

		{#if map}
			<div class="postal">
				<h3>{labels.address}</h3>
				<div dir="auto">{map.copyText}</div>
				{#if map.kind === 'copy-only'}
					<p>{labels.unavailable}</p>
				{/if}
				<div class="actions">
					<Button variant="secondary" disabled={busy} onclick={() => void exchange('copyAddress')}>
						{labels.copyAddress}
					</Button>
					{#if map.kind === 'confirm'}
						<Button variant="secondary" aria-haspopup="dialog" disabled={busy} onclick={() => pending = map}>
							{labels.map}
						</Button>
					{/if}
				</div>
			</div>
		{/if}
		<p role="status" class:error={status === 'failed'}>{status ? labels[status] : ''}</p>
	{/if}
</section>

{#if pending?.kind === 'confirm' && pending === map}
	<Dialog open title={labels.review} onClose={() => pending = null} focusableBody>
		<p>
			{pending.notice.shares === 'address' ? labels.shareAddress : labels.shareCoordinates}
			<strong><bdi>{pending.notice.destinationHost}</bdi></strong>
		</p>
		{#snippet footer()}
			<Button variant="secondary" onclick={() => pending = null}>{labels.cancel}</Button>
			<Button disabled={busy} onclick={openMap}>{labels.open}</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	header, .actions {
		display: flex;
		align-items: center;
		gap: var(--space-3);
	}

	h2, h3, p, dl, dd {
		margin: 0;
	}

	h2 {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
	}

	h2, dd, .postal, p {
		overflow-wrap: anywhere;
	}

	h2, dd, .postal > [dir] {
		white-space: pre-wrap;
	}

	dt, h3, p {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	dt, h3 {
		font-weight: var(--weight-medium);
		margin-bottom: var(--space-1);
	}

	dt, .actions, p:not(:empty) {
		margin-top: var(--space-3);
	}

	.actions {
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.postal {
		margin-top: var(--space-4);
		padding-top: var(--space-4);
		border-top: 1px solid var(--border-subtle);
	}

	.error {
		color: var(--danger-fg);
	}
</style>
