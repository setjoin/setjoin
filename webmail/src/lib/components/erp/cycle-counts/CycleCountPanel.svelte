<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { stockSnapshot, type ApproveAdjustment, type CycleCount, type CycleCountAccess } from './cycleCount';
	import { messages } from './messages';
	import AdjustmentReview from './AdjustmentReview.svelte';

	let {
		enabled = false,
		access = null,
		count = null,
		onApprove
	}: {
		/** Effective capability from the host. The approval service must recheck authorization. */
		enabled?: boolean;
		/** Current authenticated scope. Missing or revoked access shows only an opaque tombstone. */
		access?: CycleCountAccess | null;
		/** Preserve the scope of the original read across session and company changes. */
		count?: CycleCount | null;
		/** Omit for local review without approval authority. */
		onApprove?: ApproveAdjustment;
	} = $props();

	const copy = $derived(messages[$locale]);

	function currentRead() {
		if (enabled !== true || !count || access?.revoked !== false) return null;
		return { count, activeCompanyId: access.activeCompanyId, identityKey: access.identityKey };
	}

	// Keep the keyed review mounted across equivalent grants and callback changes.
	// A replacement count is a new stock read even when all its fields match.
	let read = $state.raw(untrack(currentRead));
	$effect.pre(() => {
		const next = currentRead();
		if (next?.count !== read?.count || next?.activeCompanyId !== read?.activeCompanyId
			|| next?.identityKey !== read?.identityKey) {
			read = next;
		}
	});
	const snapshot = $derived(read && stockSnapshot(read.count, {
		revoked: false, activeCompanyId: read.activeCompanyId, identityKey: read.identityKey
	}));

	// Refreshing a count resets the review, but cannot cancel a submitted adjustment.
	const pending = new SvelteSet<string>();
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			{#if snapshot && read}
				<!-- Discard the draft and isolate late responses when the stock snapshot changes. -->
				{#key snapshot}
					<AdjustmentReview
						count={snapshot}
						companyId={read.activeCompanyId}
						identityKey={read.identityKey}
						{onApprove}
						{pending}
					/>
				{/key}
			{:else}
				<p role="status" aria-live="polite" aria-atomic="true">{copy.unavailable}</p>
			{/if}
		</Card>
	</section>
{/if}
