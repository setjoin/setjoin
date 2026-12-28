<svelte:options runes={true} />

<script lang="ts">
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
	// Access is compared by scope. A replacement count still represents a new stock read.
	const activeCompanyId = $derived(access?.revoked === false ? access.activeCompanyId : null);
	const identityKey = $derived(access?.revoked === false ? access.identityKey : null);
	const snapshot = $derived(
		enabled === true && activeCompanyId !== null && identityKey !== null
			? stockSnapshot(count, { revoked: false, activeCompanyId, identityKey })
			: null
	);
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			{#if snapshot}
				<!-- Discard the draft and isolate late responses when the stock snapshot changes. -->
				{#key snapshot}
					<AdjustmentReview count={snapshot} {onApprove} />
				{/key}
			{:else}
				<p role="status" aria-live="polite" aria-atomic="true">{copy.unavailable}</p>
			{/if}
		</Card>
	</section>
{/if}
