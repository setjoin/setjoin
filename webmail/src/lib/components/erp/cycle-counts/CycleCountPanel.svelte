<svelte:options runes={true} />

<script lang="ts">
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { stockSnapshot, type ApproveAdjustment, type CycleCount } from './cycleCount';
	import { messages } from './messages';
	import AdjustmentReview from './AdjustmentReview.svelte';

	let {
		enabled = false,
		count = null,
		onApprove
	}: {
		/** Effective capability from the host. The approval service must recheck authorization. */
		enabled?: boolean;
		/** Replace the snapshot on count or active-company changes, even for identical stock. */
		count?: CycleCount | null;
		/** Omit for local review without approval authority. */
		onApprove?: ApproveAdjustment;
	} = $props();

	const copy = $derived(messages[$locale]);
	const snapshot = $derived(enabled === true ? stockSnapshot(count) : null);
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
