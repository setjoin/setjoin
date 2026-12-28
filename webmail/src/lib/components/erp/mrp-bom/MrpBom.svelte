<svelte:options runes={true} />

<script lang="ts">
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import BomEditor from './BomEditor.svelte';
	import type { WorkOrder } from './bom';
	import { copy } from './copy';

	interface Props {
		enabled?: boolean;
		/** Replace the snapshot when changing orders or active company. */
		workOrder?: WorkOrder;
		onPreview?: (order: WorkOrder) => void;
	}

	let { enabled = false, workOrder, onPreview }: Props = $props();
	const labels = $derived(copy[$locale]);
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#if workOrder}
				{#key workOrder}
					<BomEditor {workOrder} {onPreview} />
				{/key}
			{:else}
				<p role="status">{labels.empty}</p>
			{/if}
		</Card>
	</section>
{/if}
