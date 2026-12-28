<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import PurchaseOrderBudget from '$lib/components/erp/purchase-orders/PurchaseOrderBudget.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import ThreeWayMatch from '$lib/components/erp/three-way-match/ThreeWayMatch.svelte';
	import VendorBillsPanel from '$lib/components/erp/vendor-bills/VendorBillsPanel.svelte';
	import VendorPaymentRunPreview from '$lib/components/erp/vendor-payments/VendorPaymentRunPreview.svelte';
	import VendorRfq from '$lib/components/erp/vendor-rfq/VendorRfq.svelte';
	import { locale } from '$lib/i18n';

	interface PurchasingData {
		enabled?: unknown;
		rfq?: Omit<ComponentProps<typeof VendorRfq>, 'enabled'>;
		purchaseOrder?: Omit<ComponentProps<typeof PurchaseOrderBudget>, 'enabled'>;
		threeWayMatch?: Pick<ComponentProps<typeof ThreeWayMatch>, 'activeCompanyId' | 'match'>;
		vendorBills?: Omit<ComponentProps<typeof VendorBillsPanel>, 'enabled'>;
		vendorPayments?: Omit<ComponentProps<typeof VendorPaymentRunPreview>, 'enabled'>;
	}

	let { data = { enabled: false } }: { data?: PurchasingData } = $props();
	const title = $derived(copy[$locale].modules.purchasing[0]);
</script>

<svelte:head>
	{#if data?.enabled === true}
		<title>{title}</title>
	{/if}
</svelte:head>

{#if data?.enabled === true}
	<div class="purchasing" lang={$locale}>
		<h1>{title}</h1>
		<VendorRfq {...data.rfq} enabled />
		<PurchaseOrderBudget {...data.purchaseOrder} enabled />
		<ThreeWayMatch
			enabled
			activeCompanyId={data.threeWayMatch?.activeCompanyId}
			match={data.threeWayMatch?.match}
		/>
		<VendorBillsPanel {...data.vendorBills} enabled />
		<VendorPaymentRunPreview {...data.vendorPayments} enabled />
	</div>
{/if}

<style>
	.purchasing {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		gap: var(--space-4);
		min-width: 0;
		height: 100%;
		overflow: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h1 {
		margin: 0;
		font-size: var(--text-xl);
	}
</style>
