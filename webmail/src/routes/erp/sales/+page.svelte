<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import CrmLeadPipeline from '$lib/components/erp/crm-leads/CrmLeadPipeline.svelte';
	import QuotationCalculator from '$lib/components/erp/quotations/QuotationCalculator.svelte';
	import SalesOrderConfirmation from '$lib/components/erp/sales-orders/SalesOrderConfirmation.svelte';
	import CustomerInvoicePreview from '$lib/components/erp/customer-invoicing/CustomerInvoicePreview.svelte';
	import CreditNotePanel from '$lib/components/erp/credit-notes/CreditNotePanel.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { locale } from '$lib/i18n';

	interface SalesData {
		enabled?: unknown;
		pipeline?: Omit<ComponentProps<typeof CrmLeadPipeline>, 'enabled'>;
		quotation?: Omit<ComponentProps<typeof QuotationCalculator>, 'enabled' | 'onRequestApproval'>;
		salesOrder?: Omit<ComponentProps<typeof SalesOrderConfirmation>, 'enabled' | 'onConfirm'>;
		invoicing?: Omit<ComponentProps<typeof CustomerInvoicePreview>, 'enabled'>;
		reconciliation?: Omit<ComponentProps<typeof CreditNotePanel>, 'enabled'>;
	}

	let { data = { enabled: false } }: { data?: SalesData } = $props();
	const enabled = $derived(data?.enabled === true);
	const title = $derived(copy[$locale].modules.sales[0]);

	// The calculator requires a quote even in its unavailable state. No grant can match this scope.
	const emptyQuote: ComponentProps<typeof QuotationCalculator>['quote'] = {
		companyId: '', actorUserId: 0, quotationId: '', revision: 0, customerId: '',
		currency: '', asOf: '', validUntil: '', maxDiscountBps: 0, priceLists: []
	};
</script>

<svelte:head>
	{#if enabled}
		<title>{title}</title>
	{/if}
</svelte:head>

{#if enabled}
	<div class="sales" lang={$locale}>
		<h1>{title}</h1>
		<CrmLeadPipeline {enabled} scope={data.pipeline?.scope}
			record={data.pipeline?.record} followUp={data.pipeline?.followUp} />
		<QuotationCalculator {enabled} access={data.quotation?.access}
			quote={data.quotation?.quote ?? emptyQuote} approval={data.quotation?.approval} />
		<SalesOrderConfirmation {enabled} access={data.salesOrder?.access}
			order={data.salesOrder?.order} fulfillment={data.salesOrder?.fulfillment} />
		<CustomerInvoicePreview {enabled} activeCompanyId={data.invoicing?.activeCompanyId}
			revoked={data.invoicing?.revoked} invoice={data.invoicing?.invoice} />
		<CreditNotePanel {enabled} session={data.reconciliation?.session}
			invoice={data.reconciliation?.invoice} creditNote={data.reconciliation?.creditNote} />
	</div>
{/if}

<style>
	.sales {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		gap: var(--space-4);
		width: 100%;
		max-width: 120ch;
		height: 100%;
		margin-inline: auto;
		padding: var(--space-4);
		overflow: auto;
		color: var(--text-primary);
	}

	h1 {
		margin: 0;
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
	}
</style>
