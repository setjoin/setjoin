<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import { TradeError, type createV032TradeClient, type SalesOrderConfirmRequest } from '$lib/api/erp/v032Trade';
	import CrmLeadPipeline from '$lib/components/erp/crm-leads/CrmLeadPipeline.svelte';
	import QuotationCalculator from '$lib/components/erp/quotations/QuotationCalculator.svelte';
	import SalesOrderConfirmation from '$lib/components/erp/sales-orders/SalesOrderConfirmation.svelte';
	import { validateSalesOrder, type ConfirmationRequest } from '$lib/components/erp/sales-orders/salesOrder';
	import CustomerInvoicePreview from '$lib/components/erp/customer-invoicing/CustomerInvoicePreview.svelte';
	import CreditNotePanel from '$lib/components/erp/credit-notes/CreditNotePanel.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { locale } from '$lib/i18n';

	interface SalesSnapshot {
		pipeline?: Omit<ComponentProps<typeof CrmLeadPipeline>, 'enabled'>;
		quotation?: Omit<ComponentProps<typeof QuotationCalculator>, 'enabled' | 'onRequestApproval'>;
		salesOrder?: Omit<ComponentProps<typeof SalesOrderConfirmation>, 'enabled' | 'onConfirm'>;
		invoicing?: Omit<ComponentProps<typeof CustomerInvoicePreview>, 'enabled'>;
		reconciliation?: Omit<ComponentProps<typeof CreditNotePanel>, 'enabled'>;
	}

	interface SalesData extends SalesSnapshot {
		enabled?: unknown;
		snapshot?: SalesSnapshot | null;
		activeCompanyId?: string | null;
		revoked?: boolean;
		liveClient?: Pick<ReturnType<typeof createV032TradeClient>, 'salesOrderConfirm'>;
	}

	let { data = { enabled: false } }: { data?: SalesData } = $props();
	const enabled = $derived(data?.enabled === true);
	const title = $derived(copy[$locale].modules.sales[0]);
	const client = $derived(enabled && !data.revoked ? data.liveClient : undefined);
	const snapshot = $derived.by((): SalesSnapshot => {
		if (!enabled || data.revoked) return {};
		// A cleared snapshot must not resurrect older, individually supplied previews.
		const source: SalesSnapshot = data.snapshot === undefined ? data : data.snapshot ?? {};
		const company = data.activeCompanyId === undefined && client
			? source.salesOrder?.access?.companyId : data.activeCompanyId;
		if (company === undefined) return source;
		if (!company) return {};
		const session = source.reconciliation?.session;
		return {
			pipeline: source.pipeline?.scope?.companyId === company ? source.pipeline : undefined,
			quotation: source.quotation?.access?.activeCompanyId === company ? source.quotation : undefined,
			salesOrder: source.salesOrder?.access?.companyId === company ? source.salesOrder : undefined,
			invoicing: source.invoicing?.activeCompanyId === company ? source.invoicing : undefined,
			reconciliation: session && !session.revoked && session.activeCompanyId === company
				? source.reconciliation : undefined
		};
	});

	// Match the panel's review key so equivalent refreshes keep its lock and retry key.
	const revision = $derived.by(() => {
		const { access, order, fulfillment } = snapshot.salesOrder ?? {};
		if (!client || !access || !order || !fulfillment ||
			!validateSalesOrder({ enabled, access, order, fulfillment }).request) return null;
		return JSON.stringify([
			access.tenantId, access.companyId, access.identityKey, access.sessionGeneration,
			access.canConfirmBelowCost === true, order.orderId, order.currency,
			order.lines.map(line => [line.lineId, line.quantity, line.unitPriceMinor, line.unitCostMinor]),
			fulfillment.deliveryId, fulfillment.deliveryDate, fulfillment.invoiceId
		]);
	});
	const command = $derived.by(() => {
		if (!client || !revision) return null;
		return { client, controller: new AbortController(), idempotencyKey: '' };
	});
	let denied = $state.raw<AbortSignal>();
	$effect.pre(() => {
		const current = command;
		denied = undefined;
		return () => current?.controller.abort();
	});

	// The panel owns localized progress and failure messages. Only a current reply may resolve.
	async function confirmOrder({ orderId }: ConfirmationRequest) {
		const current = command;
		const access = snapshot.salesOrder?.access;
		if (!current || !access || orderId !== snapshot.salesOrder?.order?.orderId) {
			throw new DOMException('Operation expired', 'AbortError');
		}
		const { signal } = current.controller;
		const stillCurrent = () => !signal.aborted && command === current && denied !== signal;
		if (!stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
		const request: SalesOrderConfirmRequest = {
			tenantId: access.tenantId, companyId: access.companyId, orderId
		};
		current.idempotencyKey ||= crypto.randomUUID();
		try {
			await current.client.salesOrderConfirm(request, {
				enabled, signal, stillCurrent, idempotencyKey: current.idempotencyKey
			});
		} catch (error) {
			if (stillCurrent() && error instanceof TradeError && [401, 403].includes(error.problem.status)) {
				denied = signal;
			}
			throw error;
		}
		if (!stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	}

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
		<CrmLeadPipeline {enabled} scope={snapshot.pipeline?.scope}
			record={snapshot.pipeline?.record} followUp={snapshot.pipeline?.followUp} />
		<QuotationCalculator {enabled} access={snapshot.quotation?.access}
			quote={snapshot.quotation?.quote ?? emptyQuote} approval={snapshot.quotation?.approval} />
		{#key command}
			<SalesOrderConfirmation {enabled}
				access={command && denied === command.controller.signal ? undefined : snapshot.salesOrder?.access}
				order={snapshot.salesOrder?.order} fulfillment={snapshot.salesOrder?.fulfillment}
				onConfirm={client ? confirmOrder : undefined} />
		{/key}
		<CustomerInvoicePreview {enabled} activeCompanyId={snapshot.invoicing?.activeCompanyId}
			revoked={snapshot.invoicing?.revoked} invoice={snapshot.invoicing?.invoice} />
		<CreditNotePanel {enabled} session={snapshot.reconciliation?.session}
			invoice={snapshot.reconciliation?.invoice} creditNote={snapshot.reconciliation?.creditNote} />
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
