<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { TradeError, type createV032TradeClient, type SalesOrderConfirmRequest } from '$lib/api/erp/v032Trade';
	import CrmLeadPipeline from '$lib/components/erp/crm-leads/CrmLeadPipeline.svelte';
	import QuotationCalculator from '$lib/components/erp/quotations/QuotationCalculator.svelte';
	import SalesOrderConfirmation from '$lib/components/erp/sales-orders/SalesOrderConfirmation.svelte';
	import { validateSalesOrder, type ConfirmationRequest } from '$lib/components/erp/sales-orders/salesOrder';
	import CustomerInvoicePreview from '$lib/components/erp/customer-invoicing/CustomerInvoicePreview.svelte';
	import CreditNotePanel from '$lib/components/erp/credit-notes/CreditNotePanel.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { locale } from '$lib/i18n';
	import { isAccessDenied, ownData as own, routeEnabled } from '../ownData';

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

	// Child validators read nested fields directly. Accept only plain data throughout each preview.
	function isPlainData(value: unknown, seen = new WeakSet<object>()): boolean {
		if (value === null || typeof value !== 'object') return typeof value !== 'function';
		const proto = Object.getPrototypeOf(value);
		if (proto !== null && proto !== (Array.isArray(value) ? Array.prototype : Object.prototype)) return false;
		if (seen.has(value)) return true;
		seen.add(value);
		return Object.getOwnPropertyNames(value).every(key => {
			const desc = Object.getOwnPropertyDescriptor(value, key);
			return desc && 'value' in desc && isPlainData(desc.value, seen);
		});
	}

	function preview<K extends keyof SalesSnapshot>(source: SalesSnapshot, key: K) {
		const value = own(source, key);
		return isPlainData(value) ? value : undefined;
	}

	let { data = { enabled: false } }: { data?: SalesData } = $props();
	const enabled = $derived(routeEnabled(data));
	const title = $derived(copy[$locale].modules.sales[0]);
	const available = $derived(enabled && (own(data, 'revoked') === false || !Object.hasOwn(data, 'revoked')));
	const client = $derived(available ? own(data, 'liveClient') : undefined);
	const salesOrderConfirm = $derived(own(client, 'salesOrderConfirm'));
	const company = $derived.by(() => {
		if (!enabled) return undefined;
		const id = own(data, 'activeCompanyId');
		return id === undefined && Object.hasOwn(data, 'activeCompanyId') ? null : id;
	});
	let companyRequired = $state(false);
	$effect.pre(() => {
		if (company !== undefined) companyRequired = true;
	});
	const snapshot = $derived.by((): SalesSnapshot => {
		if (!available) return {};
		// Only a local preview can omit the current company.
		if (client && (!company || typeof salesOrderConfirm !== 'function')) return {};
		if (company === null || company === '' || (companyRequired && company === undefined)) return {};
		// A cleared snapshot must not resurrect older, individually supplied previews.
		const supplied = own(data, 'snapshot');
		const source = supplied === undefined && !Object.hasOwn(data, 'snapshot') ? data : supplied;
		if (!source) return {};
		const pipeline = preview(source, 'pipeline');
		const quotation = preview(source, 'quotation');
		const salesOrder = preview(source, 'salesOrder');
		const invoicing = preview(source, 'invoicing');
		const reconciliation = preview(source, 'reconciliation');
		if (company === undefined) return { pipeline, quotation, salesOrder, invoicing, reconciliation };
		const session = own(reconciliation, 'session');
		return {
			pipeline: own(pipeline, 'scope')?.companyId === company ? pipeline : undefined,
			quotation: own(quotation, 'access')?.activeCompanyId === company ? quotation : undefined,
			salesOrder: own(salesOrder, 'access')?.companyId === company ? salesOrder : undefined,
			invoicing: own(invoicing, 'activeCompanyId') === company ? invoicing : undefined,
			reconciliation: session && !session.revoked && session.activeCompanyId === company
				? reconciliation : undefined
		};
	});

	// Denials follow the session grant across client replacements and order edits.
	const denied = new SvelteSet<string>();
	const grant = $derived.by(() => {
		const access = own(snapshot.salesOrder, 'access');
		if (!access) return null;
		const { tenantId, companyId, identityKey, sessionGeneration } = access;
		if (typeof tenantId !== 'string' || typeof companyId !== 'string' ||
			typeof identityKey !== 'string' || !Number.isSafeInteger(sessionGeneration)) return null;
		return JSON.stringify([tenantId, companyId, identityKey, sessionGeneration]);
	});
	const salesOrder = $derived(grant && denied.has(grant) ? undefined : snapshot.salesOrder);

	// Match the panel's review key so equivalent refreshes keep its lock and retry key.
	const revision = $derived.by(() => {
		const access = own(salesOrder, 'access');
		const order = own(salesOrder, 'order');
		const fulfillment = own(salesOrder, 'fulfillment');
		if (!client || !access || !order || !fulfillment ||
			!validateSalesOrder({ enabled, access, order, fulfillment }).request) return null;
		return JSON.stringify([
			grant, access.canConfirmBelowCost === true, order.orderId, order.currency,
			order.lines.map(line => [line.lineId, line.quantity, line.unitPriceMinor, line.unitCostMinor]),
			fulfillment.deliveryId, fulfillment.deliveryDate, fulfillment.invoiceId
		]);
	});
	const command = $derived.by(() => {
		if (!salesOrderConfirm || !grant || !revision) return null;
		return { salesOrderConfirm, grant, controller: new AbortController(), idempotencyKey: '' };
	});
	$effect.pre(() => {
		const current = command;
		return () => current?.controller.abort();
	});

	// The panel owns localized progress and failure messages. Only a current reply may resolve.
	async function confirmOrder({ orderId }: ConfirmationRequest) {
		const current = command;
		const sender = client;
		const access = own(salesOrder, 'access');
		if (!current || !sender || !access || orderId !== own(salesOrder, 'order')?.orderId) {
			throw new DOMException('Operation expired', 'AbortError');
		}
		const { signal } = current.controller;
		const stillCurrent = () => !signal.aborted && command === current;
		if (!stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
		const request: SalesOrderConfirmRequest = {
			tenantId: access.tenantId, companyId: access.companyId, orderId
		};
		current.idempotencyKey ||= crypto.randomUUID();
		try {
			await current.salesOrderConfirm.call(sender, request, {
				enabled, signal, stillCurrent, idempotencyKey: current.idempotencyKey
			});
		} catch (error) {
			if (stillCurrent() && isAccessDenied(error instanceof TradeError ? error.problem : error)) {
				denied.add(current.grant);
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
		<CrmLeadPipeline {enabled} scope={own(snapshot.pipeline, 'scope')}
			record={own(snapshot.pipeline, 'record')} followUp={own(snapshot.pipeline, 'followUp')} />
		<QuotationCalculator {enabled} access={own(snapshot.quotation, 'access')}
			quote={own(snapshot.quotation, 'quote') ?? emptyQuote} approval={own(snapshot.quotation, 'approval')} />
		{#key command}
			<SalesOrderConfirmation {enabled} access={own(salesOrder, 'access')}
				order={own(salesOrder, 'order')} fulfillment={own(salesOrder, 'fulfillment')}
				onConfirm={client ? confirmOrder : undefined} />
		{/key}
		<CustomerInvoicePreview {enabled} activeCompanyId={own(snapshot.invoicing, 'activeCompanyId')}
			revoked={own(snapshot.invoicing, 'revoked')} invoice={own(snapshot.invoicing, 'invoice')} />
		<CreditNotePanel {enabled} session={own(snapshot.reconciliation, 'session')}
			invoice={own(snapshot.reconciliation, 'invoice')} creditNote={own(snapshot.reconciliation, 'creditNote')} />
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
