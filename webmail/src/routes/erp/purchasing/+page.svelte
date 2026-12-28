<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import {
		TradeError, type createV032TradeClient, type PurchaseOrderApproveRequest, type TradeOptions
	} from '$lib/api/erp/v032Trade';
	import { copy as partyCopy } from '$lib/components/erp/party-master/copy';
	import PurchaseOrderBudget from '$lib/components/erp/purchase-orders/PurchaseOrderBudget.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { copy as matchCopy } from '$lib/components/erp/three-way-match/copy';
	import ThreeWayMatch from '$lib/components/erp/three-way-match/ThreeWayMatch.svelte';
	import VendorBillsPanel from '$lib/components/erp/vendor-bills/VendorBillsPanel.svelte';
	import VendorPaymentRunPreview from '$lib/components/erp/vendor-payments/VendorPaymentRunPreview.svelte';
	import VendorRfq from '$lib/components/erp/vendor-rfq/VendorRfq.svelte';
	import { Button, Card } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	interface PurchasingSnapshot {
		rfq?: Omit<ComponentProps<typeof VendorRfq>, 'enabled'>;
		purchaseOrder?: Omit<ComponentProps<typeof PurchaseOrderBudget>, 'enabled'>;
		threeWayMatch?: Pick<ComponentProps<typeof ThreeWayMatch>, 'activeCompanyId' | 'match'>;
		vendorBills?: Omit<ComponentProps<typeof VendorBillsPanel>, 'enabled'>;
		vendorPayments?: Omit<ComponentProps<typeof VendorPaymentRunPreview>, 'enabled'>;
	}

	interface PurchasingData extends PurchasingSnapshot {
		enabled?: unknown;
		snapshot?: PurchasingSnapshot;
		tenantId?: string | null;
		activeCompanyId?: string | null;
		revoked?: boolean;
		liveClient?: Pick<ReturnType<typeof createV032TradeClient>, 'purchaseOrderApprove'>;
		/** Host-selected order and grant, independent of the local budget preview. */
		approval?: Pick<TradeOptions, 'idempotencyKey' | 'stillCurrent' | 'signal'> & {
			request: PurchaseOrderApproveRequest;
		};
	}

	let { data = { enabled: false } }: { data?: PurchasingData } = $props();
	const orderDescription = $props.id();
	const title = $derived(copy[$locale].modules.purchasing[0]);
	const client = $derived(data?.enabled === true ? data.liveClient : undefined);
	const approval = $derived(client ? data.approval : undefined);
	const currentGrant = $derived(approval && !approval.signal?.aborted && data.revoked === false
		&& data.tenantId && data.tenantId === approval.request.tenantId
		&& data.activeCompanyId && data.activeCompanyId === approval.request.companyId
		&& typeof approval.stillCurrent === 'function' && approval.stillCurrent() === true);
	// Keep a distinct lifetime even if the user switches back to the same order.
	const live = $derived(client && approval && currentGrant ? {
		client, request: { ...approval.request }, idempotencyKey: approval.idempotencyKey,
		stillCurrent: approval.stillCurrent, grant: approval.signal, controller: new AbortController()
	} : null);
	let status = $state<'idle' | 'pending' | 'approved' | 'error' | 'stale'>('idle');

	$effect.pre(() => {
		const scope = live;
		status = 'idle';
		if (!scope) return;
		const revoke = () => {
			scope.controller.abort();
			status = 'stale';
		};
		if (scope.grant?.aborted) revoke();
		else scope.grant?.addEventListener('abort', revoke, { once: true });
		return () => {
			scope.grant?.removeEventListener('abort', revoke);
			scope.controller.abort();
		};
	});

	async function approve() {
		const scope = live;
		if (!scope || status !== 'idle') return;
		const { signal } = scope.controller;
		const stillCurrent = () => !signal.aborted && scope === live && status !== 'stale'
			&& !scope.grant?.aborted && scope.stillCurrent() === true;
		if (!stillCurrent()) {
			status = 'stale';
			return;
		}
		status = 'pending';
		let result: 'approved' | 'error' | 'stale';
		try {
			await scope.client.purchaseOrderApprove(scope.request, {
				enabled: true, idempotencyKey: scope.idempotencyKey, signal, stillCurrent
			});
			result = 'approved';
		} catch (error) {
			const denied = error instanceof TradeError && [401, 403].includes(error.problem.status);
			result = denied || (error instanceof DOMException && error.name === 'AbortError') ? 'stale' : 'error';
		}
		if (signal.aborted || scope !== live) return;
		status = stillCurrent() ? result : 'stale';
	}

	// A route-level company selection can narrow, never grant, access to retained panels.
	const snapshot = $derived.by((): PurchasingSnapshot => {
		const panels = data.snapshot ?? data;
		const { activeCompanyId, tenantId } = data;
		const matches = (id?: string | null) => activeCompanyId === undefined || (!!id && id === activeCompanyId);
		const { rfq, purchaseOrder, threeWayMatch, vendorBills, vendorPayments } = panels;
		return {
			rfq: matches(rfq?.scope?.companyId) && (tenantId === undefined || tenantId === rfq?.scope?.tenantId)
				? rfq : undefined,
			purchaseOrder: matches(purchaseOrder?.activeCompanyId) ? purchaseOrder : undefined,
			threeWayMatch: matches(threeWayMatch?.activeCompanyId) ? threeWayMatch : undefined,
			vendorBills: matches(vendorBills?.access?.activeCompanyId) ? vendorBills : undefined,
			vendorPayments: matches(vendorPayments?.access?.activeCompanyId) ? vendorPayments : undefined
		};
	});
</script>

<svelte:head>
	{#if data?.enabled === true}
		<title>{title}</title>
	{/if}
</svelte:head>

{#if data?.enabled === true}
	<div class="purchasing" lang={$locale}>
		<h1>{title}</h1>
		{#if data.revoked || (client && (!live || status === 'stale'))}
			<p role="status">{copy[$locale].unavailable}</p>
		{:else if live}
			<Card>
				<p id={orderDescription}>
					{partyCopy[$locale].company} <bdi>{live.request.companyId}</bdi> ·
					{matchCopy[$locale].order} <bdi>{live.request.poId}</bdi>
				</p>
				<Button aria-describedby={orderDescription} disabled={status !== 'idle'} onclick={() => void approve()}>
					{t('approvals.btn.approve')}
				</Button>
				{#if status === 'error'}
					<p role="alert">{t('approvals.decision.unconfirmed')}</p>
				{:else}
					<p role="status">
						{#if status === 'pending'}{t('approvals.btn.approving')}
						{:else if status === 'approved'}{t('approvals.status.approved')}{/if}
					</p>
				{/if}
			</Card>
		{:else}
			<VendorRfq {...snapshot.rfq} enabled />
			<PurchaseOrderBudget {...snapshot.purchaseOrder} enabled />
			<ThreeWayMatch
				enabled
				activeCompanyId={snapshot.threeWayMatch?.activeCompanyId}
				match={snapshot.threeWayMatch?.match}
			/>
			<VendorBillsPanel {...snapshot.vendorBills} enabled />
			<VendorPaymentRunPreview {...snapshot.vendorPayments} enabled />
		{/if}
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
