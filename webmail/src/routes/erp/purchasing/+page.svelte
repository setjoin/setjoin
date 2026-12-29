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
	import { routeEnabled } from '../ownData';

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
		/** The host must abort the grant as soon as the original session or scope expires. */
		approval?: Pick<TradeOptions, 'idempotencyKey' | 'stillCurrent'> & {
			signal: AbortSignal;
			request: PurchaseOrderApproveRequest;
		};
	}

	function hasOwn(source: object, key: PropertyKey) {
		if (Object.hasOwn(source, key)) return true;
		// Track additions via the $state key set without reading an inherited getter.
		void Object.keys(source);
		return false;
	}

	function own<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
		if (!source || typeof source !== 'object' || !hasOwn(source, key)) return;
		const desc = Object.getOwnPropertyDescriptor(source, key);
		// Only read verified data properties through the proxy so $state tracks changes.
		return desc && 'value' in desc ? source[key] : undefined;
	}

	let { data = { enabled: false } }: { data?: PurchasingData } = $props();
	const orderDescription = $props.id();
	const title = $derived(copy[$locale].modules.purchasing[0]);
	const enabled = $derived(routeEnabled(data));
	const client = $derived(enabled ? own(data, 'liveClient') : undefined);
	const approval = $derived(client ? own(data, 'approval') : undefined);
	const revoked = $derived(enabled ? own(data, 'revoked') : undefined);
	const tenantId = $derived(enabled ? own(data, 'tenantId') : undefined);
	const activeCompanyId = $derived(enabled ? own(data, 'activeCompanyId') : undefined);

	function currentGrant(check: () => boolean) {
		try {
			return check() === true;
		} catch {
			return false;
		}
	}

	const candidate = $derived.by(() => {
		if (!client || revoked !== false || !tenantId || !activeCompanyId) return null;
		const send = own(client, 'purchaseOrderApprove');
		const grant = own(approval, 'signal');
		const stillCurrent = own(approval, 'stillCurrent');
		const idempotencyKey = own(approval, 'idempotencyKey');
		const request = own(approval, 'request');
		const poId = own(request, 'poId');
		if (!(grant instanceof AbortSignal) || grant.aborted || typeof send !== 'function'
			|| !idempotencyKey || !poId || tenantId !== own(request, 'tenantId')
			|| activeCompanyId !== own(request, 'companyId')
			|| typeof stillCurrent !== 'function' || !currentGrant(stillCurrent)) return null;
		return { send, grant, stillCurrent, idempotencyKey, poId };
	});

	// Keep a distinct lifetime even if the user switches back to the same order.
	const send = $derived(candidate?.send);
	const grant = $derived(candidate?.grant);
	const check = $derived(candidate?.stillCurrent);
	const idempotencyKey = $derived(candidate?.idempotencyKey);
	const poId = $derived(candidate?.poId);
	const live = $derived.by(() => {
		if (!tenantId || !activeCompanyId || !send || !grant || !check || !idempotencyKey || !poId) return null;
		return {
			send, request: { tenantId, companyId: activeCompanyId, poId }, idempotencyKey,
			stillCurrent: check, grant, controller: new AbortController()
		};
	});
	let status = $state<'idle' | 'pending' | 'approved' | 'error' | 'stale'>('idle');

	$effect.pre(() => {
		const scope = live;
		status = 'idle';
		if (!scope) return;
		const revoke = () => {
			scope.controller.abort();
			status = 'stale';
		};
		if (scope.grant.aborted) revoke();
		else scope.grant.addEventListener('abort', revoke, { once: true });
		return () => {
			scope.grant.removeEventListener('abort', revoke);
			scope.controller.abort();
		};
	});

	async function approve() {
		const scope = live;
		if (!scope || status !== 'idle') return;
		const { signal } = scope.controller;
		const stillCurrent = () => !signal.aborted && scope === live && status !== 'stale'
			&& !scope.grant.aborted && currentGrant(scope.stillCurrent);
		if (!stillCurrent()) {
			status = 'stale';
			return;
		}
		status = 'pending';
		let result: 'approved' | 'error' | 'stale';
		try {
			await scope.send(scope.request, {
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

	// Children read and spread these records directly. Reject accessors and custom
	// prototypes throughout a panel, including its nested scope and documents.
	function plainData(value: unknown, seen = new WeakSet<object>()): boolean {
		if (value === null || typeof value !== 'object') return typeof value !== 'function';
		if (seen.has(value)) return true;
		seen.add(value);
		const proto = Object.getPrototypeOf(value);
		if (proto !== null && proto !== (Array.isArray(value) ? Array.prototype : Object.prototype)) return false;
		return Object.getOwnPropertyNames(value).every(key => {
			const desc = Object.getOwnPropertyDescriptor(value, key);
			return desc && 'value' in desc && plainData(Reflect.get(value, key), seen);
		});
	}

	const panels = $derived(enabled ? own(data, 'snapshot') ?? data : undefined);
	const rfq = $derived(own(panels, 'rfq'));
	const purchaseOrder = $derived(own(panels, 'purchaseOrder'));
	const threeWayMatch = $derived(own(panels, 'threeWayMatch'));
	const matchRecords = $derived.by(() => {
		const match = own(threeWayMatch, 'match');
		if (!match || typeof match !== 'object' || !('purchaseOrder' in match)) return [match];
		return [match, own(match, 'purchaseOrder'), own(match, 'receipt'), own(match, 'vendorBill')];
	});
	const vendorBills = $derived(own(panels, 'vendorBills'));
	const vendorPayments = $derived(own(panels, 'vendorPayments'));

	// Svelte 5.56 can wrap one document in several proxies. It checks for its
	// private target symbol before wrapping. Verify that round trip on a local
	// object, and use the target only for identity, never for reading panel data.
	function stateTargetKey() {
		let key: symbol | undefined;
		const target = new Proxy({}, {
			has(_, prop) {
				if (typeof prop === 'symbol') key = prop;
				return false;
			}
		});
		const wrapped = $state(target);
		return key && Object.is(Reflect.get(wrapped, key), target) ? key : undefined;
	}

	const targetKey = stateTargetKey();
	function documentIdentity(record: object): object | undefined {
		if (!targetKey || typeof record !== 'object') return;
		if (!(targetKey in record)) return record;
		// A Svelte proxy exposes the target virtually, never as an own or inherited property.
		if (Object.hasOwn(record, targetKey) || Object.getPrototypeOf(record) !== Object.prototype
			|| targetKey in Object.prototype) return;
		const target: unknown = Reflect.get(record, targetKey);
		if (target && typeof target === 'object') return target;
	}

	// Only legacy hosts that never supplied route scope can omit it.
	let companyRequired = $state(false);
	let tenantRequired = $state(false);
	const documentTenants = new WeakMap<object, string>();
	$effect.pre(() => {
		if (!enabled) return;
		if (hasOwn(data, 'activeCompanyId')) companyRequired = true;
		if (hasOwn(data, 'tenantId')) tenantRequired = true;
		if (!tenantId) return;
		for (const record of [
			own(purchaseOrder, 'policy'), ...matchRecords,
			own(vendorBills, 'context'), own(vendorPayments, 'run')
		]) {
			const identity = record && documentIdentity(record);
			if (identity && !documentTenants.has(identity)) documentTenants.set(identity, tenantId);
		}
	});

	const snapshot = $derived.by((): PurchasingSnapshot => {
		if ((companyRequired && !activeCompanyId) || (tenantRequired && !tenantId)) return {};
		function visible<T>(panel: T, company?: string | null, ...records: (object | null | undefined)[]) {
			if (activeCompanyId !== undefined && (!company || company !== activeCompanyId)) return;
			for (const record of records) {
				if (!record || !tenantId) continue;
				const identity = documentIdentity(record);
				if (!identity) return;
				const owner = documentTenants.get(identity);
				if (owner && owner !== tenantId) return;
			}
			return plainData(panel) ? panel : undefined;
		}
		const scope = own(rfq, 'scope');
		return {
			rfq: tenantId === undefined || tenantId === own(scope, 'tenantId')
				? visible(rfq, own(scope, 'companyId')) : undefined,
			purchaseOrder: visible(purchaseOrder, own(purchaseOrder, 'activeCompanyId'), own(purchaseOrder, 'policy')),
			threeWayMatch: visible(threeWayMatch, own(threeWayMatch, 'activeCompanyId'), ...matchRecords),
			vendorBills: visible(vendorBills, own(own(vendorBills, 'access'), 'activeCompanyId'), own(vendorBills, 'context')),
			vendorPayments: visible(vendorPayments, own(own(vendorPayments, 'access'), 'activeCompanyId'), own(vendorPayments, 'run'))
		};
	});
</script>

<svelte:head>
	{#if enabled}
		<title>{title}</title>
	{/if}
</svelte:head>

{#if enabled}
	<div class="purchasing" lang={$locale}>
		<h1>{title}</h1>
		{#if revoked || (client && (!live || status === 'stale'))}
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
