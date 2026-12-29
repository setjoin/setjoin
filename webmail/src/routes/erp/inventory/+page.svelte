<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, untrack, type ComponentProps } from 'svelte';
	import {
		TradeError, type createV032TradeClient, type StockMovePostRequest, type TradeOptions
	} from '$lib/api/erp/v032Trade';
	import CycleCountPanel from '$lib/components/erp/cycle-counts/CycleCountPanel.svelte';
	import InventoryValuation from '$lib/components/erp/inventory-valuation/InventoryValuation.svelte';
	import LotExpirySelector from '$lib/components/erp/lot-expiry/LotExpirySelector.svelte';
	import ReorderingRules from '$lib/components/erp/reordering-rules/ReorderingRules.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { copy as moveCopy } from '$lib/components/erp/stock-moves/copy';
	import StockMoveLedger from '$lib/components/erp/stock-moves/StockMoveLedger.svelte';
	import WarehouseRouting from '$lib/components/erp/warehouses/WarehouseRouting.svelte';
	import { Button, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { routeEnabled } from '../ownData';

	// The host supplies current access independently of any retained inventory records.
	interface InventoryData {
		enabled?: boolean;
		activeTenantId?: string | null;
		activeCompanyId?: string | null;
		actorId?: string | null;
		identityId?: string | null;
		liveClient?: Pick<ReturnType<typeof createV032TradeClient>, 'stockMovePost'>;
		// The host prepares one command and keeps its key stable across retries.
		liveMove?: Readonly<{
			actorId: string;
			identityId: string;
			request: Readonly<StockMovePostRequest>;
			idempotencyKey: TradeOptions['idempotencyKey'];
		}>;
		warehouseScope?: ComponentProps<typeof WarehouseRouting>['scope'];
		warehouseSnapshot?: ComponentProps<typeof WarehouseRouting>['snapshot'];
		snapshot?: ComponentProps<typeof WarehouseRouting>['snapshot'];
		moveGrant?: ComponentProps<typeof StockMoveLedger>['grant'];
		stock?: ComponentProps<typeof LotExpirySelector>['stock'];
		valuationCapability?: ComponentProps<typeof InventoryValuation>['capability'];
		countAccess?: ComponentProps<typeof CycleCountPanel>['access'];
		count?: ComponentProps<typeof CycleCountPanel>['count'];
		reorderingScope?: ComponentProps<typeof ReorderingRules>['scope'];
	}

	function own<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
		// Track presence and read through the reactive proxy only for own data properties.
		if (!source || typeof source !== 'object' || !(key in source)) return undefined;
		const desc = Object.getOwnPropertyDescriptor(source, key);
		return desc && Object.hasOwn(desc, 'value') ? source[key] : undefined;
	}

	function record<T extends object>(source: T | null | undefined, ...keys: (keyof T)[]) {
		return source && keys.every(key => own(source, key) !== undefined) ? source : undefined;
	}

	let { data = { enabled: false } }: { data?: InventoryData } = $props();
	const enabled = $derived(routeEnabled(data));
	const title = $derived(copy[$locale].modules.inventory[0]);
	const labels = $derived({
		en: {
			post: 'Post stock move', pending: 'Posting stock move…',
			error: 'Could not confirm the stock move. Retry with the same reference.',
			product: 'Product', warehouse: 'Warehouse', quantity: 'Quantity (thousandths)'
		},
		zh: {
			post: '库存移动过账', pending: '正在过账…',
			error: '无法确认库存移动。请使用原单号重试。',
			product: '商品', warehouse: '仓库', quantity: '数量（千分之一单位）'
		},
		de: {
			post: 'Lagerbewegung buchen', pending: 'Lagerbewegung wird gebucht…',
			error: 'Buchung nicht bestätigt. Bitte mit derselben Belegnummer erneut versuchen.',
			product: 'Produkt', warehouse: 'Lager', quantity: 'Menge (Tausendstel)'
		}
	}[$locale]);

	const host = $derived(enabled ? data : undefined);
	const activeTenantId = $derived(own(host, 'activeTenantId'));
	let tenantRequired = $state(false);
	$effect.pre(() => {
		if (activeTenantId !== undefined) tenantRequired = true;
	});
	const activeCompanyId = $derived(own(host, 'activeCompanyId'));
	function identity(value: string | null | undefined) {
		return typeof value === 'string' && value.trim() ? value : null;
	}
	const actorId = $derived(identity(own(host, 'actorId')));
	const identityId = $derived(identity(own(host, 'identityId')));
	const client = $derived(own(host, 'liveClient'));
	const grant = $derived(record(own(host, 'moveGrant'), 'companyId', 'actorId', 'canPost', 'revoked'));

	const candidate = $derived.by(() => {
		const stockMovePost = own(client, 'stockMovePost');
		if (!client || typeof stockMovePost !== 'function' || !activeTenantId || !activeCompanyId
			|| !actorId || !identityId || grant?.canPost !== true || grant.revoked !== false
			|| grant.companyId !== activeCompanyId || grant.actorId !== actorId) return null;

		const move = own(host, 'liveMove');
		const idempotencyKey = own(move, 'idempotencyKey');
		if (!idempotencyKey || own(move, 'actorId') !== actorId
			|| own(move, 'identityId') !== identityId) return null;
		const request = record(own(move, 'request'), 'tenantId', 'companyId', 'productId', 'warehouseId',
			'lotId', 'moveKind', 'qtyMilli', 'unitCostMinor', 'referenceKey');
		if (!request || request.tenantId !== activeTenantId || request.companyId !== activeCompanyId) return null;

		const { tenantId, companyId, productId, warehouseId, lotId, moveKind,
			qtyMilli, unitCostMinor, referenceKey } = request;
		const payload: StockMovePostRequest = {
			tenantId, companyId, productId, warehouseId, lotId, moveKind, qtyMilli, unitCostMinor, referenceKey
		};
		for (const key of ['poId', 'orderId'] as const) {
			const value = own(request, key);
			if (value !== undefined) payload[key] = value;
		}
		return { stockMovePost, actorId, identityId, idempotencyKey, request: payload };
	});

	function commandField(request: StockMovePostRequest, key: keyof StockMovePostRequest) {
		const value = own(request, key);
		// V032 encodes safe integer numbers and their bigint equivalents identically.
		if ((key === 'qtyMilli' || key === 'unitCostMinor') && typeof value === 'number'
			&& Number.isSafeInteger(value)) return BigInt(value);
		return value;
	}

	function sameCommand(a: typeof candidate, b: typeof candidate) {
		if (!a || !b) return a === b;
		// V032 binds the route in the operation itself. A fresh wrapper can carry the same operation.
		const keys = Object.keys(a.request) as (keyof StockMovePostRequest)[];
		return a.stockMovePost === b.stockMovePost
			&& a.actorId === b.actorId && a.identityId === b.identityId && a.idempotencyKey === b.idempotencyKey
			&& keys.length === Object.keys(b.request).length
			&& keys.every(key => commandField(a.request, key) === commandField(b.request, key));
	}

	// Only a different command or access transition should invalidate the request lifetime.
	let live = $state.raw(untrack(() => candidate));
	$effect.pre(() => {
		if (!sameCommand(live, candidate)) live = candidate;
	});

	let status = $state<'idle' | 'pending' | 'posted' | 'error' | 'stale'>('idle');
	let receipt = $state('');
	let lifetime: AbortSignal;
	$effect.pre(() => {
		// A return to the same company must never revive a previous request.
		void live;
		lifetime = getAbortSignal();
		status = 'idle';
		receipt = '';
	});

	async function post(command: NonNullable<typeof live>) {
		const signal = lifetime;
		const stillCurrent = () => !signal.aborted && live === command && sameCommand(command, candidate)
			&& status !== 'stale';
		if (!stillCurrent() || (status !== 'idle' && status !== 'error')) return;
		status = 'pending';
		try {
			const id = await command.stockMovePost(command.request, {
				enabled: true, signal, stillCurrent, idempotencyKey: command.idempotencyKey
			});
			if (!stillCurrent()) return;
			receipt = id;
			status = 'posted';
		} catch (error) {
			if (!stillCurrent()) return;
			const expired = (error instanceof DOMException && error.name === 'AbortError')
				|| (error instanceof TradeError && [401, 403].includes(error.problem.status));
			status = expired ? 'stale' : 'error';
		}
	}
</script>

<svelte:head>
	{#if enabled}
		<title>{title}</title>
	{/if}
</svelte:head>

{#if enabled}
	{@const warehouseScope = record(own(host, 'warehouseScope'), 'companyId', 'tenantId', 'actorId',
		'capabilityVersion', 'canPreview', 'revoked')}
	{@const warehouseAccess = warehouseScope && warehouseScope.companyId === activeCompanyId
		&& (activeTenantId === undefined ? !tenantRequired : warehouseScope.tenantId === activeTenantId)
		&& warehouseScope.actorId === actorId ? warehouseScope : undefined}
	{@const warehouseSnapshot = own(host, 'warehouseSnapshot') ?? own(host, 'snapshot')}
	{@const countAccess = record(own(host, 'countAccess'), 'revoked')}
	{@const cycleAccess = countAccess?.revoked === false && activeCompanyId
		&& own(countAccess, 'activeCompanyId') === activeCompanyId && own(countAccess, 'identityKey') !== undefined
		? countAccess : null}
	<div class="inventory" lang={$locale}>
		<h1>{title}</h1>
		<WarehouseRouting enabled scope={warehouseAccess} snapshot={record(warehouseSnapshot, 'companyId',
			'tenantId', 'actorId', 'capabilityVersion', 'revoked', 'asOfMs', 'warehouses', 'locations', 'routes')} />
		{#if !client}
			<StockMoveLedger enabled {activeCompanyId} {actorId} {grant} />
		{:else if !live || status === 'stale'}
			<p role="status">{copy[$locale].unavailable}</p>
		{:else}
			{#key live}
				{@const command = live}
				{@const request = command.request}
				<section aria-label={labels.post}>
					<Card title={labels.post}>
						<p>{moveCopy[$locale].reference} <bdi>{request.referenceKey}</bdi> · {request.moveKind}</p>
						<p>
							{labels.product} {request.productId} · {labels.warehouse} {request.warehouseId} ·
							{labels.quantity} {request.qtyMilli}
						</p>
						<Button disabled={status === 'pending' || status === 'posted'} onclick={() => void post(command)}>
							{labels.post}
						</Button>
						<p role="status">
							{#if status === 'pending'}{labels.pending}
							{:else if status === 'posted'}{moveCopy[$locale].posted} {receipt}{/if}
						</p>
						{#if status === 'error'}<p role="alert">{labels.error}</p>{/if}
					</Card>
				</section>
			{/key}
		{/if}
		<LotExpirySelector enabled {activeCompanyId} {identityId} stock={own(host, 'stock')} />
		<InventoryValuation enabled {activeCompanyId} {identityId}
			capability={record(own(host, 'valuationCapability'), 'companyId', 'identityId', 'revoked')} />
		<CycleCountPanel enabled access={cycleAccess} count={own(host, 'count')} />
		<ReorderingRules enabled {activeCompanyId} scope={record(own(host, 'reorderingScope'),
			'companyId', 'identityKey', 'capabilityKey', 'canPreview', 'revoked')} />
	</div>
{/if}

<style>
	.inventory {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		gap: var(--space-4);
		width: 100%;
		max-width: 120ch;
		min-width: 0;
		height: 100%;
		margin-inline: auto;
		padding: var(--space-4);
		overflow: auto;
	}

	h1 {
		margin: 0;
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}
</style>
