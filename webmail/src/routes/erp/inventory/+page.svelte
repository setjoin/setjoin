<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, type ComponentProps } from 'svelte';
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

	let { data = { enabled: false } }: { data?: InventoryData } = $props();
	const enabled = $derived(data?.enabled === true);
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

	const client = $derived(enabled ? data.liveClient : undefined);
	const move = $derived(client && data.liveMove);
	const allowed = $derived(!!move && !!data.activeTenantId && !!data.activeCompanyId
		&& move.request.tenantId === data.activeTenantId && move.request.companyId === data.activeCompanyId
		&& !!data.actorId?.trim() && move.actorId === data.actorId
		&& !!data.identityId?.trim() && move.identityId === data.identityId
		&& data.moveGrant?.canPost === true && data.moveGrant.revoked === false
		&& data.moveGrant.companyId === data.activeCompanyId && data.moveGrant.actorId === data.actorId);
	const live = $derived(allowed && client && move
		? { ...move, client, request: { ...move.request } } : null);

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
		if (command !== live || (status !== 'idle' && status !== 'error')) return;
		const signal = lifetime;
		const stillCurrent = () => !signal.aborted && live === command && status !== 'stale';
		status = 'pending';
		try {
			const id = await command.client.stockMovePost(command.request, {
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
	{@const { activeCompanyId, actorId, identityId, warehouseScope, countAccess } = data}
	{@const warehouseAccess = warehouseScope && warehouseScope.companyId === activeCompanyId
		&& (data.activeTenantId === undefined || warehouseScope.tenantId === data.activeTenantId)
		&& warehouseScope.actorId === actorId ? warehouseScope : undefined}
	{@const cycleAccess = countAccess?.revoked === false && countAccess.activeCompanyId === activeCompanyId
		? countAccess : null}
	<div class="inventory" lang={$locale}>
		<h1>{title}</h1>
		<WarehouseRouting enabled scope={warehouseAccess} snapshot={data.warehouseSnapshot ?? data.snapshot} />
		{#if !client}
			<StockMoveLedger enabled {activeCompanyId} {actorId} grant={data.moveGrant} />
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
		<LotExpirySelector enabled {activeCompanyId} {identityId} stock={data.stock} />
		<InventoryValuation enabled {activeCompanyId} {identityId} capability={data.valuationCapability} />
		<CycleCountPanel enabled access={cycleAccess} count={data.count} />
		<ReorderingRules enabled {activeCompanyId} scope={data.reorderingScope} />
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
