<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import CycleCountPanel from '$lib/components/erp/cycle-counts/CycleCountPanel.svelte';
	import InventoryValuation from '$lib/components/erp/inventory-valuation/InventoryValuation.svelte';
	import LotExpirySelector from '$lib/components/erp/lot-expiry/LotExpirySelector.svelte';
	import ReorderingRules from '$lib/components/erp/reordering-rules/ReorderingRules.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import StockMoveLedger from '$lib/components/erp/stock-moves/StockMoveLedger.svelte';
	import WarehouseRouting from '$lib/components/erp/warehouses/WarehouseRouting.svelte';
	import { locale } from '$lib/i18n';

	// The host supplies current access independently of any retained inventory records.
	interface InventoryData {
		enabled?: boolean;
		activeCompanyId?: string | null;
		actorId?: string | null;
		identityId?: string | null;
		warehouseScope?: ComponentProps<typeof WarehouseRouting>['scope'];
		warehouseSnapshot?: ComponentProps<typeof WarehouseRouting>['snapshot'];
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
</script>

<svelte:head>
	{#if enabled}
		<title>{title}</title>
	{/if}
</svelte:head>

{#if enabled}
	{@const { activeCompanyId, actorId, identityId, warehouseScope, countAccess } = data}
	{@const warehouseAccess = warehouseScope && warehouseScope.companyId === activeCompanyId
		&& warehouseScope.actorId === actorId ? warehouseScope : undefined}
	{@const cycleAccess = countAccess?.revoked === false && countAccess.activeCompanyId === activeCompanyId
		? countAccess : null}
	<div class="inventory" lang={$locale}>
		<h1>{title}</h1>
		<WarehouseRouting enabled scope={warehouseAccess} snapshot={data.warehouseSnapshot} />
		<StockMoveLedger enabled {activeCompanyId} {actorId} grant={data.moveGrant} />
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
