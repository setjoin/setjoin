<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import BankReconciliationPanel from '$lib/components/erp/bank-reconciliation/BankReconciliationPanel.svelte';

	type BankingData = Pick<ComponentProps<typeof BankReconciliationPanel>, 'enabled' | 'scope' | 'ledger'>;

	let { data = { enabled: false } }: { data?: BankingData } = $props();
</script>

{#if data?.enabled === true}
	<div class="page">
		<BankReconciliationPanel enabled scope={data.scope} ledger={data.ledger} />
	</div>
{/if}

<style>
	.page {
		max-width: 110ch;
		margin-inline: auto;
		padding: var(--space-4);
	}
</style>
