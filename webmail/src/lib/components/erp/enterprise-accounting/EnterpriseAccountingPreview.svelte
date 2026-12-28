<svelte:options runes={true} />

<script lang="ts">
	import AccountingWorksheet from './AccountingWorksheet.svelte';

	// The host supplies the effective gate and changes this opaque revision on session
	// or active-company changes. Only the server can establish CompanyTx authority.
	let { enabled = false, contextRevision = 0 }: {
		enabled?: boolean;
		contextRevision?: number;
	} = $props();
</script>

{#if enabled === true}
	{#key contextRevision}
		<AccountingWorksheet />
	{/key}
{/if}
