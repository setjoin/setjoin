<svelte:options runes={true} />

<script lang="ts">
	import AccountingWorksheet from './AccountingWorksheet.svelte';

	// The host advances each revision independently, even while access stays enabled.
	let { enabled = false, contextRevision }: {
		enabled?: boolean;
		contextRevision: Readonly<{
			company: number;
			identity: number;
			capability: number;
			scope: number;
		}> | null;
	} = $props();

	const fence = $derived.by(() => {
		if (enabled !== true || !contextRevision) return null;
		const { company, identity, capability, scope } = contextRevision;
		const revisions = [company, identity, capability, scope];
		if (!revisions.every((value) => Number.isSafeInteger(value) && value >= 0)) return null;
		return revisions.join(':');
	});
</script>

{#if fence !== null}
	<AccountingWorksheet {fence} />
{/if}
