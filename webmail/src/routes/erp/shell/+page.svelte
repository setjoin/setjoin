<svelte:options runes={true} />

<script lang="ts">
	import ErpShellGate from '$lib/components/erp/shell-gate/ErpShellGate.svelte';
	import type { ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';

	interface Props {
		data?: {
			enabled?: unknown;
			snapshot?: ErpShellSnapshot | null;
		};
	}

	let { data = { enabled: false } }: Props = $props();
</script>

{#if data?.enabled === true}
	<ErpShellGate snapshot={data.snapshot} />
{/if}
