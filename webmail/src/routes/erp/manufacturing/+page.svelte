<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import MrpBom from '$lib/components/erp/mrp-bom/MrpBom.svelte';
	import MrpConsumption from '$lib/components/erp/mrp-consumption/MrpConsumption.svelte';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import { locale } from '$lib/i18n';

	type ManufacturingData = { enabled?: unknown }
		& Pick<ComponentProps<typeof MrpBom>, 'access' | 'workOrder'>
		& Pick<ComponentProps<typeof MrpConsumption>, 'identityKey' | 'hasPreviewCapability' | 'activeCompany' | 'order'>;

	let { data = { enabled: false } }: { data?: ManufacturingData } = $props();
</script>

{#if data?.enabled === true}
	<div class="manufacturing" lang={$locale}>
		<h1>{copy[$locale].modules.manufacturing[0]}</h1>
		<MrpBom enabled access={data.access} workOrder={data.workOrder} />
		<MrpConsumption
			enabled
			identityKey={data.identityKey}
			hasPreviewCapability={data.hasPreviewCapability}
			activeCompany={data.activeCompany}
			order={data.order}
		/>
	</div>
{/if}

<style>
	.manufacturing {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		max-width: 100ch;
		margin-inline: auto;
		padding: var(--space-4);
	}

	h1 {
		margin: 0;
		color: var(--text-primary);
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}
</style>
