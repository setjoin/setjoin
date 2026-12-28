<svelte:options runes={true} />

<script lang="ts">
	import CnEinvoiceBank from '$lib/components/erp/cn-einvoice-bank/CnEinvoiceBank.svelte';
	import type { Snapshot as InvoiceSnapshot } from '$lib/components/erp/cn-einvoice-bank/validator';
	import CnSealContracts from '$lib/components/erp/cn-seal-contracts/CnSealContracts.svelte';
	import type { SealContext, SealSnapshot, Tombstone } from '$lib/components/erp/cn-seal-contracts/sealLedger';
	import JurisdictionPackSelector from '$lib/components/erp/jurisdiction-packs/JurisdictionPackSelector.svelte';

	interface Props {
		data?: {
			enabled?: boolean;
			// Both previews use the same company and identity, with independent permissions.
			companyContext?: SealContext | null;
			canPreviewInvoice?: boolean;
			invoiceSnapshot?: InvoiceSnapshot | null;
			sealSnapshot?: SealSnapshot | Tombstone | null;
		};
	}

	let { data = { enabled: false } }: Props = $props();
</script>

{#if data?.enabled === true}
	<div class="compliance">
		<JurisdictionPackSelector enabled />
		<div>
			<CnEinvoiceBank
				enabled
				canPreview={data.canPreviewInvoice}
				scope={data.companyContext}
				snapshot={data.invoiceSnapshot}
			/>
		</div>
		<CnSealContracts enabled companyContext={data.companyContext} snapshot={data.sealSnapshot} />
	</div>
{/if}

<style>
	.compliance {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
	}
</style>
