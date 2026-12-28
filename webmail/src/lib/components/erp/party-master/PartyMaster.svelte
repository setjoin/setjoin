<svelte:options runes={true} />

<script lang="ts">
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { inCompany, type DocumentSequence, type Party } from './partyMaster';
	import PartyForm from './PartyForm.svelte';

	interface Props {
		enabled?: boolean;
		companyId?: string;
		party?: Party;
		sequence?: DocumentSequence;
	}

	let { enabled = false, companyId = '', party, sequence }: Props = $props();
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy[$locale].title}>
		{#if party && sequence && inCompany(companyId, party) && inCompany(companyId, sequence)}
			{#key companyId}
				{#key sequence.series}
					<PartyForm {companyId} {party} {sequence} />
				{/key}
			{/key}
		{:else}
			<p role="status" aria-live="polite">{copy[$locale].unavailable}</p>
		{/if}
	</section>
{/if}
