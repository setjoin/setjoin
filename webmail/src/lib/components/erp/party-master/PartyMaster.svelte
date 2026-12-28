<svelte:options runes={true} />

<script lang="ts">
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { inCompany, type DocumentSequence, type Party } from './partyMaster';
	import PartyForm from './PartyForm.svelte';

	interface Props {
		enabled?: boolean;
		companyId?: string;
		identityId?: string;
		/** Current host grant, independent of any retained partner and sequence records. */
		membership?: {
			readonly companyId: string;
			readonly identityId: string;
			readonly active: boolean;
			readonly canAccessPartyMaster: boolean;
		};
		party?: Party;
		sequence?: DocumentSequence;
	}

	let { enabled = false, companyId = '', identityId = '', membership, party, sequence }: Props = $props();
	const canAccess = $derived(
		membership?.active === true && membership.canAccessPartyMaster === true &&
		inCompany(companyId, membership) && typeof identityId === 'string' &&
		identityId.length > 0 && identityId.trim() === identityId && membership.identityId === identityId
	);
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy[$locale].title}>
		{#if canAccess && party && sequence && inCompany(companyId, party) && inCompany(companyId, sequence)}
			{#key sequence.series}
				<PartyForm {companyId} {identityId} {party} {sequence} />
			{/key}
		{:else}
			<p role="status" aria-live="polite">{copy[$locale].unavailable}</p>
		{/if}
	</section>
{/if}
