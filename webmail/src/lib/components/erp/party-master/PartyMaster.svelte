<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		hasPartyFields, inCompany, validSequence, type DocumentSequence, type Party
	} from './partyMaster';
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
		enabled === true && membership?.active === true && membership.canAccessPartyMaster === true &&
		inCompany(companyId, membership) && typeof identityId === 'string' &&
		identityId.length > 0 && identityId.trim() === identityId && membership.identityId === identityId
	);

	// Only changes to the authorized IDs start a new scope, even if the host replaces all props.
	const activeCompanyId = $derived(canAccess ? companyId : null);
	const activeIdentityId = $derived(canAccess ? identityId : null);
	const scope = $derived(activeCompanyId && activeIdentityId ? {
		companyId: activeCompanyId, identityId: activeIdentityId
	} : null);
	const issued = new SvelteMap<string, number>();
	let counterOwner: typeof scope = null;
	const currentParty = $derived(
		scope && party && inCompany(scope.companyId, party) && hasPartyFields(party) ? party : null
	);
	const currentSequence = $derived(
		scope && sequence && inCompany(scope.companyId, sequence) ? sequence : null
	);
	$effect.pre(() => {
		// Keep counters through missing records, but discard them on revocation or owner change.
		if (counterOwner?.companyId !== scope?.companyId || counterOwner?.identityId !== scope?.identityId) {
			issued.clear();
			counterOwner = scope;
		}
		if (!scope || !currentSequence || !validSequence(currentSequence)) return;
		const { series, lastNumber } = currentSequence;
		if (lastNumber > (issued.get(series) ?? 0)) issued.set(series, lastNumber);
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy[$locale].title}>
		<Card title={copy[$locale].title}>
			{#if scope && currentParty && currentSequence}
				<PartyForm
					companyId={scope.companyId}
					identityId={scope.identityId}
					party={currentParty}
					sequence={currentSequence}
					highestIssued={issued.get(currentSequence.series) ?? 0}
				/>
			{:else}
				<p role="status" aria-live="polite">{copy[$locale].unavailable}</p>
			{/if}
		</Card>
	</section>
{/if}
