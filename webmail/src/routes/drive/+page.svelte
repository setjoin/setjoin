<svelte:options runes={true} />
<script lang="ts">
	// The capability guard lives in the root layout's appForPath route guard
	// (src/routes/+layout.svelte) — the same mechanism mail/calendar/contacts/
	// tasks use — so a disabled 'drive' app bounces to $firstEnabledApp before
	// this page ever mounts.
	import DriveApp from '$lib/components/drive/DriveApp.svelte';
	import DpvProtectionBadge from '$lib/components/drive/dpv-badge/DpvProtectionBadge.svelte';
	import type { DpvFlags } from '$lib/components/drive/dpv-badge/dpvModel';

	let { data }: { data?: { dpvEnabled?: boolean; dpvFlags?: DpvFlags } } = $props();

	// DriveApp owns file selection. Without a snapshot, protection is unconfirmed.
	const unconfirmed: DpvFlags = { dpv: false, legalHold: false, worm: false, stale: true };
</script>
{#if data?.dpvEnabled === true}
	{@const flags = data.dpvFlags ?? unconfirmed}
	<DpvProtectionBadge
		featureEnabled={true}
		versionId={flags.versionId}
		dpv={flags.dpv}
		legalHold={flags.legalHold}
		worm={flags.worm}
		effectiveDeleteProtected={flags.effectiveDeleteProtected}
		canSetDeleteProtection={flags.canSetDeleteProtection}
		stale={flags.stale}
	/>
{/if}
<DriveApp />
