<svelte:options runes={true} />

<script lang="ts">
	import NotesApp from '$lib/components/notes/NotesApp.svelte';
	import { discoveryRevision, effectiveCaps, jmapSession } from '$lib/stores/session';
	import { user } from '$lib/stores/auth';
</script>

{#if $user?.accountType === 'member' && $jmapSession?.username === $user.email && $effectiveCaps.enabledApps.includes('notes')}
	{#key $discoveryRevision}
		<NotesApp generation={$discoveryRevision} />
	{/key}
{/if}
