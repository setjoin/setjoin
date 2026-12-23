<svelte:options runes={true} />
<script lang="ts">
	import { mailLoginGeneration } from '$lib/offline/personalSession';
	import ContactsApp from '$lib/components/ContactsApp.svelte';
</script>
{#key $mailLoginGeneration}
	<ContactsApp />
{/key}
