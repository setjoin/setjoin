<svelte:options runes={true} />
<script module lang="ts">
	import { mailLoginGeneration } from '$lib/offline/personalSession';
	import { reset } from '$lib/stores/contacts';
	import { resetGroups } from '$lib/stores/contactGroups';

	// These stores outlive this route. Only a new login retires their private data.
	let initialized = false;
	mailLoginGeneration.subscribe(() => {
		if (initialized) {
			reset();
			resetGroups();
		}
		initialized = true;
	});
</script>
<script lang="ts">
	import ContactsApp from '$lib/components/ContactsApp.svelte';
</script>
{#key $mailLoginGeneration}
	<ContactsApp />
{/key}
