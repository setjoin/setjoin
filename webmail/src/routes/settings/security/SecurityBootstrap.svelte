<svelte:options runes={true} />

<script lang="ts">
	import { authedBootstrap, type AuthedBootstrapLoader } from '$lib/composables/authed-bootstrap.svelte';

	// The parent keys this mount to the account and auth generation. Every
	// replacement aborts its old reads and must independently prove discovery.
	let { start, unavailable }: {
		start: AuthedBootstrapLoader;
		unavailable: () => void;
	} = $props();

	authedBootstrap(signal => start(signal), { onUnproven: () => unavailable() });
</script>
