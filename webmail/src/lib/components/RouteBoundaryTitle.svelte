<svelte:options runes={true} />

<script lang="ts">
	let { title }: { title: string } = $props();
</script>

<svelte:head>
	<title>{title}</title>
</svelte:head>
