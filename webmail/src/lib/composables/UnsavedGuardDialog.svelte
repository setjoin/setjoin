<svelte:options runes={true} />

<script lang="ts">
	import { Dialog, Button } from '$lib/components/ui';
	import type { UnsavedGuardState } from './unsaved-guard.svelte';

	let { guard }: { guard: UnsavedGuardState } = $props();
</script>

{#if guard.open}
	<Dialog open={guard.open} title={guard.title} onClose={guard.stay}>
		{#snippet children()}
			<p class="sj-unsaved-body">{guard.message}</p>
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" onclick={guard.stay}>{guard.stayLabel}</Button>
			<Button variant="danger" onclick={() => void guard.leave()}>{guard.leaveLabel}</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-unsaved-body {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}
</style>
