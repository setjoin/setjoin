<!-- Test-only harness: mounts useUnsavedGuard + UnsavedGuardDialog for Vitest. -->
<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { useUnsavedGuard, type UnsavedGuardOptions } from './unsaved-guard.svelte';
	import UnsavedGuardDialog from './UnsavedGuardDialog.svelte';

	interface Props {
		dirty?: boolean;
		options?: UnsavedGuardOptions;
	}

	let { dirty = false, options }: Props = $props();

	const guard = untrack(() => useUnsavedGuard(() => dirty, options));
</script>

<p data-testid="dirty-state">{dirty ? 'dirty' : 'clean'}</p>
<UnsavedGuardDialog {guard} />
