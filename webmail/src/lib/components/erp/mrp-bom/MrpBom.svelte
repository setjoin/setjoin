<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import BomEditor from './BomEditor.svelte';
	import type { WorkOrder } from './bom';
	import { copy } from './copy';

	interface Props {
		enabled?: boolean;
		/** The host supplies the current grant or revokes it even if the order is still cached. */
		access?: 'revoked' | {
			readonly companyId: string;
			readonly identityKey: string;
			readonly capabilityKey: string;
			readonly scopeKey: string;
		};
		workOrder?: WorkOrder;
		onPreview?: (order: WorkOrder) => void;
	}

	let { enabled = false, access, workOrder, onPreview }: Props = $props();
	const labels = $derived(copy[$locale]);

	function currentScope() {
		if (enabled !== true || !access || access === 'revoked') return null;
		const keys = [access.companyId, access.identityKey, access.capabilityKey, access.scopeKey];
		return keys.every(key => typeof key === 'string' && key.trim()) ? JSON.stringify(keys) : null;
	}

	// Compare grants by value and snapshots by reference so equivalent refreshes keep the draft.
	let editorScope = $state(untrack(currentScope));
	let snapshot = $state.raw(untrack(() => workOrder));
	$effect.pre(() => {
		editorScope = currentScope();
		snapshot = workOrder;
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#if editorScope === null}
				<p role="status">{labels.unavailable}</p>
			{:else if snapshot}
				{#key editorScope}
					{#key snapshot}
						<BomEditor workOrder={snapshot} {onPreview} />
					{/key}
				{/key}
			{:else}
				<p role="status">{labels.empty}</p>
			{/if}
		</Card>
	</section>
{/if}
