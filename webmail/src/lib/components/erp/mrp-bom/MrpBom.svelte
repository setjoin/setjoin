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
		return keys.every(key => key?.trim()) ? JSON.stringify(keys) : null;
	}

	// Compare values across grant refreshes. Remounting drops every editor field and undo entry.
	let editorScope = $state(untrack(currentScope));
	$effect.pre(() => {
		editorScope = currentScope();
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#if editorScope === null}
				<p role="status">{labels.unavailable}</p>
			{:else if workOrder}
				{#key [editorScope, workOrder]}
					<BomEditor {workOrder} {onPreview} />
				{/key}
			{:else}
				<p role="status">{labels.empty}</p>
			{/if}
		</Card>
	</section>
{/if}
