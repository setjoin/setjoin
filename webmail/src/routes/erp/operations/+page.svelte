<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import HelpdeskFieldService from '$lib/components/erp/helpdesk-field-service/HelpdeskFieldService.svelte';
	import SubscriptionPreview from '$lib/components/erp/subscriptions/SubscriptionPreview.svelte';
	import SuiteBindingsPanel from '$lib/components/erp/suite-bindings/SuiteBindingsPanel.svelte';
	import { locale } from '$lib/i18n';

	type OperationsData = { enabled?: boolean }
		& Pick<ComponentProps<typeof SuiteBindingsPanel>, 'record' | 'references'>
		& Pick<ComponentProps<typeof SubscriptionPreview>, 'scope' | 'subscription'>
		& Pick<ComponentProps<typeof HelpdeskFieldService>, 'scopeKey' | 'snapshot'>;

	let { data = { enabled: false } }: { data?: OperationsData } = $props();
	const title = $derived({
		en: 'ERP operations',
		zh: 'ERP 运营',
		de: 'ERP-Vorgänge'
	}[$locale]);
</script>

{#if data?.enabled === true}
	<div class="operations" lang={$locale}>
		<h1>{title}</h1>
		<SuiteBindingsPanel enabled record={data.record} references={data.references} />
		<SubscriptionPreview enabled scope={data.scope} subscription={data.subscription} />
		<HelpdeskFieldService enabled scopeKey={data.scopeKey} snapshot={data.snapshot} />
	</div>
{/if}

<style>
	.operations {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		max-width: 104ch;
		margin-inline: auto;
		padding: var(--space-5);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h1 {
		margin: 0;
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}
</style>
