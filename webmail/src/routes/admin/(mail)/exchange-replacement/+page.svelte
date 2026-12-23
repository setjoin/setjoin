<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { t } from '$lib/i18n';
	import { ListSkeleton } from '$lib/components/ui';
	import { bindMailScope, type MailScope } from '../mailScope';
	import AssessmentWorkspace from './AssessmentWorkspace.svelte';

	let scope = $state.raw<MailScope | null | undefined>();
	onMount(() => bindMailScope(current => { scope = current; }));
</script>

{#if scope === undefined}
	<ListSkeleton rows={3} label={t('loading.admin')} />
{:else if !scope}
	<p role="alert">{t('admin.transfer.unavailable')}</p>
{:else}
	{#key scope}
		<AssessmentWorkspace {scope} />
	{/key}
{/if}
