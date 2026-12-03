<svelte:options runes={true} />
<script lang="ts">
	import CalendarApp from '$lib/components/CalendarApp.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { t } from '$lib/i18n';
</script>
<svelte:boundary>
	<CalendarApp />
	{#snippet failed(error, reset)}
		<ErrorFallback
			{error}
			onRetry={reset}
			showInboxLink={true}
			title={t('errors.calendar.title')}
			description={t('errors.calendar.body')}
		/>
	{/snippet}
</svelte:boundary>
