<svelte:options runes={true} />

<script lang="ts">
	import AuthenticationEventsPanel from '$lib/admin/AuthenticationEventsPanel.svelte';
	import { t } from '$lib/i18n';
</script>

<header class="page-header">
	<div class="page-header-left">
		<h1>{t('admin.sidebar.auth_log')}</h1>
		<p class="page-desc">{t('admin.logs_review.auth_log_description')}</p>
	</div>
</header>

<AuthenticationEventsPanel />

<style>
	.page-header {
		margin-bottom: var(--space-4);
	}

	.page-header h1 {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 var(--space-1);
	}

	.page-desc {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: var(--leading-normal);
	}
</style>
