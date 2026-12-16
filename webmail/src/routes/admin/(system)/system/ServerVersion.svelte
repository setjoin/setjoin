<svelte:options runes={true} />
<script lang="ts">
	import type { SystemVersion } from '$lib/admin/client';
	import { Badge } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	let { version }: { version: SystemVersion | null | undefined } = $props();
</script>

<section data-server-version aria-live="polite" aria-label={t('admin.system.release.title')}>
	{#if version === undefined}
		<p>{t('admin.system.release.loading')}</p>
	{:else if version?.version && version.advisory}
		{@const advisory = version.advisory}
		<Badge
			variant={advisory.status === 'current' ? 'success' : advisory.status === 'unknown' ? 'neutral' : 'warning'}
			label={t(`admin.system.release.${advisory.status}`)}
		/>
		<dl>
			<dt>{t('admin.system.release.running')}</dt><dd>{version.version}</dd>
			{#if version.stagedVersion}
				<dt>{t('admin.system.release.staged')}</dt><dd>{version.stagedVersion}</dd>
			{/if}
			{#if advisory.latestVersion}
				<dt>{t('admin.system.release.latest')}</dt><dd>{advisory.latestVersion}</dd>
			{/if}
			{#if advisory.publishedAt}
				<dt>{t('admin.system.release.published')}</dt><dd><time datetime={advisory.publishedAt}>{advisory.publishedAt}</time></dd>
			{/if}
			{#if advisory.expiresAt}
				<dt>{t('admin.system.release.expires')}</dt><dd><time datetime={advisory.expiresAt}>{advisory.expiresAt}</time></dd>
			{/if}
		</dl>
		{#if version.stagedVersion}
			<p>{t('admin.system.release.activate')}</p>
		{:else if advisory.status === 'update_available'}
			<p>{t('admin.system.release.install')}</p>
		{/if}
	{:else}
		<p>{t('admin.system.release.unavailable')}</p>
	{/if}
</section>

<style>
	dl {
		display: grid;
		grid-template-columns: fit-content(45%) 1fr;
		gap: var(--space-2) var(--space-4);
		margin: var(--space-3) 0 0;
		overflow-wrap: anywhere;
	}
	dt { color: var(--text-secondary); }
	dd { margin: 0; font-family: var(--font-mono); }
	p { margin: var(--space-3) 0 0; }
</style>
