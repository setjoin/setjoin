<svelte:options runes={true} />
<script lang="ts">
	import type { SystemVersion } from '$lib/admin/client';
	import { Badge, Button } from '$lib/components/ui';
	import { t, formatDateTime } from '$lib/i18n';

	let {
		version,
		failed = false,
		checking = false,
		checkedAt = null,
		dataAt = null,
		onRetry,
	}: {
		version: SystemVersion | null | undefined;
		failed?: boolean;
		checking?: boolean;
		checkedAt?: number | null;
		dataAt?: number | null;
		onRetry?: () => void;
	} = $props();

	function formatTime(value: string | number): string {
		const date = new Date(value);
		return Number.isNaN(date.getTime()) ? String(value) : formatDateTime(date);
	}
</script>

<section
	data-server-version
	data-server-version-state={failed
		? 'refresh-failed'
		: version === undefined
			? 'loading'
			: version?.version && version.advisory
				? 'ready'
				: 'unavailable'}
	aria-live="polite"
	aria-label={t('admin.system.release.title')}
>
	<p class="sj-release-scope" data-release-scope>{t('admin.system.release.scope')}</p>
	{#if version === undefined && !failed}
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
				<dt>{t('admin.system.release.published')}</dt><dd><time datetime={advisory.publishedAt}>{formatTime(advisory.publishedAt)}</time></dd>
			{/if}
			{#if advisory.expiresAt}
				<dt>{t('admin.system.release.expires')}</dt><dd><time datetime={advisory.expiresAt}>{formatTime(advisory.expiresAt)}</time></dd>
			{/if}
		</dl>
		{#if advisory.status === 'unknown'}
			<p class="sj-release-note" data-release-unknown-reason>{t('admin.system.release.unknown_reason')}</p>
		{:else if advisory.status === 'stale'}
			<p class="sj-release-note" data-release-stale-note>{t('admin.system.release.stale_note')}</p>
		{/if}
		{#if version.stagedVersion}
			<p>{t('admin.system.release.activate')}</p>
		{:else if advisory.status === 'update_available'}
			<p>{t('admin.system.release.install')}</p>
		{/if}
		{#if failed}
			<p class="sj-release-error" role="alert" data-release-refresh-failed>
				{t('admin.system.release.refresh_failed_keep', {
					time: dataAt !== null ? formatTime(dataAt) : t('admin.system.release.unavailable'),
				})}
			</p>
			{#if onRetry}
				<Button variant="secondary" size="sm" onclick={onRetry} disabled={checking}>
					{t('common.retry')}
				</Button>
			{/if}
		{/if}
		{#if checkedAt !== null}
			<p class="sj-release-time" data-release-checked-at>
				{t('admin.system.release.checked_at', { time: formatTime(checkedAt) })}
			</p>
		{/if}
		{#if dataAt !== null}
			<p class="sj-release-time" data-release-data-at>
				{t('admin.system.release.data_time', { time: formatTime(dataAt) })}
			</p>
		{/if}
	{:else}
		<p role="alert" data-release-unavailable>{t('admin.system.release.unavailable')}</p>
		{#if checkedAt !== null}
			<p class="sj-release-time" data-release-checked-at>
				{t('admin.system.release.checked_at', { time: formatTime(checkedAt) })}
			</p>
		{/if}
		{#if onRetry}
			<Button variant="secondary" size="sm" onclick={onRetry} disabled={checking}>
				{t('common.retry')}
			</Button>
		{/if}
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
	.sj-release-scope,
	.sj-release-time {
		margin: var(--space-1) 0 0;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.sj-release-note {
		margin: var(--space-2) 0 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-release-error {
		margin: var(--space-2) 0 0;
		font-size: var(--text-sm);
		color: var(--danger-fg);
	}
</style>
