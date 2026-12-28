<svelte:options runes={true} />

<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import type { versionProtection } from '$lib/drive/versionProtection';
	import { t } from '$lib/i18n';

	let { protection, id }: {
		protection: ReturnType<typeof versionProtection>;
		id?: string;
	} = $props();
</script>

<div class="protection" {id} aria-live={id ? 'polite' : undefined} aria-atomic="true">
	{#if protection.tagged}
		<Badge variant="accent" label={t('drive.protection.tag')} />
	{:else if protection.confirmed}
		<span>{t('drive.protection.untagged')}</span>
	{/if}
	{#if protection.held}
		<Badge variant="warning" label={t('drive.protection.hold')} />
	{/if}
	{#if protection.locked}
		<Badge variant="warning" label={t('drive.protection.worm')} />
	{/if}
	{#if !protection.confirmed}
		<span>{t('drive.protection.unknown')}</span>
	{:else if protection.held}
		<span>{t('drive.protection.chatHeld')}</span>
	{:else if protection.blocked}
		<span>{t(protection.locked ? 'drive.protection.retained' : 'drive.protection.blocked')}</span>
	{/if}
</div>

<style>
	.protection {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}
</style>
