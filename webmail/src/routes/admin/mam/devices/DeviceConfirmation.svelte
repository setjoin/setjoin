<svelte:options runes={true} />
<script lang="ts">
	import type { MAMDevice } from '$lib/admin/client';
	import { Button, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	let { action, devices, policyKey, busy, confirm, cancel }: {
		action: 'lock' | 'unlock' | 'policy';
		devices: MAMDevice[];
		policyKey?: string;
		busy: boolean;
		confirm: () => void;
		cancel: () => void;
	} = $props();

	const open = $derived(devices.length > 0);
	const label = $derived(action === 'lock' ? t('admin.device_review.list_confirm_lock') : action === 'unlock' ? t('admin.device_review.list_confirm_unlock') : t('admin.device_review.list_confirm_policy'));
	const direction = $derived(action === 'lock' ? t('admin.device_review.list_lock_direction') : action === 'unlock' ? t('admin.device_review.list_unlock_direction') : t('admin.device_review.list_policy_direction'));
</script>

{#if open}
	<Dialog open={true} title={label} onClose={busy ? undefined : cancel}>
		<div class="confirmation" aria-busy={busy}>
			<p>{direction}</p>
			<p>{t('admin.device_review.list_receipt_warning')}</p>
			{#if action === 'policy' && policyKey}
				<p class="confirmation__policy">
					<span>{t('admin.device_review.list_policy_key')}</span>
					<code>{policyKey}</code>
				</p>
			{/if}
			<p>{t('admin.device_review.list_selected_devices')}: {devices.length}</p>
			<!-- Operators must be able to scroll the full target list with PageDown before confirming. -->
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="confirmation__subjects" role="region" aria-label={t('admin.device_review.list_selected_devices')} tabindex="0">
				<ul>
					{#each devices as device (device.id)}
						<li>
							<span class="confirmation__name">{device.device_name.trim() || '#' + device.id}</span>
							<span>{t('admin.device_review.list_device_id')}: {device.id}</span>

						</li>
					{/each}
				</ul>
			</div>
			{#if busy}
				<p role="status">{t('admin.device_review.list_sending')}</p>
			{/if}
		</div>
		{#snippet footer()}
			<div class="confirmation__actions">
				<Button variant="secondary" disabled={busy} onclick={cancel}>{t('admin.device_review.list_cancel')}</Button>
				<Button variant="primary" disabled={busy} onclick={confirm}>{label}</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.confirmation { display: grid; gap: var(--space-3); }
	.confirmation p { margin: 0; }
	.confirmation__policy { display: flex; flex-wrap: wrap; gap: var(--space-2); align-items: baseline; }
	.confirmation__policy code { font-family: var(--font-mono); overflow-wrap: anywhere; }
	.confirmation__subjects { max-height: 38vh; overflow: auto; border-block: 1px solid currentcolor; padding-block: var(--space-2); }
	.confirmation__subjects ul { list-style: none; margin: 0; padding: 0; display: grid; gap: var(--space-2); }
	.confirmation__subjects li { display: flex; flex-wrap: wrap; gap: var(--space-1) var(--space-3); align-items: baseline; }
	.confirmation__name { font-weight: 600; overflow-wrap: anywhere; }
	.confirmation__actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: var(--space-2); }
	.confirmation__subjects:focus-visible { outline: 2px solid currentcolor; outline-offset: 2px; }
	.confirmation__actions :global(button):focus-visible { outline: 2px solid currentcolor; outline-offset: 2px; }

	@media (forced-colors: active) {
		.confirmation__subjects:focus-visible,
		.confirmation__actions :global(button):focus-visible { outline-color: Highlight; }
	}

	@media (max-width: 48rem), (pointer: coarse) {
		.confirmation__actions { display: grid; grid-template-columns: 1fr; }
		.confirmation__actions :global(button) { width: 100%; min-height: var(--touch-target-min); height: auto; white-space: normal; overflow-wrap: anywhere; }
	}
</style>
