<script lang="ts">
	import { onMount } from 'svelte';
	import { Button } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { typedFetch } from '$lib/http';
	import { readPushStatus } from '$lib/push/subscribe';
	import { canReceiveMail, deviceMessage, isNotificationPrefsResponse, toEdit, type NotificationEdit } from './notifications/preferences';

	const lifecycle = new AbortController();
	let account = $state<NotificationEdit>();
	let device = $state<Awaited<ReturnType<typeof readPushStatus>>>();
	let failed = $state(false);
	let revision = 0;

	async function refresh() {
		const current = ++revision;
		const { signal } = lifecycle;
		device = undefined;
		void readPushStatus().then(status => {
			if (!signal.aborted && current === revision) device = status;
		});
		failed = false;
		account = undefined;
		try {
			const data = await typedFetch<unknown>('/api/user/notification-preferences', { signal });
			if (signal.aborted || current !== revision) return;
			if (isNotificationPrefsResponse(data)) {
				account = toEdit(data.preferences.find(row => !row.device_fingerprint) ?? null);
			} else failed = true;
		} catch {
			if (!signal.aborted && current === revision) failed = true;
		}
	}

	onMount(() => {
		void refresh();
		return () => lifecycle.abort();
	});
</script>

<svelte:window onfocus={refresh} />
<div role="status">
	{#if account}
		{t(account.push_enabled ? 'settings.push_account_on' : 'settings.push_account_off')}
		{t('settings.notif_mail_about')} · {t('settings.notif_mail_' + account.mail_notifications)}
	{:else if failed}
		{t('settings.notif_load_failed')}
		<Button onclick={refresh}>{t('common.retry')} · {t('settings.notifications')}</Button>
	{:else}
		{t('common.loading')}
	{/if}
	{#if device}
		{deviceMessage(device.permission, device.subscribed, false)}
		{#if account}
			{t(canReceiveMail(account, device.permission, device.subscribed)
				? 'settings.push_status_can_receive' : 'settings.push_status_cannot_receive')}
		{/if}
	{/if}
</div>
