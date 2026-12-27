<script lang="ts">
	import { t } from '$lib/i18n';
	import { Button } from '$lib/components/ui';
	import { windowLabelKey } from '$lib/offline/window';
	import type { WindowPreference } from './offlineWindow.svelte';

	let { pref, disabled = false }: { pref: WindowPreference; disabled?: boolean } = $props();
</script>

{#if pref.failed}
	<p role="alert">{t('settings.window_failed', {
		target: t(windowLabelKey(pref.failed)), saved: t(windowLabelKey(pref.saved))
	})}</p>
	<Button {disabled} onclick={() => pref.failed && pref.choose(pref.failed)}>{t('common.retry')}</Button>
{:else if pref.pending}
	<p role="status">{t('settings.window_pending', {
		target: t(windowLabelKey(pref.selected)), saved: t(windowLabelKey(pref.saved))
	})}</p>
{/if}
