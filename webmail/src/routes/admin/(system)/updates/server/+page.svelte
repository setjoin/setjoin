<svelte:options runes={true} />
<script lang="ts">
	import { onMount } from 'svelte';
	import { Button } from '$lib/components/ui';
	import { adminSystemVersion, type SystemVersion } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import ServerVersion from '../../system/ServerVersion.svelte';

	let version = $state<SystemVersion | null | undefined>(undefined);
	let failed = $state(false);
	let checking = false;

	async function checkVersion() {
		if (checking) return;
		checking = true;
		failed = false;
		version = undefined;
		try {
			version = await adminSystemVersion();
		} catch {
			version = null;
			failed = true;
		} finally {
			checking = false;
		}
	}

	onMount(() => {
		void checkVersion();
	});
</script>

<h1>{t('admin.system.release.title')}</h1>
<ServerVersion {version} />
{#if failed}
	<Button variant="secondary" onclick={checkVersion}>{t('common.retry')}</Button>
{/if}
