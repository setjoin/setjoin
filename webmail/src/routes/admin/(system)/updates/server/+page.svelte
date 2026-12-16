<svelte:options runes={true} />
<script lang="ts">
	import { onMount } from 'svelte';
	import { adminSystemVersion, type SystemVersion } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import ServerVersion from '../../system/ServerVersion.svelte';

	let version = $state<SystemVersion | null>();
	onMount(() => {
		void adminSystemVersion().then(
			(value) => { version = value; },
			() => { version = null; },
		);
	});
</script>

<h1>{t('admin.system.release.title')}</h1>
<ServerVersion {version} />
