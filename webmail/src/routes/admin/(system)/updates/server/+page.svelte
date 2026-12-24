<svelte:options runes={true} />
<script lang="ts">
	import { onMount } from 'svelte';
	import { adminSystemVersion, type SystemVersion } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import ServerVersion from '../../system/ServerVersion.svelte';

	let version = $state<SystemVersion | null | undefined>(undefined);
	let failed = $state(false);
	let checking = $state(false);
	let checkedAt = $state<number | null>(null);
	let dataAt = $state<number | null>(null);
	let request = 0;

	function isValidSystemVersion(value: unknown): value is SystemVersion {
		if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
		const record = value as Record<string, unknown>;
		if (typeof record.version !== 'string' || record.version.trim() === '') return false;
		if (
			record.stagedVersion !== undefined &&
			record.stagedVersion !== null &&
			typeof record.stagedVersion !== 'string'
		) {
			return false;
		}
		const advisory = record.advisory;
		if (!advisory || typeof advisory !== 'object' || Array.isArray(advisory)) return false;
		const advisoryRecord = advisory as Record<string, unknown>;
		if (
			typeof advisoryRecord.status !== 'string' ||
			!['current', 'update_available', 'stale', 'unknown'].includes(advisoryRecord.status)
		) {
			return false;
		}
		for (const key of ['latestVersion', 'publishedAt', 'expiresAt']) {
			if (
				advisoryRecord[key] !== undefined &&
				advisoryRecord[key] !== null &&
				typeof advisoryRecord[key] !== 'string'
			) {
				return false;
			}
		}
		return true;
	}

	async function checkVersion() {
		if (checking) return;
		const current = ++request;
		checking = true;
		try {
			const next = await adminSystemVersion();
			if (current !== request) return;
			checkedAt = Date.now();
			if (!isValidSystemVersion(next)) {
				failed = true;
				return;
			}
			version = next;
			dataAt = checkedAt;
			failed = false;
		} catch {
			if (current !== request) return;
			checkedAt = Date.now();
			failed = true;
		} finally {
			if (current === request) checking = false;
		}
	}

	onMount(() => {
		void checkVersion();
		const recheck = () => {
			if (!document.hidden) void checkVersion();
		};
		document.addEventListener('visibilitychange', recheck);
		return () => {
			request += 1;
			document.removeEventListener('visibilitychange', recheck);
		};
	});
</script>

<h1>{t('admin.system.release.title')}</h1>
<ServerVersion
	{version}
	{failed}
	{checking}
	{checkedAt}
	{dataAt}
	onRetry={checkVersion}
/>
