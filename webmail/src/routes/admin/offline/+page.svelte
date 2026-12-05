<!--
  /admin/offline — offline mail console shell (#2a T19).
  Policy editor and device approval queue.
  Owns fetches; passes presentational props to T17 OfflinePolicyEditor + T18 DeviceApprovalQueue.
-->
<svelte:options runes={true} />

<script lang="ts">
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import {
		Tabs, type TabItem,
	} from '$lib/components/ui';
	import {
		adminOfflinePolicyList,
		adminOfflineListPendingDevices,
		type OfflinePolicy,
		type OfflinePendingDevice,
	} from '$lib/admin/client';
	import OfflinePolicyEditor from '$lib/admin/offline/OfflinePolicyEditor.svelte';
	import DeviceApprovalQueue from '$lib/admin/offline/DeviceApprovalQueue.svelte';

	// ── Policy tab state ─────────────────────────────────────────────────────────
	let policies       = $state<OfflinePolicy[]>([]);
	let policiesLoading = $state(true);
	let policiesError   = $state('');

	// ── Device tab state ─────────────────────────────────────────────────────────
	let devices        = $state<OfflinePendingDevice[]>([]);
	let devicesLoading  = $state(true);
	let devicesError    = $state('');

	// ── Tab ──────────────────────────────────────────────────────────────────────
	let activeTab = $state('policies');
	const tabs = $derived<TabItem[]>([
		{ id: 'policies', label: t('admin.offline.tab.policies') },
		{ id: 'devices',  label: t('admin.offline.tab.devices'), count: devices.length || null },
	]);

	async function loadPolicies() {
		policiesLoading = true;
		policiesError   = '';
		try {
			policies = await adminOfflinePolicyList();
		} catch (e) {
			policiesError = parseError(e).message;
		} finally {
			policiesLoading = false;
		}
	}

	async function loadDevices() {
		devicesLoading = true;
		devicesError   = '';
		try {
			devices = await adminOfflineListPendingDevices();
		} catch (e) {
			devicesError = parseError(e).message;
		} finally {
			devicesLoading = false;
		}
	}

	$effect(() => {
		loadPolicies();
		loadDevices();
	});

</script>

<!-- Page header -->
<header class="sj-offline-page__header">
	<div>
		<h1 class="sj-offline-page__title">{t('admin.offline.title')}</h1>
		<p  class="sj-offline-page__subtitle">{t('admin.offline.subtitle')}</p>
	</div>
</header>

<!-- Tabs -->
<div class="sj-offline-page__tabs-wrap">
	<Tabs items={tabs} active={activeTab} onChange={(id) => { activeTab = id; }} />
</div>

<!-- Tab panels: cross-fade via CSS transition -->
<div class="sj-offline-page__panel">
	{#if activeTab === 'policies'}
		<OfflinePolicyEditor
			{policies}
			loading={policiesLoading}
			error={policiesError}
			onRetry={loadPolicies}
			onSaved={loadPolicies}
		/>
	{:else}
		<DeviceApprovalQueue
			{devices}
			loading={devicesLoading}
			error={devicesError}
			firstTime={!devicesLoading && !devicesError && devices.length === 0}
			onRetry={loadDevices}
			onChanged={loadDevices}
		/>
	{/if}
</div>

<style>
	/* Page header */
	.sj-offline-page__header {
		margin-block-end: 16px;
	}
	.sj-offline-page__title {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 4px;
	}
	.sj-offline-page__subtitle {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
	}

	/* Tabs strip */
	.sj-offline-page__tabs-wrap {
		margin-block: 16px 0;
	}

	/* Tab panel: cross-fade on tab change (reduced-motion = instant) */
	.sj-offline-page__panel {
		margin-block-start: 4px;
		transition: opacity var(--duration-fast) var(--ease-out);
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-offline-page__panel { transition: none; }
	}
</style>
