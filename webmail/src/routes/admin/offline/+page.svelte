<!--
  /admin/offline — offline mail console shell (#2a T19).
  Policy editor and device approval queue.
  Owns authority, fetches and presentation panels; passes verified data to T17/T18.
-->
<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { locale, t } from '$lib/i18n';
	import { ListSkeleton, Tabs, type TabItem } from '$lib/components/ui';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { adminOfflinePolicyList, adminOfflineListPendingDevices, type OfflinePolicy, type OfflinePendingDevice } from '$lib/admin/client';
	import OfflinePolicyEditor from '$lib/admin/offline/OfflinePolicyEditor.svelte';
	import DeviceApprovalQueue from '$lib/admin/offline/DeviceApprovalQueue.svelte';
	import { decodePolicies, decodePending } from '$lib/admin/offline/queueState';
	import { createPolicyInstance, type PolicyInstance, type PolicyResult } from '$lib/admin/offline/policyOperations';
	import { offlineAccess } from './offlineAccess';

	type Tab = 'policies' | 'devices';
	type PanelState = 'idle' | 'loading' | 'ready' | 'error' | 'unavailable' | 'unconfirmed' | 'missing' | 'unknown';
	type Access = { key: string; loading: boolean; policies: boolean; devices: boolean; write: boolean; search: boolean };
	type PolicyReceipt = Extract<PolicyResult, { kind: 'saved' | 'deleted' }>;

	let policyState = $state<PanelState>('idle');
	let deviceState = $state<PanelState>('idle');
	let policies = $state<OfflinePolicy[]>([]);
	let devices = $state<OfflinePendingDevice[]>([]);
	let access = $state<Access | null>(null);
	let activeTab = $state<Tab>('policies');
	let busy = $state(false);
	let locked = $state(false);
	let deviceOutcome = $state('');
	let policyInstance = $state.raw<PolicyInstance | null>(null);
	let policyReceipt = $state<PolicyReceipt | null>(null);
	let panel = $state<HTMLDivElement>();
	let epoch = $state(0);
	const reads: Partial<Record<Tab, AbortController>> = {};

	const tabs = $derived.by(() => {
		const available: TabItem[] = [];
		if (access?.policies) available.push({ id: 'policies', label: t('admin.offline.tab.policies') });
		if (access?.devices) available.push({
			id: 'devices',
			label: t('admin.offline.tab.devices'),
			count: deviceState === 'ready' ? devices.length || null : null
		});
		return available;
	});
	const panelState = $derived(activeTab === 'policies' ? policyState : deviceState);
	const policyReceiptText = $derived.by(() => {
		$locale;
		if (!policyReceipt) return '';
		return t(
			policyReceipt.kind === 'saved' ? 'admin.offline.receipt.saved' : 'admin.offline.receipt.deleted',
			{ name: policyReceipt.name, id: String(policyReceipt.id) },
		);
	});

	function retirePolicy() {
		const instance = policyInstance;
		if (!instance) return;
		instance.retire();
		policyInstance = null;
	}

	function armPolicy(generation: number) {
		if (generation !== epoch || locked || activeTab !== 'policies' || policyState !== 'ready' || !access?.policies) return;
		retirePolicy();
		const created: PolicyInstance = createPolicyInstance(
			() => generation === epoch && !locked && activeTab === 'policies' && policyState === 'ready' && !!access?.policies,
			(value) => {
				if (policyInstance !== created) return;
				busy = value;
				if (value) policyReceipt = null;
			},
			(outcome) => {
				if (policyInstance !== created || generation !== epoch || locked) return;
				handlePolicyOutcome(outcome);
			},
		);
		policyInstance = created;
	}

	function handlePolicyOutcome(outcome: PolicyResult) {
		if (outcome.kind === 'saved' || outcome.kind === 'deleted') {
			policyReceipt = outcome;
			retirePolicy();
			void load('policies', true);
			return;
		}
		policyReceipt = null;
		if (outcome.kind === 'denied') {
			deny();
			return;
		}
		if (outcome.kind === 'missing' || outcome.kind === 'unknown') {
			policies = [];
			retirePolicy();
			policyState = outcome.kind;
			void focusResult(epoch, 'policies');
		}
	}

	function searchFor(instance: PolicyInstance, generation: number): () => boolean {
		return () => generation === epoch && !locked && activeTab === 'policies'
			&& policyState === 'ready' && !!access?.search && instance.isCurrent();
	}

	function reset() {
		epoch += 1;
		retirePolicy();
		reads.policies?.abort();
		reads.devices?.abort();
		delete reads.devices;
		delete reads.policies;
		policies = [];
		devices = [];
		policyReceipt = null;
		deviceOutcome = '';
		busy = false;
		policyState = 'idle';
		deviceState = 'idle';
	}

	function deny() {
		reset();
		locked = true;
		void focusResult(epoch, activeTab);
	}

	async function focusResult(generation: number, tab: Tab) {
		const original = policyInstance;
		await tick();
		if (generation !== epoch || tab !== activeTab || !panel) return;
		if (tab === 'policies' && original !== policyInstance) return;
		const retry = panel.querySelector<HTMLButtonElement>('[role="alert"] button');
		if (retry) {
			retry.focus();
			return;
		}
		if (tab === 'policies' && policyState === 'ready') {
			const outcome = panel.querySelector<HTMLElement>('[data-policy-outcome]');
			if (outcome) {
				outcome.focus();
				return;
			}
		}
		panel.focus();
	}

	function setState(tab: Tab, value: PanelState) {
		if (tab === 'policies') policyState = value;
		else deviceState = value;
		}

	async function load(tab: Tab, focus = false) {
		if (!access?.[tab] || locked || busy || reads[tab]) return;
		const generation = epoch;
		if (tab === 'policies') retirePolicy();
		const controller = new AbortController();
		reads[tab] = controller;
		const { signal } = controller;
		const active = () => generation === epoch && !signal.aborted && reads[tab] === controller;
		if (tab === 'policies') policies = [];
		else devices = [];
		setState(tab, 'loading');

		try {
			const data = await (tab === 'devices'
				? adminOfflineListPendingDevices(signal)
				: adminOfflinePolicyList(signal));
			if (!active()) return;
			try {
				if (tab === 'devices') devices = decodePending(data);
				else policies = decodePolicies(data);
				setState(tab, 'ready');
				if (tab === 'policies') armPolicy(generation);
			} catch {
				setState(tab, 'unavailable');
			}
		} catch (failure) {
			if (!active()) return;
			const status = typeof failure === 'object' && failure !== null && 'status' in failure
				? failure.status : undefined;
			if (status === 401 || status === 403) { deny(); return; }
			setState(tab, 'error');
		} finally {
			if (active()) {
				delete reads[tab];
				if (focus) void focusResult(generation, tab);
			}
		}
	}

	function switchTab(id: string) {
		if (busy || locked || (id !== 'policies' && id !== 'devices') || !access?.[id] || id === activeTab) return;
		if (activeTab === 'policies') retirePolicy();
		activeTab = id;
		const next = id === 'policies' ? policyState : deviceState;
		if (id === 'policies' && policyState === 'ready') armPolicy(epoch);
		if (next === 'idle') void load(id);
	}

	function handlers(generation: number) {
		const current = () => generation === epoch && !locked;
		return {
			isCurrent: () => current() && !!access?.write && deviceState === 'ready' && activeTab === 'devices',
			devices: () => {
				if (!current() || busy || deviceState !== 'ready') return;
				deviceOutcome = '';
				void load('devices', true);
			},
			onBusyChange: (value: boolean) => {
				if (!current() || deviceState !== 'ready') return;
				busy = value;
				if (value) deviceOutcome = '';
			},
			onDenied: () => { if (current()) deny(); },
			onChanged: (message: string) => {
				if (!current() || deviceState !== 'ready') return;
				busy = false;
				deviceOutcome = message;
				void load('devices', true);
			},
			onUnconfirmed: () => {
				if (!current()) return;
				busy = false;
				deviceOutcome = '';
				devices = [];
				deviceState = 'unconfirmed';
				void focusResult(generation, 'devices');
			},
		};
	}
	const actions = $derived(handlers(epoch));

	onMount(() => {
		// Store notifications are synchronous, including loss and restoration within a tick.
		const unsubscribe = offlineAccess.subscribe((next) => {
			if (access?.key === next.key) return;
			reset();
			access = next;
			locked = false;
			activeTab = next.policies ? 'policies' : 'devices';
			if (next[activeTab]) void load(activeTab);
		});
		return () => { unsubscribe(); reset(); };
	});
</script>

<!-- Page header -->
<header class="sj-offline-page__header">
	<div>
		<h1 class="sj-offline-page__title">{t('admin.offline.title')}</h1>
		<p class="sj-offline-page__subtitle">{t('admin.offline.subtitle')}</p>
	</div>
</header>

{#if access && !locked && tabs.length > 0}
	<div class="sj-offline-page__tabs-wrap">
		<Tabs items={tabs} active={activeTab} disabled={busy} onChange={switchTab} />
	</div>
{/if}
<div class="sj-offline-page__panel" bind:this={panel} tabindex="-1">
	{#if !access || access.loading}
		<ListSkeleton rows={3} label={t('admin.offline_review.parent_loading_access')} />
	{:else if locked}
		<ErrorFallback title={t('admin.offline_review.parent_locked_title')} description={t('admin.offline_review.parent_locked_body')} surface="admin" />
	{:else if !access[activeTab]}
		<ErrorFallback title={t('admin.offline_review.parent_denied_title')} description={t('admin.offline_review.parent_denied_body')} surface="admin" />
	{:else}
		{#if activeTab === 'policies' && policyReceipt}
			<p class="sj-offline-page__status" role="status" tabindex="-1" data-policy-outcome>{policyReceiptText}</p>
		{:else if activeTab === 'devices' && deviceOutcome}
			<p class="sj-offline-page__status" role="status">{deviceOutcome}</p>
		{/if}
		{#if panelState === 'loading' || panelState === 'idle'}
			<ListSkeleton rows={3} label={activeTab === 'policies' ? t('admin.offline_review.parent_loading_policies') : t('admin.offline_review.parent_loading_devices')} />
		{:else if panelState === 'unconfirmed'}
			<ErrorFallback title={t('admin.offline_review.parent_unconfirmed_title')} description={t('admin.offline_review.parent_unconfirmed_body')} onRetry={() => void load('devices', true)} surface="admin" />
		{:else if panelState === 'unavailable'}
			<ErrorFallback title={t('admin.offline_review.parent_unavailable_title')} description={t('admin.offline_review.parent_unavailable_body')} onRetry={() => void load(activeTab, true)} surface="admin" />
		{:else if panelState === 'error'}
			<ErrorFallback title={t('admin.offline_review.parent_error_title')} description={t('admin.offline_review.parent_error_body')} onRetry={() => void load(activeTab, true)} surface="admin" />
		{:else if panelState === 'missing'}
			<ErrorFallback title={t('admin.offline_review.parent_error_title')} description={t('admin.offline.receipt.missing')} onRetry={() => void load('policies', true)} surface="admin" />
		{:else if panelState === 'unknown'}
			<ErrorFallback title={t('admin.offline_review.parent_error_title')} description={t('admin.offline.receipt.unknown')} onRetry={() => void load('policies', true)} surface="admin" />
		{:else if activeTab === 'policies'}
			{#if policyInstance}
				{#key policyInstance}
					<OfflinePolicyEditor {policies} loading={false} error="" onDenied={actions.onDenied}
						instance={policyInstance} canSearch={searchFor(policyInstance, epoch)} />
				{/key}
			{/if}
		{:else}
			{#key epoch}
				<DeviceApprovalQueue {devices} loading={false} error="" canWrite={access.write}
					isCurrent={actions.isCurrent} onRetry={actions.devices} onBusyChange={actions.onBusyChange}
					onChanged={actions.onChanged} onDenied={actions.onDenied} onUnconfirmed={actions.onUnconfirmed} />
			{/key}
		{/if}
	{/if}
</div>

<style>
	/* Page header */
	.sj-offline-page__header {
		margin-block-end: var(--space-4);
	}
	.sj-offline-page__title {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 var(--space-1);
	}
	.sj-offline-page__subtitle {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
	}

	/* Tabs strip */
	.sj-offline-page__tabs-wrap {
		margin-block: var(--space-4) 0;
	}

	/* Tab panel: cross-fade on tab change (reduced-motion = instant) */
	.sj-offline-page__panel {
		margin-block-start: var(--space-1);
		transition: opacity var(--duration-fast) var(--ease-out);
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-offline-page__panel { transition: none; }
	}
	.sj-offline-page__status { margin-block-start: var(--space-2); font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-offline-page__panel:focus-visible { outline: var(--space-0-5) solid var(--accent); }
	.sj-offline-page__tabs-wrap, .sj-offline-page__panel { min-width: 0; overflow-wrap: anywhere; }

	@media (max-width: 767px), (pointer: coarse) {
		.sj-offline-page__tabs-wrap :global(button) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.sj-offline-page__panel:focus-visible { outline-color: Highlight; }
	}
</style>
