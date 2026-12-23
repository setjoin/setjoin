<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteDate } from 'svelte/reactivity';
	import { derived } from 'svelte/store';
	import { page } from '$app/stores';
	import { t, localeCode } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { Button, Input, ListSkeleton } from '$lib/components/ui';
	import {
		adminMAMGetDeviceEvents,
		adminMAMListDevices,
		type MAMDevice,
		type MAMDeviceEvent,
	} from '$lib/admin/client';
	import { deviceAccess, requestDeviceAction } from '../deviceAccess';
	import { commandFailure, readHistory, readRegistry, registryNumber } from '../deviceReview';
	import DeviceConfirmation from '../DeviceConfirmation.svelte';
	import { policyProblem } from '../../policyFields';

	type ActionKind = 'lock' | 'unlock' | 'policy';
	type NoticeKind = 'unavailable' | 'rejected';
	type RegistryState =
		| { kind: 'idle' }
		| { kind: 'loading' }
		| { kind: 'ready'; device: MAMDevice }
		| { kind: 'absent' }
		| { kind: 'error' }
		| { kind: 'invalid' };
	type HistoryState =
		| { kind: 'idle' }
		| { kind: 'loading' }
		| { kind: 'ready'; items: MAMDeviceEvent[]; request: number }
		| { kind: 'error' };
	type ScopeState = { routeId: number | null; key: string; read: boolean; write: boolean; loading: boolean };
	type PolicyProblem = ReturnType<typeof policyProblem>;

	let initialized = $state(false);
	let denied = $state(false);
	let scope = $state<ScopeState>({ routeId: null, key: '', read: false, write: false, loading: true });
	let registry = $state<RegistryState>({ kind: 'idle' });
	let history = $state<HistoryState>({ kind: 'idle' });
	let confirmation = $state<ActionKind | null>(null);
	let busy = $state(false);
	let notice = $state<NoticeKind | null>(null);
	let accepted = $state<ActionKind | null>(null);
	let uncertainDirection = $state(false);
	let pendingOverride = $state<{ key: string; value: string } | null>(null);
	let policyBlocked = $state(false);
	let newPolicyKey = $state('');
	let newPolicyValue = $state('');
	let keyError = $state<PolicyProblem>(null);
	let valueError = $state<PolicyProblem>(null);
	let scopeSeq = 0;
	let registrySeq = 0;
	let historySeq = 0;

	const scopeStore = derived([page, deviceAccess], ([$page, $access]) => ({
		routeId: registryNumber($page.params.id),
		key: $access.key,
		read: $access.read,
		write: $access.write,
		loading: $access.loading,
	}));
	const canWrite = $derived(
		!scope.loading && !denied && scope.read && scope.write && registry.kind === 'ready' && registry.device.id === scope.routeId
	);
	const addDisabled = $derived(
		!canWrite || busy || confirmation !== null || policyBlocked
	);
	const noticeText = $derived(notice === 'unavailable'
		? t('admin.device_review.detail_action_unavailable')
		: t('admin.device_review.detail_action_rejected'));
	function problemText(problem: Exclude<PolicyProblem, null>): string {
		if (problem === 'keyEmpty') return t('admin.policy_review.keyEmpty');
		if (problem === 'keyLength') return t('admin.policy_review.keyLength');
		if (problem === 'keyFormat') return t('admin.policy_review.keyFormat');
		if (problem === 'valueEmpty') return t('admin.policy_review.valueEmpty');
		return t('admin.policy_review.valueLength');
	}

	function formatDate(value: string): string {
		const date = new SvelteDate(value);
		return Number.isNaN(date.getTime()) ? '–' : date.toLocaleString(localeCode());
	}
	function severityClass(severity: string): string {
		if (severity === 'critical' || severity === 'error') return 'badge-red';
		return severity === 'warn' ? 'badge-orange' : 'badge-gray';
	}
	function clearLocal() {
		registry = { kind: 'idle' };
		history = { kind: 'idle' };
		accepted = null; uncertainDirection = false; pendingOverride = null;
		confirmation = null;
		busy = false;
		notice = null;
		policyBlocked = false;
		newPolicyKey = '';
		newPolicyValue = '';
		keyError = null;
		valueError = null;
	}
	function revoke() {
		scopeSeq += 1; registrySeq += 1; historySeq += 1;
		clearLocal();
		denied = true;
	}
	function invalidate(next: ScopeState) {
		scopeSeq += 1; registrySeq += 1; historySeq += 1;
		scope = { ...next };
		clearLocal();
		denied = false;
		if (next.loading) return;
		if (!next.read) { denied = true; return; }
		if (next.routeId === null) { registry = { kind: 'invalid' }; return; }
		void loadRegistry(next.routeId, scopeSeq);
		void loadHistory(next.routeId, scopeSeq);
	}
	async function loadRegistry(id: number, capturedScope: number) {
		const request = ++registrySeq;
		const keyAtStart = scope.key;
		const currentRegistry = () =>
			capturedScope === scopeSeq &&
			request === registrySeq &&
			scope.key === keyAtStart &&
			scope.routeId === id &&
			!scope.loading &&
			scope.read &&
			!denied;
		registry = { kind: 'loading' };
		try {
			const raw = await adminMAMListDevices(currentRegistry);
			if (!currentRegistry()) return;
			const found = readRegistry(raw).find((item) => item.id === id) ?? null;
			registry = found ? { kind: 'ready', device: found } : { kind: 'absent' };
		} catch (error) {
			if (!currentRegistry()) return;
			if (commandFailure(error) === 'denied') { revoke(); return; }
			registry = { kind: 'error' };
		}
	}
	async function loadHistory(id: number, capturedScope: number) {
		const request = ++historySeq;
		const keyAtStart = scope.key;
		const currentHistory = () =>
			capturedScope === scopeSeq &&
			request === historySeq &&
			scope.key === keyAtStart &&
			scope.routeId === id &&
			!scope.loading &&
			scope.read &&
			!denied;
		history = { kind: 'loading' };
		try {
			const raw = await adminMAMGetDeviceEvents(id, 50, currentHistory);
			if (!currentHistory()) return;
			history = { kind: 'ready', items: readHistory(raw), request };
		} catch (error) {
			if (!currentHistory()) return;
			if (commandFailure(error) === 'denied') { revoke(); return; }
			history = { kind: 'error' };
		}
	}
	function refreshAll() {
		if (scope.loading || denied || !scope.read || scope.routeId === null || busy || confirmation !== null) return;
		notice = null;
		void loadRegistry(scope.routeId, scopeSeq);
		void loadHistory(scope.routeId, scopeSeq);
	}
	function retryRegistry() {
		if (!scope.loading && !denied && scope.read && scope.routeId !== null) void loadRegistry(scope.routeId, scopeSeq);
	}
	function retryHistory() {
		if (!scope.loading && !denied && scope.read && scope.routeId !== null) void loadHistory(scope.routeId, scopeSeq);
	}
	function ask(action: 'lock' | 'unlock') {
		if (!canWrite || busy || uncertainDirection || confirmation !== null) return;
		accepted = null;
		notice = null;
		confirmation = action;
	}
	async function askPolicy() {
		if (addDisabled) return;
		const nextKeyError = policyProblem(newPolicyKey, 'valid');
		const nextValueError = policyProblem('valid', newPolicyValue);
		keyError = nextKeyError;
		valueError = nextValueError;
		if (nextKeyError || nextValueError) {
			await tick();
			const input = document.getElementById(nextKeyError ? 'device-policy-key' : 'device-policy-value');
			if (input instanceof HTMLInputElement) input.focus();
			return;
		}
		pendingOverride = { key: newPolicyKey, value: newPolicyValue };
		accepted = null;
		notice = null;
		confirmation = 'policy';
	}
	function cancelConfirmation() {
		if (!busy) { confirmation = null; pendingOverride = null; }
	}
	function onPolicyKey(e: Event & { currentTarget: EventTarget & HTMLInputElement }) { newPolicyKey = e.currentTarget.value; keyError = null; }
	function onPolicyValue(e: Event & { currentTarget: EventTarget & HTMLInputElement }) { newPolicyValue = e.currentTarget.value; valueError = null; }
	async function executeConfirmed() {
		const action = confirmation;
		const target = registry.kind === 'ready' ? registry.device : null;
		const targetId = scope.routeId;
		if (!action || busy || !canWrite || !target || targetId === null || target.id !== targetId) return;
		let override: { key: string; value: string } | undefined;
		if (action === 'policy') {
			if (policyBlocked || !pendingOverride ||
				pendingOverride.key !== newPolicyKey || pendingOverride.value !== newPolicyValue ||
				policyProblem(pendingOverride.key, pendingOverride.value) !== null) {
				cancelConfirmation();
				return;
			}
			override = pendingOverride;
		}
		const capturedScope = scopeSeq;
		const key = scope.key;
		const pending = pendingOverride;
		const stillCurrentAction = () =>
			capturedScope === scopeSeq &&
			key === scope.key &&
			targetId === scope.routeId &&
			!scope.loading &&
			canWrite &&
			confirmation === action &&
			pendingOverride === pending;
		busy = true;
		let outcome: Awaited<ReturnType<typeof requestDeviceAction>>;
		try {
			outcome = await requestDeviceAction(targetId, action, override, stillCurrentAction);
		} catch {
			outcome = 'unconfirmed';
		}
		if (!stillCurrentAction()) return;
		busy = false;
		confirmation = null;
		pendingOverride = null;
		if (outcome === 'accepted') {
			accepted = action;
			notice = null;
			if (action === 'policy') { newPolicyKey = ''; newPolicyValue = ''; policyBlocked = false; keyError = null; valueError = null; }
			return;
		}
		if (outcome === 'denied') { revoke(); return; }
		if (outcome === 'rejected') { notice = 'rejected'; return; }
		if (outcome === 'unavailable') { notice = 'unavailable'; return; }
		if (action === 'policy') policyBlocked = true;
		else uncertainDirection = true;
	}
	onMount(() => {
		let previous: { routeId: number | null; key: string; read: boolean; write: boolean; loading: boolean } | null = null;
		const stop = scopeStore.subscribe((next) => {
			initialized = true;
			if (previous && previous.routeId === next.routeId && previous.key === next.key &&
				previous.loading === next.loading && previous.read === next.read && previous.write === next.write) {
				return;
			}
			previous = { routeId: next.routeId, key: next.key, read: next.read, write: next.write, loading: next.loading };
			invalidate(next);
		});
		return () => { stop(); revoke(); };
	});
</script>

<div class="device-review">
	<header class="page-header">
		<div>
			<h1>{t('admin.device_review.detail_title')}</h1>
			<p class="subtitle">{t('admin.device_review.detail_device_number')} {scope.routeId ?? '–'}</p>
		</div>
		<div class="header-actions">
			<a href="/admin/mam/devices" class="back-link">{t('admin.device_review.detail_back_to_list')}</a>
			<Button variant="secondary" size="sm" onclick={refreshAll} disabled={scope.loading || !scope.read || denied || busy || confirmation !== null}>{t('admin.device_review.detail_refresh')}</Button>
		</div>
	</header>

	{#if !initialized || scope.loading}
		<ListSkeleton rows={3} label={t('admin.device_review.detail_loading_device')} />
	{:else if denied}
		<AdminUnavailableState title={t('admin.device_review.detail_denied_title')} description={t('admin.device_review.detail_denied_description')} />
	{:else}
		{#if registry.kind === 'ready'}
			<section class="panel" aria-labelledby="device-info-heading">
				<h2 id="device-info-heading" class="panel-title">{t('admin.device_review.detail_info_title')}</h2>
				<dl class="detail-grid">
					<div><dt>{t('admin.device_review.detail_name')}</dt><dd>{registry.device.device_name.trim() || '#' + registry.device.id}</dd></div>
					<div><dt>{t('admin.device_review.detail_platform')}</dt><dd>{registry.device.platform}</dd></div>
					<div><dt>{t('admin.device_review.detail_os_version')}</dt><dd>{registry.device.os_version || '–'}</dd></div>
					<div><dt>{t('admin.device_review.detail_app_version')}</dt><dd>{registry.device.app_version || '–'}</dd></div>
					<div><dt>{t('admin.device_review.detail_user_id')}</dt><dd class="mono">{registry.device.user_id}</dd></div>
					<div><dt>{t('admin.device_review.detail_created')}</dt><dd>{registry.device.created_at ? formatDate(registry.device.created_at) : '–'}</dd></div>
					<div><dt>{t('admin.device_review.detail_last_checkin')}</dt><dd>{registry.device.last_checkin_at ? formatDate(registry.device.last_checkin_at) : t('admin.device_review.detail_never')}</dd></div>
					<div>
						<dt>{t('admin.device_review.detail_compliance')}</dt>
						<dd>
							{#if registry.device.compliance_status === 'compliant'}
								<span class="badge badge-green">{t('admin.device_review.detail_compliant')}</span>
							{:else if registry.device.compliance_status === 'non_compliant'}
								<span class="badge badge-red">{t('admin.device_review.detail_non_compliant')}</span>
							{:else if registry.device.compliance_status === 'grace'}
								<span class="badge badge-orange">{t('admin.device_review.detail_grace')}</span>
							{:else if registry.device.compliance_status === 'quarantined'}
								<span class="badge badge-red">{t('admin.device_review.detail_quarantined')}</span>
							{:else}
								<span class="badge badge-gray">{registry.device.compliance_status || '–'}</span>
							{/if}
						</dd>
					</div>
					<div>
						<dt>{t('admin.device_review.detail_wipe_status')}</dt>
						<dd>{#if registry.device.wipe_requested}<span class="badge badge-orange">{t('admin.device_review.detail_wipe_pending')}</span>{:else}<span class="badge badge-gray">{t('admin.device_review.detail_wipe_none')}</span>{/if}</dd>
					</div>
				</dl>
				<div class="device-actions">
					<Button variant="danger" size="sm" onclick={() => ask('lock')} disabled={!canWrite || busy || confirmation !== null || uncertainDirection}>{t('admin.device_review.detail_lock')}</Button>
					<Button variant="secondary" size="sm" onclick={() => ask('unlock')} disabled={!canWrite || busy || confirmation !== null || uncertainDirection}>{t('admin.device_review.detail_unlock')}</Button>
				</div>
			</section>
			{#if accepted}
				<p role="status" class="receipt">
					{t(accepted === 'policy' ? 'admin.device_review.policy_received' :
						accepted === 'lock' ? 'admin.device_review.lock_received' : 'admin.device_review.unlock_received',
						{ id: String(registry.device.id) })}
				</p>
			{/if}
			{#if notice}<p role="alert">{noticeText}</p>{/if}
			{#if uncertainDirection}<p role="alert">{t('admin.device_review.detail_action_unconfirmed')}</p>{/if}
			<section class="panel" aria-labelledby="policy-heading">
				<h2 id="policy-heading" class="panel-title">{t('admin.device_review.detail_policy_title')}</h2>
				<p class="muted">{t('admin.device_review.detail_policy_description')}</p>
				<div class="policy-form">
					<Input id="device-policy-key" label={t('admin.device_review.detail_policy_key')} placeholder={t('admin.device_review.detail_policy_key_placeholder')} value={newPolicyKey} oninput={onPolicyKey} error={keyError ? problemText(keyError) : undefined} readonly={policyBlocked} disabled={!canWrite || busy || confirmation !== null} />
					<Input id="device-policy-value" hint={t('admin.policy_review.form_valueHelp')} label={t('admin.device_review.detail_policy_value')} placeholder={t('admin.device_review.detail_policy_value_placeholder')} value={newPolicyValue} oninput={onPolicyValue} error={valueError ? problemText(valueError) : undefined} readonly={policyBlocked} disabled={!canWrite || busy || confirmation !== null} />
					<Button variant="primary" size="sm" onclick={askPolicy} disabled={addDisabled}>{t('admin.device_review.detail_policy_add')}</Button>
				</div>
				{#if policyBlocked}
					<div class="alert" role="alert">
						<span>{t('admin.device_review.detail_policy_unconfirmed')}</span>
					</div>
				{/if}
				<p class="muted small">{t('admin.device_review.detail_policy_note')}</p>
			</section>
		{:else if registry.kind === 'loading' || registry.kind === 'idle'}
			<ListSkeleton rows={3} label={t('admin.device_review.detail_loading_device')} />
		{:else if registry.kind === 'error'}
			<ErrorFallback surface="admin" title={t('admin.device_review.detail_info_error')} description={t('admin.device_review.detail_info_error_description')} onRetry={retryRegistry} />
		{:else if registry.kind === 'invalid'}
			<ErrorFallback surface="admin" title={t('admin.device_review.detail_info_error')} description={t('admin.device_review.detail_invalid_route')} />
		{:else}
			<section class="empty-state" role="status">
				<Icon name="MonitorSmartphone" size={40} />
				<p>{t('admin.device_review.detail_not_found')}</p>
			</section>
		{/if}

		{#if scope.routeId !== null && registry.kind !== 'absent'}
			{#if history.kind === 'ready'}
				<section class="panel" aria-labelledby="history-heading">
					<h2 id="history-heading" class="panel-title">{t('admin.device_review.detail_history_title')}</h2>
					{#if history.items.length === 0}
						<p class="muted">{t('admin.device_review.detail_history_empty')}</p>
					{:else}
						<!-- The event history can be wider than the panel and needs keyboard scrolling. -->
						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div class="table-scroll" role="region" aria-labelledby="history-heading" tabindex="0">
							<table>
								<thead>
									<tr>
										<th scope="col">{t('admin.device_review.detail_history_event')}</th>
										<th scope="col">{t('admin.device_review.detail_history_severity')}</th>
										<th scope="col">{t('admin.device_review.detail_history_details')}</th>
										<th scope="col">{t('admin.device_review.detail_history_occurred')}</th>
									</tr>
								</thead>
								<tbody>
									{#each history.items as evt, index (`event-${history.request}-${index}`)}
										<tr>
											<td class="strong">{evt.event_type}</td>
											<td><span class="badge {severityClass(evt.severity)}">{evt.severity}</span></td>
											<td class="event-details">{evt.details ? JSON.stringify(evt.details) : '–'}</td>
											<td class="muted small">{formatDate(evt.occurred_at)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</section>
			{:else if history.kind === 'error'}
				<section class="panel">
					<h2 class="panel-title">{t('admin.device_review.detail_history_title')}</h2>
					<ErrorFallback surface="admin" title={t('admin.device_review.detail_history_error')} description={t('admin.device_review.detail_history_error_description')} onRetry={retryHistory} />
				</section>
			{:else}
				<section class="panel" aria-busy="true">
					<h2 class="panel-title">{t('admin.device_review.detail_history_title')}</h2>
					<ListSkeleton rows={4} label={t('admin.device_review.detail_history_loading')} />
				</section>
			{/if}
		{/if}

		{#if confirmation && registry.kind === 'ready'}
			<DeviceConfirmation action={confirmation} devices={[registry.device]} policyKey={confirmation === 'policy' ? pendingOverride?.key : undefined} {busy} confirm={executeConfirmed} cancel={cancelConfirmation} />
		{/if}
	{/if}
</div>

<style>
	.device-review { display: grid; gap: var(--space-4); grid-template-columns: minmax(0, 1fr); min-width: 0; color: var(--text-primary); }
	.page-header, .header-actions, .device-actions, .policy-form {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
		min-width: 0;
	}
	.page-header { justify-content: space-between; }
	.panel { display: grid; gap: var(--space-3); min-width: 0; padding: var(--space-4); border-radius: var(--radius-md); border: thin solid var(--border-default); background: var(--surface-card); overflow-wrap: anywhere; }
	h1, h2, p, dl, dd { margin: 0; }
	h1 { font-size: var(--text-xl); }
	h2 { font-size: var(--text-lg); }
	.back-link { display: inline-flex; align-items: center; color: var(--text-accent); }
	.back-link:hover { text-decoration-thickness: 2px; }
	.back-link:active { background: var(--surface-selected); }
	.subtitle, .muted, dt { color: var(--text-secondary); font-size: var(--text-sm); }
	.mono { font-family: var(--font-mono); }
	.detail-grid { display: grid; gap: var(--space-4); grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); }
	.policy-form { align-items: end; }
	.policy-form :global(.sj-field) { flex: 1 1 13rem; min-width: 0; }
	.policy-form :global(input) { width: 100%; min-width: 0; }
	.receipt { padding-block: var(--space-2); color: var(--text-primary); }
	.table-scroll { min-width: 0; overflow: auto; }
	table { border-collapse: collapse; width: 100%; }
	th, td { text-align: start; padding: var(--space-2); border-block-end: thin solid var(--border-default); min-width: 15ch; }
	.event-details { min-width: 23ch; max-width: 52ch; font-size: var(--text-sm); }
	.back-link:focus-visible, .table-scroll:focus-visible { outline: 2px solid var(--accent); outline-offset: calc(-1 * var(--space-1)); box-shadow: var(--focus-ring); }

	@media (max-width: 48rem), (pointer: coarse) {
		.device-review :global(button), .policy-form :global(input), .back-link { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.back-link { color: LinkText; }
		.back-link:focus-visible, .table-scroll:focus-visible { outline-color: Highlight; }
	}
</style>
