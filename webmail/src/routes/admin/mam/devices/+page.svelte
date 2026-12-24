<svelte:options runes={true} />

<script lang='ts'>
	import { onMount, tick } from 'svelte';
	import { SvelteDate, SvelteSet } from 'svelte/reactivity';
	import { adminMAMListDevices, type MAMDevice } from '$lib/admin/client';
	import { localeCode, t } from '$lib/i18n';
	import { Badge, Button, Checkbox, ListSkeleton } from '$lib/components/ui';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import DeviceConfirmation from './DeviceConfirmation.svelte';
	import { deviceAccess, requestDeviceAction } from './deviceAccess';
	import { readRegistry, commandFailure } from './deviceReview';
	import { complianceVariant } from './devicePresentation';

	type Action = 'lock' | 'unlock';
	type Outcome = 'accepted' | 'rejected' | 'unavailable' | 'unconfirmed';
	type OutcomeRow = { id: number; label: string; action: Action; status: Outcome };
	type Access = { key: string; read: boolean; write: boolean; loading: boolean };
	type ConfirmState = { action: Action; ids: number[] };

	let access = $state<Access>({ key: '', read: false, write: false, loading: true });
	let devices = $state<MAMDevice[]>([]);
	let total = $state(0);
	let loading = $state(true);
	let readError = $state<unknown>(null);
	let accessDenied = $state(false);
	let filterPlatform = $state('');
	let filterCompliance = $state('');
	const selectedIds = new SvelteSet<number>();
	let outcomes = $state<OutcomeRow[]>([]);
	let receiptAction = $state<Action | null>(null);
	let confirmation = $state<ConfirmState | null>(null);
	let busy = $state(false);
	let retrying = $state(false);
	let dataGeneration = 0;
	let loadSequence = 0;

	const filteredDevices = $derived(
		devices.filter((d) =>
			(!filterPlatform || d.platform === filterPlatform) &&
			(!filterCompliance || d.compliance_status === filterCompliance)
		)
	);
	const platforms = $derived([...new SvelteSet(devices.map((d) => d.platform))].sort());
	const selectedVisible = $derived(filteredDevices.filter((d) => selectedIds.has(d.id)));
	const allSelected = $derived(filteredDevices.length > 0 && selectedVisible.length === filteredDevices.length);
	const someSelected = $derived(selectedVisible.length > 0 && selectedVisible.length < filteredDevices.length);
	const confirmationDevices = $derived(
		confirmation ? confirmation.ids.map((id) => devices.find((d) => d.id === id)).filter((d): d is MAMDevice => d !== undefined) : []
	);
	const hasRejected = $derived(outcomes.some((o) =>
		o.status === 'rejected' && o.action === receiptAction && filteredDevices.some((device) => device.id === o.id)
	));
	function unresolved(id: number): boolean {
		return outcomes.some((item) => item.id === id && item.status === 'unconfirmed');
	}
	function reconcileOutcomes(registry: MAMDevice[]) {
		const present = new SvelteSet(registry.map((device) => device.id));
		const next: OutcomeRow[] = [];
		for (const outcome of outcomes) {
			if (outcome.status === 'rejected' && !present.has(outcome.id)) {
				next.push({ ...outcome, status: 'unavailable' });
			} else if (outcome.status === 'unconfirmed' || outcome.status === 'unavailable' || present.has(outcome.id)) {
				next.push(outcome);
			}
		}
		outcomes = next;
	}

	function labelOf(d: MAMDevice): string {
		return d.device_name.trim() || t('admin.device_review.unnamed');
	}
	function identityOf(d: MAMDevice): string {
		return `${labelOf(d)} (${d.id})`;
	}
	function statusLabel(value: string): string {
		if (value === 'compliant') return t('admin.device_review.status_compliant');
		if (value === 'non_compliant') return t('admin.device_review.status_non_compliant');
		if (value === 'grace') return t('admin.device_review.status_grace');
		if (value === 'quarantined') return t('admin.device_review.status_quarantined');
		return value || '–';
	}
	function formatDate(value: string | null): string {
		if (!value) return t('admin.device_review.never');
		const date = new SvelteDate(value);
		return Number.isNaN(date.getTime()) ? '–' : date.toLocaleString(localeCode());
	}
	function outcomeText(status: Outcome): string {
		if (status === 'accepted') return t('admin.device_review.accepted');
		if (status === 'rejected') return t('admin.device_review.rejected');
		if (status === 'unavailable') return t('admin.device_review.unavailable');
		return t('admin.device_review.unconfirmed');
	}
	function setOutcome(row: OutcomeRow) {
		outcomes = outcomes.some((item) => item.id === row.id)
			? outcomes.map((item) => (item.id === row.id ? row : item))
			: [...outcomes, row];
	}
	function invalidateScope() {
		dataGeneration += 1; loadSequence += 1;
		busy = false; retrying = false; filterPlatform = ''; filterCompliance = '';
		devices = []; total = 0; loading = false; readError = null; accessDenied = false;
		selectedIds.clear(); outcomes = []; receiptAction = null; confirmation = null;
	}
	async function loadRegistry(): Promise<boolean> {
		if (!access.read || accessDenied || busy) return false;
		const sequence = ++loadSequence;
		const keyAtStart = access.key;
		dataGeneration += 1;
		confirmation = null; loading = true; readError = null;
		devices = []; total = 0; selectedIds.clear();
		const currentRequest = () =>
			sequence === loadSequence &&
			access.key === keyAtStart &&
			access.read &&
			!accessDenied;
		try {
			const raw = await adminMAMListDevices(currentRequest);
			if (!currentRequest()) return false;
			const list = readRegistry(raw);
			devices = list; total = list.length; selectedIds.clear();
			// A refreshed list has no authoritative lock state and never verifies an unknown outcome.
			reconcileOutcomes(list);
			return true;
		} catch (error) {
			if (!currentRequest()) return false;
			if (commandFailure(error) === 'denied' || !access.read) { invalidateScope(); accessDenied = true; return false; }
			devices = []; total = 0; selectedIds.clear(); confirmation = null; readError = error;
			return false;
		} finally {
			if (sequence === loadSequence) loading = false;
		}
	}
	onMount(() => {
		let previous: Access | null = null;
		const stop = deviceAccess.subscribe((next) => {
			const prev = previous; previous = next; access = next;
			const changed = !!prev && (prev.key !== next.key || prev.read !== next.read || prev.write !== next.write);
			if (changed) invalidateScope();
			if (next.read && (!prev || prev.key !== next.key || prev.read !== next.read || prev.write !== next.write)) void loadRegistry();
		});
		return () => { stop(); invalidateScope(); };
	});
	function changeFilter(field: 'platform' | 'compliance', event: Event) {
		const target = event.currentTarget;
		if (!(target instanceof HTMLSelectElement) || busy || retrying) return;
		if (field === 'platform') filterPlatform = target.value; else filterCompliance = target.value;
		selectedIds.clear(); confirmation = null; dataGeneration += 1;
	}
	function toggleSelect(id: number) {
		if (busy || retrying || !access.write) return;
		if (!filteredDevices.some(device => device.id === id) || confirmation) return;
		if (selectedIds.has(id)) selectedIds.delete(id);
		else selectedIds.add(id);
	}
	function toggleSelectAll() {
		if (busy || retrying || !access.write || filteredDevices.length === 0) return;
		if (confirmation) return;
		const select = !allSelected;
		selectedIds.clear();
		if (select) for (const device of filteredDevices) selectedIds.add(device.id);
	}
	function clearSelection(restoreFocus = false) {
		selectedIds.clear();
		if (!restoreFocus) return;
		void tick().then(() => {
			const input = document.getElementById('devices-select-all');
			if (input instanceof HTMLInputElement) input.focus();
		});
	}
	function handleBulkKeydown(event: KeyboardEvent) {
		if (event.key !== 'Escape' || busy || retrying || confirmation) return;
		event.preventDefault();
		event.stopPropagation();
		clearSelection(true);
	}
	function openConfirmation(action: Action, ids: number[]) {
		if (busy || retrying || loading || !access.write || confirmation || accessDenied) return;
		if (ids.some(unresolved)) return;
		const visible = [...new SvelteSet(ids)].filter((id) => filteredDevices.some((d) => d.id === id));
		if (visible.length > 0) confirmation = { action, ids: visible };
	}
	function cancelConfirmation() {
		if (!busy) confirmation = null;
	}
	function reload() {
		if (!busy && !retrying && !confirmation && !loading) void loadRegistry();
	}
	function stillCurrent(key: string, generation: number): boolean {
		return access.read && access.write && access.key === key && dataGeneration === generation;
	}
	function denyAccess() {
		invalidateScope(); accessDenied = true;
	}
	async function confirmCommand() {
		const command = confirmation;
		if (!command || busy || !access.write || loading || accessDenied) return;
		const keyAtStart = access.key;
		const generationAtStart = dataGeneration;
		const targets = filteredDevices.filter(d => command.ids.includes(d.id));
		if (targets.length !== command.ids.length || targets.some(d => unresolved(d.id))) {
			confirmation = null;
			return;
		}
		const currentCommand = () =>
			stillCurrent(keyAtStart, generationAtStart) &&
			confirmation === command;
		receiptAction = command.action;
		busy = true;
		try {
			for (const target of targets) {
				if (!currentCommand()) return;
				const status = await requestDeviceAction(target.id, command.action, undefined, currentCommand);
				if (!currentCommand()) return;
				if (status === 'denied') { denyAccess(); return; }
				setOutcome({ id: target.id, label: labelOf(target), status, action: command.action });
			}
		} finally {
			if (stillCurrent(keyAtStart, generationAtStart) && confirmation === command) {
				busy = false;
				confirmation = null;
				selectedIds.clear();
			}
		}
	}
	async function retryRejected() {
		if (busy || retrying || confirmation || !access.write || !receiptAction) return;
		const action = receiptAction;
		const rejectedIds = outcomes.filter((o) => o.status === 'rejected' && o.action === action && filteredDevices.some(d => d.id === o.id)).map((o) => o.id);
		if (rejectedIds.length === 0) return;
		const keyAtStart = access.key;
		const retrySequence = loadSequence + 1;
		retrying = true;
		try {
			const ok = await loadRegistry();
			if (!ok || access.key !== keyAtStart || !access.write || receiptAction !== action) return;
			const present = rejectedIds.filter((id) => filteredDevices.some((d) => d.id === id));
			if (present.length > 0) confirmation = { action, ids: present };
		} finally {
			if (retrySequence === loadSequence) retrying = false;
		}
	}
</script>

<div class='registry'>
<header class='page-header'>
	<div>
		<h1>{t('admin.device_review.title')}</h1>
		<p class='subtitle'>{total} {t('admin.device_review.registered_suffix')}</p>
	</div>
	<Button variant='secondary' size='sm' onclick={reload} disabled={busy || retrying || !access.read || accessDenied || loading || !!confirmation}>{t('admin.device_review.refresh')}</Button>
</header>

{#if access.loading}
	<ListSkeleton rows={5} variant='table' label={t('admin.device_review.loading')} />
{:else if !access.read || accessDenied}
	<AdminUnavailableState title={t('admin.device_review.read_denied_title')} description={t('admin.device_review.read_denied_description')} />
{:else}
	<div class='filters'>
		<label class="sj-filter-field" for="devices-platform">
			<span>{t('admin.filter.platform')}</span>
			<select class='input' id="devices-platform" value={filterPlatform} onchange={(event) => changeFilter('platform', event)} disabled={busy || retrying || !!confirmation || loading}>
				<option value=''>{t('admin.device_review.all_platforms')}</option>
				{#each platforms as platform (platform)}<option value={platform}>{platform}</option>{/each}
			</select>
		</label>
		<label class="sj-filter-field" for="devices-compliance">
			<span>{t('admin.filter.compliance')}</span>
			<select class='input' id="devices-compliance" value={filterCompliance} onchange={(event) => changeFilter('compliance', event)} disabled={busy || retrying || !!confirmation || loading}>
				<option value=''>{t('admin.device_review.all_statuses')}</option>
				<option value='compliant'>{t('admin.device_review.status_compliant')}</option>
				<option value='non_compliant'>{t('admin.device_review.status_non_compliant')}</option>
				<option value='grace'>{t('admin.device_review.status_grace')}</option>
				<option value='quarantined'>{t('admin.device_review.status_quarantined')}</option>
			</select>
		</label>
		{#if selectedVisible.length > 0}
			<!-- Escape inside the batch toolbar clears selection and restores focus (DESIGN_PATTERNS.md §2.1). -->
			<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
			<div class='bulk-actions' role='region' aria-label={t('table.batch.toolbar')} onkeydown={handleBulkKeydown}>
				<span class='bulk-count' aria-live='polite'>{selectedVisible.length} {t('admin.device_review.selected_suffix')}</span>
				<Button variant='danger' size='sm' onclick={() => openConfirmation('lock', selectedVisible.map((d) => d.id))} disabled={!access.write || busy || retrying || selectedVisible.some(d => unresolved(d.id))}>{t('admin.device_review.lock_all')}</Button>
				<Button variant='secondary' size='sm' onclick={() => openConfirmation('unlock', selectedVisible.map((d) => d.id))} disabled={!access.write || busy || retrying || selectedVisible.some(d => unresolved(d.id))}>{t('admin.device_review.unlock_all')}</Button>
				<Button variant='ghost' size='sm' onclick={() => clearSelection(true)} disabled={busy || retrying || !!confirmation}>{t('table.batch.cancel')}</Button>
			</div>
		{/if}
	</div>

	{#if outcomes.length > 0}
		<section class='receipt' aria-label={t('admin.device_review.outcomes')}>
			<div class='receipt-head'>
				<h2>{t('admin.device_review.outcomes')}</h2>
				{#if hasRejected}<Button variant='secondary' size='sm' onclick={() => void retryRejected()} disabled={busy || retrying || !access.write}>{t('admin.device_review.retry_rejected')}</Button>{/if}
			</div>
			<p class='note'>{t('admin.device_review.acceptance_note')}</p>
			<!-- The receipt list has its own scrolling area for multi-device outcomes and needs PageDown access. -->
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class='outcome-scroll' aria-live='polite' role='region' aria-label={t('admin.device_review.outcomes')} tabindex='0'>
				<ul class='outcome-list'>
					{#each outcomes as outcome (outcome.id)}
						<li class='outcome-row'><span class='outcome-target'>{outcome.label} ({outcome.id}) · {t(outcome.action === 'lock' ? 'admin.device_review.lock' : 'admin.device_review.unlock')}</span><span class={`outcome outcome--${outcome.status}`}>{outcomeText(outcome.status)}</span></li>
					{/each}
				</ul>
			</div>
		</section>
	{/if}

	{#if loading}
		<ListSkeleton rows={5} variant='table' label={t('admin.device_review.loading')} />
	{:else if readError}
		<ErrorFallback error={readError} surface='admin' title={t('admin.device_review.read_failed_title')} description={t('admin.device_review.read_failed_description')} onRetry={reload} />
	{:else if filteredDevices.length === 0}
		<div class='empty-state'>{devices.length === 0 ? t('admin.device_review.no_devices') : t('admin.device_review.no_matches')}</div>
	{:else}
		<!-- The horizontally scrollable registry needs arrow-key access through its named region. -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class='table-scroll' role='region' aria-label={t('admin.device_review.table_region')} tabindex='0'>
			<table class='data-table'>
				<thead>
					<tr>
						<th scope='col' class='col-check' aria-label={t('admin.device_review.select_all')}><Checkbox id="devices-select-all" checked={allSelected} indeterminate={someSelected} ariaLabel={t('admin.device_review.select_all')} onchange={toggleSelectAll} disabled={!access.write || busy || retrying || !!confirmation} /></th>
						<th scope='col'>{t('admin.device_review.id')}</th><th scope='col'>{t('admin.device_review.name')}</th><th scope='col'>{t('admin.device_review.platform')}</th><th scope='col'>{t('admin.device_review.os')}</th><th scope='col'>{t('admin.device_review.app')}</th><th scope='col'>{t('admin.device_review.status')}</th><th scope='col'>{t('admin.device_review.last_checkin')}</th><th scope='col'>{t('admin.device_review.wipe')}</th><th scope='col'>{t('admin.device_review.actions')}</th>
					</tr>
				</thead>
				<tbody>
					{#each filteredDevices as d (d.id)}
						{@const identity = identityOf(d)}
						<tr>
							<td><Checkbox checked={selectedIds.has(d.id)} onchange={() => toggleSelect(d.id)} ariaLabel={`${t('admin.device_review.select_device')} ${identity}`} disabled={!access.write || busy || retrying || !!confirmation} /></td>
							<td class='mono'>{d.id}</td>
							<td>
								<a class="link" href={`/admin/mam/devices/${d.id}`} aria-label={t('admin.device_review.view_details') + ' ' + identity}>{identity}</a>
							</td>
							<td>{d.platform}</td><td class='mono'>{d.os_version || '–'}</td><td class='mono'>{d.app_version || '–'}</td>
							<td><Badge variant={complianceVariant(d.compliance_status)} dot={true} label={statusLabel(d.compliance_status)} /></td>
							<td class='muted'>{formatDate(d.last_checkin_at)}</td>
							<td>{#if d.wipe_requested}<Badge variant="warning" dot={true} label={t('admin.device_review.pending')} />{:else}<Badge variant="neutral" label="–" />{/if}</td>
							<td class='actions'>
								<Button variant='ghost' size='sm' onclick={() => openConfirmation('lock', [d.id])} disabled={!access.write || busy || retrying || unresolved(d.id)} aria-label={`${t('admin.device_review.lock')} ${identity}`}>{t('admin.device_review.lock')}</Button>
								<Button variant='ghost' size='sm' onclick={() => openConfirmation('unlock', [d.id])} disabled={!access.write || busy || retrying || unresolved(d.id)} aria-label={`${t('admin.device_review.unlock')} ${identity}`}>{t('admin.device_review.unlock')}</Button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
{/if}

{#if confirmation}
	<DeviceConfirmation action={confirmation.action} devices={confirmationDevices} busy={busy} confirm={() => void confirmCommand()} cancel={cancelConfirmation} />
{/if}

</div>

<style>
	.registry { display: grid; gap: var(--space-4); min-width: 0; grid-template-columns: minmax(0, 1fr); color: var(--text-primary); }
	.page-header, .receipt-head, .filters, .bulk-actions, .outcome-row {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.page-header, .receipt-head, .outcome-row { justify-content: space-between; }
	h1, h2, p { margin: 0; }
	h1 { font-size: var(--text-xl); }
	h2 { font-size: var(--text-lg); }
	.subtitle, .muted, .note { color: var(--text-secondary); font-size: var(--text-sm); }
	.filters label { min-width: 0; max-width: 100%; }
	.filters select {
		min-width: 0;
		max-width: 100%;
		min-height: var(--control-height);
		padding-inline: var(--space-2);
		color: var(--text-primary);
		border: thin solid var(--border-strong);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		font: inherit;
	}
	.receipt { display: grid; gap: var(--space-2); padding: var(--space-3); border: thin solid var(--border-default); border-radius: var(--radius-md); }
	.outcome-scroll { max-height: 40vh; overflow: auto; }
	.outcome-list { list-style: none; margin: 0; padding: 0; }
	.outcome-row { padding-block: var(--space-1); overflow-wrap: anywhere; }
	.outcome { font-weight: 600; }
	.outcome--rejected, .outcome--unavailable { color: var(--danger-fg); }
	.table-scroll { overflow: auto; min-width: 0; border: thin solid var(--border-default); border-radius: var(--radius-md); }
	table { width: 100%; border-collapse: collapse; color: inherit; background: var(--surface-card); }
	th, td { text-align: start; padding: var(--space-2); border-block-end: thin solid var(--border-default); vertical-align: middle; }
	th { font-size: var(--text-sm); white-space: nowrap; }
	.col-check { width: var(--touch-target-min); }
	.data-table :global(.sj-check) { min-width: var(--touch-target-min); min-height: var(--touch-target-min); justify-content: center; }
	.mono { font-family: var(--font-mono); font-size: var(--text-sm); }
	.link { display: inline-flex; align-items: center; min-width: 18ch; max-width: 34ch; overflow-wrap: anywhere; color: var(--text-accent); }
	.link:hover { text-decoration-thickness: 2px; }
	.link:active { background: var(--surface-selected); }
	.actions { white-space: nowrap; }
	.actions :global(button + button) { margin-inline-start: var(--space-1); }
	.registry :is(select, .link, .table-scroll, .outcome-scroll):focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (max-width: 48rem), (pointer: coarse) {
		.registry :global(button), .filters select, .link { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
		.link { min-width: 18ch; }
	}

	@media (forced-colors: active) {
		.link { color: LinkText; }
		.registry :is(select, .link, .table-scroll, .outcome-scroll):focus-visible { outline: 2px solid Highlight; outline-offset: 2px; box-shadow: none; }
	}
</style>
