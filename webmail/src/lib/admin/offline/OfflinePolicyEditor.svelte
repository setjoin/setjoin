<!-- Policy management is mounted only for the parent’s current, verified list. -->
<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { t, locale } from '$lib/i18n';
	import { Card, Button, Badge, Switch, Input, Select, EmptyState, Spinner, Dialog } from '$lib/components/ui';
	import {
		adminOfflinePolicyCreate, adminOfflinePolicyUpdate, adminOfflinePolicyDelete,
		type OfflinePolicy, type OfflinePolicyInput
	} from '$lib/admin/client';
	import type { PolicyInstance, PolicyOperation, PolicyResult } from './policyOperations';
	import { validatePolicyDraft } from './policyDraft';
	import PolicyUserSearch from './PolicyUserSearch.svelte';
	import PrecedenceExplainer from './PrecedenceExplainer.svelte';
	import OfflinePolicyPreview from './OfflinePolicyPreview.svelte';
	import { AUTOMATIC_NETWORK_VALUES, ATTACHMENT_PREFETCH_VALUES } from '$lib/offline/e5Settings';
	import { loadOfflinePreview } from './previewRequest';

	type DraftField = 'name' | 'scopeId' | 'days' | 'priority';

	let { policies, loading, error, onRetry, onDenied, instance, canSearch }: {
		policies: OfflinePolicy[]; loading: boolean; error: string;
		onRetry?: () => void; onDenied?: () => void;
		instance?: PolicyInstance; canSearch?: () => boolean;
	} = $props();

	$locale;
	const uid = $props.id();
	const deleteCancelId = `${uid}-delete-cancel`;

	let formOpen = $state(false);
	let editId = $state<number | null>(null);
	let formName = $state('');
	let formScopeType = $state<OfflinePolicyInput['scope_type']>('global');
	let formScopeId = $state('');
	let formEnabled = $state(true);
	let backgroundAllowed = $state(true);
	let networkLimit = $state<OfflinePolicyInput['automatic_network_max']>('unmetered');
	let attachmentLimit = $state<OfflinePolicyInput['attachment_prefetch_max']>('never');
	let formMaxDays = $state('30');
	let formRequireApproval = $state(false);
	let formWipe = $state<OfflinePolicyInput['wipe_on_logout']>('admin_default');
	let formPriority = $state('0');
	let fieldErrors = $state<Partial<Record<DraftField, string>>>({});
	let saving = $state(false);
	let saveError = $state('');
	let deleteTarget = $state<OfflinePolicy | null>(null);
	let deleteDialogOpen = $state(false);
	let deleteError = $state('');
	let deleting = $state(false);

	const byPriority = (a: OfflinePolicy, b: OfflinePolicy): number => b.priority - a.priority || a.id - b.id;
	const globalPolicies = $derived(policies.filter((p) => p.scope_type === 'global').sort(byPriority));
	const scopedPolicies = $derived(policies.filter((p) => p.scope_type !== 'global'));
	const visiblePolicies = $derived([...globalPolicies, ...scopedPolicies]);
	const globalCount = $derived(globalPolicies.length);
	const editPolicy = $derived(editId !== null ? (policies.find((p) => p.id === editId) ?? null) : null);
	const lockScope = $derived(editPolicy?.scope_type === 'global' && globalCount <= 1);
	const deleteLocked = $derived(deleteTarget?.scope_type === 'global' && globalCount <= 1);

	let formElement = $state<HTMLFormElement>();
	let formTrigger: HTMLElement | undefined;

	function focusForm(selector: string) {
		void tick().then(() => {
			if (isAuthorized() && formOpen) formElement?.querySelector<HTMLElement>(selector)?.focus();
		});
	}
	let currentDraft = new AbortController();
	let draftSignal = $state.raw(currentDraft.signal);

	function rotateDraft() {
		const previous = currentDraft;
		currentDraft = new AbortController();
		draftSignal = currentDraft.signal;
		previous.abort();
	}
	onDestroy(() => currentDraft.abort());

	const searchAvailable = $derived(!!instance && instance.isCurrent() && !!canSearch && canSearch());
	const searchSignal = $derived(instance ? AbortSignal.any([draftSignal, instance.signal]) : draftSignal);

	function isAuthorized(): boolean { return !!instance && instance.isCurrent() && !loading && !error; }
	function idleAllowed(): boolean { return !saving && !deleting && isAuthorized(); }
	const controlsDisabled = $derived(!idleAllowed());
	function isSoleGlobal(p: OfflinePolicy): boolean { return p.scope_type === 'global' && globalCount <= 1; }
	function searchCurrent(): boolean {
		return !!instance && instance.isCurrent() && canSearch?.() === true
			&& formOpen && formScopeType === 'user' && !loading && !error && !saving && !deleting;
	}
	function selectUser(id: string) {
		if (!searchCurrent()) return;
		formScopeId = id; fieldErrors = {}; saveError = '';
		rotateDraft();
	}
	function denySearch() {
		const inst = instance;
		if (!inst?.isCurrent() || !searchCurrent()) return;
		rotateDraft();
		onDenied?.();
	}

	function scopeLabel(p: OfflinePolicy): string {
		if (p.scope_type === 'global') {
			return p.scope_id != null ? `${t('admin.offline.scope.global')} #${p.scope_id}` : t('admin.offline.scope.global');
		}
		const base = p.scope_type === 'group' ? t('admin.offline.scope.group') : t('admin.offline.scope.user');
		return p.scope_id != null ? `${base} #${p.scope_id}` : base;
	}

	const invalidKeys: Record<DraftField, string> = {
		name: 'admin.offline.invalid.name', scopeId: 'admin.offline.invalid.id',
		days: 'admin.offline.invalid.days', priority: 'admin.offline.invalid.priority',
	};
	function fieldError(field: DraftField): string | undefined { const key = fieldErrors[field]; return key ? t(key) : undefined; }
	function setFieldError(field: DraftField) {
		const next: Partial<Record<DraftField, string>> = {};
		next[field] = invalidKeys[field];
		fieldErrors = next;
	}
	function classifyFailure(failure: unknown): PolicyResult {
		const status = typeof failure === 'object' && failure !== null && 'status' in failure ? failure.status : undefined;
		if (status === 401 || status === 403) return { kind: 'denied' };
		if (status === 404) return { kind: 'missing' };
		if (status === 400 || status === 409) return { kind: 'rejected' };
		return { kind: 'unknown' };
	}

	function openNew(trigger: HTMLElement) {
		if (!idleAllowed() || formOpen || deleteDialogOpen) return;
		formTrigger = trigger;
		rotateDraft();
		editId = null; formName = ''; formScopeType = 'global'; formScopeId = '';
		formEnabled = true; formMaxDays = '30'; backgroundAllowed = true; networkLimit = 'unmetered';
		attachmentLimit = 'never'; formRequireApproval = false; formWipe = 'admin_default'; formPriority = '0';
		fieldErrors = {}; saveError = ''; formOpen = true;
		focusForm('input');
	}
	function openEdit(p: OfflinePolicy, trigger: HTMLElement) {
		if (!idleAllowed() || formOpen || deleteDialogOpen) return;
		formTrigger = trigger;
		rotateDraft();
		editId = p.id; formName = p.name; formScopeType = p.scope_type;
		formScopeId = p.scope_id != null ? String(p.scope_id) : '';
		formEnabled = p.enabled; formMaxDays = String(p.max_offline_days);
		backgroundAllowed = p.background_sync_allowed; networkLimit = p.automatic_network_max;
		attachmentLimit = p.attachment_prefetch_max; formRequireApproval = p.require_approval;
		formWipe = p.wipe_on_logout; formPriority = String(p.priority);
		fieldErrors = {}; saveError = ''; formOpen = true;
		focusForm('input');
	}
	function closeForm() {
		if (saving || deleting) return;
		formOpen = false; fieldErrors = {}; saveError = '';
		rotateDraft();
		void tick().then(() => {
			if (isAuthorized() && !formOpen) formTrigger?.focus();
		});
	}

	async function runPolicyWrite(
		kind: 'save' | 'delete',
		execute: (op: PolicyOperation) => Promise<PolicyResult>,
		onRejected: () => void,
		onAccepted: () => void
	): Promise<void> {
		const inst = instance;
		if (!inst || !inst.isCurrent()) return;
		rotateDraft();
		const op = inst.begin();
		if (!op) return;
		if (kind === 'save') saving = true;
		else deleting = true;

		let result: PolicyResult;
		try {
			result = await execute(op);
		} catch (failure) {
			result = classifyFailure(failure);
		}
		if (!op.current()) return;
		saving = false;
		deleting = false;
		if (result.kind === 'rejected') {
			rotateDraft();
			onRejected();
		} else {
			onAccepted();
		}
		op.finish(result);
	}

	async function save() {
		if (!formOpen || saving || deleting || loading || error) return;
		const inst = instance;
		if (!inst || !inst.isCurrent()) return;
		rotateDraft(); fieldErrors = {}; saveError = '';
		if (lockScope && formScopeType !== 'global') {
			saveError = t('admin.offline.finalGlobal');
			return;
		}
		const validation = validatePolicyDraft({
			name: formName, scope: formScopeType, scopeId: formScopeId, days: formMaxDays, priority: formPriority,
		});
		if (!validation.ok) {
			setFieldError(validation.field);
			focusForm('[aria-invalid="true"]');
			return;
		}
		const targetId = editId;
		const targetName = validation.name;
		const body: OfflinePolicyInput = {
			name: targetName, scope_type: formScopeType, scope_id: validation.scope_id, enabled: formEnabled,
			max_offline_days: validation.max_offline_days, require_approval: formRequireApproval,
			background_sync_allowed: backgroundAllowed, automatic_network_max: networkLimit,
			attachment_prefetch_max: attachmentLimit, wipe_on_logout: formWipe, priority: validation.priority,
		};
		await runPolicyWrite('save', async (op) => {
			const response = targetId === null
				? await adminOfflinePolicyCreate(body, op.current)
				: await adminOfflinePolicyUpdate(targetId, body, op.current);
			return { kind: 'saved', id: targetId ?? response.id, name: targetName };
		}, () => {
			saveError = t('admin.offline.receipt.refused');
			focusForm('[role="alert"]');
		}, () => {
			formOpen = false; fieldErrors = {}; saveError = '';
		});
	}

	function openDelete(p: OfflinePolicy) {
		if (!idleAllowed() || isSoleGlobal(p) || formOpen || deleteDialogOpen) return;
		deleteTarget = p; deleteError = ''; deleteDialogOpen = true;
		rotateDraft();
	}
	function cancelDelete() {
		if (deleting) return;
		deleteDialogOpen = false; deleteTarget = null; deleteError = '';
		rotateDraft();
	}
	async function confirmDelete() {
		const target = deleteTarget;
		if (!target || !deleteDialogOpen || deleting || saving || loading || error) return;
		if (target.scope_type === 'global' && globalCount <= 1) return;
		await runPolicyWrite('delete', async (op) => {
			await adminOfflinePolicyDelete(target.id, op.current);
			return { kind: 'deleted', id: target.id, name: target.name };
		}, () => { deleteError = t('admin.offline.receipt.refused'); }, () => {
			deleteDialogOpen = false; deleteTarget = null; deleteError = '';
		});
	}

	$effect(() => {
		if (!deleteDialogOpen || !deleteTarget) return;
		const pending = deleting;
		let cancelled = false;
		void tick().then(() => {
			if (cancelled || !deleteDialogOpen || !isAuthorized()) return;
			const cancel = document.getElementById(deleteCancelId);
			(pending ? cancel?.closest<HTMLElement>('[role="dialog"]') : cancel)?.focus();
		});
		return () => { cancelled = true; };
	});

	function edited(event: Event) {
		if (event.target instanceof Element && event.target.closest('[data-user-lookup]')) return;
		fieldErrors = {};
		saveError = '';
		rotateDraft();
	}

	const windowPreview = $derived.by(() => {
		$locale;
		const days = Number(formMaxDays);
		if (!/^(0|[1-9][0-9]*)$/.test(formMaxDays) || days > 365) return '';
		return days === 0 ? t('admin.offline.no_cache_label')
			: t('admin.offline.window_preview', { n: String(days) });
	});
	const wipeOptions = $derived([
		{ value: 'always', label: t('admin.offline.wipe.always') },
		{ value: 'admin_default', label: t('admin.offline.wipe.admin_default') },
		{ value: 'never', label: t('admin.offline.wipe.never') },
	]);
	const wipeHints: Record<string, string> = $derived({
		always: t('admin.offline.wipe.always_hint'),
		admin_default: t('admin.offline.wipe.admin_default_hint'),
		never: t('admin.offline.wipe.never_hint'),
	});
	const scopeOptions = $derived([
		{ value: 'global', label: t('admin.offline.scope.global') },
		{ value: 'group', label: t('admin.offline.scope.group') },
		{ value: 'user', label: t('admin.offline.scope.user') },
	]);
	const deleteReviewText = $derived(
		deleteTarget ? t('admin.offline.remove.review', { name: deleteTarget.name, id: String(deleteTarget.id) }) : ''
	);
	const deleteScopeText = $derived(deleteTarget ? scopeLabel(deleteTarget) : '');
	const deleteIdText = $derived(deleteTarget ? String(deleteTarget.id) : '');

	function loadSyncPolicyPreview(
		target: { targetUserId: string; deviceId: string }, signal: AbortSignal, current: () => boolean
	) {
		const lifetime = instance;
		if (!lifetime?.isCurrent()) throw new DOMException('Operation expired', 'AbortError');
		return loadOfflinePreview(target, AbortSignal.any([signal, lifetime.signal]), current, () => {
			if (lifetime.isCurrent()) onDenied?.();
		});
	}
</script>

<PrecedenceExplainer />

{#if error}
	<div role="alert" class="sj-ope__error">
		<span>{error}</span>
		{#if onRetry}
			<Button variant="secondary" onclick={onRetry}>{t('common.retry')}</Button>
		{/if}
	</div>
{:else if loading}
	<div class="sj-ope__skeletons" aria-hidden="true">
		{#each [1, 2, 3] as row (row)}<div class="sj-ope__skeleton"></div>{/each}
	</div>
{:else if instance?.isCurrent()}
	<OfflinePolicyPreview load={loadSyncPolicyPreview} isCurrent={instance.isCurrent} />
	<div class="sj-ope__header">
		<h2 class="sj-ope__title">{t('admin.offline.tab.policies')}</h2>
		<Button disabled={controlsDisabled || formOpen || deleteDialogOpen} onclick={(e) => openNew(e.currentTarget)}>{t('admin.offline.policies.new')}</Button>
	</div>

	<div class="sj-ope__list">
		{#if policies.length === 0}
			<EmptyState title={t('admin.offline.emptyList')} />
		{:else}
			{#each visiblePolicies as pol (pol.id)}
				<div class="sj-ope__row">
					<div class="sj-ope__row-info">
						<span class="sj-ope__row-name">{pol.name}</span>
						<Badge variant="neutral" label={`ID ${pol.id}`} />
						<Badge variant="neutral" label={scopeLabel(pol)} />
						{#if !pol.enabled}<Badge variant="warning" label={t('admin.offline.policy.off')} />{/if}
					</div>
					<div class="sj-ope__row-actions">
						<Button variant="ghost" size="sm" disabled={controlsDisabled || formOpen || deleteDialogOpen}
							aria-label={t('admin.common.edit') + ' ' + pol.name + ' (ID ' + pol.id + ')'}
							onclick={(e) => openEdit(pol, e.currentTarget)}>
							{t('admin.common.edit')}
						</Button>
						{#if !isSoleGlobal(pol)}
							<Button variant="ghost" size="sm" disabled={controlsDisabled || formOpen || deleteDialogOpen}
								aria-label={t('admin.offline.delete.aria', { name: pol.name }) + ' (ID ' + pol.id + ')'}
								onclick={() => openDelete(pol)}>
								{t('admin.offline.delete.confirm')}
							</Button>
						{/if}
					</div>
				</div>
			{/each}
			{#if scopedPolicies.length === 0}
				<EmptyState title={t('admin.offline.policies.empty')} />
			{/if}
		{/if}
	</div>
{/if}

{#if formOpen && isAuthorized()}
	<div class="sj-ope__form-wrap">
		<Card title={editPolicy?.name || t('admin.offline.policies.new')}>
			<form class="sj-ope__form" bind:this={formElement} oninput={edited} onchange={edited} novalidate onsubmit={(e) => { e.preventDefault(); void save(); }}>
				<Input label={t('admin.offline.field.name')} bind:value={formName} error={fieldError('name')} disabled={controlsDisabled} />
				<Select label={t('admin.offline.field.scope')} options={scopeOptions} bind:value={formScopeType}
					onchange={() => { formScopeId = ''; }}
					disabled={controlsDisabled || lockScope} />
				{#if lockScope}
					<p class="sj-ope__hint">{t('admin.offline.finalGlobal')}</p>
				{/if}
				{#if formScopeType === 'user' || formScopeType === 'group'}
					<Input
						label={formScopeType === 'user' ? t('admin.offline.target.user') : t('admin.offline.target.group')}
						type="text" inputmode="numeric" bind:value={formScopeId}
						hint={t('admin.offline.target.hint')} error={fieldError('scopeId')} disabled={controlsDisabled}
					/>
				{/if}
				{#if formScopeType === 'user' && searchAvailable}
					<div data-user-lookup>
						{#key searchSignal}
							<PolicyUserSearch
						isCurrent={searchCurrent} onSelect={selectUser} onDenied={denySearch}
						disabled={controlsDisabled} signal={searchSignal}
					/>
						{/key}
					</div>
				{/if}
				<div class="sj-ope__field">
					<Switch label={t('admin.offline.field.enabled')} description={t('admin.offline.enabled_caption')}
						bind:checked={formEnabled} disabled={controlsDisabled} />
				</div>
				<div class="sj-ope__field">
					<Input label={t('admin.offline.field.max_days')} type="text" inputmode="numeric"
						bind:value={formMaxDays} hint={t('admin.offline.max_days_hint')} error={fieldError('days')}
						disabled={controlsDisabled} />
					<span class="sj-ope__preview">{windowPreview}</span>
				</div>
				<Switch label={t('admin.offline.field.background_allowed')} bind:checked={backgroundAllowed} disabled={controlsDisabled} />
				<Select label={t('admin.offline.field.network_limit')}
					options={AUTOMATIC_NETWORK_VALUES.map(value => ({ value, label: t(`offline.e5.settings.net.${value}`) }))}
					bind:value={networkLimit} disabled={controlsDisabled} />
				<Select label={t('admin.offline.field.attachment_limit')}
					options={ATTACHMENT_PREFETCH_VALUES.map(value => ({ value, label: t(`offline.e5.settings.att.${value}`) }))}
					bind:value={attachmentLimit} disabled={controlsDisabled} />
				<div class="sj-ope__field">
					<Switch label={t('admin.offline.field.require_approval')} description={t('admin.offline.require_approval_caption')}
						bind:checked={formRequireApproval} disabled={controlsDisabled} />
				</div>
				<div class="sj-ope__field">
					<Select label={t('admin.offline.field.wipe')} options={wipeOptions} bind:value={formWipe} disabled={controlsDisabled} />
					<p class="sj-ope__hint">{wipeHints[formWipe] ?? ''}</p>
				</div>
				<Input label={t('admin.offline.field.priority')} type="text" inputmode="numeric"
					bind:value={formPriority} hint={t('admin.offline.priority_hint')} error={fieldError('priority')}
					disabled={controlsDisabled} />
				{#if saveError}
					<p role="alert" tabindex="-1" class="sj-ope__save-error">{saveError}</p>
				{/if}
				<div class="sj-ope__form-footer">
					<Button variant="secondary" type="button" onclick={closeForm} disabled={saving || deleting}>
						{t('common.cancel')}
					</Button>
					<Button variant="primary" type="submit" disabled={controlsDisabled}
						aria-busy={saving} aria-label={t('admin.common.save')}>
						{#if saving}<span aria-hidden="true"><Spinner size={16} /></span>{/if}
						{t('admin.common.save')}
					</Button>
				</div>
			</form>
		</Card>
	</div>
{/if}

{#if deleteDialogOpen && deleteTarget && isAuthorized()}
	<Dialog open={deleteDialogOpen} title={t('admin.offline.delete.title')} onClose={deleting ? undefined : cancelDelete}>
		{#snippet children()}
			<p>{deleteReviewText}</p>
			<p class="sj-ope__hint">{deleteScopeText} · ID {deleteIdText}</p>
			<p>{t('admin.offline.remove.impact')}</p>
			{#if deleteLocked}
				<p role="alert" class="sj-ope__save-error">{t('admin.offline.finalGlobal')}</p>
			{/if}
			{#if deleteError}
				<p role="alert" class="sj-ope__save-error">{deleteError}</p>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button id={deleteCancelId} variant="secondary" onclick={cancelDelete} disabled={deleting}>{t('common.cancel')}</Button>
			<Button variant="danger" onclick={confirmDelete} disabled={controlsDisabled || deleteLocked}
				aria-busy={deleting} aria-label={t('admin.offline.delete.confirm')}>
				{#if deleting}<span aria-hidden="true"><Spinner size={16} /></span>{/if}
				{t('admin.offline.delete.confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-ope__error {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border-radius: var(--radius-sm);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		margin-block: var(--space-2);
	}
	.sj-ope__header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		padding: var(--space-3) 0 var(--space-2);
		font-family: var(--font-sans);
	}
	.sj-ope__title {
		margin: 0;
		overflow-wrap: anywhere;
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.sj-ope__skeletons {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-2) 0;
	}
	.sj-ope__skeleton {
		height: var(--touch-target-min);
		border-radius: var(--radius-sm);
		background: var(--surface-hover);
		animation: sj-shimmer 1.4s ease-in-out infinite;
	}

	@keyframes sj-shimmer {
		0%, 100% { opacity: 1; }
		50% { opacity: 0.45; }
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-ope__skeleton { animation: none; }
	}
	.sj-ope__list {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.sj-ope__row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		font-family: var(--font-sans);
	}
	.sj-ope__row-info {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
	}
	.sj-ope__row-name {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.sj-ope__row-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	.sj-ope__form-wrap {
		margin-block-start: var(--space-3);
	}
	.sj-ope__form {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		max-width: 560px;
	}
	.sj-ope__field {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.sj-ope__preview {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		font-family: var(--font-sans);
	}
	.sj-ope__hint {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		font-family: var(--font-sans);
	}
	.sj-ope__save-error {
		margin: 0;
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
		font-family: var(--font-sans);
	}
	.sj-ope__form-footer {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		justify-content: flex-end;
		padding-block-start: var(--space-1);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sj-ope__list :global(button),
		.sj-ope__header :global(button),
		.sj-ope__form :global(button),
		.sj-ope__form :global(input),
		.sj-ope__form :global(select) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}
</style>
