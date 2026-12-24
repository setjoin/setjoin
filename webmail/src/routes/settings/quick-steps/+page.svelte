<svelte:options runes={true} />
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { Card, Button, Input, Select, Dialog, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { listQuickSteps, saveQuickStep, deleteQuickStep } from '$lib/jmap/quicksteps';
	import type { QuickStep, QuickStepAction } from '$lib/types/jmap';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	type ActionType = QuickStepAction['type'];

	/** Action types that carry a single free-text value param. */
	const VALUE_PARAM: Record<ActionType, string | null> = {
		move_to: 'folder',
		categorize: 'category',
		forward_to: 'address',
		flag: null,
		mark_read: null,
	};

	const ACTION_TYPES: ActionType[] = ['move_to', 'categorize', 'flag', 'mark_read', 'forward_to'];
	const ICON_CHOICES = ['Zap', 'FileText', 'Archive', 'Flag', 'Forward', 'Folder', 'CheckSquare'];

	type PendingIntent =
		| { kind: 'new' }
		| { kind: 'edit'; step: QuickStep }
		| { kind: 'cancel' }
		| { kind: 'delete'; step: QuickStep };

	const uid = $props.id();

	let steps = $state<QuickStep[]>([]);
	let loading = $state(true);
	let loaded = $state(false);
	let loadError = $state('');
	let reconcileError = $state('');
	let pendingNotice = $state('');
	let editing = $state<QuickStep | null>(null);
	let draftBaseline = $state('');
	let saving = $state(false);
	let formError = $state('');
	let deleteTarget = $state<QuickStep | null>(null);
	let deletingId = $state<string | null>(null);
	let deleteError = $state('');
	let pendingIntent = $state<PendingIntent | null>(null);
	let deleteTrigger: HTMLElement | null = null;
	let pendingTrigger: HTMLElement | null = null;
	let verifyTarget: QuickStep | null = null;
	let loadSeq = 0;
	let editorEpoch = 0;
	let disposed = false;

	function cloneActions(actions: QuickStepAction[]): QuickStepAction[] {
		return actions.map((a) => ({ type: a.type, params: { ...(a.params ?? {}) } }));
	}
	function cloneStep(s: QuickStep): QuickStep {
		return { ...s, actions: cloneActions(s.actions ?? []) };
	}
	function serializeDraft(s: QuickStep | null): string {
		return s ? JSON.stringify({ name: s.name, icon: s.icon, actions: s.actions }) : '';
	}
	const dirty = $derived(editing !== null && serializeDraft(editing) !== draftBaseline);
	const unsavedGuard = useUnsavedGuard(() => dirty);
	function applySteps(list: QuickStep[]) {
		steps = list.map(cloneStep);
	}

	async function load() {
		const seq = ++loadSeq;
		loading = true;
		loadError = '';
		reconcileError = '';
		verifyTarget = null;
		try {
			const list = await listQuickSteps();
			if (disposed || seq !== loadSeq) return;
			applySteps(list);
			loaded = true;
			pendingNotice = '';
		} catch {
			if (disposed || seq !== loadSeq) return;
			loadError = pendingNotice
				? `${pendingNotice} ${t('quickSteps.refresh_failed')}`
				: t('quickSteps.load_failed');
		} finally {
			if (!disposed && seq === loadSeq) loading = false;
		}
	}
	onMount(() => {
		void load();
		return () => {
			disposed = true;
			loadSeq += 1;
		};
	});

	async function refreshAfterChange(target?: QuickStep, confirmedNotice = ''): Promise<boolean> {
		const seq = ++loadSeq;
		loading = true;
		loadError = '';
		reconcileError = '';
		if (!confirmedNotice) pendingNotice = '';
		try {
			const next = await listQuickSteps();
			if (disposed || seq !== loadSeq) return false;
			applySteps(next);
			loaded = true;
			pendingNotice = '';
			if (target && next.some((s) => s.id === target.id)) {
				verifyTarget = target;
				reconcileError = `${t('quickSteps.delete_unconfirmed')} ${target.name} (ID ${target.id})`;
			} else {
				verifyTarget = null;
			}
			return true;
		} catch {
			if (disposed || seq !== loadSeq) return false;
			if (confirmedNotice) pendingNotice = confirmedNotice;
			if (target) verifyTarget = target;
			else verifyTarget = null;
			const failure = target ? t('quickSteps.reconcile_failed') : t('quickSteps.refresh_failed');
			loadError = pendingNotice ? `${pendingNotice} ${failure}` : failure;
			return false;
		} finally {
			if (!disposed && seq === loadSeq) loading = false;
		}
	}

	async function retryLoad() {
		if (verifyTarget) {
			await refreshAfterChange(verifyTarget, pendingNotice);
		} else {
			await load();
		}
	}

	function setEditing(next: QuickStep) {
		editorEpoch += 1;
		formError = '';
		editing = next;
		draftBaseline = serializeDraft(next);
	}
	function startNew() {
		setEditing({
			id: '',
			name: '',
			icon: 'Zap',
			position: 0,
			actions: [{ type: 'mark_read' }],
		});
	}
	function startEdit(s: QuickStep) {
		setEditing(cloneStep(s));
	}
	function requestNew(e: MouseEvent) {
		if (saving || deletingId !== null) return;
		if (dirty) {
			pendingTrigger = e.currentTarget as HTMLElement;
			pendingIntent = { kind: 'new' };
			return;
		}
		startNew();
	}
	function requestEdit(s: QuickStep, e: MouseEvent) {
		if (saving || deletingId !== null) return;
		if (dirty) {
			pendingTrigger = e.currentTarget as HTMLElement;
			pendingIntent = { kind: 'edit', step: s };
			return;
		}
		startEdit(s);
	}
	async function cancelPending() {
		pendingIntent = null;
		await tick();
		pendingTrigger?.focus();
		pendingTrigger = null;
	}
	async function discardAndContinue() {
		const intent = pendingIntent;
		const trigger = pendingTrigger;
		pendingIntent = null;
		pendingTrigger = null;
		if (!intent) return;
		if (intent.kind === 'new') {
			startNew();
		} else if (intent.kind === 'edit') {
			startEdit(intent.step);
		} else if (intent.kind === 'delete') {
			clearEditing();
			openDeleteDialog(intent.step, trigger);
			return;
		} else {
			clearEditing();
		}
		await tick();
		trigger?.focus();
	}
	function clearEditing() {
		editorEpoch += 1;
		editing = null;
		draftBaseline = '';
		formError = '';
	}
	function requestCancel(e: MouseEvent) {
		if (saving || deletingId !== null) return;
		if (dirty) {
			pendingTrigger = e.currentTarget as HTMLElement;
			pendingIntent = { kind: 'cancel' };
			return;
		}
		clearEditing();
	}

	function addAction() {
		if (!editing) return;
		editing.actions = [...editing.actions, { type: 'mark_read' }];
	}
	function removeAction(i: number) {
		if (!editing) return;
		editing.actions = editing.actions.filter((_, idx) => idx !== i);
	}
	function changeActionType(i: number, type: ActionType) {
		if (!editing) return;
		editing.actions = editing.actions.map((a, idx) => {
			if (idx !== i || a.type === type) return a;
			// Reset params on type change so a stale value param can't leak across types.
			return { type, params: {} };
		});
	}
	function changeActionValue(i: number, value: string) {
		if (!editing) return;
		editing.actions = editing.actions.map((a, idx) => {
			if (idx !== i) return a;
			const key = VALUE_PARAM[a.type];
			if (!key) return a;
			return { type: a.type, params: { [key]: value } };
		});
	}
	function actionValue(a: QuickStepAction): string {
		const key = VALUE_PARAM[a.type];
		return key ? (a.params?.[key] ?? '') : '';
	}
	function actionRole(a: QuickStepAction): string {
		return a.type === 'move_to' ? (a.params?.['role'] ?? '') : '';
	}
	function actionLabel(type: ActionType): string {
		return t(`quickSteps.action.${type}`);
	}
	function targetKey(type: ActionType): string | null {
		return VALUE_PARAM[type];
	}
	function targetLabel(type: ActionType): string {
		const key = targetKey(type);
		return key ? t(`quickSteps.target.${key}`) : '';
	}
	function actionControlLabel(a: QuickStepAction, position: number): string {
		return `${t('quickSteps.action')} ${position}: ${actionLabel(a.type)}`;
	}
	function actionTargetLabel(a: QuickStepAction, position: number): string {
		return `${t('quickSteps.action')} ${position} ${targetLabel(a.type)} (${actionLabel(a.type)})`;
	}
	function removeActionLabel(a: QuickStepAction, position: number): string {
		return `${t('quickSteps.remove')} ${position}: ${actionLabel(a.type)}`;
	}
	function deleteLabel(s: QuickStep): string {
		return `${t('quickSteps.delete')} “${s.name}” (ID ${s.id})`;
	}
	function isSingleAddress(value: string): boolean {
		return /^[^\s@,;]+@[^\s@,;]+$/.test(value);
	}
	function validateActions(actions: QuickStepAction[]): string {
		for (const [index, action] of actions.entries()) {
			const key = VALUE_PARAM[action.type];
			if (!key) continue;
			const position = index + 1;
			const value = actionValue(action);
			const role = actionRole(action);
			if (!value.trim() && !(action.type === 'move_to' && role.trim())) {
				return `${t('quickSteps.target_required')} ${position}: ${actionLabel(action.type)}`;
			}
			if (action.type === 'forward_to' && !isSingleAddress(value.trim())) {
				return `${t('quickSteps.address_single')} ${position}`;
			}
		}
		return '';
	}

	async function save() {
		const draft = editing;
		if (!draft || saving || deletingId !== null) return;
		formError = '';
		const name = draft.name.trim();
		if (!name) {
			formError = t('quickSteps.name_required');
			return;
		}
		if (draft.actions.length === 0) {
			formError = t('quickSteps.action_required');
			return;
		}
		const actionError = validateActions(draft.actions);
		if (actionError) {
			formError = actionError;
			return;
		}
		const submittedEpoch = editorEpoch;
		const submittedSnapshot = serializeDraft(draft);
		const draftId = draft.id;
		const savedNotice = t('quickSteps.saved', { name });
		const request = {
			id: draftId || undefined,
			name,
			icon: draft.icon || 'Zap',
			actions: cloneActions(draft.actions),
		};
		saving = true;
		try {
			const savedId = await saveQuickStep(request);
			if (disposed || submittedEpoch !== editorEpoch) return;
			if (!draftId && (typeof savedId !== 'string' || !savedId.trim())) {
				formError = t('quickSteps.save_failed', { name });
				return;
			}
			const unchanged = editing !== null && serializeDraft(editing) === submittedSnapshot;
			if (unchanged) {
				clearEditing();
			} else if (editing) {
				// Edits made while the save was in flight win: keep the newer draft
				// dirty against the snapshot the server just stored.
				if (!draftId && typeof savedId === 'string' && savedId.trim()) editing.id = savedId;
				draftBaseline = submittedSnapshot;
			}
			const refreshed = await refreshAfterChange(undefined, savedNotice);
			if (disposed) return;
			if (refreshed) showToast(savedNotice);
		} catch {
			if (disposed || submittedEpoch !== editorEpoch) return;
			formError = t('quickSteps.save_failed', { name });
		} finally {
			if (!disposed) saving = false;
		}
	}

	function openDeleteDialog(s: QuickStep, trigger: HTMLElement | null) {
		deleteTarget = s;
		deleteTrigger = trigger;
		deleteError = '';
	}
	function openDelete(s: QuickStep, e: MouseEvent) {
		if (saving || deletingId !== null) return;
		const trigger = e.currentTarget as HTMLElement;
		if (dirty && editing && editing.id === s.id) {
			pendingTrigger = trigger;
			pendingIntent = { kind: 'delete', step: s };
			return;
		}
		openDeleteDialog(s, trigger);
	}
	async function cancelDelete() {
		if (deletingId) return;
		deleteTarget = null;
		deleteError = '';
		await tick();
		deleteTrigger?.focus();
		deleteTrigger = null;
	}
	async function confirmDelete() {
		const target = deleteTarget;
		if (!target || deletingId) return;
		deletingId = target.id;
		deleteError = '';
		const deletedNotice = t('quickSteps.deleted', { name: target.name });
		try {
			await deleteQuickStep(target.id);
			if (disposed) return;
			if (editing && editing.id === target.id) clearEditing();
			deleteTarget = null;
			deleteTrigger = null;
			const refreshed = await refreshAfterChange(target, deletedNotice);
			if (disposed) return;
			deletingId = null;
			await focusNewButton();
			if (disposed) return;
			if (refreshed && !verifyTarget) showToast(deletedNotice);
		} catch {
			if (disposed) return;
			deleteError = t('quickSteps.delete_failed', { name: target.name });
		} finally {
			deletingId = null;
		}
	}

	async function focusNewButton() {
		await tick();
		if (disposed) return;
		document.querySelector<HTMLElement>('[data-testid="qs-new-btn"]')?.focus();
	}

	function summaryPart(a: QuickStepAction): string {
		const label = t(`quickSteps.action.${a.type}`);
		const value = actionValue(a);
		if (value) return `${label}: ${value}`;
		const role = actionRole(a);
		if (role) return `${label}: ${t('quickSteps.move_role')} ${role}`;
		return label;
	}
	function summary(s: QuickStep): string {
		return s.actions.map(summaryPart).join(' · ');
	}
</script>

<div class="sj-qs-page">
	<Card title={t('quickSteps.title')} headingLevel={1}>
		{#snippet actions()}
			<Button size="sm" variant="primary" data-testid="qs-new-btn" disabled={saving || deletingId !== null} onclick={requestNew}>
				<Icon name="Plus" size={14} />{t('quickSteps.new')}
			</Button>
		{/snippet}
		{#snippet children()}
			<p class="sj-qs-subtitle">{t('quickSteps.subtitle')}</p>

			{#if loading && !loaded}
				<p class="sj-qs-status" role="status">{t('common.loading')}</p>
			{:else if !loaded}
				{#if loadError}
					<div class="sj-qs-status sj-qs-status--error" role="alert">
						<p>{loadError}</p>
						<Button size="sm" variant="secondary" onclick={retryLoad}>{t('quickSteps.retry')}</Button>
					</div>
				{/if}
			{:else}
				{#if loadError}
					<div class="sj-qs-status sj-qs-status--error" role="alert">
						<p>{loadError}</p>
						<Button size="sm" variant="secondary" onclick={retryLoad}>{t('quickSteps.retry')}</Button>
					</div>
				{/if}
				{#if reconcileError}
					<div class="sj-qs-status sj-qs-status--error" role="alert">
						<p>{reconcileError}</p>
						<Button size="sm" variant="secondary" onclick={retryLoad}>{t('quickSteps.retry')}</Button>
					</div>
				{/if}
				{#if steps.length === 0}
					{#if loaded && !loading && !loadError && !reconcileError}
						<p class="sj-qs-empty">{t('quickSteps.empty')}</p>
					{/if}
				{:else}
					<ul class="sj-qs-list">
						{#each steps as s (s.id)}
							<li class="sj-qs-row">
								<Icon name={(s.icon || 'Zap') as never} size={16} strokeWidth={1.75} />
								<span class="sj-qs-name">{s.name}</span>
								<span class="sj-qs-summary">{summary(s)}</span>
								<div class="sj-qs-row-actions">
									<Button
										size="sm"
										variant="ghost"
										disabled={saving || deletingId !== null}
										onclick={(e) => requestEdit(s, e)}
									>
										{t('quickSteps.edit')}
									</Button>
									<Button
										size="sm"
										variant="ghost"
										data-testid={`qs-delete-${s.id}`}
										disabled={saving || deletingId !== null}
										aria-label={deleteLabel(s)}
										onclick={(e) => openDelete(s, e)}
									>
										<Icon name="Trash2" size={14} />
									</Button>
								</div>
							</li>
						{/each}
					</ul>
				{/if}
			{/if}

			{#if editing}
				<div class="sj-qs-editor">
					<fieldset class="sj-qs-editor-fields" disabled={saving || deletingId !== null}>
						<Input label={t('quickSteps.name')} placeholder={t('quickSteps.name_placeholder')} bind:value={editing.name} />

						<fieldset class="sj-qs-icon-group">
							<legend class="sj-qs-actions-label">{t('quickSteps.icon')}</legend>
							<div class="sj-qs-icon-options">
								{#each ICON_CHOICES as icon (icon)}
									<label class="sj-qs-icon-option">
										<input
											type="radio"
											name={`quick-steps-icon-${uid}`}
											value={icon}
											checked={editing.icon === icon}
											onchange={() => {
												if (editing) editing.icon = icon;
											}}
										/>
										<Icon name={icon as never} size={16} strokeWidth={1.75} />
										<span>{t(`quickSteps.icon.${icon}`)}</span>
									</label>
								{/each}
							</div>
							{#if editing.icon && !ICON_CHOICES.includes(editing.icon)}
								<p class="sj-qs-note">{t('quickSteps.legacy_icon')} {editing.icon}</p>
							{/if}
						</fieldset>

						<div class="sj-qs-actions">
							<span class="sj-qs-actions-label">{t('quickSteps.actions')}</span>
							{#each editing.actions as a, i (i)}
								<div class="sj-qs-action-row">
									<Select
										label={actionControlLabel(a, i + 1)}
										value={a.type}
										onchange={(e) => changeActionType(i, (e.target as HTMLSelectElement).value as ActionType)}
										options={ACTION_TYPES.map((ty) => ({ value: ty, label: actionLabel(ty) }))}
									/>
									{#if targetKey(a.type)}
										{#if a.type === 'move_to' && actionRole(a) && !actionValue(a)}
											<p class="sj-qs-note sj-qs-role-note">
												{t('quickSteps.move_role_only')} {actionRole(a)}
											</p>
										{/if}
										<Input
											label={targetLabel(a.type)}
											aria-label={actionTargetLabel(a, i + 1)}
											placeholder={t('quickSteps.action_value')}
											type={a.type === 'forward_to' ? 'email' : 'text'}
											value={actionValue(a)}
											oninput={(e) => changeActionValue(i, (e.target as HTMLInputElement).value)}
										/>
									{/if}
									<Button
										size="sm"
										variant="ghost"
										data-testid={`qs-remove-action-${i}`}
										aria-label={removeActionLabel(a, i + 1)}
										onclick={() => removeAction(i)}
									>
										<Icon name="X" size={14} />
									</Button>
								</div>
							{/each}
							<Button size="sm" variant="ghost" data-testid="qs-add-action" onclick={addAction}>
								<Icon name="Plus" size={14} />{t('quickSteps.add_action')}
							</Button>
						</div>
					</fieldset>

					{#if formError}
						<p class="sj-qs-error" role="alert">{formError}</p>
					{/if}

					<div class="sj-qs-editor-actions">
						<Button size="sm" variant="ghost" disabled={saving || deletingId !== null} onclick={requestCancel}>{t('quickSteps.cancel')}</Button>
						<Button size="sm" variant="primary" data-testid="qs-save-btn" disabled={saving || deletingId !== null} onclick={save}>
							{t('quickSteps.save')}
						</Button>
					</div>
				</div>
			{/if}
		{/snippet}
	</Card>

	<Dialog open={deleteTarget !== null} title={t('quickSteps.delete_title')} onClose={cancelDelete}>
		{#snippet children()}
			<p class="sj-qs-dialog-text">
				{t('quickSteps.delete')} “{deleteTarget?.name ?? ''}” (ID {deleteTarget?.id ?? ''})?
			</p>
			<p class="sj-qs-dialog-text">{t('quickSteps.delete_warning')}</p>
			{#if deleteError}
				<p class="sj-qs-error" role="alert">{deleteError}</p>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={deletingId !== null} onclick={cancelDelete}>
				{t('quickSteps.cancel')}
			</Button>
			<Button variant="danger" disabled={deletingId !== null} onclick={confirmDelete}>
				{deletingId !== null ? t('quickSteps.deleting') : t('quickSteps.delete')}
			</Button>
		{/snippet}
	</Dialog>

	<Dialog open={pendingIntent !== null} title={t('quickSteps.discard_title')} onClose={cancelPending}>
		{#snippet children()}
			<p class="sj-qs-dialog-text">
				{pendingIntent?.kind === 'delete' ? t('quickSteps.discard_delete_body') : t('quickSteps.discard_body')}
			</p>
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" onclick={cancelPending}>{t('quickSteps.stay')}</Button>
			<Button variant="danger" onclick={discardAndContinue}>{t('quickSteps.discard_changes')}</Button>
		{/snippet}
	</Dialog>

	<UnsavedGuardDialog guard={unsavedGuard} />
</div>

<style>
	.sj-qs-page { max-width: 720px; margin: 0 auto; padding: var(--space-6) clamp(var(--space-3), 3vw, var(--space-6)); }
	.sj-qs-subtitle { font-size: var(--text-sm); color: var(--text-secondary); margin: 0 0 var(--space-4); }
	.sj-qs-status { display: flex; flex-direction: column; align-items: flex-start; gap: var(--space-3); font-size: var(--text-sm); color: var(--text-secondary); margin: 0 0 var(--space-4); }
	.sj-qs-status p { margin: 0; }
	.sj-qs-status--error { color: var(--danger-solid); }
	.sj-qs-empty { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-qs-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--space-2); }
	.sj-qs-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); padding: calc(var(--space-2) + var(--space-0-5)) var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-md); }
	.sj-qs-name { font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); overflow-wrap: anywhere; }
	.sj-qs-summary { flex: 1 1 calc(var(--space-12) * 4 + var(--space-6) + var(--space-1)); min-width: 0; font-size: var(--text-xs); color: var(--text-secondary); white-space: normal; overflow-wrap: anywhere; }
	.sj-qs-row-actions { display: flex; align-items: center; gap: var(--space-2); margin-left: auto; }
	.sj-qs-editor { margin-top: var(--space-4); display: flex; flex-direction: column; gap: var(--space-3); border-top: 1px solid var(--border-subtle); padding-top: var(--space-4); }
	.sj-qs-editor-fields { border: 0; margin: 0; padding: 0; min-width: 0; display: flex; flex-direction: column; gap: var(--space-3); }
	.sj-qs-icon-group { border: 0; margin: 0; padding: 0; min-width: 0; }
	.sj-qs-icon-options { display: flex; flex-wrap: wrap; gap: var(--space-2); margin-top: var(--space-2); }
	.sj-qs-icon-option { display: inline-flex; align-items: center; gap: var(--space-2); min-height: var(--touch-target-min); padding: 0 var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); cursor: pointer; color: var(--text-primary); background: var(--surface-card); }
	.sj-qs-icon-option input { width: var(--space-4); height: var(--space-4); accent-color: var(--accent); }
	.sj-qs-icon-option input:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
	.sj-qs-icon-option:has(input:checked) { border-color: var(--accent); }
	.sj-qs-actions { display: flex; flex-direction: column; gap: var(--space-2); }
	.sj-qs-actions-label { font-size: var(--text-xs); font-weight: var(--weight-semibold); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-secondary); }
	.sj-qs-action-row { display: flex; flex-wrap: wrap; align-items: flex-end; gap: var(--space-2); }
	.sj-qs-action-row :global(.sj-select), .sj-qs-action-row :global(.sj-input) { flex: 1 1 calc(var(--space-16) * 2 + var(--space-12) + var(--space-1)); min-width: 0; }
	.sj-qs-role-note { flex: 1 1 100%; }
	.sj-qs-note { font-size: var(--text-xs); color: var(--text-secondary); margin: 0; overflow-wrap: anywhere; }
	.sj-qs-error { font-size: var(--text-xs); color: var(--danger-solid); margin: 0; }
	.sj-qs-editor-actions { display: flex; gap: var(--space-2); justify-content: flex-end; }
	.sj-qs-dialog-text { margin: 0 0 var(--space-2); overflow-wrap: anywhere; }
	.sj-qs-page :global(.sj-btn),
	.sj-qs-page :global(.sj-input),
	.sj-qs-page :global(.sj-select) { min-height: var(--touch-target-min); }
	.sj-qs-page :global(.sj-btn) { min-width: var(--touch-target-min); }
	.sj-qs-page :global(.sj-dialog__close) { min-width: var(--touch-target-min); min-height: var(--touch-target-min); }
</style>
