<svelte:options runes={true} />
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { Card, Button, Input, Select, Dialog, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { locale, t } from '$lib/i18n';
	import { messages } from './copy';
	import {
		actionRole, actionTypes, actionValue, limits, moveItem, requiresConfirmation,
		targetKeys, validateDraft, validList, type ActionType
	} from './quickSteps';
	import { listQuickSteps, saveQuickStep, deleteQuickStep } from '$lib/jmap/quicksteps';
	import type { QuickStep, QuickStepAction } from '$lib/types/jmap';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	let { current }: { current: () => boolean } = $props();
	const copy = $derived(messages[$locale]);
	const ICON_CHOICES = ['Zap', 'FileText', 'Archive', 'Flag', 'Forward', 'Folder', 'CheckSquare'] as const;
	function knownIcon(value: string) {
		return ICON_CHOICES.find(icon => icon === value);
	}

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
	const staleList = $derived(!!loadError || !!reconcileError || (loaded && loading));
	let pendingNotice = $state('');
	let editing = $state<QuickStep | null>(null);
	let draftBaseline = $state('');
	let saving = $state(false);
	let formError = $state('');
	let showIssues = $state(false);
	const issue = $derived(showIssues && editing ? validateDraft(editing, steps) : null);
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
	type Review = { snapshot: string; name: string; recipients: string[] };
	let review = $state.raw<Review | null>(null);
	let editor = $state<HTMLDivElement>();
	function expired() {
		return disposed || !current();
	}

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
	const unsavedGuard = useUnsavedGuard(() => !expired() && dirty);
	function applySteps(list: QuickStep[]) {
		if (!validList(list)) {
			loadError = pendingNotice ? `${pendingNotice} ${copy.invalidList}` : copy.invalidList;
			return false;
		}
		steps = list.map(cloneStep);
		return true;
	}

	async function load() {
		if (expired()) return;
		const seq = ++loadSeq;
		loading = true;
		loadError = '';
		reconcileError = '';
		verifyTarget = null;
		try {
			const list = await listQuickSteps();
			if (expired() || seq !== loadSeq) return;
			if (!applySteps(list)) return;
			loaded = true;
			pendingNotice = '';
		} catch {
			if (expired() || seq !== loadSeq) return;
			loadError = pendingNotice
				? `${pendingNotice} ${t('quickSteps.refresh_failed')}`
				: t('quickSteps.load_failed');
		} finally {
			if (!expired() && seq === loadSeq) loading = false;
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
			if (expired() || seq !== loadSeq) return false;
			if (!applySteps(next)) {
				verifyTarget = target ?? null;
				pendingNotice = confirmedNotice;
				if (confirmedNotice) loadError = `${confirmedNotice} ${copy.invalidList}`;
				return false;
			}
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
			if (expired() || seq !== loadSeq) return false;
			if (confirmedNotice) pendingNotice = confirmedNotice;
			if (target) verifyTarget = target;
			else verifyTarget = null;
			const failure = target ? t('quickSteps.reconcile_failed') : t('quickSteps.refresh_failed');
			loadError = pendingNotice ? `${pendingNotice} ${failure}` : failure;
			return false;
		} finally {
			if (!expired() && seq === loadSeq) loading = false;
		}
	}

	async function retryLoad() {
		if (expired()) return;
		if (verifyTarget) {
			await refreshAfterChange(verifyTarget, pendingNotice);
		} else {
			await load();
		}
	}

	function setEditing(next: QuickStep) {
		review = null;
		showIssues = false;
		editorEpoch += 1;
		formError = '';
		editing = next;
		draftBaseline = serializeDraft(next);
		void focusField('input', editorEpoch);
	}
	async function focusField(selector: string, epoch: number) {
		await tick();
		if (!expired() && epoch === editorEpoch) editor?.querySelector<HTMLElement>(selector)?.focus();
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
		if (steps.length >= limits.steps) return;
		if (expired() || saving || review !== null || deletingId !== null) return;
		if (dirty) {
			pendingTrigger = e.currentTarget as HTMLElement;
			pendingIntent = { kind: 'new' };
			return;
		}
		startNew();
	}
	function requestEdit(s: QuickStep, e: MouseEvent) {
		if (expired() || staleList || saving || review !== null || deletingId !== null) return;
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
		if (expired() || !intent) return;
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
		if (intent.kind === 'cancel') trigger?.focus();
	}
	function clearEditing() {
		review = null;
		editorEpoch += 1;
		editing = null;
		draftBaseline = '';
		formError = '';
	}
	function requestCancel(e: MouseEvent) {
		if (expired() || saving || review !== null || deletingId !== null) return;
		if (dirty) {
			pendingTrigger = e.currentTarget as HTMLElement;
			pendingIntent = { kind: 'cancel' };
			return;
		}
		clearEditing();
	}

	function addAction() {
		if (!editing || editing.actions.length >= limits.actions) return;
		editing.actions = [...editing.actions, { type: 'mark_read' }];
		void focusField(`[data-index="${editing.actions.length - 1}"] select`, editorEpoch);
	}
	function removeAction(i: number) {
		if (!editing) return;
		editing.actions = editing.actions.filter((_, idx) => idx !== i);
		const next = Math.min(i, editing.actions.length - 1);
		void focusField(next < 0 ? '[data-testid="qs-add-action"]' : `[data-index="${next}"] select`, editorEpoch);
	}
	async function moveAction(index: number, delta: -1 | 1) {
		if (!editing || expired() || saving || deletingId !== null) return;
		editing.actions = moveItem(editing.actions, index, delta);
		await tick();
		if (!editor || expired()) return;
		const row = editor.querySelector<HTMLElement>(`[data-index="${index + delta}"]`);
		const button = row?.querySelector<HTMLButtonElement>(`[data-move="${delta}"]:enabled`)
			?? row?.querySelector<HTMLButtonElement>('[data-move]:enabled');
		button?.focus();
	}
	function changeActionType(action: QuickStepAction, value: string) {
		const type = actionTypes.find(option => option === value);
		if (type && type !== action.type) {
			action.type = type;
			action.params = {};
		}
	}
	function changeActionValue(action: QuickStepAction, value: string) {
		const key = targetKeys[action.type];
		if (key) action.params = { [key]: value };
	}
	function actionLabel(type: ActionType): string {
		return t(`quickSteps.action.${type}`);
	}
	function targetKey(type: ActionType): string | null {
		return targetKeys[type];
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
	async function save(approved?: Review) {
		const draft = editing;
		if (expired() || !draft || saving || deletingId !== null || deleteTarget || staleList) return;
		if ((approved ?? null) !== review) return;
		const submittedSnapshot = serializeDraft(draft);
		review = null;
		if (approved && approved.snapshot !== submittedSnapshot) return;
		formError = '';
		showIssues = true;
		if (issue) return;
		const name = draft.name.trim();
		if (requiresConfirmation(draft.actions) && approved === undefined) {
			if (pendingIntent) return;
			review = {
				name, snapshot: submittedSnapshot,
				recipients: draft.actions.filter(action => action.type === 'forward_to').map(action => actionValue(action).trim())
			};
			return;
		}
		const submittedEpoch = editorEpoch;
		const draftId = draft.id;
		const savedNotice = t('quickSteps.saved', { name });
		const request = {
			id: draftId || undefined,
			name,
			icon: draft.icon || 'Zap',
			actions: cloneActions(draft.actions).map(action => {
				const key = targetKeys[action.type];
				return key && actionValue(action).trim()
					? { type: action.type, params: { [key]: actionValue(action).trim() } }
					: action;
			}),
		};
		saving = true;
		try {
			const savedId = await saveQuickStep(request);
			if (expired() || submittedEpoch !== editorEpoch) return;
			if (!draftId && (typeof savedId !== 'string' || !savedId.trim())) {
				formError = copy.saveFailed(name);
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
			if (expired()) return;
			if (refreshed) showToast(savedNotice);
		} catch {
			if (expired() || submittedEpoch !== editorEpoch) return;
			formError = copy.saveFailed(name);
		} finally {
			if (!expired()) saving = false;
		}
	}

	function openDeleteDialog(s: QuickStep, trigger: HTMLElement | null) {
		deleteTarget = s;
		deleteTrigger = trigger;
		deleteError = '';
	}
	function openDelete(s: QuickStep, e: MouseEvent) {
		if (expired() || staleList || saving || review !== null || deletingId !== null) return;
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
		if (expired() || !target || deletingId) return;
		deletingId = target.id;
		deleteError = '';
		const deletedNotice = t('quickSteps.deleted', { name: target.name });
		try {
			await deleteQuickStep(target.id);
			if (expired()) return;
			if (editing && editing.id === target.id) clearEditing();
			deleteTarget = null;
			deleteTrigger = null;
			const refreshed = await refreshAfterChange(target, deletedNotice);
			if (expired()) return;
			deletingId = null;
			await focusNewButton();
			if (expired()) return;
			if (refreshed && !verifyTarget) showToast(deletedNotice);
		} catch {
			if (expired()) return;
			deleteError = t('quickSteps.delete_failed', { name: target.name });
		} finally {
			deletingId = null;
		}
	}

	async function focusNewButton() {
		await tick();
		if (expired()) return;
		document.querySelector<HTMLElement>('[data-testid="qs-new-btn"]')?.focus();
	}

	function summaryPart(a: QuickStepAction): string {
		const label = actionLabel(a.type);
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

<div class="sj-qs-builder">
	<Card title={t('quickSteps.title')} headingLevel={1}>
		{#snippet actions()}
			<Button size="sm" variant="primary" data-testid="qs-new-btn" disabled={steps.length >= limits.steps || saving || deletingId !== null} onclick={requestNew}>
				<Icon name="Plus" size={14} />{t('quickSteps.new')}
			</Button>
		{/snippet}
		{#snippet children()}
			<p class="sj-qs-subtitle">{t('quickSteps.subtitle')}</p>
			{#if steps.length >= limits.steps}
				<p class="sj-qs-note">{copy.stepLimit}</p>
			{/if}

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
								<Icon name={knownIcon(s.icon) ?? 'Zap'} size={16} strokeWidth={1.75} />
								<span class="sj-qs-name">{s.name}</span>
								<span class="sj-qs-summary">{summary(s)}</span>
								<div class="sj-qs-row-actions">
									<Button
										size="sm"
										variant="ghost"
										disabled={staleList || saving || deletingId !== null}
										onclick={(e) => requestEdit(s, e)}
									>
										{t('quickSteps.edit')}
									</Button>
									<Button
										size="sm"
										variant="ghost"
										data-testid={`qs-delete-${s.id}`}
										disabled={staleList || saving || deletingId !== null}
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
				<div class="sj-qs-editor" bind:this={editor}>
					<fieldset class="sj-qs-editor-fields" disabled={saving || deletingId !== null || review !== null}>
						<Input label={t('quickSteps.name')} placeholder={t('quickSteps.name_placeholder')} maxlength={limits.name} bind:value={editing.name} />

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
										<Icon name={icon} size={16} strokeWidth={1.75} />
										<span>{t(`quickSteps.icon.${icon}`)}</span>
									</label>
								{/each}
							</div>
							{#if editing.icon && !knownIcon(editing.icon)}
								<p class="sj-qs-note">{t('quickSteps.legacy_icon')} {editing.icon}</p>
							{/if}
						</fieldset>

						<div class="sj-qs-actions">
							<span class="sj-qs-actions-label">{t('quickSteps.actions')}</span>
							{#each editing.actions as a, i (a)}
								<div class="sj-qs-action-row" data-index={i}>
									<Select
										label={actionControlLabel(a, i + 1)}
										value={a.type}
										onchange={(e) => changeActionType(a, e.currentTarget.value)}
										options={actionTypes.map((ty) => ({ value: ty, label: actionLabel(ty) }))}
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
											maxlength={limits.target}
											value={actionValue(a)}
											oninput={(e) => changeActionValue(a, e.currentTarget.value)}
										/>
									{/if}
									<div class="sj-qs-row-actions">
										<Button size="sm" variant="ghost" data-move="-1"
											aria-label={copy.up(actionControlLabel(a, i + 1))}
											disabled={i === 0} onclick={() => moveAction(i, -1)}>
											<Icon name="ChevronUp" size={16} />
										</Button>
										<Button size="sm" variant="ghost" data-move="1"
											aria-label={copy.down(actionControlLabel(a, i + 1))}
											disabled={i === editing.actions.length - 1} onclick={() => moveAction(i, 1)}>
											<Icon name="ChevronDown" size={16} />
										</Button>
										<Button size="sm" variant="ghost" data-testid={`qs-remove-action-${i}`}
											aria-label={removeActionLabel(a, i + 1)} onclick={() => removeAction(i)}>
											<Icon name="X" size={14} />
										</Button>
									</div>
								</div>
							{/each}
							<Button size="sm" variant="ghost" data-testid="qs-add-action" disabled={editing.actions.length >= limits.actions} onclick={addAction}>
								<Icon name="Plus" size={14} />{t('quickSteps.add_action')} <span aria-hidden="true">{editing.actions.length}/{limits.actions}</span>
							</Button>
							{#if editing.actions.length >= limits.actions}
								<p class="sj-qs-note">{copy.actionLimit}</p>
							{/if}
						</div>
					</fieldset>

					{#if issue}
						<p class="sj-qs-error" role="alert">
							{#if 'position' in issue}{t('quickSteps.action')} {issue.position} · {/if}{copy[issue.code]}
						</p>
					{:else if formError}
						<p class="sj-qs-error" role="alert">{formError}</p>
					{/if}

					<div class="sj-qs-editor-actions">
						<Button size="sm" variant="ghost" disabled={saving || deletingId !== null} onclick={requestCancel}>{t('quickSteps.cancel')}</Button>
						<Button size="sm" variant="primary" data-testid="qs-save-btn" disabled={saving || deletingId !== null || staleList} onclick={() => save()}>
							{t('quickSteps.save')}
						</Button>
					</div>
				</div>
			{/if}
		{/snippet}
	</Card>

	{#each review ? [review] : [] as decision (decision)}
		{@const cancelReview = () => { if (review === decision) review = null; }}
		<Dialog open title={copy.review} onClose={cancelReview}>
			{#snippet children()}
				<p class="sj-qs-dialog-text"><strong>{decision.name}</strong></p>
				<p class="sj-qs-dialog-text">{copy.reviewHint}</p>
				<ul>
					{#each decision.recipients as address (address)}
						<li class="sj-qs-dialog-text"><bdi>{address}</bdi></li>
					{/each}
				</ul>
			{/snippet}
			{#snippet footer()}
				<Button variant="ghost" onclick={cancelReview}>{t('quickSteps.cancel')}</Button>
				<Button variant="primary" onclick={() => save(decision)}>{copy.approve}</Button>
			{/snippet}
		</Dialog>
	{/each}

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
				{pendingIntent?.kind === 'delete' ? copy.discardDelete : copy.discard}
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
	.sj-qs-subtitle { font-size: var(--text-sm); color: var(--text-secondary); margin: 0 0 var(--space-4); }
	.sj-qs-status { display: flex; flex-direction: column; align-items: flex-start; gap: var(--space-3); font-size: var(--text-sm); color: var(--text-secondary); margin: 0 0 var(--space-4); }
	.sj-qs-status p { margin: 0; }
	.sj-qs-status--error { color: var(--danger-fg); }
	.sj-qs-empty { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-qs-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--space-2); }
	.sj-qs-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); padding: calc(var(--space-2) + var(--space-0-5)) var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-md); }
	.sj-qs-name { font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); overflow-wrap: anywhere; }
	.sj-qs-summary { flex: 1 1 calc(var(--space-12) * 4 + var(--space-6) + var(--space-1)); min-width: 0; font-size: var(--text-sm); color: var(--text-secondary); white-space: normal; overflow-wrap: anywhere; }
	.sj-qs-row-actions { display: flex; align-items: center; gap: var(--space-2); margin-left: auto; }
	.sj-qs-editor { margin-top: var(--space-4); display: flex; flex-direction: column; gap: var(--space-3); border-top: 1px solid var(--border-subtle); padding-top: var(--space-4); }
	.sj-qs-editor-fields { border: 0; margin: 0; padding: 0; min-width: 0; display: flex; flex-direction: column; gap: var(--space-3); }
	.sj-qs-icon-group { border: 0; margin: 0; padding: 0; min-width: 0; }
	.sj-qs-icon-options { display: flex; flex-wrap: wrap; gap: var(--space-2); margin-top: var(--space-2); }
	.sj-qs-icon-option { display: inline-flex; max-width: 100%; align-items: center; gap: var(--space-2); min-height: var(--touch-target-min); padding: 0 var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); cursor: pointer; color: var(--text-primary); background: var(--surface-card); }
	.sj-qs-icon-option input { flex-shrink: 0; width: var(--space-4); height: var(--space-4); accent-color: var(--accent); }
	.sj-qs-icon-option input:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
	.sj-qs-icon-option:has(input:checked) { border-color: var(--accent); }
	.sj-qs-actions { display: flex; flex-direction: column; gap: var(--space-2); }
	.sj-qs-actions-label { font-size: var(--text-sm); font-weight: var(--weight-semibold); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-secondary); }
	.sj-qs-action-row { display: flex; flex-wrap: wrap; align-items: flex-end; gap: var(--space-2); }
	.sj-qs-action-row :global(.sj-select-wrap), .sj-qs-action-row :global(.sj-field) { flex: 1 1 calc(var(--space-16) * 2 + var(--space-12) + var(--space-1)); min-width: 0; }
	.sj-qs-role-note { flex: 1 1 100%; }
	.sj-qs-note { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; overflow-wrap: anywhere; }
	.sj-qs-error { font-size: var(--text-sm); color: var(--danger-fg); margin: 0; }
	.sj-qs-editor-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); justify-content: flex-end; }
	.sj-qs-dialog-text { margin: 0 0 var(--space-2); overflow-wrap: anywhere; }
</style>
