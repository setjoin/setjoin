<svelte:options runes={true} />
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Card, Button, Input, Textarea, Dialog, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { emailTemplateList, emailTemplateSet, emailTemplateDelete } from '$lib/jmap/emailTemplates';
	import type { EmailTemplate } from '$lib/types/jmap';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	type SavePayload = { name: string; subject: string; bodyHtml: string };
	type SwitchPrompt = { run: () => void; trigger: HTMLElement | null; restoreFocus?: boolean };
	type ReplacePrompt = { existing: EmailTemplate; payload: SavePayload; trigger: HTMLElement | null };
	type DeletePrompt = { template: EmailTemplate; trigger: HTMLElement | null };

	let templates = $state<EmailTemplate[]>([]);
	let loading = $state(true);
	let loaded = $state(false);
	let loadError = $state('');
	let editing = $state<EmailTemplate | null>(null);
	let baseline = $state<EmailTemplate | null>(null);
	let saving = $state(false);
	let formError = $state('');
	let removedNotice = $state('');
	let deleting = $state(false);
	let deleteError = $state('');
	let switchPrompt = $state<SwitchPrompt | null>(null);
	let replacePrompt = $state<ReplacePrompt | null>(null);
	let deletePrompt = $state<DeletePrompt | null>(null);

	let loadSeq = 0;
	let editorEpoch = 0;
	let disposed = false;

	const dirty = $derived(
		editing !== null &&
			baseline !== null &&
			(editing.name !== baseline.name ||
				editing.subject !== baseline.subject ||
				editing.bodyHtml !== baseline.bodyHtml)
	);
	const unsavedGuard = useUnsavedGuard(() => dirty);
	const canSave = $derived(loaded && !loading && !loadError && !saving && !deleting);

	function isDeleteConfirmed(value: unknown, id: string): boolean {
		if (!value || typeof value !== 'object') return false;
		const receipt = value as Record<string, unknown>;
		return receipt.deleted === true &&
			(typeof receipt.id === 'string' || Number.isSafeInteger(receipt.id)) &&
			String(receipt.id) === id;
	}

	function asTemplateRow(value: unknown): EmailTemplate | null {
		if (!value || typeof value !== 'object') return null;
		const row = value as Record<string, unknown>;
		if (
			(typeof row.id === 'string' ? !row.id.trim() : !Number.isSafeInteger(row.id)) ||
			typeof row.name !== 'string' ||
			typeof row.subject !== 'string' ||
			typeof row.bodyHtml !== 'string'
		) {
			return null;
		}
		return {
			id: String(row.id),
			name: row.name,
			subject: row.subject,
			bodyHtml: row.bodyHtml,
		};
	}

	function closeEditor() {
		editorEpoch += 1;
		editing = null;
		baseline = null;
		formError = '';
		removedNotice = '';
	}

	async function restoreFocus(trigger: HTMLElement | null) {
		await tick();
		if (trigger?.isConnected) {
			trigger.focus();
		}
	}

	async function focusAfterDelete(trigger: HTMLElement | null) {
		await tick();
		if (trigger?.isConnected) {
			trigger.focus();
			return;
		}
		const fallback = document.querySelector<HTMLElement>('[data-testid="tpl-new-btn"]');
		fallback?.focus();
	}

	async function load() {
		const seq = ++loadSeq;
		loading = true;
		loadError = '';
		try {
			const rows = await emailTemplateList();
			if (disposed || seq !== loadSeq) return;
			if (!Array.isArray(rows)) throw new Error('Invalid template list');
			const ids = new SvelteSet<string>();
			const verified: EmailTemplate[] = [];
			for (const row of rows) {
				const template = asTemplateRow(row);
				if (!template || ids.has(template.id)) throw new Error('Invalid template record');
				ids.add(template.id);
				verified.push(template);
			}
			templates = verified;
			const editingId = editing?.id ?? '';
			if (editing && editingId !== '' && !ids.has(editingId)) {
				if (dirty) {
					// The record vanished server-side while the user had unsaved
					// edits: keep the draft open and warn instead of discarding it.
					removedNotice = t('templates.removed_while_editing');
				} else {
					closeEditor();
				}
			} else {
				removedNotice = '';
			}
			loaded = true;
		} catch {
			if (disposed || seq !== loadSeq) return;
			loadError = t('templates.load_failed');
		} finally {
			if (!disposed && seq === loadSeq) loading = false;
		}
	}

	onMount(() => {
		void load();
		return () => {
			disposed = true;
			loadSeq += 1;
			editorEpoch += 1;
		};
	});

	function applySavedRow(row: EmailTemplate) {
		const idIndex = templates.findIndex((tpl) => tpl.id === row.id);
		if (idIndex >= 0) {
			templates = templates.map((tpl, i) => (i === idIndex ? row : tpl));
			return;
		}
		const nameIndex = templates.findIndex((tpl) => tpl.name === row.name);
		if (nameIndex >= 0) {
			templates = templates.map((tpl, i) => (i === nameIndex ? row : tpl));
			return;
		}
		templates = [...templates, row];
	}

	function beginNew() {
		editorEpoch += 1;
		formError = '';
		removedNotice = '';
		const draft: EmailTemplate = { id: '', name: '', subject: '', bodyHtml: '' };
		editing = draft;
		baseline = { ...draft };
	}

	function beginEdit(tpl: EmailTemplate) {
		editorEpoch += 1;
		formError = '';
		removedNotice = '';
		const draft = { ...tpl };
		editing = draft;
		baseline = { ...draft };
	}

	function requestSwitch(run: () => void, trigger: HTMLElement | null) {
		if (saving || deleting || switchPrompt) return;
		if (dirty) {
			switchPrompt = { run, trigger };
			return;
		}
		run();
	}

	function startNew(trigger: HTMLElement | null) {
		if (saving || deleting || deletePrompt || replacePrompt || switchPrompt) return;
		requestSwitch(beginNew, trigger);
	}

	function startEdit(tpl: EmailTemplate, trigger: HTMLElement | null) {
		if (!canSave || deletePrompt || replacePrompt || switchPrompt) return;
		requestSwitch(() => beginEdit(tpl), trigger);
	}

	function staySwitch() {
		const pending = switchPrompt;
		if (!pending) return;
		switchPrompt = null;
		void restoreFocus(pending.trigger);
	}

	async function discardSwitch() {
		const pending = switchPrompt;
		if (!pending) return;
		switchPrompt = null;
		pending.run();
		await tick();
		if (pending.restoreFocus !== false && pending.trigger?.isConnected) pending.trigger.focus();
	}

	function requestCancel(event: MouseEvent) {
		if (saving || deleting || deletePrompt || replacePrompt || switchPrompt) return;
		requestSwitch(closeEditor, event.currentTarget as HTMLElement);
	}

	function requestSave(trigger: HTMLElement | null) {
		if (!editing || !canSave || switchPrompt || replacePrompt || deletePrompt) return;
		formError = '';
		const name = editing.name.trim();
		if (!name) {
			formError = t('templates.name_required');
			return;
		}
		const payload: SavePayload = { name, subject: editing.subject, bodyHtml: editing.bodyHtml };
		const matches = templates.filter((tpl) => tpl.name === name);
		if (matches.length > 1) {
			formError = t('templates.save_failed', { name });
			return;
		}
		const existing = matches[0];
		if (existing && existing.id !== editing.id) {
			replacePrompt = { existing: { ...existing }, payload, trigger };
			return;
		}
		void performSave(payload);
	}

	async function performSave(payload: SavePayload) {
		if (!canSave) return;
		const epoch = editorEpoch;
		// Capture the draft exactly as submitted so an edit arriving mid-save is
		// not mistaken for the state the server just persisted.
		const submittedSnapshot: SavePayload = editing
			? { name: editing.name, subject: editing.subject, bodyHtml: editing.bodyHtml }
			: { ...payload };
		saving = true;
		formError = '';
		try {
			// bodyHtml is stored verbatim; sanitization happens when inserted in Compose.
			const created: unknown = await emailTemplateSet(payload.name, payload.subject, payload.bodyHtml);
			if (disposed) return;
			const createdRow = asTemplateRow(created);
			const savedRow = createdRow && createdRow.name === payload.name ? createdRow : null;
			if (savedRow) {
				applySavedRow(savedRow);
			}
			let keepDraft = false;
			if (editorEpoch === epoch) {
				const unchanged =
					editing !== null &&
					editing.name === submittedSnapshot.name &&
					editing.subject === submittedSnapshot.subject &&
					editing.bodyHtml === submittedSnapshot.bodyHtml;
				if (unchanged) {
					closeEditor();
				} else if (editing) {
					// Edits made while the save was in flight win: keep the newer
					// draft open and dirty against the snapshot the server stored,
					// and adopt the saved row id so a follow-up save updates it.
					keepDraft = true;
					if (savedRow) editing.id = savedRow.id;
					baseline = {
						id: savedRow?.id ?? editing.id,
						name: submittedSnapshot.name,
						subject: submittedSnapshot.subject,
						bodyHtml: submittedSnapshot.bodyHtml,
					};
				}
			}
			await load();
			if (disposed) return;
			if (keepDraft && editorEpoch === epoch && editing) {
				if (editing.id === '') {
					const reloaded = templates.find((tpl) => tpl.name === payload.name);
					if (reloaded) editing.id = reloaded.id;
				}
				if (baseline && baseline.id !== editing.id) {
					baseline = { ...baseline, id: editing.id };
				}
			}
			showToast(t('templates.saved', { name: payload.name }));
		} catch {
			if (disposed) return;
			if (editorEpoch === epoch) {
				formError = t('templates.save_failed', { name: payload.name });
			} else {
				showToast(t('templates.save_failed', { name: payload.name }));
			}
		} finally {
			saving = false;
		}
	}

	function confirmReplace() {
		const pending = replacePrompt;
		if (!pending || saving || deleting) return;
		if (!editing || editing.name.trim() !== pending.payload.name ||
			editing.subject !== pending.payload.subject || editing.bodyHtml !== pending.payload.bodyHtml) {
			cancelReplace();
			return;
		}
		replacePrompt = null;
		void performSave(pending.payload);
	}

	function cancelReplace() {
		const pending = replacePrompt;
		if (!pending) return;
		replacePrompt = null;
		void restoreFocus(pending.trigger);
	}

	function openDeletePrompt(tpl: EmailTemplate, trigger: HTMLElement | null) {
		deleteError = '';
		deletePrompt = { template: { ...tpl }, trigger };
	}

	function startDelete(tpl: EmailTemplate, trigger: HTMLElement | null) {
		if (!canSave || deletePrompt || switchPrompt || replacePrompt) return;
		if (dirty && editing && editing.id === tpl.id) {
			switchPrompt = {
				run: () => {
					closeEditor();
					openDeletePrompt(tpl, trigger);
				},
				trigger,
				restoreFocus: false,
			};
			return;
		}
		openDeletePrompt(tpl, trigger);
	}

	function cancelDelete() {
		const pending = deletePrompt;
		if (!pending || deleting || saving) return;
		deletePrompt = null;
		deleteError = '';
		void restoreFocus(pending.trigger);
	}

	async function confirmDelete() {
		const pending = deletePrompt;
		if (!pending || deleting || saving) return;
		deleting = true;
		deleteError = '';
		const target = pending.template;
		const trigger = pending.trigger;
		try {
			const receipt: unknown = await emailTemplateDelete(target.id);
			if (disposed) return;
			if (!isDeleteConfirmed(receipt, target.id)) {
				deleteError = t('templates.delete_failed', { name: target.name });
				showToast(deleteError);
				return;
			}
			deletePrompt = null;
			if (editing && editing.id === target.id) closeEditor();
			templates = templates.filter((tpl) => tpl.id !== target.id);
			await load();
			if (disposed) return;
			deleting = false;
			await focusAfterDelete(trigger);
			if (disposed) return;
			showToast(t('templates.deleted', { name: target.name }));
		} catch {
			if (disposed) return;
			deleteError = t('templates.delete_failed', { name: target.name });
			showToast(deleteError);
		} finally {
			deleting = false;
		}
	}
</script>

<div class="sj-tpl-page">
	<Card title={t('templates.title')} headingLevel={1}>
		{#snippet actions()}
			<Button
				size="sm"
				variant="primary"
				data-testid="tpl-new-btn"
				disabled={saving || deleting}
				onclick={(event) => startNew(event.currentTarget)}
			>
				<Icon name="Plus" size={14} />{t('templates.new')}
			</Button>
		{/snippet}
		{#snippet children()}
			<p class="sj-tpl-subtitle">{t('templates.subtitle')}</p>

			{#if loading && !loaded}
				<p class="sj-tpl-loading" role="status">{t('templates.loading')}</p>
			{:else if !loaded}
				{#if loadError}
					<div class="sj-tpl-load-error" role="alert">
						<p>{loadError}</p>
						<Button size="sm" variant="secondary" onclick={() => void load()}>{t('templates.retry')}</Button>
					</div>
				{/if}
			{:else}
				{#if loadError}
					<div class="sj-tpl-load-error" role="alert">
						<p>{loadError}</p>
						<Button size="sm" variant="secondary" onclick={() => void load()}>{t('templates.retry')}</Button>
					</div>
				{/if}
				{#if templates.length === 0}
					{#if loaded && !loading && !loadError}
						<p class="sj-tpl-empty">{t('templates.empty')}</p>
					{/if}
				{:else}
					<ul class="sj-tpl-list">
						{#each templates as tpl (tpl.id)}
							<li class="sj-tpl-row">
								<Icon name="FileText" size={16} strokeWidth={1.75} />
								<span class="sj-tpl-name">{tpl.name}</span>
								<span class="sj-tpl-id">{tpl.id}</span>
								<span class="sj-tpl-summary">{tpl.subject}</span>
								<Button
									size="sm"
									variant="ghost"
									disabled={!canSave}
									onclick={(event) => startEdit(tpl, event.currentTarget)}
								>
									{t('templates.edit')}
								</Button>
								<Button
									size="sm"
									variant="ghost"
									class="sj-tpl-delete-btn"
									data-testid={`tpl-delete-${tpl.id}`}
									disabled={!canSave}
									aria-label={`${t('templates.delete')} ${tpl.name} (${tpl.id})`}
									onclick={(event) => startDelete(tpl, event.currentTarget)}
								>
									<Icon name="Trash2" size={14} />
								</Button>
							</li>
						{/each}
					</ul>
				{/if}
			{/if}

			{#if editing}
				<div class="sj-tpl-editor">
					{#if removedNotice}
						<p class="sj-tpl-warning" role="status">{removedNotice}</p>
					{/if}
					<fieldset class="sj-tpl-editor-fields" disabled={saving || deleting}>
						<Input label={t('templates.name')} placeholder={t('templates.name_placeholder')} bind:value={editing.name} />
						<Input label={t('templates.subject')} placeholder={t('templates.subject_placeholder')} bind:value={editing.subject} />
						<Textarea label={t('templates.body')} rows={6} placeholder={t('templates.body_placeholder')} bind:value={editing.bodyHtml} />
					</fieldset>

					{#if formError}
						<p class="sj-tpl-error" role="alert">{formError}</p>
					{/if}

					<div class="sj-tpl-editor-actions">
						<Button size="sm" variant="ghost" disabled={saving || deleting} onclick={requestCancel}>{t('templates.cancel')}</Button>
						<Button size="sm" variant="primary" data-testid="tpl-save-btn" disabled={!canSave} onclick={(event) => requestSave(event.currentTarget)}>
							{t('templates.save')}
						</Button>
					</div>
				</div>
			{/if}
		{/snippet}
	</Card>

	{#if switchPrompt}
		<Dialog open title={t('templates.unsaved_title')} onClose={staySwitch}>
			{#snippet children()}
				<p>{t('templates.unsaved_message')}</p>
			{/snippet}
			{#snippet footer()}
				<Button size="sm" variant="primary" onclick={staySwitch}>{t('templates.stay')}</Button>
				<Button size="sm" variant="danger" onclick={discardSwitch}>{t('templates.discard')}</Button>
			{/snippet}
		</Dialog>
	{/if}

	{#if replacePrompt}
		{@const existing = replacePrompt.existing}
		<Dialog open title={t('templates.replace_title')} onClose={cancelReplace}>
			{#snippet children()}
				<p>{t('templates.replace_warning')}</p>
				<div class="sj-tpl-confirm-record">
					<span class="sj-tpl-confirm-name">{existing.name}</span>
					<span class="sj-tpl-confirm-id">{existing.id}</span>
				</div>
			{/snippet}
			{#snippet footer()}
				<Button size="sm" variant="ghost" onclick={cancelReplace}>{t('templates.cancel')}</Button>
				<Button size="sm" variant="primary" onclick={confirmReplace}>{t('templates.replace')}</Button>
			{/snippet}
		</Dialog>
	{/if}

	{#if deletePrompt}
		{@const target = deletePrompt.template}
		<Dialog open title={t('templates.delete')} onClose={cancelDelete}>
			{#snippet children()}
				<p>{t('templates.delete_warning')}</p>
				<div class="sj-tpl-confirm-record">
					<span class="sj-tpl-confirm-name">{target.name}</span>
					<span class="sj-tpl-confirm-id">{target.id}</span>
				</div>
				{#if deleteError}
					<p class="sj-tpl-error" role="alert">{deleteError}</p>
				{/if}
			{/snippet}
			{#snippet footer()}
				<Button size="sm" variant="ghost" disabled={deleting || saving} onclick={cancelDelete}>{t('templates.cancel')}</Button>
				<Button size="sm" variant="danger" disabled={deleting || saving} onclick={confirmDelete}>{t('templates.delete')}</Button>
			{/snippet}
		</Dialog>
	{/if}

	<UnsavedGuardDialog guard={unsavedGuard} />
</div>

<style>
	.sj-tpl-page { max-width: 720px; margin: 0 auto; padding: var(--space-6) clamp(var(--space-3), 3vw, var(--space-6)); }
	.sj-tpl-subtitle { font-size: var(--text-sm); color: var(--text-secondary); margin: 0 0 var(--space-4); }
	.sj-tpl-loading { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-tpl-load-error { display: flex; flex-direction: column; align-items: flex-start; gap: var(--space-3); margin-bottom: var(--space-3); padding: var(--space-3); border: 1px solid var(--danger-solid); border-radius: var(--radius-md); }
	.sj-tpl-load-error p { margin: 0; font-size: var(--text-sm); color: var(--danger-solid); }
	.sj-tpl-empty { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-tpl-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--space-2); }
	.sj-tpl-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); padding: calc(var(--space-2) + var(--space-0-5)) var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-md); }
	.sj-tpl-name { min-width: 0; overflow-wrap: anywhere; font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); }
	.sj-tpl-id { flex: none; font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-caption); }
	.sj-tpl-summary { flex: 1; min-width: 0; font-size: var(--text-xs); color: var(--text-caption); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.sj-tpl-editor { margin-top: var(--space-4); display: flex; flex-direction: column; gap: var(--space-3); border-top: 1px solid var(--border-subtle); padding-top: var(--space-4); }
	.sj-tpl-editor-fields { border: 0; margin: 0; padding: 0; min-width: 0; display: flex; flex-direction: column; gap: var(--space-3); }
	.sj-tpl-warning { margin: 0; padding: var(--space-2) var(--space-3); border: 1px solid var(--warning-solid); border-radius: var(--radius-sm); background: var(--warning-bg); color: var(--warning-fg); font-size: var(--text-sm); line-height: var(--leading-normal); overflow-wrap: anywhere; }
	.sj-tpl-error { font-size: var(--text-sm); color: var(--danger-solid); margin: 0; }
	.sj-tpl-editor-actions { display: flex; gap: var(--space-2); justify-content: flex-end; }
	.sj-tpl-confirm-record { display: flex; flex-direction: column; gap: var(--space-1); margin: var(--space-3) 0 0; padding: var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); background: var(--surface-hover); }
	.sj-tpl-confirm-name { font-size: var(--text-sm); font-weight: var(--weight-semibold); color: var(--text-primary); overflow-wrap: anywhere; }
	.sj-tpl-confirm-id { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-caption); overflow-wrap: anywhere; }
	.sj-tpl-row :global(.sj-tpl-delete-btn) { min-width: var(--touch-target-min); min-height: var(--touch-target-min); padding: 0; }

	@media (pointer: coarse) {
		.sj-tpl-page :global(.sj-btn),
		.sj-tpl-page :global(.sj-input) { min-height: var(--touch-target-min); }
	}
</style>
