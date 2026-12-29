<svelte:options runes={true} />
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Card, Button, Input, Textarea, Dialog, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { createSettingsResource } from '$lib/composables/settings-resource.svelte';
	import { authedBootstrap } from '$lib/composables/authed-bootstrap.svelte';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	type Role = 'new' | 'reply' | 'both' | 'none';
	type Sig = {
		id: number; alias_email: string; signature_html: string;
		signature_text: string; default_for: Role;
	};
	type DraftIntent = { kind: 'new' } | { kind: 'edit'; sig: Sig } | { kind: 'delete'; sig: Sig };

	function validSignatures(rows: Sig[] | null): boolean {
		if (!Array.isArray(rows)) return false;
		const ids = new SvelteSet<number>();
		for (const row of rows) {
			if (!row || !Number.isSafeInteger(row.id) || row.id <= 0 || ids.has(row.id)
				|| typeof row.alias_email !== 'string' || !row.alias_email.trim()
				|| typeof row.signature_text !== 'string' || typeof row.signature_html !== 'string'
				|| !['new', 'reply', 'both', 'none'].includes(row.default_for)) return false;
			ids.add(row.id);
		}
		return true;
	}

	// Load + saves run through the shared settings-resource composable, which
	// wraps the $lib/http seam (timeout/abort/401 redirect/typed errors) with
	// per-instance pending/error state, supersede protection and unmount abort.
	const sigsRes = createSettingsResource<Sig[]>({
		load: { url: '/api/settings/signatures-list', method: 'GET' },
	});
	let loadFailed = $state(false);
	const sigs = $derived(loadFailed ? [] : sigsRes.data ?? []);
	let editing = $state<Sig | null>(null);
	let originalAlias = $state('');
	let originalText = $state('');
	let loading = $state(true);
	let proven = $state(false);
	let loadSeq = 0;
	let editorEpoch = 0;
	let editError = $state('');
	let deleteTarget = $state<Sig | null>(null);
	let deleteError = $state('');
	let deleting = $state(false);
	let deleteTrigger: HTMLElement | null = null;
	let pendingDraft = $state<DraftIntent | null>(null);
	let draftTrigger: HTMLElement | null = null;
	let disposed = false;
	const unsavedGuard = useUnsavedGuard(isDirty);
	const canSave = $derived(proven && !loading && !loadFailed && !sigsRes.saving);

	async function load(signal?: AbortSignal) {
		if (disposed) return;
		const seq = ++loadSeq;
		loading = true;
		const result = await sigsRes.load(signal ? { signal } : undefined);
		if (disposed || seq !== loadSeq) return;
		loadFailed = !!sigsRes.error || !validSignatures(result);
		loading = false;
		if (loadFailed && !signal?.aborted) {
			showToast(t('settings.signatures.loadError'));
		}
	}

	// WP5: authenticated mount bootstrap — the protected list load runs only
	// after a proven session; an unproven page settles its loading state and
	// unmount aborts in-flight work (cleanup below). Retry stays behind the
	// same proven-session gate.
	authedBootstrap(
		(signal) => {
			proven = true;
			return load(signal);
		},
		{ onUnproven: () => { proven = false; loading = false; } }
	);
	onMount(() => () => {
		disposed = true;
		sigsRes.cleanup();
	});

	function retry() {
		if (!proven) return;
		void load();
	}

	function isDirty(): boolean {
		if (!editing) return false;
		return editing.alias_email !== originalAlias || editing.signature_text !== originalText;
	}

	function draftSnapshot(s: { alias_email: string; signature_text: string }): string {
		return JSON.stringify({ alias_email: s.alias_email, signature_text: s.signature_text });
	}

	function startNew() {
		editorEpoch += 1;
		editing = { id: 0, alias_email: '', signature_html: '', signature_text: '', default_for: 'none' };
		originalAlias = '';
		originalText = '';
		editError = '';
	}
	function startEdit(s: Sig) {
		editorEpoch += 1;
		editing = { ...s };
		originalAlias = s.alias_email;
		originalText = s.signature_text;
		editError = '';
	}
	function clearDraft() {
		editorEpoch += 1;
		editing = null;
		originalAlias = '';
		originalText = '';
		editError = '';
	}
	function applyDraft(intent: DraftIntent, trigger: HTMLElement | null = null) {
		pendingDraft = null;
		draftTrigger = null;
		if (intent.kind === 'new') startNew();
		else if (intent.kind === 'edit') startEdit(intent.sig);
		else {
			clearDraft();
			openDeleteDialog(intent.sig, trigger);
		}
	}
	function requestDraft(intent: DraftIntent, trigger: HTMLElement | null = null) {
		if (sigsRes.saving) return;
		if (intent.kind === 'edit' && editing?.id === intent.sig.id) return;
		if (!editing || !isDirty()) {
			applyDraft(intent);
			return;
		}
		draftTrigger = trigger;
		pendingDraft = intent;
	}
	async function cancelDraftSwitch() {
		const trigger = draftTrigger;
		draftTrigger = null;
		pendingDraft = null;
		await tick();
		if (disposed) return;
		if (trigger?.isConnected) trigger.focus();
	}
	function discardDraft() {
		const intent = pendingDraft;
		const trigger = draftTrigger;
		if (intent) applyDraft(intent, trigger);
	}
	function cancelEdit() {
		if (sigsRes.saving) return;
		clearDraft();
	}

	function escapeHTML(value: string): string {
		return value
			.replace(/&/g, '&amp;')
			.replace(/</g, '&lt;')
			.replace(/>/g, '&gt;')
			.replace(/"/g, '&quot;')
			.replace(/'/g, '&#39;');
	}
	function plainTextToHTML(text: string): string {
		return `<p>${escapeHTML(text).replace(/\r\n|\r|\n/g, '<br>')}</p>`;
	}

	function roleLabel(role: Role): string {
		if (role === 'new') return t('settings.signatures.defaultNew');
		if (role === 'reply') return t('settings.signatures.defaultReply');
		if (role === 'both') return t('settings.signatures.defaultBoth');
		return t('settings.signatures.defaultNone');
	}

	function deleteLabel(s: Sig, ambiguous: boolean): string {
		const action = t('common.delete');
		return ambiguous ? `${action} ${s.alias_email} #${s.id}` : `${action} ${s.alias_email}`;
	}

	function aliasConflict(signature: Sig): boolean {
		const alias = signature.alias_email.trim();
		return sigs.some((s) => s.id !== signature.id && s.alias_email.trim() === alias);
	}

	async function save() {
		if (!editing || !canSave) return;
		const alias = editing.alias_email.trim();
		if (!alias) {
			editError = t('settings.signatures.aliasRequired');
			return;
		}
		if (aliasConflict(editing)) {
			editError = t('settings.signatures.aliasExists');
			return;
		}
		const current = editing.id !== 0 ? sigs.find((s) => s.id === editing?.id) : undefined;
		const role = current?.default_for ?? editing.default_for;
		// Edited text replaces the stored rich HTML (T35-5); only an untouched
		// text keeps the previously formatted version.
		const textChanged = editing.signature_text !== originalText;
		const html = textChanged || !editing.signature_html
			? plainTextToHTML(editing.signature_text)
			: editing.signature_html;
		const body = {
			alias_email: alias,
			signature_text: editing.signature_text,
			signature_html: html,
			is_default: role === 'new' || role === 'both' ? 'true' : 'false',
			default_for: role,
		};
		const epoch = editorEpoch;
		const submittedSnapshot = draftSnapshot(editing);
		const submittedText = editing.signature_text;
		const submittedHtml = html;
		editError = '';
		const result = await sigsRes.save({
			url: '/api/settings/signatures', method: 'PUT', body,
		});
		if (disposed) return;
		if (epoch !== editorEpoch) return;
		if (result.ok) {
			const unchanged = editing !== null && draftSnapshot(editing) === submittedSnapshot;
			if (unchanged) {
				clearDraft();
			} else if (editing) {
				// Edits made after submission win: keep the newer draft dirty
				// against the snapshot the server just stored.
				originalAlias = alias;
				originalText = submittedText;
				editing.signature_html = submittedHtml;
			}
			await load();
			if (disposed) return;
			if (editing && !unchanged) {
				const savedRow = sigs.find((s) => s.alias_email.trim() === alias);
				if (savedRow && !aliasConflict(savedRow)) editing.id = savedRow.id;
			}
			if (!loadFailed) showToast(t('settings.signatures.saved'));
		} else {
			editError = t('settings.signatures.saveError');
			showToast(t('settings.signatures.saveError'));
		}
	}

	function nextRole(current: Role, role: 'new' | 'reply'): Role {
		const hasNew = current === 'new' || current === 'both';
		const hasReply = current === 'reply' || current === 'both';
		const newOn = role === 'new' ? !hasNew : hasNew;
		const replyOn = role === 'reply' ? !hasReply : hasReply;
		if (newOn && replyOn) return 'both';
		if (newOn) return 'new';
		if (replyOn) return 'reply';
		return 'none';
	}

	// Toggle one role for a signature. The two roles are independent choices:
	// removing new from both leaves reply, removing reply leaves new.
	async function setDefault(s: Sig, role: 'new' | 'reply') {
		if (!canSave || aliasConflict(s)) return;
		const next = nextRole(s.default_for, role);
		const result = await sigsRes.save({
			url: '/api/settings/signatures', method: 'PUT',
			body: {
				alias_email: s.alias_email, signature_text: s.signature_text,
				signature_html: s.signature_html,
				is_default: next === 'new' || next === 'both' ? 'true' : 'false',
				default_for: next,
			},
		});
		if (disposed) return;
		if (result.ok) await load();
		else showToast(t('settings.signatures.saveError'));
	}

	function holdsRole(s: Sig, role: 'new' | 'reply'): boolean {
		return s.default_for === role || s.default_for === 'both';
	}

	function openDeleteDialog(s: Sig, trigger: HTMLElement | null) {
		deleteTrigger = trigger;
		deleteError = '';
		deleteTarget = s;
	}
	function askDelete(s: Sig, event: MouseEvent) {
		if (sigsRes.saving) return;
		const trigger = event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
		if (isDirty() && editing?.id === s.id) {
			draftTrigger = trigger;
			pendingDraft = { kind: 'delete', sig: s };
			return;
		}
		openDeleteDialog(s, trigger);
	}
	async function restoreDeleteFocus() {
		const trigger = deleteTrigger;
		deleteTrigger = null;
		await tick();
		if (trigger?.isConnected) trigger.focus();
	}
	function cancelDelete() {
		if (deleting) return;
		deleteTarget = null;
		deleteError = '';
		void restoreDeleteFocus();
	}
	async function confirmDelete() {
		if (!deleteTarget || deleting || !canSave) return;
		const target = deleteTarget;
		deleting = true;
		deleteError = '';
		const result = await sigsRes.save({
			url: `/api/settings/signatures/${target.id}`, method: 'DELETE',
		});
		if (disposed) return;
		deleting = false;
		if (result.ok) {
			if (editing?.id === target.id) {
				clearDraft();
			}
			deleteTarget = null;
			deleteTrigger = null;
			await load();
			if (disposed) return;
			await tick();
			if (disposed) return;
			document.querySelector<HTMLElement>(
				loadFailed ? '[data-testid="sig-retry-btn"]' : '[data-testid="sig-new-btn"]'
			)?.focus();
		} else {
			deleteError = t('settings.signatures.deleteError');
			showToast(t('settings.signatures.deleteError'));
		}
	}
</script>

<div class="sj-sig-page">
	<Card title={t('settings.signatures.title')} headingLevel={1}>
		{#snippet actions()}
			{#if proven && !loading && !loadFailed}
				<Button size="sm" variant="primary" data-testid="sig-new-btn" disabled={sigsRes.saving}
					onclick={(e) => requestDraft({ kind: 'new' }, e.currentTarget)}>
					<Icon name="Plus" size={14} />{t('settings.signatures.new')}
				</Button>
			{/if}
		{/snippet}
		{#snippet children()}
			{#if loading}
				<p class="sj-sig-loading" role="status">{t('settings.signatures.loading')}</p>
			{:else if loadFailed}
				{#if proven}
					<div class="sj-sig-read-error" role="alert">
						<p class="sj-sig-error">{t('settings.signatures.loadError')}</p>
						<Button size="sm" variant="secondary" data-testid="sig-retry-btn" onclick={retry}>
							{t('common.retry')}
						</Button>
					</div>
				{/if}
			{:else if proven}
				{#if sigs.length === 0}
					<p class="sj-sig-empty">{t('settings.signatures.empty')}</p>
				{:else}
					<ul class="sj-sig-list">
						{#each sigs as s (s.id)}
							{@const ambiguous = aliasConflict(s)}
							<li class="sj-sig-row">
								<span class="sj-sig-alias">{s.alias_email}</span>
								{#if ambiguous}<span class="sj-sig-id">#{s.id}</span>{/if}
								<span class="sj-sig-preview">{s.signature_text}</span>
								<label class="sj-sig-flag">
									<input type="checkbox" data-testid={`sig-default-new-${s.id}`}
										checked={holdsRole(s, 'new')}
										disabled={sigsRes.saving || ambiguous}
										onclick={(e) => { e.preventDefault(); void setDefault(s, 'new'); }} />
									{t('settings.signatures.defaultNew')}
								</label>
								<label class="sj-sig-flag">
									<input type="checkbox" data-testid={`sig-default-reply-${s.id}`}
										checked={holdsRole(s, 'reply')}
										disabled={sigsRes.saving || ambiguous}
										onclick={(e) => { e.preventDefault(); void setDefault(s, 'reply'); }} />
									{t('settings.signatures.defaultReply')}
								</label>
								<Button size="sm" variant="ghost" disabled={sigsRes.saving}
									onclick={(e) => requestDraft({ kind: 'edit', sig: s }, e.currentTarget)}>{t('common.edit')}</Button>
								<Button size="sm" variant="ghost" class="sj-sig-icon-btn" data-testid={`sig-delete-${s.id}`}
									disabled={sigsRes.saving}
									aria-label={deleteLabel(s, ambiguous)} onclick={(e) => askDelete(s, e)}>
									<Icon name="Trash2" size={14} />
								</Button>
							</li>
						{/each}
					</ul>
				{/if}
			{/if}

			{#if proven && editing}
				<div class="sj-sig-editor">
					<fieldset class="sj-sig-editor-fields" disabled={sigsRes.saving || deleting}>
						<Input label={t('settings.signatures.alias')} bind:value={editing.alias_email} />
						<Textarea label={t('settings.signatures.body')} rows={4} bind:value={editing.signature_text} />
					</fieldset>
					<p class="sj-sig-hint">{t('settings.signatures.textReplacesFormatting')}</p>
					{#if editError}
						<p class="sj-sig-error" role="alert">{editError}</p>
					{/if}
					<div class="sj-sig-editor-actions">
						<Button size="sm" variant="ghost" disabled={sigsRes.saving} onclick={cancelEdit}>{t('common.cancel')}</Button>
						<Button size="sm" variant="primary" data-testid="sig-save-btn" disabled={!canSave} onclick={save}>{t('common.save')}</Button>
					</div>
				</div>
			{/if}
		{/snippet}
	</Card>

	<Dialog open={deleteTarget !== null} title={t('settings.signatures.deleteTitle')} onClose={cancelDelete}>
		{#snippet children()}
			{#if deleteTarget}
				<p class="sj-sig-delete-confirm">{t('settings.signatures.deleteConfirm')}</p>
				<p class="sj-sig-delete-record">
					<span class="sj-sig-alias">{deleteTarget.alias_email}</span>
					<span class="sj-sig-id">#{deleteTarget.id}</span>
				</p>
				<p class="sj-sig-delete-role">
					{t('settings.signatures.affectedRole')}: {roleLabel(deleteTarget.default_for)}
				</p>
				<p class="sj-sig-hint">{t('settings.signatures.deleteNoUndo')}</p>
				{#if deleteError}
					<p class="sj-sig-error" role="alert">{deleteError}</p>
				{/if}
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button size="sm" variant="ghost" data-testid="sig-delete-cancel-btn" disabled={deleting} onclick={cancelDelete}>{t('common.cancel')}</Button>
			<Button size="sm" variant="danger" data-testid="sig-delete-confirm-btn" disabled={deleting} onclick={confirmDelete}>{t('common.delete')}</Button>
		{/snippet}
	</Dialog>

	<Dialog open={pendingDraft !== null} title={t('settings.signatures.discardTitle')} onClose={cancelDraftSwitch}>
		{#snippet children()}
			<p class="sj-sig-delete-confirm">{t('settings.signatures.discardConfirm')}</p>
		{/snippet}
		{#snippet footer()}
			<Button size="sm" variant="ghost" onclick={cancelDraftSwitch}>{t('common.cancel')}</Button>
			<Button size="sm" variant="danger" onclick={discardDraft}>{t('settings.signatures.discard')}</Button>
		{/snippet}
	</Dialog>
</div>

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-sig-page { max-width: 720px; margin: 0 auto; padding: var(--space-6) clamp(var(--space-3), 3vw, var(--space-6)); }
	.sj-sig-page :global(.sj-btn) { min-height: var(--touch-target-min); }
	.sj-sig-page :global(.sj-sig-icon-btn) { min-width: var(--touch-target-min); }
	.sj-sig-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--space-2); }
	.sj-sig-row { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-3); padding: var(--space-3); border: 1px solid var(--border-subtle); border-radius: var(--radius-md); }
	.sj-sig-alias { min-width: 0; overflow-wrap: anywhere; font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-primary); }
	.sj-sig-id { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-sig-preview { flex: 1; min-width: 0; font-size: var(--text-sm); color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.sj-sig-flag { display: inline-flex; align-items: center; gap: var(--space-1); min-height: var(--touch-target-min); padding: 0 var(--space-1); font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-sig-loading { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-sig-empty { font-size: var(--text-sm); color: var(--text-secondary); margin: 0; }
	.sj-sig-editor { margin-top: var(--space-4); display: flex; flex-direction: column; gap: var(--space-3); border-top: 1px solid var(--border-subtle); padding-top: var(--space-4); }
	.sj-sig-editor-fields { border: 0; margin: 0; padding: 0; min-width: 0; display: flex; flex-direction: column; gap: var(--space-3); }
	.sj-sig-editor-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); justify-content: flex-end; }
	.sj-sig-hint { margin: 0; font-size: var(--text-xs); line-height: var(--leading-normal); color: var(--text-secondary); white-space: pre-wrap; overflow-wrap: anywhere; }
	.sj-sig-error { margin: 0; font-size: var(--text-sm); line-height: var(--leading-normal); color: var(--danger-solid); white-space: pre-wrap; overflow-wrap: anywhere; }
	.sj-sig-read-error { display: flex; flex-direction: column; align-items: flex-start; gap: var(--space-2); padding: var(--space-3); border: 1px solid var(--danger-solid); border-radius: var(--radius-sm); overflow-wrap: anywhere; }
	.sj-sig-delete-confirm { margin: 0 0 var(--space-3); }
	.sj-sig-delete-record { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); margin: 0 0 var(--space-2); color: var(--text-primary); overflow-wrap: anywhere; }
	.sj-sig-delete-role { margin: 0 0 var(--space-2); color: var(--text-secondary); overflow-wrap: anywhere; }

	@media (pointer: coarse) {
		.sj-sig-page :global(.sj-input) { min-height: var(--touch-target-min); }
	}
</style>
