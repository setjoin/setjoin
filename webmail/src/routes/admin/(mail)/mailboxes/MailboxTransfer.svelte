<svelte:options runes={true} />

<script lang="ts">
	import { t } from '$lib/i18n';
	import { Button, Checkbox, Dialog } from '$lib/components/ui';
	import { adminMailboxExport, adminMailboxImport, type AdminMailbox } from '$lib/admin/client';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { formatBytes } from '$lib/utils/display';
	import { getUnavailableStatus } from '$lib/admin/unavailable';
	import type { MailScope } from '../mailScope';

	type ImportFailure = { index?: number; file?: string; error: string };
	type ImportReceipt = { imported: number; failed: ImportFailure[] };
	type ExportFormat = 'eml' | 'mbox';

	let { mode, scope, mailboxes, loading, readError, onClose, onRefresh }: {
		mode: 'import' | 'export'; scope: MailScope; mailboxes: AdminMailbox[]; loading: boolean; readError: boolean; onClose: () => void; onRefresh: () => Promise<void>;
	} = $props();

	const uid = $props.id();
	const MAX_IMPORT_BYTES = 50 * 1024 * 1024;
	const failureKeys = [
		['Import failed for this message. The file may be malformed.', 'admin.transfer.fail.malformed'],
		['Not imported: administrative authority was revoked during the import.', 'admin.transfer.fail.revoked'],
		['Invalid ZIP file. The file may be corrupted.', 'admin.transfer.fail.zipInvalid'],
		['ZIP file exceeds the safe import limits.', 'admin.transfer.fail.zipLimits'],
		['Invalid UTF-8 ZIP entry name.', 'admin.transfer.fail.zipName'],
		['Failed to process file inside ZIP.', 'admin.transfer.fail.zipMember']
	] as const;

	let selected = $state<{ id: number; email: string; userId: number | null } | null>(null);
	let file = $state<File | null>(null);
	let format = $state<ExportFormat>('eml');
	let busy = $state(false);
	let result = $state<ImportReceipt | null>(null);
	let errorKey = $state<string | null>(null);
	let uncertain = $state(false);
	let reviewed = $state(false);
	let revoked = $state(false);
	let fileInput = $state<HTMLInputElement | undefined>(undefined);

	let target: AdminMailbox | null = $derived.by(() => {
		if (!selected) return null;
		const found = mailboxes.find((mb) => mb.id === selected?.id);
		return found && found.email === selected.email && found.userId === selected.userId ? found : null;
	});

	$effect(() => {
		if (!loading && selected && !target && !result) clearSelection();
	});

	function resetInput() { if (fileInput) fileInput.value = ''; }
	function resetSelectionState() {
		file = null; result = null; errorKey = null; uncertain = false; reviewed = false; resetInput();
	}
	function clearSelection() { selected = null; resetSelectionState(); }
	function hidePrivate() { clearSelection(); busy = false; }
	function closeIfIdle() {
		if (busy) return;
		if (revoked) scope.deny();
		else onClose();
	}

	function onMailboxChange(e: Event) {
		if (busy || loading || readError || revoked) return;
		const raw = (e.currentTarget as HTMLSelectElement).value;
		const id = raw === '' ? NaN : Number(raw);
		const next = Number.isSafeInteger(id) && id > 0 ? mailboxes.find((mb) => mb.id === id) ?? null : null;
		if (!next) { clearSelection(); return; }
		if (!sameTarget(next)) resetSelectionState();
		selected = { id: next.id, email: next.email, userId: next.userId };
	}

	function onFileChange(e: Event) {
		if (busy || loading || readError || revoked) return;
		const input = e.currentTarget as HTMLInputElement;
		const picked = input.files?.[0] ?? null;
		errorKey = null;
		if (picked && (!/\.(eml|mbox|zip)$/i.test(picked.name) || !picked.size)) {
			file = null; input.value = ''; errorKey = 'admin.transfer.invalid_file'; return;
		}
		if (picked && picked.size >= MAX_IMPORT_BYTES) {
			file = null; input.value = ''; errorKey = 'admin.transfer.fileTooLarge'; return;
		}
		file = picked;
		if (picked) result = null;
	}

	function failureName(failure: ImportFailure): string {
		if (failure.file) return failure.file;
		return failure.index !== undefined ? `${t('admin.transfer.message')} ${failure.index}` : t('admin.transfer.message');
	}
	function exportFilename(id: number, chosenFormat: ExportFormat): string {
		return `export-${id}.${chosenFormat === 'eml' ? 'zip' : 'mbox'}`;
	}
	function request(chosen: AdminMailbox) {
		return { signal: scope.signal, stillCurrent: () => scope.stillCurrent() && sameTarget(chosen) };
	}
	function sameTarget(mb: AdminMailbox): boolean {
		return target !== null && target.id === mb.id && target.email === mb.email && target.userId === mb.userId;
	}

	async function doImport() {
		if (busy || loading || readError || revoked || !target || !file || !scope.stillCurrent() || !scope.can('users.create')) return;
		if (file.size >= MAX_IMPORT_BYTES) {
			file = null; resetInput(); errorKey = 'admin.transfer.fileTooLarge'; return;
		}
		if (uncertain && !reviewed) return;
		const chosen = target, selectedFile = file;
		busy = true; errorKey = null; uncertain = false; reviewed = false; result = null;
		try {
			const response = await adminMailboxImport(chosen.id, selectedFile, undefined, request(chosen));
			if (!scope.stillCurrent() || !scope.can('users.create') || !sameTarget(chosen)) return;
			result = response;
			file = null;
			resetInput();
			revoked = response.failed.some(item => item.error === failureKeys[1][0]);
			if (response.imported > 0 && !revoked) await onRefresh();
		} catch (e) {
			if (!scope.stillCurrent() || !sameTarget(chosen)) return;
			const status = getUnavailableStatus(e);
			if (status === 401 || status === 403) { scope.deny(); hidePrivate(); return; }
			if (status === 400) errorKey = 'admin.transfer.rejected';
			else { uncertain = true; reviewed = false; }
		} finally { busy = false; }
	}

	async function doExport() {
		if (busy || loading || readError || revoked || !target || !scope.stillCurrent() || !scope.can('mail.export')) return;
		const chosen = target, chosenFormat = format;
		let succeeded = false;
		busy = true; errorKey = null;
		try {
			const blob = await adminMailboxExport(chosen.id, chosenFormat, undefined, request(chosen));
			if (!scope.stillCurrent() || !scope.can('mail.export') || !sameTarget(chosen)) return;
			downloadBlob(blob, exportFilename(chosen.id, chosenFormat));
			succeeded = true;
		} catch (e) {
			if (!scope.stillCurrent() || !sameTarget(chosen)) return;
			const status = getUnavailableStatus(e);
			if (status === 401 || status === 403) { scope.deny(); hidePrivate(); return; }
			errorKey = 'admin.transfer.exportFailed';
		} finally { busy = false; }
		if (succeeded) onClose();
	}
</script>

<Dialog open={true} title={mode === 'import' ? t('admin.transfer.import') : t('admin.transfer.export')} onClose={busy ? undefined : closeIfIdle}>
	{#snippet children()}
		<div class='transfer-grid' aria-busy={busy || loading}>
			{#if errorKey}
				<p class='sj-hint' role='alert'>{t(errorKey)}</p>
			{/if}
			{#if loading}
				<p class='sj-hint' role='status'>{t('admin.transfer.loading')}</p>
			{/if}
			<div class='transfer-field'>
				<label for={`${uid}-mailbox`}>{t('admin.transfer.mailbox')}</label>
				<select id={`${uid}-mailbox`} value={target?.id ?? ''} onchange={onMailboxChange} disabled={busy || loading || readError || revoked}>
					<option value='' disabled>{t('admin.transfer.chooseMailbox')}</option>
					{#each mailboxes as mb (mb.id)}
						<option value={mb.id}>{`${mb.displayName} — ${mb.email} (${mb.id})`}</option>
					{/each}
				</select>
			</div>
			{#if selected}
				{#if result && !target}
					<p role="status">{t('admin.transfer.original_receipt')}</p>
				{/if}
				<p class="destination"><bdi>{selected.email}</bdi> · #{selected.id}</p>
			{/if}
			{#if readError}
				<p role="alert">{t('admin.transfer.refreshFailed')}</p>
				<Button variant="secondary" onclick={onRefresh}>{t('admin.transfer.retry')}</Button>
			{/if}
			{#if mode === 'import'}
				<div class='transfer-field'>
					<label for={`${uid}-file`}>{t('admin.transfer.importFile')}</label>
					<input id={`${uid}-file`} class='transfer-file' type='file' accept='.eml,.mbox,.zip' bind:this={fileInput} onchange={onFileChange} disabled={busy || !target || loading || readError || revoked} />
					<p class='sj-hint'>{t('admin.transfer.fileHint')}</p>
					{#if file}
						<p class='sj-hint'>{file.name} — {formatBytes(file.size)}</p>
					{/if}
				</div>
				{#if uncertain}
					<div class='transfer-notice' role='alert'>
						<p class='sj-hint'>{t('admin.transfer.uncertain')}</p>
						<Checkbox bind:checked={reviewed} disabled={busy} label={t('admin.transfer.review')} />
					</div>
				{/if}
				{#if result}
					<div class='sj-result' role='status' aria-live='polite'>
						<p class='sj-result-ok'>{t('admin.transfer.imported', { n: String(result.imported) })}</p>
						{#if result.failed.length > 0}
							<p class='sj-result-fail'>{t('admin.transfer.failed', { n: String(result.failed.length) })}</p>
							<ul>
								{#each result.failed as failure, i (i)}
									<li>{failureName(failure)}: {t(failureKeys.find(([text]) => text === failure.error)?.[1] ?? 'admin.transfer.fail.generic')}</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}
			{:else}
				<p class='sj-hint'>{t('admin.transfer.exportNotice')}</p>
				<div class='transfer-field'>
					<label for={`${uid}-format`}>{t('admin.transfer.format')}</label>
					<select id={`${uid}-format`} bind:value={format} disabled={busy}>
						<option value='eml'>{t('admin.transfer.formatEml')}</option>
						<option value='mbox'>{t('admin.transfer.formatMbox')}</option>
					</select>
				</div>
			{/if}
		</div>
	{/snippet}
	{#snippet footer()}
		<div class='transfer-actions'>
			{#if mode === 'import'}
				<Button variant='primary' onclick={doImport} disabled={busy || loading || readError || revoked || !file || !target || !scope.can('users.create') || (uncertain && !reviewed)}>{t('admin.transfer.import')}</Button>
				<Button variant='ghost' onclick={closeIfIdle} disabled={busy}>{t('admin.transfer.close')}</Button>
			{:else}
				<Button variant='primary' onclick={doExport} disabled={busy || loading || readError || revoked || !target || !scope.can('mail.export')}>{t('admin.transfer.export')}</Button>
				<Button variant='ghost' onclick={closeIfIdle} disabled={busy}>{t('admin.transfer.cancel')}</Button>
			{/if}
		</div>
	{/snippet}
</Dialog>

<style>
	.transfer-grid { display: grid; gap: var(--space-3); grid-template-columns: minmax(0, 1fr); overflow-wrap: anywhere; }
	p { margin: 0; }
	.destination { font-weight: var(--weight-semibold); }
	.transfer-field select, .transfer-file {
		min-height: var(--touch-target-min); width: 100%; min-width: 0;
		color: var(--text-primary); background: var(--surface-card); padding: var(--space-2);
		border: 1px solid var(--border-default); border-radius: var(--radius-sm); font: inherit;
	}
	.transfer-field :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
	.sj-hint { font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-result { border-top: 1px solid var(--border-default); padding-top: var(--space-3); }
	.sj-result-fail, [role='alert'] { color: var(--danger-fg); }

	@media (forced-colors: active) {
		.transfer-field :focus-visible { outline-color: Highlight; }
	}
	.transfer-field { display: grid; min-width: 0; gap: var(--space-1); }
	.transfer-field label { font-weight: var(--weight-semibold); }
	.transfer-notice { display: grid; gap: var(--space-2); }
	.transfer-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); justify-content: flex-end; }
	.transfer-actions :global(button) { min-height: var(--touch-target-min); }

	@media (max-width: 600px) {
		.transfer-grid { gap: var(--space-2); }
		.transfer-actions { flex-direction: column-reverse; }
		.transfer-actions :global(button) { width: 100%; min-width: 0; }
	}
</style>
