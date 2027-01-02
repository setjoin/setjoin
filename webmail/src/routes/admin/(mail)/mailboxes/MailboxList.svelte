<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { adminMailboxList, adminMailboxCreate, adminMailboxUpdate, adminMailboxDelete, adminUserList,
		type AdminMailbox, type AdminUser } from '$lib/admin/client';
	import { getUnavailableStatus } from '$lib/admin/unavailable';
	import { isEmail, isNumber, maxLength, normalize, required, validate } from '$lib/validation';
	import { formatBytes } from '$lib/utils/display';
	import { Card, Table, Badge, Button, Input, Checkbox, Dialog, EmptyState, ListSkeleton, type TableColumn } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { canChooseOwner, canListMailboxes, type MailScope } from '../mailScope';
	import MailboxTransfer from './MailboxTransfer.svelte';
	import MailboxFolders from './MailboxFolders.svelte';

	type ReceiptKey = 'admin.transfer.created' | 'admin.transfer.updated' | 'admin.transfer.removed';

	let { scope }: { scope: MailScope } = $props();

	let mailboxes = $state<AdminMailbox[]>([]);
	let users = $state<AdminUser[]>([]);
	let loading = $state(true);
	let ownersBusy = $state(false);
	let readError = $state(false);
	let error = $state('');
	let usersLoadError = $state('');
	let receipt = $state<{ key: ReceiptKey; email: string } | null>(null);
	let search = $state('');
	let transfer = $state<'import' | 'export' | null>(null);
	let folderMb = $state<AdminMailbox | null>(null);
	let deleteTarget = $state<AdminMailbox | null>(null);
	let lookup: AbortController | undefined;

	let showCreate = $state(false);
	let createUserId = $state<number | null>(null);
	let createName = $state('');
	let createEmail = $state('');
	let formErrors = $state<Record<string, string>>({});
	let saving = $state(false);
	const canWrite = $derived(scope.can('users.create') && !saving && !loading && !readError);
	const maxPurgeDays = 2147483647; // PostgreSQL integer
	const defaultQuota = '5368709120';
	let createQuota = $state(defaultQuota);

	let showEdit = $state(false);
	let editingMb = $state<AdminMailbox | null>(null);
	let editName = $state('');
	let editQuota = $state('');
	let editEnabled = $state(true);
	let editDeletedPurgeDays = $state('');
	let editSpamPurgeDays = $state('');
	let editLitigationHold = $state(false);

	const canCreate = $derived(canWrite && canChooseOwner(scope) && !ownersBusy && !usersLoadError && users.length > 0);

	const columns: TableColumn[] = $derived([
		{ key: 'name', label: t('admin.mailboxes.form.name') },
		{ key: 'address', label: t('admin.transfer.address') },
		{ key: 'quota', label: t('admin.transfer.quota') },
		{ key: 'status', label: t('admin.transfer.status') },
		{ key: 'actions', label: t('admin.transfer.actions') }
	]);

	onMount(() => {
		if (!canListMailboxes(scope)) { scope.deny(); return; }
		void refreshMailboxes();
		if (canChooseOwner(scope)) void loadUsers();
		return () => lookup?.abort();
	});

	function request() { return { signal: scope.signal, stillCurrent: scope.stillCurrent }; }

	function denied(cause: unknown) {
		if (!scope.stillCurrent()) return true;
		const status = getUnavailableStatus(cause);
		if (status !== 401 && status !== 403) return false;
		scope.deny();
		return true;
	}

	function currentTarget(mailbox: AdminMailbox) {
		return mailboxes.some(row => row.id === mailbox.id && row.userId === mailbox.userId && row.email === mailbox.email);
	}

	async function refreshMailboxes() {
		if (!canListMailboxes(scope)) return;
		lookup?.abort();
		const active = new AbortController();
		lookup = active;
		const signal = AbortSignal.any([active.signal, scope.signal]);
		const stillCurrent = () => !signal.aborted && scope.stillCurrent() && lookup === active;
		loading = true;
		readError = false;
		error = '';
		try {
			const fresh = await adminMailboxList(search.trim() || undefined, undefined, { signal, stillCurrent });
			if (!stillCurrent()) return;
			mailboxes = fresh;
			if (folderMb && !currentTarget(folderMb)) folderMb = null;
			if (deleteTarget && !currentTarget(deleteTarget)) deleteTarget = null;
		} catch (e) {
			if (!stillCurrent() || denied(e)) return;
			readError = true;
			error = t('admin.transfer.list_error');
		} finally {
			if (stillCurrent()) loading = false;
		}
	}

	async function loadUsers() {
		if (!canChooseOwner(scope) || ownersBusy) return;
		const current = scope;
		users = [];
		usersLoadError = '';
		ownersBusy = true;
		try {
			const rows = await adminUserList(undefined, 50, 0, request());
			if (current.stillCurrent()) users = rows;
		} catch (e) {
			if (!current.stillCurrent()) return;
			if (getUnavailableStatus(e) === 401) { current.deny(); return; }
			usersLoadError = t('admin.transfer.owner_error');
		} finally {
			if (current.stillCurrent()) ownersBusy = false;
		}
	}

	function wholeNumber(max: number) {
		return (value: string) => {
			const n = Number(value);
			return (value === '' || /^\d+$/.test(value)) && Number.isSafeInteger(n) && n >= 0 && n <= max
				? null : t('admin.mailboxes.form.invalid_number', { max: String(max) });
		};
	}

	async function createMailbox() {
		if (!createUserId || !canWrite || !canChooseOwner(scope) || !users.some(row => row.id === createUserId)) return;
		const current = scope;
		const displayName = normalize(createName);
		const email = normalize(createEmail);
		const result = validate({
			displayName: [required(), maxLength(255)],
			email: [required(), maxLength(254), isEmail()],
			quota: [wholeNumber(Number.MAX_SAFE_INTEGER)]
		}, { displayName, email, quota: createQuota });
		if (!result.valid) { formErrors = result.errors; return; }
		formErrors = {};
		receipt = null;
		saving = true;
		try {
			await adminMailboxCreate({
				userId: createUserId, email, displayName, type: 'personal',
				quotaBytes: createQuota === '' ? undefined : Number(createQuota)
			}, request());
			if (!current.stillCurrent()) return;
			receipt = { key: 'admin.transfer.created', email };
			showCreate = false; createUserId = null; createName = ''; createEmail = ''; createQuota = defaultQuota;
			await refreshMailboxes();
		} catch (e) {
			if (!current.stillCurrent()) return;
			if (!denied(e)) formErrors.server = t('admin.transfer.save_error');
		} finally { if (current.stillCurrent()) saving = false; }
	}

	function openEdit(mb: AdminMailbox) {
		// Both purge keys must be present. Only an explicit null inherits the default.
		if (typeof mb.litigationHold !== 'boolean' ||
			![mb.deletedPurgeDays, mb.spamPurgeDays].every(days => days === null || Number.isInteger(days))) {
			error = t('admin.mailboxes.retention_unavailable');
			return;
		}
		error = '';
		formErrors = {};
		editingMb = mb;
		editName = mb.displayName;
		editQuota = String(mb.quotaBytes);
		editEnabled = mb.enabled;
		editDeletedPurgeDays = String(mb.deletedPurgeDays ?? '');
		editSpamPurgeDays = String(mb.spamPurgeDays ?? '');
		editLitigationHold = mb.litigationHold;
		showEdit = true;
	}

	async function saveEdit() {
		if (!editingMb || !canWrite || !currentTarget(editingMb)) return;
		const current = scope;
		const targetEmail = editingMb.email;
		const displayName = editName === editingMb.displayName ? editName : normalize(editName);
		const result = validate({
			displayName: displayName === editingMb.displayName ? [] : [required(), maxLength(255)],
			quota: editQuota === String(editingMb.quotaBytes) ? [] : [isNumber(), wholeNumber(Number.MAX_SAFE_INTEGER)],
			deleted: [wholeNumber(maxPurgeDays)],
			spam: [wholeNumber(maxPurgeDays)]
		}, { displayName, quota: editQuota, deleted: editDeletedPurgeDays, spam: editSpamPurgeDays });
		if (!result.valid) { formErrors = result.errors; return; }
		formErrors = {};
		receipt = null;
		saving = true;
		try {
			await adminMailboxUpdate(editingMb.id, {
				deletedPurgeDays: editDeletedPurgeDays === '' ? null : Number(editDeletedPurgeDays),
				spamPurgeDays: editSpamPurgeDays === '' ? null : Number(editSpamPurgeDays),
				...(displayName !== editingMb.displayName && { displayName }),
				...(Number(editQuota) !== editingMb.quotaBytes && { quotaBytes: Number(editQuota) }),
				...(editEnabled !== editingMb.enabled && { enabled: editEnabled }),
				...(editLitigationHold !== editingMb.litigationHold && { litigationHold: editLitigationHold })
			}, request());
			if (!current.stillCurrent()) return;
			receipt = { key: 'admin.transfer.updated', email: targetEmail };
			showEdit = false; editingMb = null; await refreshMailboxes();
		} catch (e) {
			if (!current.stillCurrent()) return;
			if (!denied(e)) formErrors.server = t('admin.transfer.save_error');
		} finally { if (current.stillCurrent()) saving = false; }
	}

	async function removeMailbox() {
		if (!deleteTarget || !canWrite || !currentTarget(deleteTarget)) return;
		const current = scope;
		const targetEmail = deleteTarget.email;
		saving = true;
		error = '';
		receipt = null;
		try {
			await adminMailboxDelete(deleteTarget.id, request());
			if (!current.stillCurrent()) return;
			deleteTarget = null;
			receipt = { key: 'admin.transfer.removed', email: targetEmail };
			await refreshMailboxes();
		} catch (e) {
			if (!current.stillCurrent()) return;
			if (!denied(e)) error = t('admin.transfer.save_error');
		} finally {
			if (current.stillCurrent()) saving = false;
		}
	}
</script>

<div class="sj-page">
	<header>
		<div><h1>{t('admin.mailboxes.title')}</h1>
			{#if !loading && !readError}<span>{t('admin.transfer.total', { n: String(mailboxes.length) })}</span>{/if}
		</div>
		<div class="actions">
			<Input label={t('admin.transfer.search')} placeholder={t('admin.transfer.search_hint')} bind:value={search}
				onkeydown={(event) => { if (event.key === 'Enter') void refreshMailboxes(); }} />
			<Button variant="secondary" onclick={refreshMailboxes}>{t('admin.transfer.search')}</Button>
			<Button onclick={() => { if (canCreate) { formErrors = {}; showCreate = true; } }} disabled={!canCreate}>{t('admin.mailboxes.new')}</Button>
			{#if mailboxes.length}
				<Button variant="secondary" onclick={() => transfer = 'import'} disabled={!canWrite}>{t('admin.transfer.import')}</Button>
				<Button variant="secondary" onclick={() => transfer = 'export'} disabled={loading || readError || !scope.can('mail.export')}>{t('admin.transfer.export')}</Button>
			{/if}
		</div>
	</header>
	{#if error && !deleteTarget}
		<div class="issue" role="alert"><span>{error}</span>
			{#if readError}<Button variant="secondary" onclick={refreshMailboxes}>{t('admin.transfer.retry')}</Button>{/if}
		</div>
	{/if}
	{#if receipt}
		<p class="receipt" role="status">{t(receipt.key, { email: receipt.email })}</p>
	{/if}
	{#if usersLoadError}
		<div class="issue" role="alert"><span>{usersLoadError}</span><Button variant="secondary" onclick={loadUsers}>{t('admin.transfer.reload_owners')}</Button></div>
	{:else if scope.can('users.create') && !canChooseOwner(scope)}
		<p>{t('admin.transfer.directory_required')}</p>
	{/if}
	<div class="mail-index">
		<Card flush={true}>
			{#if loading}
				<ListSkeleton rows={5} variant="table" label={t('loading.admin')} />
			{:else if !readError && mailboxes.length === 0}
				<EmptyState title={t('admin.mailboxes.empty')} />
			{:else if !readError}
				{@const rows = mailboxes as unknown as Record<string, unknown>[]}
				<Table {columns} {rows} rowKey={(row) => String(row.id)} scrollLabel={t('admin.mailboxes.title')}>
					{#snippet cell(row, column)}
						{@const mb = row as unknown as AdminMailbox}
						{#if column.key === 'name'}
							<strong>{mb.displayName || mb.email}</strong> #{mb.id}
							{#if mb.isPrimary}<Badge variant="info" label={t('admin.transfer.primary')} />{/if}
						{:else if column.key === 'address'}
							<bdi>{mb.email}</bdi>
							{#if mb.userEmail && mb.userEmail !== mb.email}<p>{t('admin.transfer.owner', { user: mb.userEmail })}</p>{/if}
						{:else if column.key === 'quota'}
							<span class="compact-label">{t('admin.transfer.quota')}</span>
							<span class="quota">{formatBytes(mb.usedBytes)} / {formatBytes(mb.quotaBytes)}</span>
						{:else if column.key === 'status'}
							<Badge variant={mb.enabled ? 'success' : 'neutral'} dot={true} label={mb.enabled ? t('admin.transfer.active') : t('admin.common.disabled')} />
						{:else}
							<div class="actions" role="group" aria-label={t('admin.transfer.row_actions', { address: mb.email })}>
								<Button variant="ghost" size="sm" onclick={() => openEdit(mb)} disabled={!canWrite}>{t('admin.common.edit')}</Button>
								<Button variant="ghost" size="sm" onclick={() => folderMb = mb}>{t('admin.transfer.folders')}</Button>
								<Button variant="ghost" size="sm" onclick={() => { error = ''; deleteTarget = mb; }} disabled={!canWrite}>{t('admin.common.delete')}</Button>
							</div>
						{/if}
					{/snippet}
				</Table>
			{/if}
		</Card>
	</div>

	{#if showCreate}
	<Dialog open={showCreate} title={t('admin.mailboxes.create')} onClose={saving ? undefined : () => showCreate = false}>
		{#snippet children()}
			<div class="sj-form">
				{#if usersLoadError}<p class="sj-field-error">{usersLoadError}</p>{/if}
				<div class="form-group"><label for="create-user">{t('admin.mailboxes.form.user')}</label>
					<select id="create-user" bind:value={createUserId} required disabled={saving}>
						<option value={null}>{t('admin.roles.pick_user_label')}</option>
						{#each users as u (u.id)}<option value={u.id}>{u.email}</option>{/each}
					</select>
				</div>
				<Input label={t('admin.mailboxes.form.email')} type="email" bind:value={createEmail}
					error={formErrors.email} required maxlength={254} disabled={saving} />
				<Input label={t('admin.mailboxes.form.name')} bind:value={createName}
					error={formErrors.displayName} required maxlength={255} disabled={saving} />
				<Input label={t('admin.mailboxes.form.quota_bytes')} type="number" bind:value={createQuota}
					min="0" max={Number.MAX_SAFE_INTEGER} disabled={saving} error={formErrors.quota} />
				{#if formErrors.server}<p role="alert" class="sj-field-error">{formErrors.server}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={createMailbox} disabled={!createUserId || !canWrite}>{t('admin.common.create')}</Button>
			<Button variant="ghost" disabled={saving} onclick={() => showCreate = false}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if showEdit && editingMb}
	<Dialog open={showEdit} title={t('admin.mailboxes.edit')} onClose={saving ? undefined : () => { showEdit = false; editingMb = null; }}>
		{#snippet children()}
			<div class="sj-form">
				<p class="sj-sub">{(editingMb as AdminMailbox).userEmail}</p>
				<Input label={t('admin.mailboxes.form.name')} bind:value={editName} disabled={saving}
					maxlength={255} error={formErrors.displayName} />
				<Input label={t('admin.mailboxes.form.quota_bytes')} type="number" bind:value={editQuota}
					min="0" max={Number.MAX_SAFE_INTEGER} required disabled={saving} error={formErrors.quota} />
				<Checkbox bind:checked={editEnabled} label={t('admin.common.enabled')} disabled={saving} />
				<Input label={t('admin.mailboxes.form.deleted_days')} type="number" min="0" max={maxPurgeDays} disabled={saving}
					bind:value={editDeletedPurgeDays} error={formErrors.deleted}
					placeholder={t('admin.mailboxes.form.inherit')} />
				<Input label={t('admin.mailboxes.form.spam_days')} type="number" min="0" max={maxPurgeDays} disabled={saving}
					bind:value={editSpamPurgeDays} error={formErrors.spam}
					placeholder={t('admin.mailboxes.form.inherit')} />
				<Checkbox bind:checked={editLitigationHold} label={t('admin.mailboxes.form.hold')} disabled={saving} />
				{#if formErrors.server}<p role="alert" class="sj-field-error">{formErrors.server}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={saveEdit} disabled={!canWrite}>{t('common.save')}</Button>
			<Button variant="ghost" disabled={saving} onclick={() => { showEdit = false; editingMb = null; }}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if folderMb}
		{#key folderMb.id}
			<MailboxFolders {scope} mailbox={folderMb} onClose={() => folderMb = null} onRefresh={refreshMailboxes} />
		{/key}
	{/if}
	{#if transfer}
		<MailboxTransfer {scope} mode={transfer} {mailboxes} {loading} {readError}
			onClose={() => transfer = null} onRefresh={refreshMailboxes} />
	{/if}
	{#if deleteTarget}
		<Dialog open title={t('admin.mailboxes.delete')} onClose={saving ? undefined : () => deleteTarget = null}>
			{#snippet children()}
				{#if deleteTarget}<p>{t('admin.transfer.delete_warning', { address: deleteTarget.email, id: String(deleteTarget.id) })}</p>{/if}
				{#if error}<p role="alert">{error}</p>{/if}
			{/snippet}
			{#snippet footer()}
				<Button variant="danger" onclick={removeMailbox} disabled={!canWrite}>{t('admin.common.delete')}</Button>
				<Button variant="ghost" onclick={() => deleteTarget = null} disabled={saving}>{t('common.cancel')}</Button>
			{/snippet}
		</Dialog>
	{/if}
</div>

<style>
	.sj-page { min-width: 0; max-width: 150ch; overflow-wrap: anywhere; }
	header, .actions, .issue { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	header { justify-content: space-between; margin-bottom: var(--space-4); }
	header .actions { align-items: end; min-width: 0; }
	h1 { margin: 0; font-size: var(--text-2xl); }
	header span, .sj-sub, p { color: var(--text-secondary); font-size: var(--text-sm); margin: 0; }
	.issue, .sj-field-error { color: var(--danger-fg); font-size: var(--text-sm); margin-bottom: var(--space-3); }
	.receipt { color: var(--text-secondary); font-size: var(--text-sm); margin-bottom: var(--space-3); }
	.sj-form { display: flex; flex-direction: column; gap: var(--space-3); }
	.form-group { display: grid; gap: var(--space-1); }
	.form-group select { min-width: 0; width: 100%; min-height: var(--control-height); padding: var(--space-1) var(--space-2); border: 1px solid var(--border-default); color: var(--text-primary); background: var(--surface-card); border-radius: var(--radius-sm); font: inherit; }
	.form-group select:focus-visible { outline: var(--space-0-5) solid var(--accent); }
	.quota { font-variant-numeric: tabular-nums; }
	.compact-label { display: none; }
	.mail-index { container-type: inline-size; }
	.mail-index :global(.sj-table td) { white-space: normal; overflow-wrap: anywhere; }
	.mail-index :global(.sj-table td:nth-child(2)) { max-width: 32ch; }

	@container (max-width: 54rem) {
		.mail-index :global(.sj-table thead) { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
		.mail-index :global(.sj-table tbody), .mail-index :global(.sj-table) { display: block; }
		.mail-index :global(.sj-table tbody tr) { display: grid; grid-template-columns: minmax(0, 1fr); padding: var(--space-3); border-bottom: 1px solid var(--border-default); }
		.mail-index :global(.sj-table tbody td) { display: block; height: auto; padding: var(--space-1) 0; border: 0; max-width: none; }
		.compact-label { display: inline; color: var(--text-secondary); margin-right: var(--space-2); }
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-page :global(.sj-btn), .form-group select { min-height: var(--touch-target-min); min-width: var(--touch-target-min); white-space: normal; }
	}

	@media (forced-colors: active) {
		.form-group select:focus-visible { outline-color: Highlight; }
		.mail-index :global(.sj-table tbody tr) { border-color: CanvasText; }
	}
</style>
