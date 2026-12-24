<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { adminDomainList, adminDomainCreate, adminDomainUpdate, adminDomainDelete, type Domain } from '$lib/admin/client';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { parseError } from '$lib/errors';
	import {
		canonicalDomainName,
		domainNameProblem,
		errorStatus,
		formatByteSize,
		isDomainNameRejection,
		parseMessageBytes,
	} from '$lib/admin/domainInput';
	import { Card, Badge, Button, Input, Checkbox, Dialog, EmptyState, ListSkeleton } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	const DEFAULT_MAX_MESSAGE_BYTES = 52428800;

	let domains = $state<Domain[]>([]);
	let loading = $state(true);
	let loaded = $state(false);
	let listError = $state('');
	let loadSeq = 0;

	let showDeleteConfirm = $state(false);
	let deleteTargetId = $state(0);
	let deleteTargetName = $state('');
	let deleting = $state(false);
	let deleteError = $state('');
	let deleteOutcome = $state<'' | 'not_deleted' | 'unconfirmed'>('');

	let showForm = $state(false);
	let editing: Domain | null = $state(null);
	let formName = $state('');
	let formIsLocal = $state(true);
	let formIsPrimary = $state(false);
	let formDmarcPolicy = $state('none');
	let formMtaStsPolicy = $state('none');
	let formMaxMessageBytes = $state(String(DEFAULT_MAX_MESSAGE_BYTES));
	let formNameError = $state('');
	let formMaxBytesError = $state('');
	let formError = $state('');
	let saving = $state(false);

	const canWrite = $derived(hasPermission($adminPermissions, 'domains.write'));

	onMount(() => {
		void load();
	});

	async function load() {
		const seq = ++loadSeq;
		loading = true;
		listError = '';
		try {
			const next = await adminDomainList();
			if (seq !== loadSeq) return;
			domains = next;
			loaded = true;
		} catch (e) {
			if (seq !== loadSeq) return;
			// Keep any previously confirmed rows visible; a failed refresh must not become an empty list.
			listError = parseError(e).message;
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	function clearFormErrors() {
		formNameError = '';
		formMaxBytesError = '';
		formError = '';
	}

	function openNew() {
		if (!canWrite) return;
		editing = null;
		formName = '';
		formIsLocal = true;
		formIsPrimary = false;
		formDmarcPolicy = 'none';
		formMtaStsPolicy = 'none';
		formMaxMessageBytes = String(DEFAULT_MAX_MESSAGE_BYTES);
		clearFormErrors();
		showForm = true;
	}

	function openEdit(d: Domain) {
		if (!canWrite) return;
		editing = d;
		formName = d.name;
		formIsLocal = d.isLocal;
		formIsPrimary = d.isPrimary;
		formDmarcPolicy = d.dmarcPolicy ?? 'none';
		formMtaStsPolicy = d.mtaStsPolicy ?? 'none';
		formMaxMessageBytes = String(d.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES);
		clearFormErrors();
		showForm = true;
	}

	function closeForm() {
		if (saving) return;
		showForm = false;
		clearFormErrors();
	}

	function onFormNameInput(next: string) {
		formName = next;
		if (formNameError) formNameError = '';
		if (formError) formError = '';
	}

	function onFormMaxBytesInput(next: string) {
		formMaxMessageBytes = next;
		if (formMaxBytesError) formMaxBytesError = '';
		if (formError) formError = '';
	}

	function removeDomain(d: Domain) {
		if (!canWrite || deleting) return;
		deleteTargetId = d.id;
		deleteTargetName = d.name;
		deleteError = '';
		deleteOutcome = '';
		showDeleteConfirm = true;
	}

	function closeDeleteDialog() {
		if (deleting) return;
		showDeleteConfirm = false;
		deleteTargetId = 0;
		deleteTargetName = '';
		deleteError = '';
		deleteOutcome = '';
	}

	async function doDeleteDomain() {
		if (deleting) return;
		if (!canWrite) {
			deleteError = t('admin.domains.permission_lost');
			deleteOutcome = 'not_deleted';
			return;
		}
		if (!deleteTargetId) return;
		let refresh = false;
		deleting = true;
		deleteError = '';
		deleteOutcome = '';
		try {
			await adminDomainDelete(deleteTargetId);
			showDeleteConfirm = false;
			deleteTargetId = 0;
			deleteTargetName = '';
			refresh = true;
		} catch (e) {
			const status = errorStatus(e);
			deleteError = parseError(e).message || t('errors.request_failed');
			if (status !== undefined && status >= 400 && status < 500) {
				deleteOutcome = 'not_deleted';
			} else {
				// 5xx, network failures, timeouts, and missing status leave the
				// outcome unknown: the server may have committed the delete. Do not
				// claim the domain survived; re-read the authoritative list instead.
				deleteOutcome = 'unconfirmed';
				refresh = true;
			}
		} finally {
			deleting = false;
		}
		if (refresh) await load();
	}

	async function save() {
		if (saving) return;
		if (!canWrite) {
			formError = t('admin.domains.permission_lost');
			return;
		}
		const name = canonicalDomainName(formName);
		const nameProblem = domainNameProblem(formName);
		const size = parseMessageBytes(formMaxMessageBytes);

		formNameError =
			nameProblem === 'required'
				? 'Domain name is required.'
				: nameProblem === 'invalid'
					? 'Enter a valid domain name, for example example.com.'
					: '';
		formMaxBytesError =
			size.problem === 'required'
				? 'Enter a maximum message size in bytes.'
				: size.problem === 'invalid'
					? 'Enter a positive whole number of bytes.'
					: '';
		formError = '';
		if (formNameError || formMaxBytesError || size.bytes === null) return;

		if (domains.some((d) => d.id !== editing?.id && canonicalDomainName(d.name) === name)) {
			formNameError = 'A domain with this name already exists.';
			return;
		}

		let refresh = false;
		saving = true;
		try {
			const payload = {
				name,
				isLocal: formIsLocal,
				isPrimary: formIsPrimary,
				dmarcPolicy: formDmarcPolicy,
				mtaStsPolicy: formMtaStsPolicy,
				maxMessageBytes: size.bytes,
			};
			if (editing) await adminDomainUpdate(editing.id, payload);
			else await adminDomainCreate(payload);
			showForm = false;
			clearFormErrors();
			refresh = true;
		} catch (e) {
			const status = errorStatus(e);
			const message = parseError(e).message;
			if (status === 409) formNameError = 'A domain with this name already exists.';
			else if (status === 400 && isDomainNameRejection(message)) {
				formNameError = 'Enter a valid domain name, for example example.com.';
			} else formError = message || t('errors.request_failed');
		} finally {
			saving = false;
		}
		// Re-read the list outside try...finally so a second save started during load()
		// cannot have its saving flag cleared by the first save's finally block.
		if (refresh) await load();
	}

	function dmarcVariant(policy: string): 'success' | 'warning' | 'danger' | 'neutral' {
		switch (policy) {
			case 'none': return 'neutral';
			case 'quarantine': return 'warning';
			case 'reject': return 'danger';
			default: return 'neutral';
		}
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>Domains</h1>
			{#if loaded}
				<p>{domains.length} domain{domains.length !== 1 ? 's' : ''}</p>
			{/if}
		</div>
		<div class="sj-page-head-right">
			<Button variant="primary" size="sm" onclick={openNew} disabled={!canWrite}>Add domain</Button>
		</div>
	</header>

	{#if !canWrite}
		<p class="sj-readonly-hint" role="status">Read-only access: adding, editing, and deleting domains requires the domains.write permission.</p>
	{/if}

	{#if listError && domains.length > 0}
		<div class="alert alert-danger sj-list-error">
			<span role="alert">{listError}</span>
			<Button variant="secondary" size="sm" onclick={load} disabled={loading}>{t('common.retry')}</Button>
		</div>
	{/if}

	<Card flush={true}>
		{#if loading && !loaded}
			<ListSkeleton rows={4} variant="table" label={t('loading.admin')} />
		{:else if listError && domains.length === 0}
			<div class="sj-table-message">
				<p role="alert">{listError}</p>
				<Button variant="secondary" size="sm" onclick={load} disabled={loading}>{t('common.retry')}</Button>
			</div>
		{:else if domains.length === 0}
			<EmptyState title="No domains configured." />
		{:else}
			<!-- Horizontally scrollable table wrapper requires keyboard focusability (DESIGN_PATTERNS.md §2.4). -->
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="sj-domain-scroll" role="region" tabindex="0" aria-label="Configured domains">
				<table class="sj-domain-table">
					<thead>
						<tr>
							<th scope="col">Name</th>
							<th scope="col">Type</th>
							<th scope="col">DMARC</th>
							<th scope="col">MTA-STS</th>
							<th scope="col">Max size</th>
							<th scope="col">Actions</th>
						</tr>
					</thead>
					<tbody>
						{#each domains as d (d.id)}
							<tr>
								<td data-label="Name">
									<span class="sj-name">{d.name}</span>
									{#if d.isPrimary}<Badge variant="accent" label="primary" />{/if}
								</td>
								<td data-label="Type">
									<Badge variant={d.isLocal ? 'success' : 'info'} label={d.isLocal ? 'Local' : 'Relay'} />
								</td>
								<td data-label="DMARC">
									<Badge variant={dmarcVariant(d.dmarcPolicy)} label={d.dmarcPolicy} />
								</td>
								<td data-label="MTA-STS">{d.mtaStsPolicy || '—'}</td>
								<td data-label="Max size">{formatByteSize(d.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES)}</td>
								<td data-label="Actions">
									<div class="sj-actions">
										<Button variant="ghost" size="sm" onclick={() => openEdit(d)} disabled={!canWrite} aria-label={`Edit ${d.name}`}>Edit</Button>
										<Button variant="ghost" size="sm" onclick={() => removeDomain(d)} disabled={!canWrite} aria-label={`Delete ${d.name}`}>Delete</Button>
									</div>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</Card>

	{#if showForm}
	<Dialog open={showForm} title={editing ? 'Edit domain' : 'Add domain'} onClose={closeForm}>
		{#snippet children()}
			{#if !canWrite}
				<div class="alert alert-danger" role="alert">{t('admin.domains.permission_lost')}</div>
			{:else if formError}
				<div class="alert alert-danger" role="alert">{formError}</div>
			{/if}
			<div class="sj-form">
				<Input label="Domain name" value={formName}
					error={formNameError}
					oninput={(e) => onFormNameInput((e.target as HTMLInputElement).value)}
					placeholder="example.com" maxlength={253} />
				<div class="sj-form-row">
					<Checkbox checked={formIsLocal} label="Local domain"
						onchange={(e) => formIsLocal = (e.target as HTMLInputElement).checked} />
					<Checkbox checked={formIsPrimary} label="Primary"
						onchange={(e) => formIsPrimary = (e.target as HTMLInputElement).checked} />
				</div>
				<div class="form-group">
					<label for="dmarc-sel">DMARC policy</label>
					<select id="dmarc-sel" bind:value={formDmarcPolicy}>
						<option value="none">None</option>
						<option value="quarantine">Quarantine</option>
						<option value="reject">Reject</option>
					</select>
				</div>
				<div class="form-group">
					<label for="mtasts-sel">MTA-STS</label>
					<select id="mtasts-sel" bind:value={formMtaStsPolicy}>
						<option value="none">None</option>
						<option value="testing">Testing</option>
						<option value="enforce">Enforce</option>
					</select>
				</div>
				<Input label="Max size (bytes)" type="number" min="1" step="1" value={formMaxMessageBytes}
					error={formMaxBytesError}
					hint="Default: 52428800 bytes (50 MiB). Enter a positive whole number of bytes."
					oninput={(e) => onFormMaxBytesInput((e.target as HTMLInputElement).value)} />
			</div>
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={save} disabled={saving || !canWrite}>{saving ? 'Saving…' : 'Save'}</Button>
			<Button variant="ghost" onclick={closeForm} disabled={saving}>Cancel</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if showDeleteConfirm}
	<Dialog open={showDeleteConfirm} title="Delete domain" onClose={closeDeleteDialog}>
		{#snippet children()}
			<p>Delete {deleteTargetName}? All users and mail under this domain will be affected.</p>
			{#if !canWrite}
				<div class="alert alert-danger" role="alert">{t('admin.domains.permission_lost')}</div>
			{:else if deleteError}
				{#if deleteOutcome === 'unconfirmed'}
					<div class="alert alert-danger" role="alert">Could not confirm whether {deleteTargetName} was deleted: {deleteError}. The outcome is unconfirmed — check the current domain list before trying again.</div>
				{:else}
					<div class="alert alert-danger" role="alert">Could not delete {deleteTargetName}: {deleteError}. The domain was not deleted.</div>
				{/if}
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="danger" onclick={doDeleteDomain} disabled={deleting || !canWrite}>{deleting ? 'Deleting…' : deleteError ? 'Retry delete' : 'Delete'}</Button>
			<Button variant="ghost" onclick={closeDeleteDialog} disabled={deleting}>Cancel</Button>
		{/snippet}
	</Dialog>
	{/if}
</div>

<style>
	.sj-page { max-width: 980px; }
	.sj-page-head {
		display: flex; align-items: flex-start; gap: 12px;
		margin-bottom: 16px; flex-wrap: wrap;
	}
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 {
		margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary);
	}
	.sj-page-head-left p { margin: 4px 0 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-page-head-right { display: flex; gap: 8px; align-items: center; }
	.sj-name { font-weight: 500; }
	.sj-actions { display: flex; gap: 4px; }
	.sj-form { display: flex; flex-direction: column; gap: 12px; }
	.sj-form-row { display: flex; gap: 16px; flex-wrap: wrap; }
	.form-group select {
		width: 100%; height: var(--control-height); padding: 0 10px;
		border: 1px solid var(--border-default); border-radius: var(--radius-sm);
		background: var(--surface-card); color: var(--text-primary);
		font: var(--font-sans); font-size: var(--text-sm);
	}
	.form-group select:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.form-group label {
		display: block; font-size: var(--text-sm); font-weight: 500;
		margin-bottom: 4px; color: var(--text-primary);
	}
	.alert {
		padding: 8px 12px; border-radius: var(--radius-sm); margin-bottom: 12px; font-size: var(--text-sm);
	}
	.alert-danger { background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg); }

	.sj-readonly-hint {
		margin: 0 0 var(--space-3);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.sj-list-error {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	.sj-table-message {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
		padding: var(--space-4);
	}
	.sj-domain-scroll {
		width: 100%;
		overflow-x: auto;
	}
	.sj-domain-scroll:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-domain-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	.sj-domain-table th {
		text-align: left;
		padding: var(--space-2) var(--space-3);
		font-size: var(--text-2xs);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-caption);
		font-weight: 600;
		border-bottom: 1px solid var(--border-default);
		white-space: nowrap;
	}
	.sj-domain-table td {
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		color: var(--text-primary);
		vertical-align: middle;
	}
	.sj-domain-table tbody tr:last-child td { border-bottom: 0; }
	.sj-domain-table th:last-child,
	.sj-domain-table td:last-child { text-align: right; }

	@media (max-width: 767px) {
		.sj-domain-scroll { overflow-x: visible; }
		.sj-domain-table,
		.sj-domain-table tbody,
		.sj-domain-table tr,
		.sj-domain-table td { display: block; width: 100%; }
		.sj-domain-table thead { display: none; }
		.sj-domain-table tbody tr {
			border: 1px solid var(--border-default);
			border-radius: var(--radius-md);
			margin-bottom: var(--space-2);
			padding: var(--space-2);
		}
		.sj-domain-table td {
			display: flex;
			flex-wrap: wrap;
			align-items: center;
			justify-content: space-between;
			gap: var(--space-2);
			padding: var(--space-1) 0;
			border-bottom: 0;
			text-align: left;
		}
		.sj-domain-table td::before {
			content: attr(data-label);
			font-size: var(--text-xs);
			color: var(--text-caption);
			font-weight: 600;
		}
		.sj-domain-table td[data-label='Actions'] { justify-content: flex-start; }
		.sj-domain-table td[data-label='Actions']::before { display: none; }
	}

	@media (forced-colors: active) {
		.sj-domain-table th,
		.sj-domain-table td,
		.sj-domain-table tbody tr { border-color: ButtonBorder; }
		.sj-domain-scroll:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
