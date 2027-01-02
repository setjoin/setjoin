<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { parseAdminTimestamp, validCalendarDay } from '../../adminTimestamp';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { extractSafeErrorDetails, problemDetail } from '$lib/errors';
	import { adminFetch } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import { Card, Badge, Button, Dialog, EmptyState, ListSkeleton, Spinner, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';

	interface TrustAnchor {
		id: number;
		label: string;
		subjectCn: string;
		fingerprint: string;
		domainId: number | null;
		notBefore: string | null;
		notAfter: string | null;
		createdAt: string;
	}

	const canWrite = $derived(hasPermission($adminPermissions, 'mail.security'));
	let deleteError = $state('');
	let anchors = $state<TrustAnchor[]>([]);
	let loading = $state(true);
	let error = $state('');

	// Import form
	let importLabel = $state('');
	let importFile = $state<File | null>(null);
	let importing = $state(false);
	let importError = $state('');
	let fileInputEl = $state<HTMLInputElement | undefined>(undefined);

	// Delete dialog
	let deleteTarget = $state<TrustAnchor | null>(null);
	let deleting = $state(false);

	onMount(() => { load(); });

	async function failure(res: Response) {
		if (res.status < 400 || res.status >= 500) return `HTTP ${res.status}`;
		const body = await res.json().catch(() => null);
		return [body?.detail, body?.error, body?.title].find(value => typeof value === 'string' && value.trim()) || `HTTP ${res.status}`;
	}

	function validExpiry(value: unknown): boolean {
		if (value === null) return true;
		if (typeof value !== 'string') return false;
		return value.length === 10 ? validCalendarDay(value) : Number.isFinite(parseAdminTimestamp(value));
	}

	async function load() {
		loading = true;
		error = '';
		try {
			const res = await adminFetch('/admin/smime/trust-anchors', { onError: problemDetail });
			if (!res.ok) {
				error = await failure(res);
				return;
			}
			const data = await res.json() as { anchors: TrustAnchor[] };
			if (!Array.isArray(data?.anchors) || !data.anchors.every(anchor =>
				Number.isSafeInteger(anchor?.id) && typeof anchor.label === 'string'
				&& typeof anchor.fingerprint === 'string' && /^[a-f0-9]{64}$/i.test(anchor.fingerprint)
				&& validExpiry(anchor.notAfter))
				|| new SvelteSet(data.anchors.map(anchor => anchor.id)).size !== data.anchors.length) {
				throw new Error(t('admin.smime_trust.invalid'));
			}
			anchors = data.anchors;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load trust anchors';
		} finally {
			loading = false;
		}
	}

	function isExpired(notAfter: string): boolean {
		return new Date(notAfter) < new Date();
	}

	function formatDate(iso: string): string {
		return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
	}

	function onFileChange(e: Event) {
		const input = e.target as HTMLInputElement;
		importFile = input.files?.[0] ?? null;
	}

	async function doImport() {
		if (!canWrite || loading || importing || deleteTarget) return;
		if (!importFile) {
			importError = 'Select a PEM file to import.';
			return;
		}
		importing = true;
		importError = '';
		try {
			const form = new FormData();
			form.append('label', importLabel.trim() || importFile.name);
			form.append('cert', importFile);
			const res = await adminFetch('/admin/smime/trust-anchors', { method: 'POST', body: form });
			if (!res.ok) {
				importError = await failure(res);
				return;
			}
			importLabel = '';
			importFile = null;
			if (fileInputEl) fileInputEl.value = '';
			showToast(t('admin.smime_trust.imported'));
			await load();
		} catch (e) {
			importError = e instanceof Error ? e.message : 'Import failed';
		} finally {
			importing = false;
		}
	}

	function openDelete(anchor: TrustAnchor) {
		deleteError = '';
		deleteTarget = anchor;
	}

	async function confirmDelete() {
		if (!deleteTarget || !canWrite || deleting) return;
		deleteError = '';
		deleting = true;
		const { id, label } = deleteTarget;
		try {
			const res = await adminFetch(`/admin/smime/trust-anchors/${id}`, { method: 'DELETE', onError: problemDetail });
			if (!res.ok) throw Object.assign(new Error(await failure(res)), { status: res.status });
			deleteTarget = null;
			await load();
		} catch (e) {
			const { status } = extractSafeErrorDetails(e, { surface: 'admin' });
			if (status && status >= 400 && status < 500 && status !== 408) {
				deleteError = e instanceof Error ? e.message : 'Delete failed';
				return;
			}
			// The server may have committed. Retry must read the list before a new confirmation.
			anchors = [];
			error = t('admin.smime_trust.delete_uncertain', { label });
			deleteTarget = null;
		} finally {
			deleting = false;
		}
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.smime_trust.title')}</h1>
			<p>{t('admin.smime_trust.desc')}</p>
		</div>
	</header>

	<Card title={t('admin.smime_trust.title')}>
		{#snippet children()}
			{#if loading}
				<ListSkeleton rows={4} variant="table" label={t('loading.admin')} />
			{:else if error}
				<div class="sj-alert sj-alert--danger" role="alert">{error}</div>
				<Button variant="secondary" onclick={load}>{t('common.retry')}</Button>
			{:else if anchors.length === 0}
				<EmptyState title={t('admin.smime_trust.none')} />
			{:else}
				<!-- Keep the trust anchors table keyboard-scrollable on narrow screens. -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" tabindex="0" aria-label={t('admin.smime_trust.title')}>
					<table class="sj-table">
						<thead>
							<tr>
								<th>{t('admin.smime_trust.label')}</th>
								<th>Subject CN</th>
								<th>{t('admin.smime_trust.expires')}</th>
								<th></th>
							</tr>
						</thead>
						<tbody>
							{#each anchors as anchor (anchor.id)}
								<tr>
									<td class="sj-cell-label">{anchor.label}</td>
									<td class="sj-cell-mono">{anchor.subjectCn || '—'}</td>
									<td>
										<span class:sj-expired={anchor.notAfter && isExpired(anchor.notAfter)}>
											{anchor.notAfter ? formatDate(anchor.notAfter) : '—'}
										</span>
										{#if anchor.notAfter && isExpired(anchor.notAfter)}
											<Badge variant="warning" label={t('admin.smime_trust.expired')} />
										{/if}
									</td>
									<td class="sj-cell-action">
										<Button
											variant="ghost"
											size="sm"
											disabled={!canWrite || importing}
											onclick={() => openDelete(anchor)}
										>
											<Icon name="Trash2" size={14} />
											{t('admin.smime_trust.delete')}
										</Button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/snippet}
	</Card>

	<div style="margin-top:12px">
		<Card title={t('admin.smime_trust.import')}>
			{#snippet children()}
				<div class="sj-import-form">
					<div class="sj-field">
						<label for="import-label" class="sj-label">{t('admin.smime_trust.label')}</label>
						<input
							id="import-label"
							class="sj-input"
							type="text"
							maxlength="128"
							placeholder="e.g. Corporate CA"
							bind:value={importLabel}
						/>
					</div>
					<div class="sj-field">
						<label for="import-cert" class="sj-label">{t('admin.smime_trust.cert')}</label>
						<input
							id="import-cert"
							class="sj-input"
							type="file"
							accept=".pem,.crt,.cer"
							onchange={onFileChange}
							bind:this={fileInputEl}
						/>
					</div>
					{#if importError}
						<div class="sj-field-error" role="alert">{importError}</div>
					{/if}
					<div class="sj-btn-row">
						<Button
							variant="primary"
							size="sm"
							onclick={doImport}
							disabled={!canWrite || loading || importing || !importFile}
						>
							{#if importing}
								<Spinner size={16} />
							{:else}
								<Icon name="Plus" size={14} />
							{/if}
							{t('admin.smime_trust.import')}
						</Button>
					</div>
				</div>
			{/snippet}
		</Card>
	</div>
</div>

<!-- Delete confirmation dialog -->
<Dialog
	open={deleteTarget !== null}
	title={t('admin.smime_trust.delete')}
	onClose={() => { if (!deleting) deleteTarget = null; }}
>
	{#snippet children()}
		<p>{t('admin.smime_trust.delete_confirm')}</p>
		{#if deleteTarget}
			<p class="sj-delete-target">{deleteTarget.label}</p>
			<code>{deleteTarget.fingerprint}</code>
			{#if deleteError}<p class="sj-field-error" role="alert">{deleteError}</p>{/if}
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" size="sm" onclick={() => { deleteTarget = null; }} disabled={deleting}>
			{t('admin.common.cancel')}
		</Button>
		<Button variant="danger" size="sm" onclick={confirmDelete} disabled={deleting || !canWrite}>
			{#if deleting}<Spinner size={16} />{/if}
			{t('admin.smime_trust.delete')}
		</Button>
	{/snippet}
</Dialog>

<style>
	code, .sj-delete-target, .sj-field-error, .sj-alert { overflow-wrap: anywhere; }
	.sj-page { max-width: 980px; }
	.sj-page-head { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 { margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px); font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary); }
	.sj-page-head-left p { margin: 4px 0 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-alert { padding: 10px 14px; border-radius: var(--radius-md); font-size: var(--text-sm); margin-bottom: 12px; }
	.sj-alert--danger { background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg); }
	.table-scroll { overflow-x: auto; }
	.table-scroll:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

	@media (forced-colors: active) {
		.table-scroll:focus-visible { outline-color: Highlight; }
	}
	.sj-table { width: 100%; border-collapse: collapse; }
	.sj-table th { text-align: left; padding: 8px 12px; font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-tertiary); font-weight: 600; border-bottom: 1px solid var(--border-default); }
	.sj-table td { padding: 8px 12px; font-size: var(--text-sm); border-bottom: 1px solid var(--border-subtle); vertical-align: middle; }
	.sj-cell-label { font-weight: var(--weight-medium); color: var(--text-primary); }
	.sj-cell-mono { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-cell-action { text-align: right; white-space: nowrap; }
	.sj-expired { color: var(--warning-fg); }
	.sj-import-form { display: flex; flex-direction: column; gap: 12px; max-width: 480px; }
	.sj-field { display: flex; flex-direction: column; gap: 4px; }
	.sj-label { font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); }
	.sj-input { width: 100%; height: 32px; padding: 0 10px; border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-input); color: var(--text-primary); font-family: var(--font-sans); font-size: var(--text-sm); box-sizing: border-box; }
	.sj-input[type="file"] { height: auto; padding: 6px 10px; }
	.sj-input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.sj-field-error { font-size: var(--text-sm); color: var(--danger-fg); }
	.sj-btn-row { display: flex; gap: 8px; align-items: center; }
	.sj-delete-target { font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); margin-top: 8px; }
</style>
