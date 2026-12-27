<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { parseError, problemDetail } from '$lib/errors';
	import { Card, Badge, Button, Input, Dialog, EmptyState, Spinner, showToast } from '$lib/components/ui';
	import { adminFetch } from '$lib/admin/client';
	import { isRecord, safePositiveInt } from '$lib/components/ca/trace-evidence';
	import { t } from '$lib/i18n';

	// ── Types ──
	interface NamedLocation {
		id: number;
		name: string;
		description: string;
		ip_ranges: string[];
		countries: string[];
		is_trusted: boolean;
		deleted_at?: string | null;
		created_at: string;
		updated_at: string;
	}

	// ── State ──
	let locations: NamedLocation[] = $state([]);
	let loading = $state(true);
	let listError = $state('');

	let showForm = $state(false);
	let editing: NamedLocation | null = $state(null);
	let formName = $state('');
	let formCidrs = $state('');
	let formTrusted = $state(false);
	let formCidrError = $state('');
	let saving = $state(false);
	let formError = $state('');
	const canSave = $derived(!saving && !!formName.trim());

	let deleteTarget: NamedLocation | null = $state(null);
	let deleting = $state(false);

	let deletedLocations: NamedLocation[] = $state([]);
	let restoring = $state(false);
	let restored = $state<NamedLocation | null>(null);
	let deleteError = $state('');
	let references = $state<string[] | null>(null);
	let checking = $state(false);
	let reviewGeneration = 0;
	const deleteBlocked = $derived(deleting || checking || references === null || !!listError);

	async function reviewDelete(loc: NamedLocation) {
		const generation = ++reviewGeneration;
		deleteTarget = loc;
		deleteError = '';
		references = null;
		checking = true;
		try {
			const res = await adminFetch('/admin/conditional-access/policies');
			if (res.status !== 200) return;
			const policies: unknown = await res.json();
			if (generation !== reviewGeneration || deleteTarget?.id !== loc.id) return;
			if (!Array.isArray(policies)) return;
			const names: string[] = [];
			for (const policy of policies) {
				if (!isRecord(policy) || typeof policy.name !== 'string' || !isRecord(policy.conditions)) return;
				const { location_in, location_trusted } = policy.conditions;
				if (location_in !== undefined && safePositiveInt(location_in) === undefined) return;
				if (location_trusted !== undefined && typeof location_trusted !== 'boolean') return;
				if (location_in === loc.id || (loc.is_trusted && location_trusted !== undefined)) {
					names.push(policy.name);
				}
			}
			references = names;
		} catch {
			// A failed reference read cannot establish that no policies use the location.
		} finally {
			if (generation === reviewGeneration) checking = false;
		}
	}

	// ── CIDR validation ──
	// ponytail: inline regex, not a lib — the two CIDR patterns are simple enough.
	const CIDR_RE = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$|^[0-9a-fA-F:]+\/\d{1,3}$/;

	function validateCidrs(raw: string): string {
		const lines = raw.split('\n').map((l) => l.trim()).filter(Boolean);
		for (const line of lines) {
			if (!CIDR_RE.test(line)) {
				return t('admin.conditional_access.named_location.bad_cidr', { value: line });
			}
		}
		return '';
	}

	// ── Load ──
	onMount(load);

	async function load() {
		loading = true;
		listError = '';
		try {
			const res = await adminFetch('/admin/conditional-access/named-locations?include_deleted=1');
			if (res.status !== 200) throw new Error(String(res.status));
			const all: NamedLocation[] = await res.json();
			if (new SvelteSet(all.map((row) => row.id)).size !== all.length) {
				throw new Error(t('errors.request_failed'));
			}
			locations = all.filter((l) => !l.deleted_at);
			deletedLocations = all.filter((l) => !!l.deleted_at);
		} catch (e) {
			listError = parseError(e).message;
		} finally {
			loading = false;
		}
	}

	// ── CRUD ──
	function openNew() {
		editing = null;
		formName = '';
		formCidrs = '';
		formTrusted = false;
		formCidrError = '';
		formError = '';
		showForm = true;
	}

	function openEdit(loc: NamedLocation) {
		editing = loc;
		formName = loc.name;
		formCidrs = loc.ip_ranges.join('\n');
		formTrusted = loc.is_trusted;
		formCidrError = '';
		formError = '';
		showForm = true;
	}

	function handleCidrBlur() {
		formCidrError = validateCidrs(formCidrs);
	}

	async function save() {
		if (!canSave) return;
		formCidrError = validateCidrs(formCidrs);
		if (formCidrError) return;

		const cidrs = formCidrs.split('\n').map((l) => l.trim()).filter(Boolean);
		const body = {
			name: formName,
			description: editing?.description,
			cidrs,
			countries: editing?.countries ?? [],
			is_trusted: formTrusted
		};
		saving = true;
		formError = '';
		try {
			const method = editing ? 'PUT' : 'POST';
			const url = editing
				? `/admin/conditional-access/named-locations/${editing.id}`
				: '/admin/conditional-access/named-locations';
			await adminFetch(url, { method, body: JSON.stringify(body), onError: problemDetail });
			showForm = false;
			showToast(t('admin.conditional_access.named_location.saved_toast', { name: formName }));
			// A write returns only the ID. Read back PostgreSQL's canonical ranges.
			await load();
		} catch (e) {
			formError = parseError(e).message;
		} finally {
			saving = false;
		}
	}

	async function confirmDelete() {
		if (!deleteTarget || deleteBlocked) return;
		const target = deleteTarget;
		deleting = true;
		deleteError = '';
		try {
			await adminFetch(`/admin/conditional-access/named-locations/${target.id}`, { method: 'DELETE', onError: problemDetail });
			await load();
			if (!listError && deletedLocations.some((loc) => loc.id === target.id)) {
				showToast(t('admin.conditional_access.named_location.deleted_toast', { name: target.name }));
				deleteTarget = null;
				restored = null;
			} else {
				deleteError = t('admin.ca.unverified', { name: target.name });
			}
		} catch (e) {
			deleteError = parseError(e).message;
		} finally {
			deleting = false;
		}
	}

	async function restore(loc: NamedLocation) {
		if (restoring) return;
		restoring = true;
		restored = null;
		try {
			const res = await adminFetch(`/admin/conditional-access/named-locations/${loc.id}/restore`, {
				method: 'POST', onError: problemDetail
			});
			const receipt = res.status === 200 ? await res.json() : null;
			if (safePositiveInt(loc.id) === undefined || receipt?.id !== loc.id) {
				throw new Error(t('admin.ca.unverified', { name: loc.name }));
			}
			await load();
			if (!listError) restored = locations.find((row) => row.id === loc.id) ?? null;
			if (!restored) showToast(t('admin.ca.unverified', { name: loc.name }), { variant: 'danger' });
		} catch (e) {
			showToast(parseError(e).message, { variant: 'danger' });
		} finally {
			restoring = false;
		}
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.conditional_access.named_location.page_title')}</h1>
		</div>
		<div class="sj-page-head-right">
			<Button variant="primary" size="sm" onclick={openNew} data-testid="nl-new-btn">
				{t('admin.conditional_access.named_location.empty_cta')}
			</Button>
		</div>
	</header>
	{#if restored}
		<p role="status"><a href={'#location-' + restored.id}>{t('admin.ca.location_restored', { name: restored.name })}</a></p>
	{/if}

	{#if loading}
		<div aria-busy="true" data-testid="nl-loading">
			<span class="sr-only" role="status">{t('common.loading')}</span>
			<div class="nl-skeleton-rows">
				{#each [1, 2, 3] as _, i (i)}
					<div class="nl-skeleton-card"></div>
				{/each}
			</div>
		</div>
	{:else if listError}
		<div class="nl-error" role="alert" data-testid="nl-error">
			<span>{t('admin.conditional_access.named_location.load_error')}</span>
			<Button variant="secondary" size="sm" onclick={load} data-testid="nl-retry">
				{t('common.retry')}
			</Button>
		</div>
	{:else if locations.length === 0}
		<div data-testid="nl-empty">
			<EmptyState title={t('admin.conditional_access.named_location.empty')}>
				{#snippet action()}
					<Button variant="primary" size="sm" onclick={openNew} data-testid="nl-empty-cta">
						{t('admin.conditional_access.named_location.empty_cta')}
					</Button>
				{/snippet}
			</EmptyState>
		</div>
	{:else}
		<div class="nl-grid">
			{#each locations as loc (loc.id)}
				<Card>
					<div id="location-{loc.id}" tabindex="-1" class="nl-card" data-testid="nl-card-{loc.id}">
						<div class="nl-card-head">
							<span
								class="nl-name"
								data-testid="nl-name-{loc.id}"
								title={loc.name}
							>{loc.name}</span>
							<div class="nl-badges">
								{#if loc.is_trusted}
									<span data-testid="nl-trusted-badge-{loc.id}">
										<Badge
											variant="success"
											label={t('admin.conditional_access.named_location.trusted_badge')}
										/>
									</span>
								{/if}
							</div>
						</div>
						<div class="nl-cidrs">
							{#each loc.ip_ranges as cidr, i (i)}
								<span class="nl-cidr-chip">{cidr}</span>
							{/each}
						</div>
						<div class="nl-actions">
							<Button variant="ghost" size="sm" onclick={() => openEdit(loc)}>
								{t('admin.common.edit')}
							</Button>
							<Button
								variant="ghost"
								size="sm"
								onclick={() => reviewDelete(loc)}
								data-testid="nl-delete-btn-{loc.id}"
							>
								{t('admin.common.delete')}
							</Button>
						</div>
					</div>
				</Card>
			{/each}
		</div>
	{/if}

	<!-- Trash section -->
	{#if !loading && !listError && deletedLocations.length > 0}
		<details class="nl-trash">
			<summary class="nl-trash-summary" data-testid="nl-trash-toggle">
				{t('admin.conditional_access.named_location.trash_section')}
				{#if restoring}<Spinner size={16} />{/if}
			</summary>
			<div class="nl-trash-list">
				{#each deletedLocations as dl (dl.id)}
					<div class="nl-trash-row">
						<span class="nl-trash-name">{dl.name}</span>
						<Button
							variant="secondary"
							size="sm"
							onclick={() => restore(dl)}
							disabled={restoring}
							data-testid="nl-restore-btn-{dl.id}"
						>
							{t('admin.conditional_access.named_location.restore')}
						</Button>
					</div>
				{/each}
			</div>
		</details>
	{/if}
</div>

<!-- Create / Edit dialog -->
{#if showForm}
	<Dialog
		open={showForm}
		title={editing
			? t('admin.conditional_access.named_location.form_edit')
			: t('admin.conditional_access.named_location.form_new')}
		onClose={saving ? undefined : () => (showForm = false)}
	>
		{#snippet children()}
			<div class="sj-form" data-testid="nl-form-dialog">
				<Input
					label={t('admin.conditional_access.named_location.name_label')}
					bind:value={formName}
					disabled={saving}
					required
					data-testid="nl-name-input"
				/>
				<div class="sj-form-group">
					<label class="sj-form-label" for="nl-cidrs">
						{t('admin.conditional_access.named_location.cidr_label')}
					</label>
					<textarea
						id="nl-cidrs"
						class="nl-textarea"
						rows={4}
						disabled={saving}
						bind:value={formCidrs}
						oninput={() => { if (formCidrError) formCidrError = validateCidrs(formCidrs); }}
						onblur={handleCidrBlur}
						data-testid="nl-cidr-input"
					></textarea>
					{#if formCidrError}
						<div class="nl-field-error" role="alert" data-testid="nl-cidr-error">
							{formCidrError}
						</div>
					{/if}
				</div>
				<label class="nl-trusted-row">
					<input type="checkbox" bind:checked={formTrusted} disabled={saving} />
					<span>{t('admin.conditional_access.named_location.trusted_label')}</span>
				</label>
				{#if formError}
					<div class="nl-form-error" role="alert">{formError}</div>
				{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" disabled={!canSave} onclick={save} data-testid="nl-save-btn">
				{#if saving}<Spinner size={16} />{/if}
				{t('common.save')}
			</Button>
			<Button variant="secondary" disabled={saving} onclick={() => (showForm = false)}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
{/if}

<!-- Delete confirm dialog -->
{#if deleteTarget}
	<Dialog
		open={!!deleteTarget}
		title={t('admin.conditional_access.named_location.delete_title', { name: deleteTarget.name })}
		onClose={deleting ? undefined : () => (deleteTarget = null)}
	>
		{#snippet children()}
			<div data-testid="nl-delete-dialog">
				<p>{t('admin.ca.location_impact')}</p>
				{#if checking}
					<p role="status">{t('common.loading')}</p>
				{:else if references}
					<p>{t('admin.ca.references', { count: String(references.length) })}</p>
					<ul>{#each references as name, i (i)}<li>{name}</li>{/each}</ul>
				{:else}
					<p>{t('admin.ca.references_error')}</p>
				{/if}
				{#if deleteError}<p role="alert">{deleteError}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<Button
				variant="danger"
				disabled={deleteBlocked}
				onclick={confirmDelete}
				data-testid="nl-delete-confirm-btn"
			>
				{#if deleting}<Spinner size={16} />{/if}
				{t('admin.common.delete')}
			</Button>
			<Button variant="secondary" disabled={deleting} onclick={() => (deleteTarget = null)}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-page { max-width: 980px; }
	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
		flex-wrap: wrap;
	}
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-page-head-right { display: flex; gap: 8px; align-items: center; }

	.nl-error {
		display: flex;
		align-items: center;
		gap: 10px;
		padding: 10px 14px;
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
		margin-bottom: 12px;
	}

	.nl-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
		gap: 12px;
	}

	.nl-card {
		display: flex;
		flex-direction: column;
		gap: 8px;
		padding: 12px;
	}

	.nl-card-head {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
	}

	.nl-name {
		flex: 1;
		font-weight: var(--weight-medium);
		font-size: var(--text-sm);
		color: var(--text-primary);
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.nl-badges { display: flex; gap: 4px; flex-shrink: 0; }

	.nl-cidrs {
		display: flex;
		flex-wrap: wrap;
		gap: 4px;
	}

	.nl-cidr-chip {
		display: inline-block;
		padding: 2px 6px;
		border-radius: var(--radius-xs);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-secondary);
	}

	.nl-actions {
		display: flex;
		gap: 4px;
		margin-top: 4px;
	}

	/* Skeleton */
	.nl-skeleton-rows { display: flex; flex-direction: column; gap: 8px; }
	.nl-skeleton-card {
		height: 100px;
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		position: relative;
		overflow: hidden;
	}
	.nl-skeleton-card::after {
		content: '';
		position: absolute;
		inset: 0;
		background: linear-gradient(90deg, var(--gray-100) 25%, var(--gray-200) 50%, var(--gray-100) 75%);
		background-size: 400% 100%;
		animation: nl-shimmer var(--duration-slow) ease-in-out infinite;
	}

	/* Form */
	.sj-form { display: flex; flex-direction: column; gap: 12px; }
	.sj-form-group { display: flex; flex-direction: column; gap: 5px; }
	.sj-form-label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.nl-textarea {
		width: 100%;
		padding: 8px 10px;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		resize: vertical;
		box-sizing: border-box;
	}
	.nl-textarea:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.nl-field-error {
		padding: 6px 10px;
		border-radius: var(--radius-xs);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-xs);
		border: 1px solid var(--danger-solid);
	}
	.nl-form-error {
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
		font-size: var(--text-sm);
	}
	.nl-trusted-row {
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: var(--text-sm);
		color: var(--text-primary);
		cursor: pointer;
	}

	/* Trash */
	.nl-trash {
		margin-top: 24px;
		border-top: 1px solid var(--border-subtle);
		padding-top: 12px;
	}
	.nl-trash-summary {
		cursor: pointer;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-tertiary);
		display: flex;
		align-items: center;
		gap: 8px;
		list-style: none;
		padding: 4px 0;
		user-select: none;
	}
	.nl-trash-summary::-webkit-details-marker { display: none; }
	.nl-trash-list {
		margin-top: 8px;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.nl-trash-row {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
	}
	.nl-trash-name {
		flex: 1;
		font-size: var(--text-sm);
		color: var(--text-tertiary);
		text-decoration: line-through;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	/* sr-only: do NOT re-define; global.css owns it — ponytail: omit local definition, use global. */

	@keyframes nl-shimmer {
		0% { background-position: 100% 50%; }
		100% { background-position: 0% 50%; }
	}

	@media (prefers-reduced-motion: reduce) {
		.nl-skeleton-card::after { animation: none; }
	}

	@media (pointer: coarse) {
		.nl-trash-summary { min-height: 44px; }
		.nl-actions :global(.sj-btn) { min-height: 44px; }
	}
</style>
