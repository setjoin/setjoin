<svelte:options runes={true} />

<!--
	Admin scope-sets console (spec §7). Super-only (scope_sets.manage). Lists the
	named scope containers with a per-set member composition, opens ScopeSetEditor
	to create / edit, and deletes (blocked by the backend RESTRICT → the 409
	"N admins are scoped to this set" message surfaces inline).
-->

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet, SvelteMap } from 'svelte/reactivity';
	import { parseAdminId } from '../../adminId';
	import { page } from '$app/stores';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { Card, Table, Button, Dialog, ListSkeleton, Spinner, showToast } from '$lib/components/ui';
	import type { TableColumn } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import ScopeSetEditor from '$lib/components/admin/ScopeSetEditor.svelte';
	import {
		adminListScopeSets,
		adminGetScopeSet,
		adminDeleteScopeSet,
		type ScopeSet
	} from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { t } from '$lib/i18n';

	type CompositionCounts = { depts: number; groups: number; users: number };

	let sets = $state<ScopeSet[]>([]);
	const composition = new SvelteMap<number, CompositionCounts>();
	const compositionErrors = new SvelteSet<number>();
	const compositionRetrying = new SvelteSet<number>();
	let loadGeneration = 0;
	let loading = $state(true);
	let error = $state('');

	let editorOpen = $state(false);
	let editTarget = $state<ScopeSet | null>(null);

	let deleteTarget = $state<ScopeSet | null>(null);
	let deleteError = $state('');
	let deleting = $state(false);

	let canManage = $derived(hasPermission($adminPermissions, 'scope_sets.manage'));

	$effect(() => {
		if (!canManage) deleteTarget = null;
	});

	const COLUMNS: TableColumn[] = [
		{ key: 'name', label: t('admin.scope_sets.col_name') },
		{ key: 'reach', label: t('admin.scope_sets.col_reach') },
		{ key: 'actions', label: '' }
	];

	onMount(async () => {
		await load();
		// Deep link from the member-list "Scope set: …" chip → open that set.
		const id = parseAdminId($page.url.searchParams.get('id'));
		if (id !== null) {
			const target = sets.find((s) => s.id === id);
			if (target && canManage) openEdit(target);
		}
	});

	async function load() {
		const generation = ++loadGeneration;
		loading = true;
		error = '';
		compositionRetrying.clear();
		try {
			const listed = await adminListScopeSets();
			if (generation !== loadGeneration) return;
			sets = listed;
			// Only replace composition after the list read succeeds. A failed
			// reload keeps the last confirmed rows and their reach values.
			composition.clear();
			compositionErrors.clear();
			// The list endpoint carries no member composition; resolve it per set so
			// the list shows reach at a glance (sets are few — admin surface).
			await Promise.all(sets.map((s) => readComposition(s.id, generation, false)));
		} catch (e) {
			if (generation === loadGeneration) error = parseError(e).message;
		} finally {
			if (generation === loadGeneration) loading = false;
		}
	}

	async function readComposition(id: number, generation: number, retrying: boolean) {
		if (retrying) compositionRetrying.add(id);
		try {
			const full = await adminGetScopeSet(id);
			if (generation !== loadGeneration) return;
			const m = full.members ?? [];
			composition.set(id, {
				depts: m.filter((x) => x.memberType === 'ou').length,
				groups: m.filter((x) => x.memberType === 'group').length,
				users: m.filter((x) => x.memberType === 'user').length
			});
			compositionErrors.delete(id);
		} catch {
			if (generation !== loadGeneration) return;
			composition.delete(id);
			compositionErrors.add(id);
		} finally {
			if (retrying && generation === loadGeneration) compositionRetrying.delete(id);
		}
	}

	async function retryComposition(id: number) {
		if (!compositionErrors.has(id) || compositionRetrying.has(id)) return;
		await readComposition(id, loadGeneration, true);
	}

	function openCreate() {
		editTarget = null;
		editorOpen = true;
	}

	function openEdit(s: ScopeSet) {
		editTarget = s;
		editorOpen = true;
	}

	function reachText(id: number): string {
		const c = composition.get(id);
		if (!c) return '—';
		return t('admin.scope_sets.reach_summary', {
			depts: String(c.depts),
			groups: String(c.groups),
			users: String(c.users)
		});
	}

	async function confirmDelete() {
		if (!deleteTarget || deleting || !canManage) return;
		deleting = true;
		deleteError = '';
		try {
			await adminDeleteScopeSet(deleteTarget.id);
			showToast(t('admin.scope_sets.deleted'));
			deleteTarget = null;
			await load();
		} catch (e) {
			// The RESTRICT trigger 409 ("N admins are scoped to this set …") lands here.
			deleteError = parseError(e).message;
		} finally {
			deleting = false;
		}
	}
</script>

<div class="sj-admin-page">
	<header class="sj-admin-head">
		<div>
			<h1>{t('admin.scope_sets.title')}</h1>
			<p class="sj-sub">{t('admin.scope_sets.subtitle')}</p>
		</div>
		{#if canManage}
			<Button variant="primary" onclick={openCreate}>{t('admin.scope_sets.create')}</Button>
		{/if}
	</header>

	<Card flush={true}>
		{#if loading}
			<div class="sj-loading"><ListSkeleton rows={5} variant="table" label={t('common.loading')} /></div>
		{:else if sets.length === 0}
			{#if error}
				<div class="sj-empty-teach sj-load-error">
					<div class="sj-alert-danger" role="alert">{error}</div>
					<Button variant="secondary" onclick={() => void load()}>{t('common.retry')}</Button>
				</div>
			{:else}
				<div class="sj-empty-teach">
					<p class="sj-empty-title">{t('admin.scope_sets.none_title')}</p>
					<p class="sj-empty-body">{t('admin.scope_sets.none_body')}</p>
					{#if canManage}
						<Button variant="primary" onclick={openCreate}>{t('admin.scope_sets.create')}</Button>
					{/if}
				</div>
			{/if}
		{:else}
			{#if error}
				<div class="sj-list-error">
					<div class="sj-alert-danger" role="alert">{error}</div>
					<Button variant="secondary" size="sm" onclick={() => void load()}>{t('common.retry')}</Button>
				</div>
			{/if}
			{@const rows = sets as unknown as Record<string, unknown>[]}
			<Table columns={COLUMNS} {rows}>
				{#snippet cell(row, col)}
					{@const s = row as unknown as ScopeSet}
					{#if col.key === 'name'}
						{#if canManage}
							<button type="button" class="sj-set-name sj-set-name--action" onclick={() => openEdit(s)}>
								<Icon name="Boxes" size={15} strokeWidth={1.75} aria-hidden={true} />
								<span>{s.name}</span>
							</button>
						{:else}
							<span class="sj-set-name">
								<Icon name="Boxes" size={15} strokeWidth={1.75} aria-hidden={true} />
								<span>{s.name}</span>
							</span>
						{/if}
						{#if s.description}<div class="sj-sub">{s.description}</div>{/if}
					{:else if col.key === 'reach'}
						{#if compositionErrors.has(s.id)}
							<span class="sj-reach">
								<span role="status">{t('admin.scope_sets.reach_unavailable')}</span>
								<Button
									variant="ghost"
									size="sm"
									disabled={compositionRetrying.has(s.id)}
									onclick={() => void retryComposition(s.id)}
								>
									{#if compositionRetrying.has(s.id)}
										<Spinner size={16} label={t('common.loading')} />
									{/if}
									{t('common.retry')}
								</Button>
							</span>
						{:else}
							<span class="sj-reach">{reachText(s.id)}</span>
						{/if}
					{:else if col.key === 'actions'}
						{#if canManage}
							<Button variant="ghost" size="sm" onclick={() => openEdit(s)}>{t('admin.scope_sets.edit')}</Button>
							<Button variant="ghost" size="sm" onclick={() => { deleteTarget = s; deleteError = ''; }}>{t('common.delete')}</Button>
						{/if}
					{/if}
				{/snippet}
			</Table>
		{/if}
	</Card>
</div>

{#if editorOpen}
	<ScopeSetEditor
		set={editTarget}
		existingNames={sets.map((s) => s.name)}
		onClose={() => (editorOpen = false)}
		onSaved={load}
	/>
{/if}

{#if deleteTarget}
	<Dialog open title={t('admin.scope_sets.delete_title')} onClose={deleting ? undefined : () => (deleteTarget = null)}>
		{#snippet children()}
			<p>{t('admin.scope_sets.delete_body', { name: deleteTarget!.name })}</p>
			{#if deleteError}<div class="sj-alert-danger" role="alert">{deleteError}</div>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={deleting} onclick={() => (deleteTarget = null)}>{t('common.cancel')}</Button>
			<Button variant="danger" disabled={deleting} onclick={() => void confirmDelete()}>
				{#if deleting}<Spinner size={16} label={t('common.loading')} />{/if}
				{t('common.delete')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-admin-page {
		padding: var(--space-4);
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.sj-admin-head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: var(--space-3);
	}
	.sj-admin-head h1 {
		margin: 0;
	}
	.sj-sub {
		margin: 2px 0 0;
		color: var(--text-caption);
		font-size: var(--text-sm);
	}
	.sj-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-5, 24px);
	}
	.sj-set-name {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		font: inherit;
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.sj-set-name--action {
		background: none;
		border: none;
		padding: 0;
		cursor: pointer;
	}
	.sj-set-name--action:hover {
		color: var(--text-accent);
	}
	.sj-set-name--action:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		border-radius: var(--radius-xs);
	}
	.sj-list-error {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		flex-wrap: wrap;
		padding: var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
	}
	.sj-load-error {
		width: 100%;
	}
	.sj-load-error .sj-alert-danger {
		width: 100%;
	}
	.sj-reach {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-empty-teach {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-2);
		padding: 32px 16px;
		text-align: center;
	}
	.sj-empty-title {
		margin: 0;
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.sj-empty-body {
		margin: 0;
		max-width: 420px;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
</style>
