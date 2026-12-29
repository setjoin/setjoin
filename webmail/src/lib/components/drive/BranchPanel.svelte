<svelte:options runes={true} />

<script lang="ts">
	import * as api from '$lib/drive/api';
	import { type DriveBranch } from '$lib/drive/api';
	import { formatDateTime } from '$lib/i18n';
	import { Badge, Button, Drawer, IconButton, Input, Spinner, Switch, type DrawerMode } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { driveErrorMessage } from '$lib/drive/errors';
	import ResolveDialog from './ResolveDialog.svelte';

	let {
		nodeId,
		fromVersionId,
		canWrite,
		fileName,
		open = true,
		mode = 'responsive',
		onClose,
		onChanged,
	}: {
		nodeId: number;
		/** The drawer's currently-selected version — the base for "New branch from this version". */
		fromVersionId: number;
		canWrite: boolean;
		/** The file's current name — ResolveDialog's keep_both default naming. */
		fileName: string;
		open?: boolean;
		mode?: DrawerMode;
		onClose?: () => void;
		/** Fired after any mutation so the parent can refresh badges/lanes. */
		onChanged?: () => void;
	} = $props();

	const STATUS_VARIANT: Record<DriveBranch['status'], 'accent' | 'warning' | 'success' | 'neutral'> = {
		open: 'accent',
		review: 'warning',
		merged: 'success',
		discarded: 'neutral',
	};

	let branches = $state<DriveBranch[]>([]);
	let loading = $state(true);
	let showClosed = $state(false);
	let error = $state('');
	let renamingId = $state<number | null>(null);
	let renameValue = $state('');
	let newBranchName = $state('');
	let saving = $state(false);
	let generation = 0;
	let listRequest = 0;
	let resolvingBranch = $state<DriveBranch | null>(null);
	const canCreate = $derived(canWrite && !saving && Number.isSafeInteger(fromVersionId) && fromVersionId > 0 && newBranchName.trim().length > 0);

	let prevOpen: boolean | undefined;
	let prevNodeId: number | undefined;
	let prevCanWrite: boolean | undefined;
	$effect(() => {
		if (prevOpen !== undefined && (open !== prevOpen || nodeId !== prevNodeId || canWrite !== prevCanWrite)) {
			renamingId = null;
			renameValue = '';
			newBranchName = '';
			resolvingBranch = null;
			saving = false;
			generation++;
		}
		prevOpen = open;
		prevNodeId = nodeId;
		prevCanWrite = canWrite;
	});
	$effect(() => () => { generation++; });

	async function load() {
		const request = ++listRequest;
		loading = true;
		branches = [];
		error = '';
		try {
			const rows = await api.listBranches(nodeId, { all: showClosed });
			if (request === listRequest) branches = rows;
		} catch (e) {
			if (request === listRequest) error = driveErrorMessage(e);
		} finally {
			if (request === listRequest) loading = false;
		}
	}

	let prevLoadKey: string | undefined;
	$effect(() => {
		const key = JSON.stringify([open, nodeId, showClosed]);
		if (!open) {
			prevLoadKey = key;
			listRequest++;
			return;
		}
		if (key !== prevLoadKey) {
			prevLoadKey = key;
			void load();
		}
	});
	$effect(() => () => { listRequest++; });

	function toggleShowClosed() {
		showClosed = !showClosed;
	}

	async function mutate(write: () => Promise<unknown>, creating = false) {
		if (!open || !canWrite || saving) return;
		const current = generation;
		saving = true;
		try {
			await write();
			if (current !== generation) return;
			if (creating) newBranchName = '';
			await load();
			if (current === generation) onChanged?.();
		} catch (e) {
			if (current === generation) error = driveErrorMessage(e);
		} finally {
			if (current === generation) saving = false;
		}
	}

	function submitNewBranch() {
		if (canCreate) void mutate(() => api.createBranch(nodeId, newBranchName.trim(), fromVersionId), true);
	}

	function startRename(b: DriveBranch) {
		renamingId = b.id;
		renameValue = b.name;
	}

	function focusInput(input: HTMLInputElement) {
		input.focus();
	}

	function commitRename(b: DriveBranch) {
		if (renamingId !== b.id) return;
		const v = renameValue.trim();
		renamingId = null;
		if (!v || v === b.name) return;
		void mutate(() => api.renameBranch(b.id, v));
	}
</script>

<Drawer
	{open}
	{mode}
	title={t('drive.branch.panel')}
	size="compact"
	{onClose}
>
	{#snippet headerActions()}
		<Switch checked={showClosed} onchange={toggleShowClosed} label={t('drive.branch.showClosed')} />
	{/snippet}

	<div class="bp">

	{#if error}
		<p class="bp__error" role="alert">{error}</p>
	{/if}

	{#if canWrite}
		<div class="bp__create">
			<Input
				label={t('drive.branch.name')}
				placeholder={t('drive.branch.name')}
				bind:value={newBranchName}
				disabled={saving}
				onkeydown={(e: KeyboardEvent) => {
					if (e.key === 'Enter' && !e.isComposing) submitNewBranch();
				}}
			/>
			<Button variant="secondary" size="sm" disabled={!canCreate} onclick={submitNewBranch}>
				<Icon name="GitBranch" size={14} />
				{t('drive.branch.create')}
			</Button>
		</div>
	{/if}

	{#if loading}
		<div class="bp__loading"><Spinner /></div>
	{:else if branches.length === 0}
		<p class="bp__empty">{t('drive.branch.empty')}</p>
	{:else}
		<ul class="bp__list">
			{#each branches as b (b.id)}
				<li class="bp__row">
					<div class="bp__row-head">
						{#if renamingId === b.id}
							<input
								class="bp__rename"
								aria-label={t('drive.branch.rename')}
								use:focusInput
								bind:value={renameValue}
								onblur={() => commitRename(b)}
								onkeydown={(e) => {
									if (e.key === 'Enter' && !e.isComposing) commitRename(b);
									if (e.key === 'Escape') {
										e.preventDefault();
										e.stopPropagation();
										renamingId = null;
									}
								}}
							/>
						{:else}
							<span class="bp__name">{b.name}</span>
						{/if}
						<Badge variant={STATUS_VARIANT[b.status]} label={t(`drive.branch.status.${b.status}`)} />
						{#if b.autoCreated}
							<Badge variant="neutral" label={t('drive.branch.auto')} />
						{/if}
					</div>
					<div class="bp__meta">
						<span>{t('drive.branch.forkedAt', { n: String(b.forkedFromVersionId) })}</span>
						<span>{formatDateTime(b.createdAt)}</span>
					</div>
					{#if canWrite && (b.status === 'open' || b.status === 'review')}
						<div class="bp__actions">
							<IconButton label={t('drive.branch.rename')} size="sm" disabled={saving} onclick={() => startRename(b)}>
								<Icon name="Pencil" size={14} />
							</IconButton>
							{#if b.status === 'open'}
								<Button variant="ghost" size="sm" disabled={saving} onclick={() => mutate(() => api.setBranchStatus(b.id, 'review'))}>{t('drive.branch.review')}</Button>
							{:else}
								<span class="bp__review-requested">{t('drive.branch.reviewRequested')}</span>
							{/if}
							<Button variant="ghost" size="sm" disabled={saving} onclick={() => (resolvingBranch = b)}>{t('drive.branch.resolve')}</Button>
						</div>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
	</div>
</Drawer>

{#if open && canWrite && resolvingBranch}
	<ResolveDialog
		open={true}
		branch={resolvingBranch}
		{nodeId}
		{fileName}
		onClose={() => (resolvingBranch = null)}
		onResolved={() => {
			resolvingBranch = null;
			void load();
			onChanged?.();
		}}
	/>
{/if}

<style>
	.bp {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.bp__error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
		margin: 0;
	}
	.bp__create {
		display: flex;
		align-items: flex-end;
		gap: var(--space-2);
	}
	.bp__loading {
		display: flex;
		justify-content: center;
		padding: var(--space-4);
	}
	.bp__empty {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0;
	}
	.bp__list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.bp__row {
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: var(--space-2);
	}
	.bp__row-head {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.bp__name {
		flex: 1;
		font-size: var(--text-sm);
		font-weight: 500;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.bp__rename {
		flex: 1;
		font-size: var(--text-sm);
		border: 1px solid var(--border-accent);
		border-radius: var(--radius-xs);
		padding: 2px 6px;
		background: var(--surface-card);
		color: var(--text-primary);
	}
	.bp__meta {
		display: flex;
		gap: var(--space-3);
		font-size: var(--text-xs);
		color: var(--text-caption);
		margin-top: var(--space-1);
	}
	.bp__actions {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin-top: var(--space-2);
	}
	.bp__review-requested {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
</style>
