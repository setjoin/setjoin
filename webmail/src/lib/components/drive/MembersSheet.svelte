<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import * as api from '$lib/drive/api';
	import type { DriveMember } from '$lib/drive/api';
	import { directorySearch, setDirectoryAccountId } from '$lib/stores/directory';
	import type { DirectoryMember } from '$lib/stores/directory';
	import { Dialog, Button, IconButton, Input, Select, Spinner } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { driveErrorMessage } from '$lib/drive/errors';

	let {
		open,
		spaceId,
		isManager,
		selfEmail,
		onClose,
		onLeft,
	}: {
		open: boolean;
		spaceId: number | null;
		isManager: boolean;
		selfEmail: string;
		onClose: () => void;
		/** Called after a successful self-leave — DriveApp reloads the space list
		 *  (the left space no longer belongs to `spaces`) and owns closing here. */
		onLeft?: () => void;
	} = $props();

	let members = $state<DriveMember[]>([]);
	let loading = $state(true);
	let error = $state('');
	let query = $state('');
	const canSearch = $derived([...query.trim()].length >= 2);
	let results = $state<DirectoryMember[]>([]);
	let selected = $state<DirectoryMember | null>(null);
	let searching = $state(false);
	let searchError = $state('');
	let saving = $state(false);
	let ready = $state(false);
	let generation = 0;
	let pendingLeave: number | undefined;
	let searchGeneration = 0;
	let inviteRole = $state('viewer');

	function resetPicker() {
		searchGeneration += 1;
		query = '';
		results = [];
		selected = null;
		searching = false;
		searchError = '';
		inviteRole = 'viewer';
	}

	function close() {
		generation++;
		resetPicker();
		onClose();
	}

	async function load() {
		if (spaceId === null) return;
		const current = generation;
		loading = true;
		ready = false;
		members = [];
		try {
			const rows = await api.listMembers(spaceId);
			if (generation !== current) return;
			if (rows.some(row => !Number.isSafeInteger(row.userId) || row.userId <= 0) ||
				new SvelteSet(rows.map(row => row.userId)).size !== rows.length) {
				error = t('drive.members.invalidSelection');
				return;
			}
			members = rows;
			ready = true;
			error = '';
		} catch (e) {
			if (generation === current) error = driveErrorMessage(e);
		} finally {
			if (generation === current) loading = false;
		}
	}

	$effect(() => {
		isManager;
		resetPicker();
		saving = false;
		ready = false;
		members = [];
		error = '';
		if (open && spaceId !== null) void load();
		return () => {
			generation++;
			searchGeneration++;
		};
	});

	async function revoke(userId: number, leaving = false) {
		if (!open || spaceId === null || !ready || saving || (!leaving && !isManager)) return;
		const current = generation;
		if (leaving) pendingLeave = current;
		saving = true;
		try {
			await api.revokeMember(spaceId, userId);
			if (generation !== current) return;
			if (leaving) {
				close();
				onLeft?.();
				return;
			}
			await load();
		} catch (e) {
			if (generation === current) error = driveErrorMessage(e);
		} finally {
			if (pendingLeave === current) pendingLeave = undefined;
			if (generation === current) saving = false;
		}
	}

	function directoryId(value: string): number | null {
		if (typeof value !== 'string' || !/^[0-9]+$/.test(value)) return null;
		const id = Number(value);
		return Number.isSafeInteger(id) && id > 0 ? id : null;
	}

	const available = $derived.by(() => {
		if (!ready) return [];
		const memberIds = new SvelteSet(members.map((member) => member.userId));
		return results.filter((candidate) => {
			const id = directoryId(candidate.id);
			return id !== null && !memberIds.has(id);
		});
	});

	// The grant endpoint intentionally remains ID-based; directorySearch is the
	// existing authenticated identity resolver and returns users.id as a decimal
	// string. Its shared SQL visibility seam excludes guests, matching the Drive
	// reducer's authoritative prohibition on ad-hoc guest grants.
	async function runSearch() {
		selected = null;
		const generation = ++searchGeneration;
		const trimmed = query.trim();
		if (!canSearch) {
			results = [];
			searching = false;
			searchError = '';
			return;
		}

		searching = true;
		searchError = '';
		results = [];
		try {
			setDirectoryAccountId('-1');
			const found = await directorySearch(trimmed, 8);
			if (generation !== searchGeneration) return;
			results = found;
		} catch {
			if (generation !== searchGeneration) return;
			results = [];
			searchError = t('drive.members.searchFailed');
		} finally {
			if (generation === searchGeneration) searching = false;
		}
	}

	function pick(candidate: DirectoryMember) {
		searchGeneration += 1;
		selected = candidate;
		query = '';
		results = [];
		searching = false;
		searchError = '';
	}

	function changeSelection() {
		selected = null;
		query = '';
		results = [];
		searchError = '';
	}

	async function submitInvite() {
		if (!open || !isManager || spaceId === null || !ready || !selected || saving) return;
		const id = directoryId(selected.id);
		if (id === null || members.some((m) => m.userId === id)) {
			error = t('drive.members.invalidSelection');
			return;
		}
		const current = generation;
		saving = true;
		try {
			await api.grantMember(spaceId, id, inviteRole);
			if (generation !== current) return;
			changeSelection();
			await load();
		} catch (e) {
			if (generation === current) error = driveErrorMessage(e);
		} finally {
			if (generation === current) saving = false;
		}
	}
</script>

<Dialog {open} title={t('drive.members.title')} onClose={() => { if (pendingLeave !== generation) close(); }}>
	{#if error}
		<p class="ms__error" role="alert">{error}</p>
	{/if}

	{#if isManager}
		<div class="ms__invite">
			<div class="ms__picker">
				{#if selected}
					<span class="ms__picker-label">{t('drive.members.person')}</span>
					<div class="ms__selection">
						<span>
							<strong>{selected.displayName || selected.email}</strong>
							<small>{selected.email}</small>
						</span>
						<Button variant="secondary" size="sm" disabled={saving} onclick={changeSelection}>
							{t('drive.members.change')}
						</Button>
					</div>
				{:else}
					<Input
						label={t('drive.members.person')}
						placeholder={t('drive.members.searchPlaceholder')}
						autocomplete="off"
						bind:value={query}
						oninput={() => void runSearch()}
					/>
					<div class="ms__search-status" aria-live="polite">
						{#if searching}
							<span>{t('drive.members.searching')}</span>
						{:else if searchError}
							<span class="ms__search-error" role="alert">{searchError}</span>
						{:else if ready && canSearch && available.length === 0}
							<span>{t('drive.members.noResults')}</span>
						{/if}
					</div>
					{#if available.length > 0}
						<ul class="ms__results" aria-label={t('drive.members.searchResults')}>
							{#each available as candidate (candidate.id)}
								<li>
									<button type="button" class="ms__result" onclick={() => pick(candidate)}>
										<strong>{candidate.displayName || candidate.email}</strong>
										<small>{candidate.email}</small>
									</button>
								</li>
							{/each}
						</ul>
					{/if}
				{/if}
			</div>
			<Select label={t('drive.members.roleLabel')} disabled={saving} bind:value={inviteRole} options={[
				{ value: 'viewer', label: t('drive.members.role.viewer') },
				{ value: 'editor', label: t('drive.members.role.editor') },
				{ value: 'manager', label: t('drive.members.role.manager') },
			]} />
			<Button variant="primary" size="sm" disabled={!ready || !selected || saving} onclick={submitInvite}>
				{t('drive.members.add')}
			</Button>
		</div>
	{/if}

	{#if loading}
		<div class="ms__loading"><Spinner /></div>
	{:else}
		<ul class="ms__list">
			{#each members as member (member.userId)}
				<li class="ms__row">
					<span class="ms__name">{member.displayName || member.email}</span>
					<span class="ms__role">{t(`drive.members.role.${member.role}`)}</span>
					{#if isManager && member.email !== selfEmail}
						<IconButton label={t('drive.members.remove')} size="sm" disabled={saving} onclick={() => revoke(member.userId)}>
							<Icon name="X" size={14} />
						</IconButton>
					{:else if member.email === selfEmail && member.role !== 'manager'}
						<Button variant="ghost" size="sm" disabled={saving} onclick={() => revoke(member.userId, true)}>{t('drive.space.leave')}</Button>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</Dialog>

<style>
	.ms__invite {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(8rem, auto) auto;
		align-items: flex-end;
		gap: var(--space-2);
		margin-bottom: var(--space-4);
	}
	.ms__picker {
		position: relative;
		min-width: 0;
	}
	.ms__picker-label {
		display: block;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin-bottom: 5px;
	}
	.ms__selection {
		min-height: var(--control-height);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
	}
	.ms__selection > span,
	.ms__result {
		display: flex;
		flex-direction: column;
		min-width: 0;
	}
	.ms__selection strong,
	.ms__selection small,
	.ms__result strong,
	.ms__result small {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.ms__selection strong,
	.ms__result strong {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.ms__selection small,
	.ms__result small,
	.ms__search-status {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.ms__search-status {
		min-height: 1.25rem;
		padding-top: var(--space-1);
	}
	.ms__search-error {
		color: var(--danger-fg);
	}
	.ms__results {
		position: absolute;
		z-index: 2;
		left: 0;
		right: 0;
		list-style: none;
		margin: 0;
		padding: var(--space-1);
		max-height: 14rem;
		overflow-y: auto;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		box-shadow: var(--shadow-md);
	}
	.ms__result {
		width: 100%;
		padding: var(--space-2);
		text-align: left;
		font: inherit;
		background: transparent;
		border: 0;
		border-radius: var(--radius-sm);
		cursor: pointer;
	}
	.ms__result:hover,
	.ms__result:focus-visible {
		background: var(--surface-hover);
		outline: none;
	}
	.ms__error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
		margin: 0 0 var(--space-3);
	}
	.ms__loading {
		display: flex;
		justify-content: center;
		padding: var(--space-4);
	}
	.ms__list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.ms__row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}
	.ms__row:hover {
		background: var(--surface-hover);
	}
	.ms__name {
		flex: 1;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-size: var(--text-sm);
	}
	.ms__role {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	@media (max-width: 640px) {
		.ms__invite {
			grid-template-columns: 1fr;
			align-items: stretch;
		}
	}
</style>
