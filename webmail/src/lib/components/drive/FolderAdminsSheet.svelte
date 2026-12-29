<svelte:options runes={true} />

<script lang="ts">
	import * as api from '$lib/drive/api';
	import { type DriveFolderAdmin } from '$lib/drive/api';
	import { formatDateTime } from '$lib/i18n';
	import { Dialog, Button, IconButton, Input } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { driveErrorMessage } from '$lib/drive/errors';

	let {
		open,
		nodeId,
		onClose,
	}: {
		open: boolean;
		nodeId: number;
		onClose: () => void;
	} = $props();

	let admins = $state<DriveFolderAdmin[] | null>(null);
	let error = $state('');
	let inviteUserId = $state('');
	let saving = $state(false);
	let generation = 0;
	const inviteId = $derived(/^[0-9]+$/.test(inviteUserId) ? Number(inviteUserId) : 0);
	const validInvite = $derived(Number.isSafeInteger(inviteId) && inviteId > 0);

	async function load() {
		const current = generation;
		admins = null;
		try {
			const rows = await api.listFolderAdmins(nodeId);
			if (current !== generation) return;
			admins = rows;
			error = '';
		} catch (e) {
			if (current === generation) error = driveErrorMessage(e);
		}
	}

	$effect(() => {
		inviteUserId = '';
		error = '';
		saving = false;
		if (open) void load();
		return () => { generation++; };
	});

	async function updateAdmin(action: 'grant' | 'revoke', userId: number) {
		if (!open || admins === null || saving || !Number.isSafeInteger(userId) || userId <= 0) return;
		const current = generation;
		saving = true;
		try {
			if (action === 'grant') await api.grantFolderAdmin(nodeId, userId);
			else await api.revokeFolderAdmin(nodeId, userId);
			if (current !== generation) return;
			if (action === 'grant') inviteUserId = '';
			await load();
		} catch (e) {
			if (current === generation) error = driveErrorMessage(e);
		} finally {
			if (current === generation) saving = false;
		}
	}
</script>

<Dialog {open} title={t('drive.folderAdmin.title')} {onClose}>
	<div class="fas">
		<p class="fas__powers">{t('drive.folderAdmin.powers')}</p>

		{#if error}
			<p class="fas__error" role="alert">{error}</p>
		{/if}

		<div class="fas__invite">
			<Input label={t('drive.folderAdmin.grant')} placeholder="12345" inputmode="numeric" disabled={saving} bind:value={inviteUserId} />
			<Button variant="primary" size="sm" disabled={admins === null || saving || !validInvite} onclick={() => updateAdmin('grant', inviteId)}>{t('drive.folderAdmin.grant')}</Button>
		</div>

		{#if admins !== null}
			<ul class="fas__list">
				{#each admins as a (a.userId)}
					<li class="fas__row">
						<span class="fas__name">{a.displayName}</span>
						<span class="fas__meta">{formatDateTime(a.grantedAt)}</span>
						<IconButton label={t('drive.folderAdmin.remove', { name: a.displayName })} size="sm" disabled={saving} onclick={() => updateAdmin('revoke', a.userId)}>
							<Icon name="X" size={14} />
						</IconButton>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</Dialog>

<style>
	.fas {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.fas__powers {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0;
	}
	.fas__error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
		margin: 0;
	}
	.fas__invite {
		display: flex;
		align-items: flex-end;
		gap: var(--space-2);
	}
	.fas__list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.fas__row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-2);
	}
	.fas__name {
		flex: 1;
		font-size: var(--text-sm);
	}
	.fas__meta {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
</style>
