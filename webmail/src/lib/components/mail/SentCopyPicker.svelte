<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { hasActiveEscapeLayer } from '$lib/actions/focusTrap';
	import { Button, Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import type { SentCopy } from '$lib/mail/sentCopy.svelte';
	import { isUserTag } from '$lib/stores/tagHelpers';

	let { copy, disabled = false, scheduled = false, retry }: {
		copy: SentCopy;
		disabled?: boolean;
		scheduled?: boolean;
		retry?: () => void;
	} = $props();
	const id = $props.id();
	const blocked = $derived(scheduled && copy.custom);
	const hint = $derived(copy.invalid ? t('compose.sentCopyInvalid')
		: blocked ? t('compose.sentCopySchedule') : '');

	onMount(() => {
		if (!copy.sent) void copy.refresh();
	});

	// Wait for Send to release the editor and for the recovery controls to mount.
	export async function focusDestination() {
		await tick();
		if (disabled || copy.busy || hasActiveEscapeLayer()) return;
		document.getElementById(copy.folders.length ? id : id + '-refresh')?.focus();
	}

	let wasFailed = false;
	$effect(() => {
		if (!wasFailed && copy.failed) void focusDestination();
		wasFailed = copy.failed;
	});

	function folderLabel(role: string | undefined, name: string) {
		switch (role) {
			case 'sent': return t('compose.sentCopyDefault', { name: t('tags.Sent') });
			case 'inbox': return t('tags.Inbox');
			case 'archive': return t('tags.Archive');
			default: return name;
		}
	}
</script>

<div class="sent-copy" aria-busy={copy.busy}>
	{#if copy.filed}
		<span role="status">{t('compose.sentCopyFiled')}</span>
	{:else}
		{#if copy.sent}
			{#if copy.failed}
				<div role="alert" class="warning">{t('compose.sentCopyFailed')}</div>
			{:else}
				<span role="status">{t('compose.sentCopyFiling')}</span>
			{/if}
		{/if}
		{#if !copy.sent || copy.failed}
			<Select {id} label={t('compose.sentCopyFolder')} value={copy.destination}
				disabled={disabled || copy.busy || !copy.folders.length}
				aria-invalid={copy.invalid || blocked}
				aria-describedby={hint ? id + '-hint' : undefined}
				onchange={event => copy.select(event.currentTarget.value)}>
				{#if !copy.destination}
					<option value="" disabled>{copy.busy ? t('common.loading')
						: !copy.folders.length && !copy.invalid ? t('compose.sentCopyUnavailable') : t('compose.sentCopyChoose')}</option>
				{/if}
				{#each copy.folders as folder (folder.id)}
					<option value={folder.id} disabled={scheduled && folder.role !== 'sent'}>
						{isUserTag(folder) ? folder.name : folderLabel(folder.role, folder.name)}
					</option>
				{/each}
			</Select>
			{#if copy.invalid || blocked}
				<span id={id + '-hint'} role="alert" class="warning">{hint}</span>
			{/if}
			{#if !copy.busy && (!copy.folders.length || copy.invalid)}
				<Button id={id + '-refresh'} size="sm" variant="ghost" {disabled} onclick={() => void copy.refresh()}>
					{t('compose.sentCopyRefresh')}
				</Button>
			{/if}
			{#if copy.sent && retry}
				<Button variant="primary" disabled={disabled || copy.busy || !copy.destination} onclick={retry}>
					{t('compose.sentCopyRetry')}
				</Button>
			{/if}
		{/if}
	{/if}
</div>

<style>
	.sent-copy {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.warning {
		border: 1px solid transparent;
		background: var(--warning-bg);
		color: var(--warning-fg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}

	@media (forced-colors: active) {
		.warning { border-color: ButtonBorder; }
	}
</style>
