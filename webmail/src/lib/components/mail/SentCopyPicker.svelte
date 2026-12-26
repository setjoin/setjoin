<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { Button, Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import type { SentCopy } from '$lib/mail/sentCopy.svelte';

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

	$effect(() => {
		if (!disabled && !copy.busy && (copy.invalid || copy.failed || blocked)) {
			const focusId = copy.folders.length ? id : id + '-refresh';
			void tick().then(() => document.getElementById(focusId)?.focus());
		}
	});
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
						{folder.role === 'sent' ? t('compose.sentCopyDefault', { name: folder.name }) : folder.name}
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
		background: var(--warning-bg);
		color: var(--warning-fg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}
</style>
