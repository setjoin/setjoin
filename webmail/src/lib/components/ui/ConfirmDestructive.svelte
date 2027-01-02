<svelte:options runes={true} />

<!--
	ConfirmDestructive — shared typed-confirm dialog for irreversible actions
	(Chat A4a Task 12, design review #6). States the exact consequences +
	affected count, and requires typing an exact word (a channel name, or the
	literal word DESTROY) before the danger button enables — the approvals
	console's plain overlay+Confirm shape is not enough friction for a
	one-click irreversible gxp upgrade or purge.

	Mirrors the existing remote-wipe type-to-confirm dialog
	(admin/offline/DeviceApprovalQueue.svelte:544-589) as a reusable primitive
	instead of a fifth hand-rolled copy.
-->
<script lang="ts">
	import Dialog from './Dialog.svelte';
	import Button from './Button.svelte';
	import Input from './Input.svelte';
	import Spinner from './Spinner.svelte';
	import { t } from '$lib/i18n';

	interface Props {
		open: boolean;
		title: string;
		/** The consequences paragraph — plain text; caller does its own i18n interpolation. */
		message: string;
		/** The exact string that must be typed to enable the confirm button (a channel name, or the literal word "DESTROY"). */
		confirmWord: string;
		/** Danger-button label — e.g. "Upgrade to Records (WORM)" / "Destroy" / "Release hold". */
		confirmLabel: string;
		busy?: boolean;
		error?: string;
		onConfirm: () => void;
		onCancel: () => void;
	}

	let {
		open,
		title,
		message,
		confirmWord,
		confirmLabel,
		busy = false,
		error = '',
		onConfirm,
		onCancel,
	}: Props = $props();

	let typed = $state('');

	// Every re-open or target change starts from a blank input — a typed word
	// from a previous confirm must never carry over, while unrelated prop
	// refreshes (such as toggling `busy`) preserve what the user typed.
	let prevKey: string | undefined;
	$effect.pre(() => {
		const key = open ? JSON.stringify([title, message, confirmWord, confirmLabel]) : undefined;
		if (key !== prevKey) {
			prevKey = key;
			typed = '';
		}
	});

	let canConfirm = $derived(!busy && typed.length > 0 && typed === confirmWord);

	function handleInputKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229 || e.repeat) return;
		if (e.key === 'Enter' && canConfirm) {
			e.preventDefault();
			onConfirm();
		}
	}
</script>

<Dialog {open} {title} focusableBody={busy} onClose={busy ? undefined : onCancel}>
	{#snippet children()}
		<p class="cd-message">{message}</p>
		<Input
			label={t('common.type_to_confirm', { value: confirmWord })}
			bind:value={typed}
			disabled={busy}
			autocomplete="off"
			onkeydown={handleInputKeydown}
		/>
		{#if error}
			<p class="cd-error" role="alert">{error}</p>
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" onclick={onCancel} disabled={busy}>{t('common.cancel')}</Button>
		<Button
			variant="danger"
			onclick={onConfirm}
			disabled={!canConfirm}
			aria-disabled={!canConfirm}
		>
			{#if busy}<Spinner size={16} />{/if}
			{confirmLabel}
		</Button>
	{/snippet}
</Dialog>

<style>
	.cd-message {
		font-size: var(--text-sm);
		color: var(--text-primary);
		white-space: pre-line;
		margin: 0 0 var(--space-3);
	}
	.cd-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: var(--space-2) 0 0;
	}

	@media (forced-colors: active) {
		.cd-message,
		.cd-error {
			color: CanvasText;
		}
	}
</style>
