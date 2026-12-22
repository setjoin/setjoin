<svelte:options runes={true} />

<script lang="ts">
	import { t } from '$lib/i18n';
	import Button from '$lib/components/ui/Button.svelte';
	import Dialog from '$lib/components/ui/Dialog.svelte';

	let {
		title,
		subject,
		policyKey,
		currentValue,
		effect,
		confirmLabel,
		cancelLabel,
		busy,
		error,
		onCancel,
		onConfirm
	}: {
		title: string;
		subject: string;
		policyKey: string;
		currentValue: string;
		effect: string;
		confirmLabel: string;
		cancelLabel: string;
		busy: boolean;
		error: string;
		onCancel: () => void;
		onConfirm: () => void;
	} = $props();

	function dismiss() {
		if (!busy) onCancel();
	}
</script>

<Dialog open={true} {title} onClose={dismiss}>
	<div class="review" aria-busy={busy}>
		<p class="subject">{subject}</p>
		<dl class="fields">
			<div class="field">
				<dt class="key">{policyKey}</dt>
				<dd class="value">{currentValue || t('admin.policy_review.table_empty_value_retained')}</dd>
			</div>
		</dl>
		<p class="effect">{effect}</p>
		{#if error}
			<p class="error" role="alert">{error}</p>
		{/if}
	</div>

	{#snippet footer()}
		<div class="actions">
			<Button variant="secondary" onclick={onCancel} disabled={busy}>{cancelLabel}</Button>
			<Button variant="danger" onclick={onConfirm} disabled={busy}>{confirmLabel}</Button>
		</div>
	{/snippet}
</Dialog>

<style>
	.review {
		display: grid;
		gap: var(--space-3);
		min-width: 0;
		color: var(--text-primary);
		overflow-wrap: anywhere;
		user-select: text;
	}
	.subject, .effect, .key, .value, .error { margin: 0; min-width: 0; white-space: pre-wrap; }
	.subject { font-weight: var(--weight-semibold); }
	.fields { display: grid; gap: var(--space-1); margin: 0; min-width: 0; }
	.field { display: grid; gap: var(--space-1); min-width: 0; }
	.key, .value { font-family: var(--font-mono); font-size: var(--text-sm); }
	.key { color: var(--text-secondary); }
	.value { color: var(--text-primary); }
	.effect { color: var(--text-primary); }
	.error {
		padding: var(--space-2);
		border: thin solid var(--danger-solid);
		border-radius: var(--radius-sm);
		color: var(--text-primary);
	}
	.actions {
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: var(--space-2);
		inline-size: 100%;
		min-inline-size: 0;
		user-select: text;
	}
	.actions :global(button) {
		height: auto;
		min-height: var(--control-height);
		max-inline-size: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		text-align: center;
	}

	@media (max-width: 48rem), (pointer: coarse) {
		.actions :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.error { border-color: CanvasText; }
	}
</style>
