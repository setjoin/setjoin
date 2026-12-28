<svelte:options runes={true} />

<script lang="ts">
	import { Button, nextToolbarIndex } from '$lib/components/ui';
	import { locale as appLocale, type Locale } from '$lib/i18n';
	import { docEditA11yModel, docEditKey, type DocEditAction, type DocEditEntry } from './docEditA11yModel';

	interface Props {
		featureEnabled?: boolean;
		entry: DocEditEntry | null;
		locale?: Locale;
		onAction: (action: DocEditAction, baseVersionId: number) => void;
	}

	let { featureEnabled = false, entry, locale, onAction }: Props = $props();
	const uid = $props.id();
	const language = $derived(locale ?? $appLocale);
	const model = $derived(docEditA11yModel(entry, featureEnabled, language));
	let focused = $state(0);
	const tabStop = $derived(model?.actions[focused]?.disabled ? 0 : focused);

	// Keep a focused button mounted during a downgrade. Both input paths check the current lock.
	function activate(index: number) {
		const action = model?.actions[index];
		if (model && action && !action.disabled) onAction(action.id, model.baseVersionId);
	}

	function navigate(event: KeyboardEvent, index: number) {
		const key = docEditKey(event);
		if (!model || !key) return;
		event.preventDefault();
		event.stopPropagation();
		if (key === 'activate') {
			if (!event.repeat) activate(index);
			return;
		}
		const next = nextToolbarIndex(index, key, model.actions);
		document.getElementById(`${uid}-action-${next}`)?.focus();
	}
</script>

{#if model}
	<section lang={language} aria-labelledby="{uid}-title">
		<h2 id="{uid}-title" dir="auto">{model.name}</h2>
		<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true" class:warning={model.warning}>
			{model.status}
		</p>
		{#if model.error}
			<p id="{uid}-error" role="alert" aria-live="assertive">{model.error}</p>
		{/if}
		<div role="toolbar" aria-label={model.toolbar}>
			{#each model.actions as action, index (action.id)}
				<Button
					id="{uid}-action-{index}"
					variant={action.id === 'edit' && !action.disabled ? 'primary' : 'secondary'}
					aria-label={action.ariaLabel}
					aria-describedby={action.id === 'handoff' && model.error
						? `${uid}-status ${uid}-error` : `${uid}-status`}
					aria-disabled={action.disabled}
					tabindex={tabStop === index ? 0 : -1}
					onfocus={() => (focused = index)}
					onkeydown={(event) => navigate(event, index)}
					onclick={() => activate(index)}
				>{action.label}</Button>
			{/each}
		</div>
	</section>
{/if}

<style>
	section {
		display: grid;
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	h2, p { margin: 0; }
	h2 { font-size: var(--text-md); }
	[role="status"] { color: var(--text-secondary); }
	[role="status"]::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	[role="status"].warning::before { background: var(--warning-solid); }
	[role="alert"] { color: var(--danger-fg); }

	[role="toolbar"] {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	section :global(.sj-btn) {
		max-width: 100%;
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
	}
	section :global(.sj-btn[aria-disabled="true"]) {
		color: var(--text-disabled);
		cursor: not-allowed;
	}

	@media (pointer: coarse), (max-width: 47.9375rem) {
		section :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section { border-color: ButtonBorder; }
		section :global(.sj-btn[aria-disabled="true"]) { color: GrayText; border-color: GrayText; }
		section :global(.sj-btn:focus-visible) { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
