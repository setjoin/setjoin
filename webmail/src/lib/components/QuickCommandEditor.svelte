<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { t } from '$lib/i18n';
	import type { QuickCommands, QuickCommand } from '$lib/stores/quickCommands.svelte';
	import { Button, IconButton } from '$lib/components/ui';
	import Icon from './Icon.svelte';

	let { prefs, label, isCurrent }: {
		prefs: QuickCommands;
		label: (id: QuickCommand) => string;
		isCurrent: (owner: QuickCommands) => boolean;
	} = $props();

	let panel: HTMLDivElement | undefined = $state();

	// Use the owner captured when the drawer opened. Reactive template expressions can
	// already point at the next account while a previous account's controls are mounted.
	async function change(id: QuickCommand, action: 'pin' | 'unpin' | 'up' | 'down') {
		if (!isCurrent(prefs)) return;
		const index = prefs.pinned.indexOf(id);
		if (action === 'pin') prefs.pin(id);
		else if (action === 'unpin') prefs.unpin(id);
		else prefs.move(id, action === 'up' ? -1 : 1);

		await tick();
		if (!panel || !isCurrent(prefs)) return;
		const next = action === 'unpin' ? prefs.pinned[index] ?? prefs.pinned[index - 1] ?? id : id;
		const row = panel.querySelector(`[data-command="${next}"]`);
		const preferred = action === 'pin' ? 'unpin' : action;
		const target = row?.querySelector<HTMLButtonElement>(`[data-action="${preferred}"]:enabled`)
			?? row?.querySelector<HTMLButtonElement>('button:enabled');
		target?.focus();
	}
</script>

<div class="quick-editor" bind:this={panel}>
	<h2>{t('quickCommands.title')}</h2>
	<ol aria-label={t('quickCommands.title')} aria-live="polite">
		{#each prefs.pinned as id, index (id)}
			<li data-command={id}>
				<span>{label(id)}</span>
				<IconButton label={t('quickCommands.up', { name: label(id) })} data-action="up"
					disabled={index === 0} onclick={() => void change(id, 'up')}>
					<Icon name="ChevronUp" size={18} strokeWidth={1.75} />
				</IconButton>
				<IconButton label={t('quickCommands.down', { name: label(id) })} data-action="down"
					disabled={index === prefs.pinned.length - 1} onclick={() => void change(id, 'down')}>
					<Icon name="ChevronDown" size={18} strokeWidth={1.75} />
				</IconButton>
				<IconButton label={t('quickCommands.unpin', { name: label(id) })} data-action="unpin"
					onclick={() => void change(id, 'unpin')}>
					<Icon name="X" size={18} strokeWidth={1.75} />
				</IconButton>
			</li>
		{:else}
			<li>{t('quickCommands.empty')}</li>
		{/each}
	</ol>
	{#if prefs.available.length}
		<h2>{t('command_palette.results_label')}</h2>
		<ul>
			{#each prefs.available as id (id)}
				<li data-command={id}>
					<span>{label(id)}</span>
					<IconButton label={t('quickCommands.pin', { name: label(id) })}
						onclick={() => void change(id, 'pin')}>
						<Icon name="Pin" size={18} strokeWidth={1.75} />
					</IconButton>
				</li>
			{/each}
		</ul>
	{/if}
	{#if prefs.unsaved}
		<p role="status">{t('quickCommands.unsaved')}</p>
	{/if}
	<Button variant="secondary" onclick={() => { if (isCurrent(prefs)) prefs.reset(); }}>{t('quickCommands.reset')}</Button>
</div>

<style>
	.quick-editor {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		font-size: var(--text-sm);
	}

	.quick-editor :is(h2, ul, ol, p) {
		margin: 0;
		padding: 0;
		font-size: inherit;
	}

	.quick-editor li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1);
		padding-block: var(--space-1);
		border-bottom: 1px solid var(--border-subtle);
	}

	.quick-editor li span {
		flex: 1 1 var(--space-16);
		min-width: 0;
	}

	.quick-editor :global(.sj-btn) {
		height: auto;
		min-height: var(--touch-target-min);
		white-space: normal;
	}

	@media (forced-colors: active) {
		.quick-editor li {
			border-bottom: 1px solid ButtonBorder;
		}
	}
</style>
