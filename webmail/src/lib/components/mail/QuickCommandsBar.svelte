<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { on } from 'svelte/events';
	import Icon from '$lib/components/Icon.svelte';
	import { Button, CommandBar, Dialog, IconButton, type CommandBarItem } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import type { QuickCommand, QuickCommands } from '$lib/stores/quickCommands.svelte';

	interface Props {
		/** Supply the verified owner's capability-filtered preferences, or null during teardown. */
		preferences: QuickCommands | null;
		readOnly: boolean;
		disabled?: boolean;
		disabledCommands?: readonly QuickCommand[];
		onRun: (id: QuickCommand) => void;
	}

	let { preferences, readOnly, disabled = false, disabledCommands = [], onRun }: Props = $props();

	const moveLabels = {
		en: (name: string) => [`Move ${name} left`, `Move ${name} right`],
		zh: (name: string) => [`向左移动${name}`, `向右移动${name}`],
		de: (name: string) => [`${name} nach links verschieben`, `${name} nach rechts verschieben`]
	};

	function label(id: QuickCommand) {
		return t(id === 'compose' ? 'compose.title' : `app.${id}`);
	}

	// Retire the menu and editor together when ownership or access changes.
	const access = $derived(preferences && typeof readOnly === 'boolean' && typeof onRun === 'function'
		? { owner: preferences, readOnly, disabled } : null);
	type Access = NonNullable<typeof access>;
	let editing = $state.raw<Access | null>(null);
	let editor = $state<HTMLDivElement>();

	function containShortcuts(node: HTMLElement) {
		return { destroy: on(node, 'keydown', event => {
			if (event.key.length !== 1 || event.ctrlKey || event.metaKey) return;
			if (event.target instanceof Element && event.target.closest('[role="dialog"], [role="menu"]')) {
				event.stopPropagation();
			}
		}) };
	}

	function blocked(view: Access, id: QuickCommand) {
		return view !== access || view.disabled || disabledCommands.includes(id) ||
			(view.readOnly && id === 'compose');
	}

	function command(view: Access, id: QuickCommand): CommandBarItem {
		return {
			id, label: label(id), variant: 'ghost', disabled: blocked(view, id),
			onclick: () => {
				if (blocked(view, id)) return;
				if (view.owner.pinned.includes(id) || view.owner.available.includes(id)) onRun(id);
			}
		};
	}

	function toolbar(view: Access): CommandBarItem[] {
		return [
			...view.owner.pinned.map(id => command(view, id)),
			{
				id: 'customize', kind: 'icon', icon: customize, label: t('quickCommands.edit'),
				align: 'end', pinned: true, disabled: view.disabled || view.readOnly,
				onclick: () => {
					if (view === access && !view.disabled && !view.readOnly) editing = view;
				}
			}
		];
	}

	async function change(view: Access, id: QuickCommand, action: 'pin' | 'unpin' | 'left' | 'right') {
		if (editing !== view || view.readOnly || blocked(view, id)) return;
		const owner = view.owner;
		if (action === 'pin') owner.pin(id);
		else if (action === 'unpin') owner.unpin(id);
		else owner.move(id, action === 'left' ? -1 : 1);

		// Pinning moves the row between lists. A move can disable the button just used.
		await tick();
		if (view !== access || editing !== view || !editor) return;
		const row = editor.querySelector(`[data-command="${id}"]`);
		const next = action === 'pin' ? 'unpin' : action === 'unpin' ? 'pin' : action;
		const target = row?.querySelector<HTMLButtonElement>(`[data-action="${next}"]:enabled`)
			?? row?.querySelector<HTMLButtonElement>('button:enabled');
		target?.focus();
	}
</script>

{#snippet customize()}<Icon name="ListOrdered" size={18} strokeWidth={1.75} />{/snippet}

{#each access ? [access] : [] as view (view)}
	{@const pinned = view.owner.pinned}
	{@const available = view.owner.available}
	{#if pinned.length || available.length}
		<div class="commands" inert={view.disabled} use:containShortcuts>
			<CommandBar label={t('quickCommands.title')} size="md" items={toolbar(view)}
				overflowItems={view.disabled ? [] : available.map(id => command(view, id))} />

			<Dialog open={editing === view} title={t('quickCommands.edit')} onClose={() => editing = null}>
				<div class="editor" bind:this={editor}>
					<ol aria-label={t('quickCommands.title')} aria-live="polite">
						{#each pinned as id, index (id)}
							{@const name = label(id)}
							{@const directions = moveLabels[$locale](name)}
							<li data-command={id}>
								<span>{name}</span>
								<IconButton label={directions[0]} data-action="left"
									disabled={index === 0 || blocked(view, id)} onclick={() => void change(view, id, 'left')}>
									<Icon name="ChevronLeft" size={18} strokeWidth={1.75} />
								</IconButton>
								<IconButton label={directions[1]} data-action="right"
									disabled={index === pinned.length - 1 || blocked(view, id)} onclick={() => void change(view, id, 'right')}>
									<Icon name="ChevronRight" size={18} strokeWidth={1.75} />
								</IconButton>
								<IconButton label={t('quickCommands.unpin', { name })} data-action="unpin"
									disabled={blocked(view, id)} onclick={() => void change(view, id, 'unpin')}>
									<Icon name="X" size={18} strokeWidth={1.75} />
								</IconButton>
							</li>
						{:else}
							<li>{t('quickCommands.empty')}</li>
						{/each}
					</ol>
					{#if available.length}
						<ul aria-label={t('commandBar.moreActions')}>
							{#each available as id (id)}
								<li data-command={id}>
									<span>{label(id)}</span>
									<IconButton label={t('quickCommands.pin', { name: label(id) })} data-action="pin"
										disabled={blocked(view, id)} onclick={() => void change(view, id, 'pin')}>
										<Icon name="Pin" size={18} strokeWidth={1.75} />
									</IconButton>
								</li>
							{/each}
						</ul>
					{/if}
					{#if view.owner.unsaved}
						<p role="status">{t('quickCommands.unsaved')}</p>
					{/if}
				</div>
				{#snippet footer()}
					<Button variant="secondary" onclick={() => editing = null}>{t('inbox.work.done')}</Button>
				{/snippet}
			</Dialog>
		</div>
	{/if}
{/each}

<style>
	.commands {
		min-width: 0;
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-subtle);
		padding: var(--space-1) var(--space-2);
	}

	.commands :global([role="menu"]) {
		max-height: 50dvh;
		overflow-y: auto;
	}

	.editor {
		display: grid;
		gap: var(--space-3);
		font-size: var(--text-sm);
	}

	.editor :is(ol, ul, p) {
		margin: 0;
		padding: 0;
	}

	.editor li {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		padding-block: var(--space-1);
		border-bottom: 1px solid var(--border-subtle);
	}

	.editor li span {
		flex: 1;
		min-width: 0;
		overflow-wrap: anywhere;
	}

	.editor [role="status"] { color: var(--warning-fg); }

	@media (max-width: 767px), (pointer: coarse) {
		.commands :global(button), .editor :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.commands { border: 1px solid ButtonBorder; }
		.editor li { border-bottom-color: ButtonBorder; }
	}
</style>
