<svelte:options runes={true} />

<script lang="ts">
	import { tick, type Snippet } from 'svelte';
	import { on } from 'svelte/events';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { t } from '$lib/i18n';
	import { APP_PATHS } from '$lib/nav/navConfig';
	import { composeStore, MAX_COMPOSE_SESSIONS } from '$lib/stores/compose';
	import { QuickCommands, quickCommandAccess, type QuickCommand } from '$lib/stores/quickCommands.svelte';
	import { Button, CommandBar, Drawer, IconButton, showToast, type CommandBarItem } from '$lib/components/ui';
	import Icon from './Icon.svelte';

	// A delegated workspace has its own sender and grants. Never fall back to personal compose there.
	function currentAccess() {
		return page.url.searchParams.get('mbx') ? null : $quickCommandAccess;
	}
	const owner = $derived(currentAccess()?.key);
	function forOwner(key: string) {
		return new QuickCommands(key, () => {
			const access = currentAccess();
			return access?.key === key ? access.allowed : [];
		});
	}
	const preferences = $derived(owner ? forOwner(owner) : null);
	let editing = $state<QuickCommands | null>(null);
	let panel: HTMLDivElement | undefined = $state();

	// The shared focus trap owns Tab and Escape. Keep single-key inbox shortcuts
	// (including archive and delete) out of the entire drawer, including its header.
	$effect(() => {
		const dialog = panel?.closest<HTMLElement>('[role="dialog"]');
		if (!dialog) return;
		return on(dialog, 'keydown', event => {
			if (event.key.length === 1 && !event.ctrlKey && !event.metaKey) event.stopPropagation();
		});
	});

	function label(id: QuickCommand) {
		return t(id === 'compose' ? 'compose.title' : `app.${id}`);
	}

	// Resize can move a button into overflow. Revocation can remove a focused row
	// from the editor. DOM removal does not reliably emit blur across browsers.
	function preserveFocus(region: HTMLElement) {
		let focused: HTMLElement | null = null;
		function remember(event: FocusEvent) {
			if (event.target instanceof HTMLElement) focused = event.target;
		}
		function forget(event: FocusEvent) {
			const previous = event.target;
			queueMicrotask(() => {
				if (focused === previous && focused?.isConnected) focused = null;
			});
		}
		const observer = new MutationObserver(() => {
			if (!focused || focused.isConnected || document.activeElement !== document.body) return;
			focused = null;
			const target = region.closest<HTMLElement>('[role="dialog"]')
				?? region.querySelector<HTMLButtonElement>('[role="menuitem"]')
				?? region.querySelector<HTMLButtonElement>('button[aria-haspopup="menu"]')
				?? region.querySelector<HTMLButtonElement>('button[tabindex="0"]');
			target?.focus();
		});
		observer.observe(region, { childList: true, subtree: true });
		region.addEventListener('focusin', remember);
		region.addEventListener('focusout', forget);
		return {
			destroy() {
				observer.disconnect();
				region.removeEventListener('focusin', remember);
				region.removeEventListener('focusout', forget);
			}
		};
	}

	function run(prefs: QuickCommands, id: QuickCommand) {
		// The old DOM (including an open overflow menu) can still receive a click before the next tick.
		if (prefs !== preferences || !prefs.pinned.includes(id)) return;
		if (id !== 'compose') {
			void goto(APP_PATHS[id]);
		} else if (composeStore.open() === null) {
			showToast(t('compose.cap_reached', { n: MAX_COMPOSE_SESSIONS }));
		}
	}

	function toolbar(prefs: QuickCommands): CommandBarItem[] {
		const icons: Record<QuickCommand, Snippet> = {
			compose, mail, calendar, contacts, tasks, notes, approvals, drive, chat, meet
		};
		return [
			...prefs.pinned.map(id => ({
				id, label: label(id), icon: icons[id], kind: 'icon' as const, width: 44,
				onclick: () => run(prefs, id)
			})),
			{
				id: 'customize', label: t('quickCommands.edit'), icon: customize, kind: 'icon',
				pinned: true, width: 44, onclick: () => { editing = prefs; }
			}
		];
	}

	// Use the owner captured when the drawer opened. Reactive template expressions can
	// already point at the next account while a previous account's controls are mounted.
	async function change(id: QuickCommand, action: 'pin' | 'unpin' | 'up' | 'down') {
		const prefs = editing;
		if (!prefs || prefs !== preferences) return;
		const index = prefs.pinned.indexOf(id);
		if (action === 'pin') prefs.pin(id);
		else if (action === 'unpin') prefs.unpin(id);
		else prefs.move(id, action === 'up' ? -1 : 1);

		await tick();
		if (!panel || prefs !== preferences) return;
		const next = action === 'unpin' ? prefs.pinned[index] ?? prefs.pinned[index - 1] ?? id : id;
		const row = panel.querySelector(`[data-command="${next}"]`);
		const preferred = action === 'pin' ? 'unpin' : action;
		const target = row?.querySelector<HTMLButtonElement>(`[data-action="${preferred}"]:enabled`)
			?? row?.querySelector<HTMLButtonElement>('button:enabled');
		target?.focus();
	}
</script>

{#snippet compose()}<Icon name="Pencil" size={18} strokeWidth={1.75} />{/snippet}
{#snippet mail()}<Icon name="Inbox" size={18} strokeWidth={1.75} />{/snippet}
{#snippet calendar()}<Icon name="Calendar" size={18} strokeWidth={1.75} />{/snippet}
{#snippet contacts()}<Icon name="Users" size={18} strokeWidth={1.75} />{/snippet}
{#snippet tasks()}<Icon name="SquareCheck" size={18} strokeWidth={1.75} />{/snippet}
{#snippet notes()}<Icon name="FileText" size={18} strokeWidth={1.75} />{/snippet}
{#snippet approvals()}<Icon name="ClipboardCheck" size={18} strokeWidth={1.75} />{/snippet}
{#snippet drive()}<Icon name="HardDrive" size={18} strokeWidth={1.75} />{/snippet}
{#snippet chat()}<Icon name="MessageCircle" size={18} strokeWidth={1.75} />{/snippet}
{#snippet meet()}<Icon name="Video" size={18} strokeWidth={1.75} />{/snippet}
{#snippet customize()}<Icon name="ListOrdered" size={18} strokeWidth={1.75} />{/snippet}

<!-- The keyed item binds overflow callbacks to the rendered owner until this DOM is removed. -->
{#each preferences ? [preferences] : [] as prefs (prefs)}
	{@const items = toolbar(prefs)}
	<div class="quick-bar" style:--commands={items.length} use:preserveFocus>
		<CommandBar {items} label={t('quickCommands.title')} size="md" />
	</div>
	<Drawer open={editing === prefs} mode="overlay" title={t('quickCommands.edit')} onClose={() => editing = null}>
		<div class="quick-editor" bind:this={panel} use:preserveFocus>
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
			<Button variant="secondary" onclick={() => editing?.reset()}>{t('quickCommands.reset')}</Button>
		</div>
	</Drawer>
{/each}

<style>
	.quick-bar {
		--slot: calc(var(--touch-target-min) + var(--space-1));

		flex: none;
		width: calc(var(--slot) * min(6, var(--commands)));
	}

	.quick-bar :global(button) {
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		justify-content: center;
	}

	.quick-bar :global([role="menu"]) {
		max-height: calc(100dvh - var(--topbar-height) - var(--space-2));
		overflow-y: auto;
		overflow-wrap: anywhere;
	}

	.quick-bar :global([role="menuitem"]) {
		height: auto;
		justify-content: flex-start;
	}

	@media (max-width: 767px) {
		.quick-bar {
			width: calc(var(--slot) * min(2, var(--commands)));
		}
	}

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
		.quick-bar, .quick-editor li {
			border-bottom: 1px solid ButtonBorder;
		}
	}
</style>
