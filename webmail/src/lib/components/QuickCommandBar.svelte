<svelte:options runes={true} />

<script lang="ts">
	import { getContext, type Snippet } from 'svelte';
	import { blockDialogShortcuts } from '$lib/actions/blockDialogShortcuts';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { t } from '$lib/i18n';
	import { APP_PATHS } from '$lib/nav/navConfig';
	import { TOUR_HOST_CONTEXT, type TourHostContext } from '$lib/onboarding/host';
	import { composeStore, MAX_COMPOSE_SESSIONS } from '$lib/stores/compose';
	import { QuickCommands, quickCommandAccess, type QuickCommand } from '$lib/stores/quickCommands.svelte';
	import { Button, CommandBar, Drawer, Spinner, showToast, type CommandBarItem } from '$lib/components/ui';
	import Icon from './Icon.svelte';
	import { loadQuickCommandEditor } from './deferredViews';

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
	let editorAttempt = $state(0);
	const host = getContext<TourHostContext | undefined>(TOUR_HOST_CONTEXT);

	// Bind to the drawer, including its loading and retry states. Losing
	// access removes the keyed drawer without invoking its close button.
	function reportDrawer(_node: HTMLElement) {
		host?.setQuickCommandsOpen(true);
		return { destroy: () => host?.setQuickCommandsOpen(false) };
	}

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
		<div use:reportDrawer use:blockDialogShortcuts use:preserveFocus>
			{#key editorAttempt}
				{#await loadQuickCommandEditor()}
					<Spinner label={t('common.loading')} />
				{:then Editor}
					<Editor.default {prefs} {label} isCurrent={(owner) => editing === owner && preferences === owner} />
				{:catch}
					<p role="alert">{t('errors.boundary.title')}</p>
					<Button onclick={() => editorAttempt++}>{t('common.retry')}</Button>
				{/await}
			{/key}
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

	@media (forced-colors: active) {
		.quick-bar {
			border-bottom: 1px solid ButtonBorder;
		}
	}
</style>
