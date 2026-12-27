<svelte:options runes={true} />

<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { authenticated, authIdentity, user, logout, authInitializing, adminConsoles, adminPermissions } from '$lib/stores/auth';
	import { isGuestSession, jmapSession, loadSessionStore, sessionResolved } from '$lib/stores/session';
	import { t } from '$lib/i18n';
	import { CONSOLES, hasItemPermission, navForConsoles, type ConsoleId } from '$lib/admin/consoles';
	import { consoleForPath, allowedPath, firstConsolePath } from '$lib/admin/guard';
	import { SidebarItem, Button, ListSkeleton, Spinner } from '$lib/components/ui';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import Icon from '$lib/components/Icon.svelte';
	import AssistDrawer from '$lib/components/admin/AssistDrawer.svelte';

	let { children } = $props();

	let mobileOpen = $state(false);
	const activeConsole = $derived.by(() => {
		const resolved = consoleForPath(page.url.pathname);
		return resolved && $adminConsoles.includes(resolved) ? resolved : $adminConsoles[0] ?? null;
	});
	let assistOpen = $state(false);
	let retryingSession = $state(false);
	let sidebarEl = $state<HTMLElement | null>(null);
	let hamburgerEl = $state<HTMLButtonElement | null>(null);

	const FOCUSABLE =
		'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

	/** Mobile-drawer keydown: Escape closes, Tab/Shift+Tab trap focus inside the panel. */
	function onDrawerKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			e.preventDefault();
			mobileOpen = false;
			return;
		}
		if (e.key !== 'Tab' || !sidebarEl) return;
		const items = Array.from(sidebarEl.querySelectorAll<HTMLElement>(FOCUSABLE));
		if (items.length === 0) {
			e.preventDefault();
			sidebarEl.focus();
			return;
		}
		const first = items[0];
		const last = items[items.length - 1];
		const active = document.activeElement as HTMLElement | null;
		const inside = active !== null && sidebarEl.contains(active);
		if (e.shiftKey) {
			if (!inside || active === first || active === sidebarEl) {
				e.preventDefault();
				last.focus();
			}
		} else if (!inside || active === last || active === sidebarEl) {
			e.preventDefault();
			first.focus();
		}
	}

	// Focus the drawer when it opens on mobile; return focus to the hamburger on close.
	$effect(() => {
		if (!mobileOpen) return;
		const trigger = hamburgerEl;
		sidebarEl?.focus();
		return () => {
			if (trigger?.isConnected) trigger.focus();
		};
	});

	// Route guard — redirect unauthenticated users, users with zero consoles,
	// and users navigating to a console they cannot see (S6 layer 1 UX).
	const selfService = $derived(page.url.pathname === '/admin/my-roles');
	const member = $derived($authenticated && $user !== null && $user.accountType !== 'guest' && !$isGuestSession);
	const admin = $derived(member && $user?.isAdmin === true);
	const canRenderRoute = $derived(admin && allowedPath(page.url.pathname, $adminConsoles));

	const canAssist = $derived(canRenderRoute && $sessionResolved && $jmapSession?.effectiveCapabilities?.features?.assist === true);
	$effect(() => {
		if (!canAssist) assistOpen = false;
	});

	async function retrySession() {
		if (retryingSession) return;
		retryingSession = true;
		try {
			await loadSessionStore();
		} finally {
			retryingSession = false;
		}
	}
	$effect(() => {
		if ($authInitializing) return;
		if (!$authenticated) { goto('/'); return; }
		// My-roles is self-service (requireAuth only): reachable by any authenticated
		// user — a dormant-eligible admin with zero live consoles, and the cold-start
		// case where is_admin isn't true yet. Never bounce it.
		if (selfService) return;
		// Wait for capabilities to resolve before deciding on zero-console redirects:
		// checkAuth fires loadSessionStore fire-and-forget, so $adminConsoles is briefly
		// [] right after auth init even for a full admin — without this gate a fresh
		// load / refresh of a deep console link bounces to my-roles. (my-roles itself
		// returned above, so a genuinely dormant admin still reaches it once resolved.)
		if (!$sessionResolved) return;
		if (!admin) { goto('/apps'); return; }
		if ($adminConsoles.length === 0) {
			// D10 dormant-admin gate: a dormant-eligible admin (is_admin true, zero
			// live perms) lands on My-roles to activate — not a shown-then-403 console,
			// and not /apps.
			goto('/admin/my-roles');
			return;
		}
		if (!canRenderRoute) {
			goto(firstConsolePath($adminConsoles));
		}
	});

	async function doLogout() {
		await logout();
		goto('/');
	}

	function switchConsole(id: ConsoleId) {
		mobileOpen = false;
		const def = CONSOLES.find((c) => c.id === id);
		if (def && def.items.length > 0) {
			goto(def.items[0].path);
		}
	}

	function matchesPath(pathname: string, path: string): boolean {
		if (path === '/admin') return pathname === '/admin';
		return pathname === path || pathname.startsWith(`${path}/`);
	}

	function consoleLabel(id: ConsoleId): string {
		return t(CONSOLES.find((c) => c.id === id)?.label ?? 'admin.console.mail');
	}

	// Visible consoles and active console's nav items.
	let visibleConsoles = $derived(navForConsoles($adminConsoles));
	let activeConsoleDef = $derived(CONSOLES.find((c) => c.id === activeConsole));
	// Per-item permission gate: a Super-only surface (e.g. scope-sets) stays hidden
	// from a caller who can see the console but lacks the item's permission.
	let sidebarItems = $derived(
		(activeConsoleDef?.items ?? []).filter((i) => hasItemPermission(i.perm, $adminPermissions))
	);

	// Exactly one current item: the longest visible path matching on a segment boundary.
	let activePath = $derived.by(() => {
		const pathname = page.url.pathname;
		let match: string | null = null;
		for (const item of sidebarItems) {
			if (!matchesPath(pathname, item.path)) continue;
			if (match === null || item.path.length > match.length) match = item.path;
		}
		return match;
	});
</script>

{#snippet personalRoles()}
	<a class="roles-back" href="/apps">{t('admin.jit.back_to_apps')}</a>
	{#if !$jmapSession}
		<ErrorFallback headingLevel={1} title={t('admin.jit.session_failed')} onRetry={() => void retrySession()} />
	{:else if $user}
		{#key authIdentity($user)}
			{@render children()}
		{/key}
	{/if}
{/snippet}

{#if $authInitializing}
	<div class="loading-screen">
		<Spinner size={28} />
		<h1>{t('common.loading')}</h1>
	</div>
{:else if member && (!$sessionResolved || retryingSession)}
	<h1 class="sr-only">{t('common.loading')}</h1>
	<ListSkeleton label={t('common.loading')} rows={3} />
{:else if selfService && member && (!$jmapSession || !canRenderRoute)}
	<!-- A personal role assignment never confers the Access console. -->
	<div class="sj-admin-main">
		{@render personalRoles()}
	</div>
{:else if canRenderRoute && $adminConsoles.length > 0}
	<div class="admin-layout">
		{#if mobileOpen}
			<div
				class="overlay"
				role="presentation"
				onmousedown={() => (mobileOpen = false)}
			></div>
		{/if}

		<!-- ── Console sidebar (200px) — mobile drawer is a focus-trapped dialog ── -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<aside
			class="console-sidebar"
			class:mobile-visible={mobileOpen}
			bind:this={sidebarEl}
			role={mobileOpen ? 'dialog' : undefined}
			aria-modal={mobileOpen ? 'true' : undefined}
			aria-label={mobileOpen ? t('admin.sidebar.open_menu') : undefined}
			tabindex={mobileOpen ? -1 : undefined}
			onkeydown={mobileOpen ? onDrawerKeydown : undefined}
		>
			<!-- Console switcher tabs at top -->
			<div class="console-switcher">
				{#each visibleConsoles as c (c.id)}
					{@const isActiveC = activeConsole === c.id}
					<button
						class="console-tab"
						class:console-tab--active={isActiveC}
						aria-current={isActiveC ? 'true' : undefined}
						aria-label={consoleLabel(c.id)}
						onclick={() => switchConsole(c.id)}
					>
						<Icon name={c.icon} size={16} strokeWidth={1.75} />
						<span class="console-tab-label">{consoleLabel(c.id)}</span>
					</button>
				{/each}
			</div>

			<nav class="console-nav" aria-label={activeConsole ? consoleLabel(activeConsole) : t('app.admin')}>
				{#each sidebarItems as item (item.path)}
					{#snippet sideIcon()}<Icon name={item.icon} size={16} strokeWidth={1.75} />{/snippet}
					<SidebarItem
						label={item.product ? `${item.product} ${t(item.label)}` : t(item.label)}
						active={item.path === activePath}
						onclick={() => {
							goto(item.path);
							mobileOpen = false;
						}}
						icon={sideIcon}
					>
					</SidebarItem>
				{/each}
			</nav>

			<div class="console-sidebar-footer">
				<span class="sidebar-user">{$user?.email}</span>
				<Button variant="ghost" size="sm" onclick={doLogout}>
					<Icon name="LogOut" size={16} strokeWidth={1.75} />
					{t('shell.sign_out')}
				</Button>
			</div>
		</aside>

		<!-- Keep both controls outside the scroll region. -->
		<div class="admin-main">
			<div class="admin-controls">
				<button
					class="hamburger"
					bind:this={hamburgerEl}
					onclick={() => (mobileOpen = !mobileOpen)}
					aria-label={mobileOpen ? t('admin.sidebar.close_menu') : t('admin.sidebar.open_menu')}
					aria-haspopup="dialog"
					aria-expanded={mobileOpen}
				>
					<Icon name={mobileOpen ? 'X' : 'PanelLeftOpen'} size={20} strokeWidth={1.75} />
				</button>

				<span class="console-current-label" aria-live="polite">
					{activeConsole ? consoleLabel(activeConsole) : ''}
				</span>

				{#if canAssist}
					<button
						class="assist-toggle-btn"
						onclick={(event) => {
							event.currentTarget.focus({ preventScroll: true });
							assistOpen = !assistOpen;
						}}
						aria-label={assistOpen ? t('shell.close_panel') : t('admin.assist.title')}
						aria-haspopup="dialog"
						aria-expanded={assistOpen}
					>
						<Icon name="Sparkles" size={16} strokeWidth={1.75} />
						<span>{t('admin.assist.title')}</span>
					</button>
				{/if}
			</div>

			<section class="admin-content" aria-label={activeConsole ? consoleLabel(activeConsole) : t('app.admin')} tabindex="-1">
				<div class="sj-admin-main">
					{#if selfService}
						{@render personalRoles()}
					{:else}
						{@render children()}
					{/if}
				</div>
			</section>
		</div>

		{#if canAssist}
			<AssistDrawer
				open={assistOpen}
				onClose={() => (assistOpen = false)}
			/>
		{/if}
	</div>
{/if}

<style>
	.roles-back {
		display: inline-flex;
		align-items: center;
		min-height: var(--touch-target-min);
		margin-inline: var(--space-4);
		color: var(--link);
		font-size: var(--text-sm);
	}
	.roles-back:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.admin-layout {
		display: flex;
		height: 100%;
		overflow: hidden;
		background: var(--surface-page);
	}

	.admin-main {
		display: flex;
		flex-direction: column;
		flex: 1;
		min-width: 0;
		min-height: 0;
		overflow: hidden;
	}

	.admin-controls {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex: none;
		padding: var(--space-1) var(--space-2);
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-default);
	}

	.console-current-label {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
	}

	/* ── Hamburger ── */
	.hamburger {
		display: flex;
		align-items: center;
		justify-content: center;
		flex: none;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		box-shadow: none;
		cursor: pointer;
		color: var(--text-secondary);
		padding: 0;
	}

	.hamburger:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (min-width: 768px) {
		.hamburger { display: none; }
	}

	.overlay {
		display: block;
		position: fixed;
		inset: 0;
		background: var(--scrim);
		z-index: 899;
	}

	@media (min-width: 768px) {
		.overlay { display: none; }
	}

	/* ── Console sidebar (200px, desktop) ── */
	.console-sidebar {
		display: flex;
		flex-direction: column;
		width: 200px;
		min-width: 200px;
		flex: none;
		background: var(--surface-sidebar);
		border-right: 1px solid var(--border-default);
		overflow: hidden auto;
		outline: none;
	}

	@media (max-width: 767px) {
		.console-sidebar { display: none; }

		.console-sidebar.mobile-visible {
			display: flex;
			position: fixed;
			left: 0;
			top: 0;
			bottom: 0;
			z-index: 901;
			width: min(304px, 85vw);
			min-width: min(304px, 85vw);
			box-shadow: var(--shadow-lg);
			animation: sjDrawerIn var(--duration-base) var(--ease-out);
		}
	}

	@keyframes sjDrawerIn {
		from { transform: translateX(-16px); opacity: 0; }
		to   { transform: none; opacity: 1; }
	}

	@media (prefers-reduced-motion: reduce) {
		.console-sidebar.mobile-visible { animation: none; }
	}

	/* ── Console switcher tabs ── */
	.console-switcher {
		display: flex;
		flex: none;
		flex-direction: column;
		gap: var(--space-1);
		padding: var(--space-2);
		border-bottom: 1px solid var(--border-default);
	}

	.console-tab {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		padding: var(--space-1) var(--space-2);
		border: none;
		border-radius: var(--radius-sm);
		background: transparent;
		color: var(--text-secondary);
		cursor: pointer;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		text-align: left;
		white-space: normal;
		transition: background var(--duration-fast) var(--ease-out),
		            color var(--duration-fast) var(--ease-out);
	}

	.console-tab:hover {
		background: var(--surface-hover);
		color: var(--text-primary);
	}

	.console-tab--active {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
	}

	.console-tab:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.console-tab-label {
		flex: 1;
		min-width: 0;
		overflow-wrap: anywhere;
	}

	@media (max-width: 767px), (pointer: coarse) {
		.console-tab,
		.console-nav :global(button) {
			min-height: var(--touch-target-min);
		}

		.console-sidebar-footer :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}
	/* ── Nav ── */
	.console-nav {
		flex: 1 0 auto;
		display: flex;
		flex-direction: column;
		gap: 1px;
		padding: 8px;
	}

	.console-sidebar-footer {
		display: flex;
		gap: var(--space-1);
		flex: none;
		align-items: center;
		justify-content: space-between;
		padding: 10px 12px;
		border-top: 1px solid var(--border-default);
		font-size: var(--text-xs);
	}

	.sidebar-user {
		color: var(--text-caption);
		font-size: var(--text-xs);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		flex: 1;
	}

	/* ── Main content ── */
	.admin-content {
		flex: 1;
		min-width: 0;
		min-height: 0;
		overflow-y: auto;
		padding: clamp(14px, 3vw, 28px);
		background: var(--surface-page);
	}

	/* 980px max-width content wrapper */
	.sj-admin-main {
		max-width: 980px;
	}

	/* ── Loading screen ── */
	.loading-screen {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		height: 100vh;
		gap: 16px;
		background: var(--surface-page);
		color: var(--text-secondary);
		font-family: var(--font-sans);
	}

	/* ── Assist toggle button ── */
	.assist-toggle-btn {
		display: flex;
		align-items: center;
		justify-content: center;
		flex: none;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		box-shadow: none;
		cursor: pointer;
		color: var(--text-primary);
		padding: 0 var(--space-2);
		gap: var(--space-1);
		font: inherit;
		font-size: var(--text-sm);
		transition: background var(--duration-fast) var(--ease-out),
		            box-shadow var(--duration-fast) var(--ease-out);
	}

	.assist-toggle-btn:hover {
		background: var(--surface-hover);
		box-shadow: var(--shadow-lg);
	}

	.assist-toggle-btn:active {
		background: var(--surface-selected);
	}

	.assist-toggle-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		.console-tab--active {
			border-inline-start: 2px solid Highlight;
			text-decoration: underline;
		}

		.roles-back:focus-visible,
		.hamburger:focus-visible,
		.console-tab:focus-visible,
		.assist-toggle-btn:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
