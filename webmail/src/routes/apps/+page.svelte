<svelte:options runes={true} />

<script lang="ts">
	import { goto } from '$app/navigation';
	import { adminConsoles, adminPermissions, scopedAgentAudit, authIdentity, authResolution, user, logout } from '$lib/stores/auth';
	import { jmapSession, sessionResolved, effectiveCaps, loadSessionStore } from '$lib/stores/session';
	import { captureMailOwner, mailLoginGeneration } from '$lib/offline/personalSession';
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { derived as derivedStore, get } from 'svelte/store';
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import type { ComponentProps } from 'svelte';
	import type { AppId, JmapSession } from '$lib/types/jmap';
	import { adminNavigation } from '$lib/admin/guard';
	import { GUEST_APPS, RAIL_APPS } from '$lib/nav/navConfig';
	import { t } from '$lib/i18n';

	type IconName = ComponentProps<typeof Icon>['name'];

	type AppTile = {
		id: string;
		name: string;
		desc: string;
		icon: IconName;
		accent: string;
		path: string;
		show: boolean | undefined;
	};

	// Per-app accent color, keyed the same as RAIL_APPS/AppId (the rail itself
	// doesn't need one — its icons are single-color — so this map lives here).
	const ACCENTS: Record<AppId, string> = {
		mail: 'var(--app-mail)',
		calendar: 'var(--app-calendar)',
		contacts: 'var(--success-solid)',
		tasks: 'var(--warning-solid)',
		notes: 'var(--accent)',
		approvals: 'var(--app-approvals)',
		drive: 'var(--app-drive)',
		chat: 'var(--app-chat)',
		meet: 'var(--app-meeting)',
	};

	const owner = $derived($user ? authIdentity($user) : null);
	const guest = $derived($user?.accountType === 'guest' || $jmapSession?.isGuest === true);

	type Discovery = { owner: string; generation: number; previous: JmapSession | null; pending: boolean };
	let request = $state.raw<Discovery | null>(null);
	const pendingReads = new SvelteSet<Discovery>();

	// Snapshot the login at publication. Without a username, a reply could
	// belong to any outstanding launcher read, including a previous guest's.
	const discovery = derivedStore(jmapSession, (doc) => {
		const account = get(user);
		if (!doc || !account) return null;
		const identity = authIdentity(account);
		const generation = get(mailLoginGeneration);
		if (doc.username == null) {
			for (const read of pendingReads) {
				if (read.owner !== identity || read.generation !== generation) return null;
			}
		}
		return { doc, owner: identity, generation };
	});
	const currentSession = $derived.by(() => {
		if (!$discovery || !$user) return null;
		if ($discovery.owner !== owner || $discovery.generation !== $mailLoginGeneration) return null;
		const { doc } = $discovery;
		if (doc.isGuest !== undefined && typeof doc.isGuest !== 'boolean') return null;
		// Only the minimal guest document can omit the member's username.
		if (doc.isGuest === true && $user.accountType === 'guest' && doc.username == null) return doc;
		return doc.username && doc.username === $user.email ? doc : null;
	});

	const currentRequest = $derived(
		request && request.owner === owner && request.generation === $mailLoginGeneration ? request : null
	);
	const loading = $derived(currentRequest?.pending ?? (!$sessionResolved && !$jmapSession));
	const confirmed = $derived.by(() => {
		if (!currentSession || currentSession === currentRequest?.previous) return false;
		const map = currentSession.effectiveCapabilities?.apps;
		return !!map && typeof map === 'object' && !Array.isArray(map) &&
			Object.values(map).every(value => typeof value === 'boolean');
	});

	// Use the same strict entitlement and guest intersection as the shell.
	const isEnabled = (id: AppId) => $effectiveCaps.enabledApps.includes(id) && (!guest || GUEST_APPS.includes(id));
	// With no active console, /admin handles dormant role activation.
	const adminPath = $derived($adminConsoles.length
		? adminNavigation($adminConsoles, $adminPermissions, $scopedAgentAudit).firstPath
		: '/admin');
	let apps = $derived<AppTile[]>([
		...RAIL_APPS.map((a) => ({
			id: a.id,
			name: t(`app.${a.id}`),
			desc: t(`apps.${a.id}.desc`),
			icon: a.icon,
			accent: ACCENTS[a.id],
			path: a.path,
			show: isEnabled(a.id),
		})),
		{ id: 'admin', name: t('app.admin'), desc: t('apps.admin.desc'), icon: 'Shield', accent: 'var(--app-admin)', path: adminPath ?? '', show: adminPath !== null && !guest && $user?.isAdmin === true },
	]);

	let visibleApps = $derived(apps.filter((a) => a.show));
	let loggingOut = $state(false);
	let logoutError = $state(false);

	const brandName = $derived(currentSession?.branding?.name || 'SetJoin');
	const brandLogoUrl = $derived(currentSession?.branding?.logoUrl || '');

	async function readApps() {
		if (!owner || currentRequest?.pending || loggingOut) return;
		const attempt = { owner, generation: $mailLoginGeneration, previous: $jmapSession, pending: true };
		request = attempt;
		// The shared store settles even after a failed read. Only a new owned
		// document can confirm an empty map or permit the independent admin tile.
		pendingReads.add(attempt);
		try {
			await loadSessionStore();
		} finally {
			pendingReads.delete(attempt);
			if (request === attempt) request = { ...attempt, pending: false };
		}
	}

	onMount(() => {
		// The shell starts discovery for its own authenticated resolution.
		const shellReading = ($authResolution.state === 'authenticated' || $authResolution.state === 'offline-authorized-native') &&
			authIdentity($authResolution.user) === owner;
		if (!$jmapSession && !$sessionResolved && !shellReading) void readApps();
		return () => { request = null; };
	});

	async function doLogout() {
		if (loggingOut) return;
		loggingOut = true;
		logoutError = false;
		const sameOwner = captureMailOwner();
		try {
			await logout();
			if (sameOwner()) void goto('/');
		} catch {
			if (!sameOwner()) return;
			logoutError = true;
			void goto('/');
		} finally {
			loggingOut = false;
		}
	}
</script>

{#snippet signOutIcon()}<Icon name="LogOut" size={14} />{/snippet}

<div class="apps-page">
	<header class="apps-header toolbar">
		<div class="brand">
			{#if brandLogoUrl}
				<img class="brand-logo" src={brandLogoUrl} alt={brandName} />
			{:else}
				<span class="brand-mark"><Icon name="LayoutGrid" size={18} /></span>
			{/if}
			<span class="brand-name">{brandName}</span>
			<span class="brand-tagline">{t('apps.tagline')}</span>
		</div>
		<div class="user-menu">
			<span class="user-email">{$user?.email}</span>
			<Button variant="secondary" size="sm" onclick={doLogout} disabled={loggingOut} icon={signOutIcon}>
				{loggingOut ? t('common.signing_out') : t('security.sessions.signOut')}
			</Button>
			{#if logoutError}
				<span class="logout-error" role="alert">{t('apps.logout_error')}</span>
			{/if}
		</div>
	</header>

	<div class="apps-main">
		<div class="apps-inner">
			<h1 class="apps-title">{t('apps.title')}</h1>
			{#if loggingOut || loading}
				<div class="empty-state" role="status">
					{loggingOut ? t('common.signing_out') : t('apps.loading')}
				</div>
			{:else if !confirmed}
				<div class="empty-state">
					<div class="empty-state-title" role="alert">{t('apps.load_failed')}</div>
					<Button variant="secondary" onclick={readApps}>{t('common.retry')}</Button>
				</div>
			{:else if visibleApps.length === 0}
				<div class="empty-state">
					<span class="empty-state-icon"><Icon name="LayoutGrid" size={28} /></span>
					<div class="empty-state-title">{t('apps.empty')}</div>
					<div class="empty-state-desc">{t('apps.empty_hint')}</div>
				</div>
			{:else}
				<div class="apps-grid">
					{#each visibleApps as app (app.id)}
						<a href={app.path} class="app-tile" style:--tile-accent={app.accent}>
							<span class="app-accent-bar"></span>
							<span class="app-icon"><Icon name={app.icon} size={26} /></span>
							<span class="app-name">{app.name}</span>
							<span class="app-desc">{app.desc}</span>
						</a>
					{/each}
				</div>
			{/if}
		</div>
	</div>
</div>

<style>
	.apps-page {
		min-height: 100vh;
		display: flex;
		flex-direction: column;
		background: transparent;
	}

	/* ---- header ---- */
	.apps-header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-4);
		padding: var(--space-3) var(--space-6);
		position: sticky;
		top: 0;
		z-index: 10;
	}

	.brand {
		display: flex;
		min-width: 0;
		flex-wrap: wrap;
		overflow-wrap: anywhere;
		align-items: center;
		gap: var(--space-2);
		font-family: var(--font-sans);
		font-size: var(--text-lg);
		font-weight: var(--weight-bold);
		color: var(--text-primary);
		letter-spacing: -0.01em;
	}

	.brand-mark {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 30px;
		height: 30px;
		border-radius: var(--radius-sm);
		background: var(--accent-subtle);
		color: var(--accent);
	}

	.brand-logo {
		height: 30px;
		width: auto;
		max-width: 100%;
		object-fit: contain;
	}

	.brand-name {
		font-weight: var(--weight-bold);
	}

	.brand-tagline {
		font-family: "Noto Sans SC", var(--font-sans);
		font-size: var(--text-xs);
		font-weight: var(--weight-regular);
		color: var(--text-secondary);
		letter-spacing: 0.08em;
		padding-left: var(--space-1);
		border-left: 1px solid var(--border-default);
	}

	.user-menu {
		display: flex;
		flex-wrap: wrap;
		min-width: 0;
		overflow-wrap: anywhere;
		align-items: center;
		gap: var(--space-3);
	}

	.user-email {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.logout-error {
		color: var(--danger-fg);
		font-size: var(--text-xs);
		overflow-wrap: anywhere;
	}

	/* ---- main ---- */
	.apps-main {
		flex: 1;
		display: flex;
		justify-content: center;
		padding: var(--space-12) var(--space-6);
	}

	.apps-inner {
		width: 100%;
		min-width: 0;
		overflow-wrap: anywhere;
		max-width: 840px;
	}

	.apps-title {
		font-family: var(--font-sans);
		font-size: var(--text-3xl);
		line-height: var(--leading-tight);
		font-weight: var(--weight-bold);
		letter-spacing: -0.02em;
		color: var(--text-primary);
		margin: 0 0 var(--space-8) 0;
	}

	/* ---- grid ---- */
	.apps-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
		gap: var(--space-5);
	}

	.app-tile {
		position: relative;
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-1);
		padding: var(--space-6) var(--space-5) var(--space-5);
		overflow: hidden;
		text-decoration: none;
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		box-shadow: var(--shadow-xs);
		transition: transform var(--duration-base) var(--ease-out),
					box-shadow var(--duration-base) var(--ease-out);
	}

	.app-tile:hover {
		transform: translateY(-4px);
		box-shadow: var(--shadow-md);
	}

	.app-tile:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.app-accent-bar {
		position: absolute;
		top: 0;
		left: 0;
		right: 0;
		height: 3px;
		background: var(--tile-accent);
	}

	.app-icon {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 48px;
		height: 48px;
		border-radius: var(--radius-md);
		color: var(--tile-accent);
		background: color-mix(in srgb, var(--tile-accent) 14%, transparent);
		margin-bottom: var(--space-1);
	}

	.app-name {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		letter-spacing: -0.005em;
	}

	.app-desc {
		font-size: var(--text-xs);
		line-height: var(--leading-normal);
		color: var(--text-secondary);
	}

	/* ---- empty state ---- */
	.empty-state {
		display: flex;
		flex-direction: column;
		align-items: center;
		text-align: center;
		gap: var(--space-1);
		padding: var(--space-16) var(--space-6);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.empty-state-icon {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 56px;
		height: 56px;
		border-radius: var(--radius-full);
		background: var(--surface-sunken);
		color: var(--text-secondary);
		margin-bottom: var(--space-1);
	}

	.empty-state-title {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.empty-state-desc {
		font-size: var(--text-md);
		color: var(--text-secondary);
		max-width: 36ch;
	}

	/* ---- mobile ---- */
	@media (max-width: 767px), (pointer: coarse) {
		.apps-page :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (max-width: 640px) {
		.apps-header {
			position: static;
			padding: var(--space-2) var(--space-4);
		}

		.apps-main {
			padding: var(--space-6) var(--space-4);
		}

		.apps-title {
			margin-bottom: var(--space-5);
		}

		.apps-grid {
			grid-template-columns: repeat(2, minmax(0, 1fr));
			gap: var(--space-3);
		}

		.app-tile {
			padding: var(--space-4) var(--space-3);
		}

		.user-menu {
			width: 100%;
			justify-content: space-between;
		}
	}

	@media (forced-colors: active) {
		.app-tile:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
