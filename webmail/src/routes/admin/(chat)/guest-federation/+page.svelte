<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, type ComponentProps } from 'svelte';
	import GuestFederationBadgePanel from '$lib/components/chat/GuestFederationBadgePanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing,
		hasPermission, impersonating, user
	} from '$lib/stores/auth';
	import {
		discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved
	} from '$lib/stores/session';

	const id = $props.id();
	const title = $derived(t('shell.page.admin_guest_federation').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/gu, ''));
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const apps = $derived($jmapSession?.effectiveCapabilities?.apps);
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& apps && !Array.isArray(apps) && Object.hasOwn(apps, 'chat')
		&& $effectiveCaps.enabledApps.includes('chat')
		&& $user.isAdmin === true && $adminConsoles.includes('access')
		&& hasPermission($adminPermissions, 'federation.manage')
		&& typeof $jmapSession?.username === 'string' && !!$jmapSession.username.trim() && $jmapSession.username === $user.email);
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Login teardown can precede discovery updates. Retire the listener with its owner.
	let endedLogin = $state.raw<AbortSignal>();
	const view = $derived(checking ? 'checking'
		: owner && !owner.login.aborted && owner.login !== endedLogin ? owner : 'denied');
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});

	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;
	$effect.pre(() => {
		// Move focus before the keyed subtree disappears. Translations update in place.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});

	// A missing roster cannot be treated as an empty (internal-only) room.
	type Room = Pick<ComponentProps<typeof GuestFederationBadgePanel>,
		'channelId' | 'channelName' | 'guests' | 'federatedDomains' | 'pendingInviteDomains'>;
	const en = { unavailable: 'Room access information is unavailable.' };
	const messages = {
		en,
		zh: { unavailable: '房间访问权限信息暂不可用。' },
		de: { unavailable: 'Informationen zum Raumzugriff sind nicht verfügbar.' }
	} satisfies Record<Locale, typeof en>;
</script>

{#snippet guestAccess(room: Room | null)}
	{#if room}
		<GuestFederationBadgePanel
			channelId={room.channelId}
			channelName={room.channelName.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/gu, '')}
			guests={room.guests}
			federatedDomains={room.federatedDomains}
			pendingInviteDomains={room.pendingInviteDomains}
		/>
	{:else}
		<section lang={$locale} aria-labelledby="{id}-title">
			<h2 id="{id}-title"><bdi dir="auto">{title}</bdi></h2>
			<p role="status" aria-atomic="true">{messages[$locale].unavailable}</p>
		</section>
	{/if}
{/snippet}

<div class="guest-federation-page" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1">
		<bdi dir="auto">{title}</bdi>
	</h1>
	<p role="status" aria-atomic="true">{#if view === 'checking'}{t('shell.checking_access')}{/if}</p>
	<p id="{id}-denied" role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={view === 'checking'}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton rows={3} label={t('shell.checking_access')} />
				</div>
			{:else if view === 'denied'}
				<a href="/apps" aria-describedby="{id}-denied">{t('shell.error_go_to_apps')}</a>
			{:else}
				{@render guestAccess(null)}
				<a href="/apps">{t('shell.error_go_to_apps')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.guest-federation-page {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1:focus {
		position: static;
		width: auto;
		height: auto;
		clip-path: none;
		overflow: visible;
		margin: 0 0 var(--space-3);
		font-size: var(--text-xl);
	}
	h2 { margin: 0 0 var(--space-2); font-size: var(--text-lg); }
	p { margin: 0; }
	p:not(:empty) { margin-block-end: var(--space-3); }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		height: auto;
		white-space: normal;
		padding-block: var(--space-1);
		padding-inline: var(--space-1);
		margin-block-start: var(--space-2);
		border: 1px solid var(--text-caption);
		border-radius: var(--radius-sm);
	}
	a:hover { border-color: var(--text-primary); background: var(--surface-hover); }
	a:active { background: var(--surface-active); }

	@media (forced-colors: none) {
		h1:focus, a:focus-visible {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		h1, p[role="alert"] { color: CanvasText; }
		a { border-color: ButtonBorder; box-shadow: none; }
		a:hover { border-color: Highlight; }
		h1:focus, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
