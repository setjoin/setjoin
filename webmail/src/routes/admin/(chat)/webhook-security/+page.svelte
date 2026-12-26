<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ChatWebhookSecurityPanel from '$lib/components/chat/ChatWebhookSecurityPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing,
		hasPermission, impersonating, user
	} from '$lib/stores/auth';
	import {
		discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved
	} from '$lib/stores/session';

	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating && $effectiveCaps.enabledApps.includes('chat')
		&& $user.isAdmin === true && $adminConsoles.includes('access')
		&& hasPermission($adminPermissions, 'chat.compliance_view')
		&& !!$jmapSession?.username && $jmapSession.username === $user.email);
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Login teardown can precede the session store updates.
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
		// A locale switch updates the current controls in place.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<div class="webhook-security" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1">
		<bdi dir="auto">{t('shell.page.admin_webhook_security').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">{#if view === 'checking'}{t('shell.checking_access')}{/if}</p>
	<p role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content}>
		{#if view === 'checking'}
			<div aria-hidden="true">
				<ListSkeleton rows={3} label={t('shell.checking_access')} />
			</div>
		{:else if view === 'denied'}
			<a href="/apps">{t('shell.error_go_to_apps')}</a>
		{:else}
			{#key view}
				<ChatWebhookSecurityPanel state={null} />
				<a href="/apps">{t('shell.error_go_to_apps')}</a>
			{/key}
		{/if}
	</div>
</div>

<style>
	.webhook-security {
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
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	a:hover { border-color: var(--text-caption); }

	@media (forced-colors: none) {
		h1:focus-visible, a:focus-visible {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		p[role="alert"] { color: CanvasText; }
		a { border-color: ButtonBorder; box-shadow: none; }
		a:hover { border-color: Highlight; }
		h1:focus-visible, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
