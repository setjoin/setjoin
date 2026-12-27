<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ExchangeJournalEnvelopePanel from '$lib/components/admin/ExchangeJournalEnvelopePanel.svelte';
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

	const id = $props.id();
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const apps = $derived($jmapSession?.effectiveCapabilities?.apps);
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& apps && !Array.isArray(apps) && Object.hasOwn(apps, 'mail')
		&& $effectiveCaps.enabledApps.includes('mail')
		&& $user.isAdmin === true && $adminConsoles.includes('mail')
		&& hasPermission($adminPermissions, 'mail.pipeline')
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
</script>

<div class="journal-envelope-page" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1">
		<bdi dir="auto">{t('shell.page.admin_journal_envelope').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/gu, '')}</bdi>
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
				<ExchangeJournalEnvelopePanel status={null} />
				<a href="/apps">{t('shell.error_go_to_apps')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.journal-envelope-page {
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
