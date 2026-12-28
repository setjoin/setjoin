<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ExchangeImpersonationPolicyPanel from '$lib/components/mail/ExchangeImpersonationPolicyPanel.svelte';
	import { Card, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import GrantReview from './GrantReview.svelte';

	const copy = {
		en: {
			title: 'Exchange impersonation policy',
			denied: 'You cannot access these settings with this account.'
		},
		zh: {
			title: 'Exchange 模拟访问策略',
			denied: '您无法使用此账户访问这些设置。'
		},
		de: {
			title: 'Exchange-Richtlinie für den Identitätswechsel',
			denied: 'Sie können mit diesem Konto nicht auf diese Einstellungen zugreifen.'
		}
	};
	const text = $derived(copy[$locale]);
	const allowed = $derived($sessionResolved && $authenticated && $impersonating === false
		&& $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('mail'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);
	let endedLogin = $state.raw<AbortSignal>();
	const showPanel = $derived(!!owner && !owner.login.aborted && owner.login !== endedLogin);

	// Logout can precede discovery. Stop listening when this owner is replaced.
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});
</script>

<div class="impersonation-policy">
	<h1 class="sr-only">{text.title}</h1>
	<p role="status" aria-atomic="true">
		{#if !$sessionResolved}{t('common.loading')}{/if}
	</p>
	<p role="alert" aria-atomic="true">{#if $sessionResolved && !showPanel}{text.denied}{/if}</p>
	{#if !$sessionResolved}
		<div aria-hidden="true">
			<ListSkeleton rows={2} label={t('common.loading')} />
		</div>
	{:else if showPanel}
		<a href="/settings">{t('settings.title')}</a>
		<Card>
			{#key owner}
				<!-- Discovery supplies neither assignments nor a resolved target. -->
				<ExchangeImpersonationPolicyPanel scopes={null} readOnly />
				<GrantReview actorId={$user?.userId} policy={null} />
			{/key}
		</Card>
	{/if}
</div>

<style>
	.impersonation-policy {
		height: 100%;
		overflow-y: auto;
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		font-size: var(--text-md);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	p { margin: 0; }
	p:not(:empty) { margin-bottom: var(--space-3); }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		margin-bottom: var(--space-2);
	}
	a:focus-visible {
		outline: var(--space-0-5) solid var(--accent);
		outline-offset: var(--space-0-5);
	}

	@media (pointer: coarse), (max-width: 767px) {
		a {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		a:focus-visible { outline-color: Highlight; }
	}
</style>
