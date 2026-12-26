<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ExchangeMobileDeviceAbqPanel from '$lib/components/mail/ExchangeMobileDeviceAbqPanel.svelte';
	import { Card, ListSkeleton } from '$lib/components/ui';
	import { locale, t, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			title: 'Mobile devices',
			denied: 'You can’t view mobile devices with this account.'
		},
		zh: {
			title: '移动设备',
			denied: '您无法使用此账户查看移动设备。'
		},
		de: {
			title: 'Mobilgeräte',
			denied: 'Sie können mit diesem Konto keine Mobilgeräte anzeigen.'
		}
	} satisfies Record<Locale, { title: string; denied: string }>;
	const text = $derived(copy[$locale]);
	const allowed = $derived($sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('mail'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// A login can end before the session stores publish a replacement.
	let endedLogin = $state.raw<AbortSignal>();
	const active = $derived(!!owner && !owner.login.aborted && owner.login !== endedLogin);
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});
</script>

<div class="mobile-devices" lang={$locale}>
	<h1>{text.title}</h1>
	<p role="status" aria-atomic="true">{#if !$sessionResolved}{t('common.loading')}{/if}</p>
	<p role="alert" aria-atomic="true">{#if $sessionResolved && !active}{text.denied}{/if}</p>
	{#if !$sessionResolved}
		<div aria-hidden="true">
			<ListSkeleton rows={3} label={t('common.loading')} />
		</div>
	{:else if active}
		{#key owner}
			<a href="/settings">{t('settings.title')}</a>
			<Card>
				<!-- No verified ActiveSync snapshot is available. An empty list would imply no devices. -->
				<ExchangeMobileDeviceAbqPanel devices={null} />
			</Card>
		{/key}
	{/if}
</div>

<style>
	.mobile-devices {
		height: 100%;
		overflow-y: auto;
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1 {
		margin: 0 0 var(--space-3);
		font-size: var(--text-xl);
	}
	p { margin: 0; }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		margin-bottom: var(--space-2);
	}
	a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
