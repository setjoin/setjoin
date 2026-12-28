<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import {
		discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved
	} from '$lib/stores/session';
	import CalcPreview from './CalcPreview.svelte';
	import { copy } from './copy';

	const text = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived.by(() => {
		const session = $jmapSession;
		const apps = session?.effectiveCapabilities?.apps;
		return $authenticated && $sessionResolved && $user?.accountType === 'member'
			&& !$impersonating && !$isGuestSession && session !== null
			&& (session.isGuest === undefined || session.isGuest === false)
			&& apps != null && Object.hasOwn(apps, 'drive') && apps.drive === true
			&& $effectiveCaps.enabledApps.includes('drive');
	});
	const owner = $derived(!checking && allowed
		? { auth: $authGeneration, discovery: $discoveryRevision, user: $user, login: mailLoginSignal() }
		: null);

	// Tear down all local inputs on login revocation, even before discovery updates.
	let endedLogin = $state.raw<AbortSignal>();
	const active = $derived(owner && !owner.login.aborted && owner.login !== endedLogin ? owner : null);
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});

	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;
	$effect.pre(() => {
		void active;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<svelte:head>
	<title>{text.title}</title>
</svelte:head>

<div class="page" lang={$locale}>
	<header>
		<h1 tabindex="-1" bind:this={heading}>{text.title}</h1>
		{#if active}<a href="/drive">{text.back}</a>{/if}
	</header>
	<p role="status" aria-atomic="true">{#if checking}{text.checking}{/if}</p>
	<p role="alert" aria-atomic="true">{#if !checking && !active}{text.denied}{/if}</p>
	<div bind:this={content} aria-busy={checking}>
		{#if checking}
			<div aria-hidden="true">
				<ListSkeleton label={text.checking} rows={4} />
			</div>
		{:else if active}
			{#key active}
				<CalcPreview />
			{/key}
		{/if}
	</div>
</div>

<style>
	.page {
		width: 100%;
		max-width: 68rem;
		height: 100%;
		min-width: 0;
		margin-inline: auto;
		padding: var(--space-4);
		overflow: auto;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}

	h1, p { margin: 0; }
	h1 { font-size: var(--text-2xl); }
	[role="alert"] { color: var(--danger-fg); }

	a {
		display: inline-flex;
		align-items: center;
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
	}

	h1:focus, a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		h1:focus, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
