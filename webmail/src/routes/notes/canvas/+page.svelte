<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import {
		discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved
	} from '$lib/stores/session';
	import Canvas from './Canvas.svelte';
	import { copy } from './copy';

	const labels = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived(!checking && $authenticated && !$isGuestSession && !$impersonating
		&& $user?.accountType === 'member' && $jmapSession?.username === $user.email
		&& $effectiveCaps.enabledApps.includes('notes'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);
	let ended = $state.raw<AbortSignal>();
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { ended = login; }, { once: true, signal: getAbortSignal() });
	});
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<div class="route" lang={$locale}>
	<header>
		<h1>{labels.title}</h1>
		{#if owner && !owner.login.aborted && owner.login !== ended}
			<a href="/notes">{labels.back}</a>
		{/if}
	</header>
	{#if checking}
		<p role="status">{labels.checking}</p>
	{:else if owner && !owner.login.aborted && owner.login !== ended}
		{#key owner}
			<Canvas {labels} />
		{/key}
	{:else}
		<p role="alert">{labels.denied}</p>
	{/if}
</div>

<style>
	.route {
		height: 100%;
		overflow: auto;
		background: var(--surface-page);
		color: var(--text-primary);
		overflow-wrap: anywhere;
		font-size: var(--text-md);
	}
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-5);
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-default);
	}
	h1 { margin: 0; font-size: var(--text-xl); }
	p { margin: var(--space-5); }
	a {
		display: inline-flex;
		align-items: center;
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
	}
	a:focus-visible { outline: 2px solid currentcolor; outline-offset: 2px; }
</style>
