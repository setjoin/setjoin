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
	import { copy } from './copy';
	import Show from './Show.svelte';

	const labels = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& Object.hasOwn($jmapSession?.effectiveCapabilities?.apps ?? {}, 'drive')
		&& $effectiveCaps.enabledApps.includes('drive'));
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	let ended = $state.raw<AbortSignal>();
	const active = $derived(owner && owner.login !== ended && !owner.login.aborted ? owner : null);
	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;

	$effect.pre(() => {
		void active;
		if (content?.contains(document.activeElement)) heading.focus();
	});

	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { ended = login; }, { once: true, signal: getAbortSignal() });
	});
</script>

<svelte:head><title>{labels.title}</title></svelte:head>

<div class="show-page" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1">{labels.title}</h1>
	<p role="status" aria-atomic="true">{#if checking}{labels.checking}{/if}</p>
	<p role="alert" aria-atomic="true">{#if !checking && !active}{labels.denied}{/if}</p>
	<div bind:this={content}>
		{#if checking}
			<div aria-hidden="true"><ListSkeleton rows={3} label={labels.checking} /></div>
		{:else if active}
			{#key active}
				<Show language={$locale} />
			{/key}
		{/if}
	</div>
</div>

<style>
	.show-page {
		height: 100%;
		overflow: auto;
		padding: var(--space-4);
		max-width: calc(var(--dialog-width-wide) * 2);
		margin-inline: auto;
		color: var(--text-primary);
		overflow-wrap: anywhere;
		container-type: inline-size;
	}

	h1 {
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-display);
		line-height: var(--leading-tight);
		margin: 0 0 var(--space-2);
	}

	p:empty { margin: 0; }
	p[role="alert"] { color: var(--danger-fg); }
</style>
