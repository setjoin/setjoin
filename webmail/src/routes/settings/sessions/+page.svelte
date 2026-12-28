<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, tick } from 'svelte';
	import { Badge, ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, jmapSession, sessionResolved } from '$lib/stores/session';
	import { copy } from './copy';
	import SessionPreview from './SessionPreview.svelte';

	const text = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const scope = $derived(!checking && $authenticated && !$impersonating && $user?.accountType === 'member'
		&& $user.hasMailbox && $jmapSession && $jmapSession.username === $user.email && !$jmapSession.isGuest
		&& $effectiveCaps.enabledApps.includes('mail')
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Teardown can precede the replacement discovery document.
	let ended = $state.raw<AbortSignal>();
	const owner = $derived(scope && scope.login !== ended && !scope.login.aborted ? scope : null);
	$effect.pre(() => {
		const login = scope?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { ended = login; }, { once: true, signal: getAbortSignal() });
	});

	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;
	$effect.pre(() => {
		// Wait for any outgoing dialog to release its focus trap.
		void owner;
		if (content?.contains(document.activeElement)) {
			void tick().then(() => heading?.focus());
		}
	});
</script>

<svelte:head>
	<title>{text.title} · {text.preview}</title>
</svelte:head>

<div class="sessions" lang={$locale}>
	<header>
		<h1 tabindex="-1" bind:this={heading}>{text.title}</h1>
		<Badge variant="info" label={text.preview} />
	</header>
	<p role="status">{checking ? text.checking : ''}</p>
	<p role="alert">{!checking && !owner ? text.denied : ''}</p>
	<div bind:this={content}>
		{#if checking}
			<div aria-hidden="true"><ListSkeleton rows={4} label={text.checking} /></div>
		{:else if owner}
			{#key owner}
				<SessionPreview />
				<a href="/settings">{text.settings}</a>
			{/key}
		{/if}
	</div>
</div>

<style>
	.sessions {
		height: 100%;
		overflow: auto;
		max-width: 92ch;
		margin-inline: auto;
		padding: var(--space-6) clamp(var(--space-3), 3vw, var(--space-6));
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-block-end: var(--space-2);
	}
	h1 {
		margin: 0;
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-display);
	}
	p { margin: 0; }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-height: var(--touch-target-min);
		margin-block-start: var(--space-3);
	}
	h1:focus-visible,
	a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		h1:focus-visible,
		a:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
