<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import { locale, t } from '$lib/i18n';
	import { mailLoginGeneration, mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, authResolution, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, jmapSession, sessionResolved } from '$lib/stores/session';
	import QuickStepsEditor from './QuickStepsEditor.svelte';
	import PinnedCommands from './PinnedCommands.svelte';
	import SignaturePreview from './SignaturePreview.svelte';

	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const ownerKey = $derived(!checking && $authenticated && !$impersonating && $user?.hasMailbox
		&& $authResolution.state === 'authenticated' && $authResolution.user.userId === $user.userId
		&& $authResolution.user.email === $user.email && $authResolution.user.accountType !== 'guest'
		&& $user.accountType !== 'guest' && $jmapSession && !$jmapSession.isGuest
		&& $jmapSession.username === $user.email && $effectiveCaps.enabledApps.includes('mail')
		? JSON.stringify([$user.userId, $user.email, $authGeneration, $discoveryRevision, $mailLoginGeneration])
		: null);
	const owner = $derived(ownerKey ? { key: ownerKey, login: mailLoginSignal() } : null);
	let ended = $state.raw<AbortSignal>();
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { ended = login; }, { once: true, signal: getAbortSignal() });
	});

	// Key all transient state together, including pending dialogs and navigation guards.
	// A late completion can run before the old subtree has actually unmounted.
	function forOwner(scope: NonNullable<typeof owner>) {
		return () => scope === owner && scope.login === mailLoginSignal() && !scope.login.aborted;
	}
</script>

<div class="sj-qs-page" lang={$locale}>
	{#each owner && owner.login !== ended && !owner.login.aborted ? [owner] : [] as scope (scope)}
		{@const current = forOwner(scope)}
		<QuickStepsEditor {current} />
		<PinnedCommands {current} />
		<SignaturePreview />
	{:else}
		<h1>{t('quickSteps.title')}</h1>
		{#if checking}
			<p role="status">{t('shell.checking_access')}</p>
		{:else}
			<p role="alert">{t('shell.page_access_denied')}</p>
		{/if}
	{/each}
</div>

<style>
	.sj-qs-page {
		max-width: 720px;
		margin: 0 auto;
		padding: var(--space-6) clamp(var(--space-3), 3vw, var(--space-6));
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		overflow-wrap: anywhere;
	}
	.sj-qs-page :global(.card__header),
	.sj-qs-page :global(.sj-dialog__footer) { flex-wrap: wrap; }
	.sj-qs-page :global(.sj-btn),
	.sj-qs-page :global(.sj-input),
	.sj-qs-page :global(.sj-select) { min-height: var(--touch-target-min); }
	.sj-qs-page :global(.sj-btn) {
		min-width: var(--touch-target-min);
		max-width: 100%;
		height: auto;
		white-space: normal;
	}
	.sj-qs-page :global(.sj-dialog__close) { min-width: var(--touch-target-min); min-height: var(--touch-target-min); }
</style>
