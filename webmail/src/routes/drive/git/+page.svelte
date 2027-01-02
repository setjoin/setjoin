<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import { page } from '$app/state';
	import DriveGitRemotePanel from '$lib/components/drive/DriveGitRemotePanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authIdentity, authInitializing, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: { title: 'Git repository', invalid: 'This link is missing a valid repository ID.' },
		zh: { title: 'Git 仓库', invalid: '此链接缺少有效的仓库 ID。' },
		de: { title: 'Git-Repository', invalid: 'Dieser Link enthält keine gültige Repository-ID.' }
	} satisfies Record<Locale, { title: string; invalid: string }>;
	const labels = $derived(copy[$locale]);

	const repoId = $derived.by(() => {
		const ids = page.url.searchParams.getAll('repoId');
		if (ids.length !== 1 || !/^[1-9]\d{0,15}$/.test(ids[0])) return null;
		const id = Number(ids[0]);
		return Number.isSafeInteger(id) ? id : null;
	});
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const owner = $derived(!checking && $authenticated && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive') ? authIdentity($user) : null);

	// Svelte aborts the listener on account replacement, auth refresh or unmount.
	// A login ending independently must also withdraw the current panel immediately.
	let session = $state.raw<AbortSignal | null>(null);
	$effect.pre(() => {
		void $authGeneration;
		void $discoveryRevision;
		const login = mailLoginSignal();
		if (!owner || login.aborted) {
			session = null;
			return;
		}
		const signal = getAbortSignal();
		session = signal;
		login.addEventListener('abort', () => { session = null; }, { once: true, signal });
	});
	const panelKey = $derived({ session, repoId });
</script>

<div class="git" lang={$locale}>
	<h1 class="sr-only">{labels.title}</h1>
	{#if checking}
		<ListSkeleton label={t('common.loading')} />
	{:else if !owner || !session}
		<p role="alert">{t('drive.errors.BZ140')}</p>
	{:else}
		<a href="/drive">{t('shell.error_go_to_drive')}</a>
		{#if repoId === null}
			<p role="alert">{labels.invalid}</p>
		{:else}
			{#key panelKey}
				<!-- Only a future Git endpoint can grant repository access. -->
				<DriveGitRemotePanel enabled={false} />
			{/key}
		{/if}
	{/if}
</div>

<style>
	.git {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	a {
		display: inline-flex;
		align-self: flex-start;
		align-items: center;
	}
	p {
		margin: 0;
		color: var(--danger-fg);
	}

	@media (pointer: coarse), (max-width: 767px) {
		a {
			min-height: var(--touch-target-min);
		}
	}
</style>
