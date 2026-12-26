<svelte:options runes={true} />

<script module lang="ts">
	import type { ComponentProps } from 'svelte';
	import type { Readable } from 'svelte/store';
	import DriveSyncConflictDialog from '$lib/components/drive/DriveSyncConflictDialog.svelte';

	// Only a sync host can supply a conflict. It owns access checks at write time
	// and publishes a new snapshot when the head changes, including after success.
	export const driveConflictQueue = Symbol('driveConflictQueue');
	export type DriveConflictSnapshot = {
		owner: string;
		authGeneration: number;
		discoveryRevision: number;
		current: Omit<ComponentProps<typeof DriveSyncConflictDialog>, 'open' | 'onClose'> | null;
	};
</script>

<script lang="ts">
	import { getContext } from 'svelte';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, authIdentity, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = $derived({
		en: {
			title: 'Drive sync conflicts',
			unavailable: 'Sync conflicts are unavailable on this device.',
			empty: 'No sync conflicts to review.',
			review: 'Review conflict'
		},
		zh: {
			title: '云盘同步冲突',
			unavailable: '此设备上暂时无法查看同步冲突。',
			empty: '没有需要处理的同步冲突。',
			review: '查看冲突'
		},
		de: {
			title: 'Synchronisierungskonflikte in Drive',
			unavailable: 'Auf diesem Gerät können keine Synchronisierungskonflikte angezeigt werden.',
			empty: 'Es liegen keine Synchronisierungskonflikte vor.',
			review: 'Konflikt prüfen'
		}
	}[$locale]);

	const queue = getContext<Readable<DriveConflictSnapshot | null> | undefined>(driveConflictQueue);
	const allowed = $derived($sessionResolved && !!$user && $user.accountType !== 'guest'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const session = $derived(allowed && $user ? {
		owner: authIdentity($user),
		generation: $authGeneration,
		revision: $discoveryRevision,
		login: mailLoginSignal()
	} : null);
	let snapshot = $state.raw<DriveConflictSnapshot | null>(null);
	let reviewing = $state(false);

	$effect.pre(() => {
		snapshot = null;
		reviewing = false;
		const login = session?.login;
		if (!queue || !login || login.aborted) return;

		const unsubscribe = queue.subscribe(value => {
			snapshot = value;
			reviewing = false;
		});
		function revoke() {
			unsubscribe();
			snapshot = null;
			reviewing = false;
		}
		login.addEventListener('abort', revoke, { once: true });
		return () => {
			login.removeEventListener('abort', revoke);
			if (!login.aborted) unsubscribe();
		};
	});

	// An unavailable queue must never be mistaken for a confirmed empty queue.
	const current = $derived(session && snapshot && session.owner === snapshot.owner
		&& session.generation === snapshot.authGeneration && session.revision === snapshot.discoveryRevision
		? snapshot.current : undefined);
</script>

<div class="conflicts">
	<h1 class="sr-only">{copy.title}</h1>
	{#if !$sessionResolved}
		<ListSkeleton label={t('common.loading')} />
	{:else if !session}
		<p role="alert">{t('drive.errors.BZ140')}</p>
	{:else}
		<a href="/drive">{t('shell.error_go_to_drive')}</a>
		{#if !current}
			<p role="status">{current === null ? copy.empty : copy.unavailable}</p>
		{:else}
			<Button aria-haspopup="dialog" onclick={() => reviewing = true}>{copy.review}</Button>
			{#if reviewing}
				{@const shown = current}
				<DriveSyncConflictDialog
					open
					kind={shown.kind}
					fileName={shown.fileName}
					copyName={shown.copyName}
					onResolve={(resolution, cancel) => {
						if (!session || shown !== current || !reviewing) return;
						const signal = AbortSignal.any([session.login, cancel]);
						signal.throwIfAborted();
						return shown.onResolve(resolution, signal);
					}}
					onClose={() => reviewing = false}
				/>
			{/if}
		{/if}
	{/if}
</div>

<style>
	.conflicts {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		max-width: 80ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	p {
		margin: 0;
	}

	a, .conflicts > :global(.sj-btn) {
		align-self: flex-start;
		display: inline-flex;
		align-items: center;
	}

	@media (pointer: coarse), (max-width: 767px) {
		a, .conflicts > :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}
</style>
