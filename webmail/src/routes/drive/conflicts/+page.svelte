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
	import { getAbortSignal, getContext, untrack } from 'svelte';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authIdentity, authInitializing, user } from '$lib/stores/auth';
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
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const owner = $derived(!checking && $authenticated && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive') ? authIdentity($user) : null);
	const session = $derived(owner ? {
		owner,
		generation: $authGeneration,
		revision: $discoveryRevision,
		login: mailLoginSignal()
	} : null);
	let snapshot = $state.raw<DriveConflictSnapshot | null>(null);
	let reviewing = $state(false);
	let pending = $state.raw<AbortController>();
	let completed = $state.raw<{
		session: NonNullable<typeof session>;
		targets: {
			head: WeakRef<NonNullable<DriveConflictSnapshot['current']>>;
			target: Pick<NonNullable<DriveConflictSnapshot['current']>, 'kind' | 'fileName' | 'copyName'>;
		}[];
	}>();
	let revoked = $state(false);
	// An unavailable queue must never be mistaken for a confirmed empty queue.
	const current = $derived(session && snapshot && session.owner === snapshot.owner
		&& session.generation === snapshot.authGeneration && session.revision === snapshot.discoveryRevision
		? snapshot.current : undefined);

	function closeReview() {
		reviewing = false;
		const request = untrack(() => pending);
		pending = undefined;
		request?.abort();
	}

	$effect.pre(() => {
		snapshot = null;
		reviewing = false;
		const login = session?.login;
		revoked = !!login?.aborted;
		if (!login || login.aborted) return;

		const signal = getAbortSignal();
		let prevKey: DriveConflictSnapshot['current'] | undefined;
		let previous: DriveConflictSnapshot['current'] = null;
		const unsubscribe = untrack(() => queue?.subscribe(value => {
			if (login.aborted || signal.aborted) return;
			snapshot = value && { ...value };
			// Hide the dialog during an outage, but keep the request and the
			// last published head so a replacement still cancels it on restore.
			if (value === null) {
				reviewing = false;
				return;
			}
			const next = untrack(() => current);
			if (next === prevKey && next?.kind === previous?.kind && next?.fileName === previous?.fileName
				&& next?.copyName === previous?.copyName && next?.onResolve === previous?.onResolve) return;
			closeReview();
			prevKey = next;
			previous = next ? { ...next } : null;
			if (next === null) completed = undefined;
		}));
		function revoke() {
			revoked = true;
			snapshot = null;
			closeReview();
			completed = undefined;
			unsubscribe?.();
		}
		// A synchronous first publication can also end the login.
		if (login.aborted) {
			revoke();
			return;
		}
		login.addEventListener('abort', revoke, { once: true, signal });
		return () => {
			closeReview();
			if (!login.aborted) unsubscribe?.();
		};
	});

	const completedTargets = $derived(completed && session && session.login === completed.session.login
		&& session.owner === completed.session.owner && session.generation === completed.session.generation
		? completed.targets : []);
	// Read each publication even when the host reuses the same mutable head.
	const resolved = $derived(!!current && completedTargets.some(({ head, target }) =>
		snapshot?.current === head.deref() && current.kind === target.kind
		&& current.fileName === target.fileName && current.copyName === target.copyName));
</script>

<div class="conflicts">
	<h1 class="sr-only">{copy.title}</h1>
	{#if checking}
		<ListSkeleton label={t('common.loading')} />
	{:else if !session || revoked}
		<p role="alert">{t('drive.errors.BZ140')}</p>
	{:else}
		{#key session}
			<a href="/drive">{t('shell.error_go_to_drive')}</a>
			{#if !current}
				<p role="status">{current === null ? copy.empty : copy.unavailable}</p>
			{:else}
				{#key current}
					<Button aria-haspopup="dialog" disabled={!!pending || resolved} onclick={() => reviewing = true}>{copy.review}</Button>
					{#if reviewing}
						{@const shown = current}
						<DriveSyncConflictDialog
							open
							kind={shown.kind}
							fileName={shown.fileName}
							copyName={shown.copyName}
							onResolve={async (resolution, cancel) => {
								const head = shown;
								const active = session;
								if (!active || head !== current || !reviewing || pending || resolved) return;
								// Dialog teardown also aborts cancel during a temporary outage.
								cancel.throwIfAborted();
								const request = new AbortController();
								const signal = AbortSignal.any([active.login, request.signal]);
								signal.throwIfAborted();
								const target = { kind: head.kind, fileName: head.fileName, copyName: head.copyName };
								pending = request;
								try {
									await head.onResolve(resolution, signal);
									if (signal.aborted || session !== active) return;
									const targets = completedTargets.filter(entry => entry.head.deref() !== undefined);
									targets.push({ head: new WeakRef(head), target });
									completed = { session: active, targets };
								} finally {
									if (pending === request) pending = undefined;
								}
							}}
							onClose={closeReview}
						/>
					{/if}
				{/key}
			{/if}
		{/key}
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

	a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		a:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		a, .conflicts > :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}
</style>
