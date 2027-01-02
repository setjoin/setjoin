<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { page } from '$app/state';
	import DriveVersionGraphPanel from '$lib/components/drive/DriveVersionGraphPanel.svelte';
	import DpvProtectionBadge from '$lib/components/drive/dpv-badge/DpvProtectionBadge.svelte';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { edgeClient } from '$lib/edge/client';
	import { t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authIdentity, authInitializing, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	let { data }: { data?: { dpvEnabled?: boolean } } = $props();

	function validId(id: number) {
		return Number.isSafeInteger(id) && id > 0;
	}

	const fileId = $derived.by(() => {
		const ids = page.url.searchParams.getAll('fileId');
		if (ids.length !== 1 || !/^[1-9]\d*$/.test(ids[0])) return null;
		const id = Number(ids[0]);
		return validId(id) ? id : null;
	});
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived(!checking && $authenticated && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const owner = $derived($user && authIdentity($user));
	// File navigation and retries must keep the login that authorized this session.
	const session = $derived(allowed && owner ? {
		auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal()
	} : null);

	// The Drive convenience methods don't forward an AbortSignal. Keep all three
	// reads on the typed Edge transport and bind them to the same lifetime.
	async function loadGraph(id: number, signal: AbortSignal) {
		const meta = await edgeClient.GET('/api/drive/nodes', {
			params: { query: { ids: String(id) } }, signal
		});
		signal.throwIfAborted();
		if (meta.response.status !== 200 || !Array.isArray(meta.data)) return 'failed' as const;
		const [file] = meta.data;
		if (meta.data.length !== 1 || file.nodeId !== id || file.kind !== 'file'
			|| file.deletedAt !== null || file.traverseOnly !== false
			|| !Array.isArray(file.capabilities) || !file.capabilities.includes('read_metadata')) {
			return 'unavailable' as const;
		}
		if (typeof file.name !== 'string') return 'failed' as const;

		const path = { id };
		const [versions, branches] = await Promise.all([
			edgeClient.GET('/api/drive/files/{id}/versions', { params: { path }, signal }),
			edgeClient.GET('/api/drive/files/{id}/branches', { params: { path, query: { all: '1' } }, signal })
		]);
		signal.throwIfAborted();
		if (versions.response.status !== 200 || !Array.isArray(versions.data)
			|| branches.response.status !== 200 || !Array.isArray(branches.data)) return 'failed' as const;

		// A branch can be newer than main. Only the file metadata identifies the main head.
		const { headVersionId } = file;
		if (headVersionId === null ? versions.data.length > 0 || branches.data.length > 0
			: !versions.data.some(version => version.id === headVersionId)) return 'failed' as const;
		const versionsById = Object.groupBy(versions.data, v => v.id);
		if (versions.data.some(v => !validId(v.id) || (v.parentVersionId !== null && !validId(v.parentVersionId))
			|| (v.branchId !== null && !validId(v.branchId))
			|| (v.note != null && typeof v.note !== 'string')
			|| (v.authorName != null && typeof v.authorName !== 'string'))
			|| Object.keys(versionsById).length !== versions.data.length
			|| branches.data.some(b => !validId(b.id) || !validId(b.headVersionId) || !validId(b.forkedFromVersionId)
				|| !versionsById[b.headVersionId] || typeof b.name !== 'string')
			|| Object.keys(Object.groupBy(branches.data, b => b.id)).length !== branches.data.length) {
			return 'failed' as const;
		}
		const visitedFrom = new SvelteMap<number, number>();
		for (const { id: start } of versions.data) {
			let cursor: number | null = start;
			while (cursor !== null) {
				const previous = visitedFrom.get(cursor);
				if (previous === start) return 'failed' as const;
				if (previous !== undefined) break;
				visitedFrom.set(cursor, start);
				cursor = versionsById[cursor]?.[0].parentVersionId ?? null;
			}
		}
		return {
			name: file.name, headVersionId,
			versions: versions.data.map(v => ({
				id: v.id, parentVersionId: v.parentVersionId, branchId: v.branchId,
				note: v.note ?? undefined, authorName: v.authorName,
				deleteProtected: v.deleteProtected, legalHoldActive: v.legalHoldActive,
				wormActive: v.wormActive, effectiveDeleteProtected: v.effectiveDeleteProtected,
				canSetDeleteProtection: v.canSetDeleteProtection
			})),
			branches: branches.data
		};
	}

	let result = $state.raw<Awaited<ReturnType<typeof loadGraph>> | 'loading'>('loading');
	let retry = $state(0);

	$effect.pre(() => {
		void retry;
		result = 'loading';
		const id = fileId;
		if (!session || !id) return;

		const request = new AbortController();
		const { login } = session;
		function revoke() {
			request.abort();
			result = 'unavailable';
		}
		if (login.aborted) return revoke();
		login.addEventListener('abort', revoke, { once: true });
		// The transport reads localized error messages during request setup.
		void untrack(() => loadGraph(id, request.signal)).then(
			graph => {
				if (!request.signal.aborted) result = graph;
			},
			() => {
				if (request.signal.aborted) return;
				request.abort();
				result = 'failed';
			}
		);
		return () => {
			login.removeEventListener('abort', revoke);
			request.abort();
		};
	});
</script>

<div class="versions">
	<h1 class="sr-only">{t('drive.version.timeline')}</h1>
	{#if allowed}
		<a href="/drive">{t('shell.error_go_to_drive')}</a>
	{/if}
	{#if checking}
		<ListSkeleton label={t('common.loading')} />
	{:else if !allowed}
		<p role="alert">{t('drive.errors.BZ140')}</p>
	{:else if !fileId || result === 'unavailable'}
		<p role="alert">{t('drive.errors.BZ139')}</p>
	{:else if result === 'loading'}
		<ListSkeleton label={t('drive.history.loadingMore')} />
	{:else if result === 'failed'}
		<p role="alert">{t('drive.history.loadFailed')}</p>
		<Button onclick={() => retry++}>{t('drive.history.retry')}</Button>
	{:else}
		<p class="filename">{result.name}</p>
		{#if data?.dpvEnabled === true}
			{@const { versions, headVersionId } = result}
			{@const head = versions.find(version => version.id === headVersionId)}
			{#if head}
				<DpvProtectionBadge
					featureEnabled={true}
					versionId={head.id}
					dpv={head.deleteProtected}
					legalHold={head.legalHoldActive}
					worm={head.wormActive}
					effectiveDeleteProtected={head.effectiveDeleteProtected}
					canSetDeleteProtection={head.canSetDeleteProtection}
					stale={false}
				/>
			{/if}
		{/if}
		<DriveVersionGraphPanel
			versions={result.versions}
			branches={result.branches}
			headVersionId={result.headVersionId}
		/>
	{/if}
</div>

<style>
	.versions {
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
	a, .versions :global(.sj-btn) {
		align-self: flex-start;
	}
	a {
		display: inline-flex;
		align-items: center;
	}
	p {
		margin: 0;
	}
	.filename {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	[role='alert'] {
		color: var(--danger-fg);
	}

	@media (pointer: coarse), (max-width: 767px) {
		a, .versions :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}
</style>
