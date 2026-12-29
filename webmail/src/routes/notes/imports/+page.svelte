<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import NotesOutlookImportDialog, {
		type OutlookImportRequest
	} from '$lib/components/notes/NotesOutlookImportDialog.svelte';
	import { Button, Card, EmptyState, ListSkeleton } from '$lib/components/ui';
	import { createEdgeClient, type components } from '$lib/edge/client';
	import { formatDateTime, locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';

	type Batch = components['schemas']['Notes.ImportBatch'];
	type Item = components['schemas']['Notes.ImportItem'];
	type Review = { batch: Batch; items: Item[] };
	const edge = createEdgeClient({ cache: 'no-store', timeoutMs: 120_000 });
	const allowed = $derived(!$authInitializing && $authenticated && $sessionResolved
		&& !$isGuestSession && !$impersonating && $user?.accountType === 'member'
		&& $jmapSession?.username === $user.email && $effectiveCaps.enabledApps.includes('notes'));
	const candidate = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() } : null);
	let endedLogin = $state.raw<AbortSignal>();
	const owner = $derived(candidate && !candidate.login.aborted && candidate.login !== endedLogin
		? candidate : null);

	let batches = $state.raw<Batch[]>([]);
	let nextCursor = $state<string | null>(null);
	const cursors = new SvelteSet<string>();
	let review = $state.raw<Review>();
	let loading = $state(false);
	let failure = $state<'read' | 'refresh'>();
	let session: { controller: AbortController; owner: typeof owner } | undefined;

	function msg(en: string, zh: string, de: string) {
		return { en, zh, de }[$locale];
	}

	function statusLabel(status: string) {
		switch (status) {
			case 'staged': return msg('Pending', '等待导入', 'Ausstehend');
			case 'running': return msg('Running', '导入中', 'Läuft');
			case 'paused': return msg('Paused', '已暂停', 'Pausiert');
			case 'completed': return msg('Completed', '已完成', 'Abgeschlossen');
			case 'completed_with_errors': return msg('Completed with errors', '已完成，存在错误', 'Mit Fehlern abgeschlossen');
			case 'cancelled': return msg('Cancelled', '已取消', 'Abgebrochen');
			default: return t('notes.unavailable');
		}
	}

	function current(signal: AbortSignal) {
		return !signal.aborted && !!owner && session?.owner === owner;
	}

	function validBatch(batch: Batch) {
		return typeof batch.batchId === 'string' && !!batch.batchId && batch.batchId.trim() === batch.batchId
			&& typeof batch.createdAt === 'string' && Number.isFinite(Date.parse(batch.createdAt))
			&& Number.isSafeInteger(batch.revision) && batch.revision > 0
			&& Number.isSafeInteger(batch.totalItems) && batch.totalItems > 0 && batch.totalItems <= 500
			&& [batch.pendingCount, batch.invalidCount, batch.conflictCount, batch.importedCount,
				batch.duplicateCount, batch.resolvedCount, batch.skippedCount]
				.every(count => Number.isSafeInteger(count) && count >= 0 && count <= batch.totalItems)
			&& batch.conflictCount + batch.invalidCount + batch.pendingCount <= batch.totalItems;
	}

	function clear() {
		session?.controller.abort();
		session = undefined;
		batches = [];
		nextCursor = null;
		cursors.clear();
		review = undefined;
		failure = undefined;
		loading = false;
	}

	function reload() {
		clear();
		if (!owner) return;
		session = { controller: new AbortController(), owner };
		void loadBatches();
	}

	$effect.pre(() => {
		if (!owner) return;
		const { login } = owner;
		const end = () => {
			endedLogin = login;
			clear();
		};
		login.addEventListener('abort', end, { once: true });
		untrack(reload);
		const off = getWebmailSyncCoordinator('member').onNotesInvalidated(reload);
		const restore = (event: PageTransitionEvent) => {
			if (event.persisted) reload();
		};
		window.addEventListener('pagehide', clear);
		window.addEventListener('pageshow', restore);
		return () => {
			off();
			login.removeEventListener('abort', end);
			window.removeEventListener('pagehide', clear);
			window.removeEventListener('pageshow', restore);
			clear();
		};
	});

	async function loadBatches() {
		const signal = session?.controller.signal;
		if (!signal || !current(signal) || loading || review) return;
		loading = true;
		try {
			const { data } = await edge.GET('/api/notes/imports', {
				signal, params: { query: { cursor: nextCursor ?? undefined } }
			});
			if (!current(signal)) return;
			if (!data || !Array.isArray(data.items) || !data.items.every(validBatch)) throw new Error();
			const cursor = data.nextCursor;
			if (cursor !== null && (!data.items.length || typeof cursor !== 'string'
				|| !cursor.trim() || cursor.trim() !== cursor || cursors.has(cursor))) throw new Error();
			const rows = [...batches, ...data.items];
			if (new SvelteSet(rows.map(row => row.batchId)).size !== rows.length) throw new Error();
			if (cursor !== null) cursors.add(cursor);
			batches = rows;
			nextCursor = cursor;
		} catch {
			if (current(signal)) failure = 'read';
		} finally {
			if (current(signal)) loading = false;
		}
	}

	async function openBatch(batchId: string, minimumRevision: number) {
		const signal = session?.controller.signal;
		if (!signal || !current(signal) || loading) return;
		loading = true;
		try {
			const path = { batchId };
			const { data: batch } = await edge.GET('/api/notes/imports/{batchId}', {
				signal, params: { path }
			});
			if (!current(signal)) return;
			if (!batch || !validBatch(batch) || batch.batchId !== batchId
				|| batch.revision < minimumRevision) throw new Error();

			// The invalid count combines two independently paginated states.
			const items: Item[] = [];
			const states = batch.conflictCount ? ['conflict_diff'] : [];
			if (batch.invalidCount) states.push('missing_identity', 'invalid_record');
			const expected = batch.conflictCount + batch.invalidCount;
			for (const state of states) {
				let cursor: number | undefined;
				while (true) {
					const { data } = await edge.GET('/api/notes/imports/{batchId}/items', {
						signal, params: { path, query: { state, limit: 100, cursor } }
					});
					if (!current(signal)) return;
					if (!data || !Array.isArray(data.items) || data.items.length > 100) throw new Error();
					for (const item of data.items) {
						if (item.state !== state || !item.itemId?.trim() || item.itemId.trim() !== item.itemId
							|| (state !== 'conflict_diff' && item.rawPayload === undefined)
							|| !Number.isSafeInteger(item.revision) || item.revision < 1
							|| !Number.isSafeInteger(item.ordinal) || item.ordinal <= (cursor ?? 0)
							|| item.ordinal > batch.totalItems) throw new Error();
						items.push(item);
						cursor = item.ordinal;
					}
					if (items.length > expected) throw new Error();
					if (data.nextCursor === null) break;
					if (!data.items.length || items.length === expected || data.nextCursor !== cursor) throw new Error();
				}
				if (state === 'conflict_diff' && items.length !== batch.conflictCount) throw new Error();
			}
			if (items.length !== expected || new SvelteSet(items.map(item => item.ordinal)).size !== items.length
				|| new SvelteSet(items.map(item => item.itemId)).size !== items.length) throw new Error();
			batches = batches.map(row => row.batchId === batchId ? batch : row);
			review = { batch, items };
		} catch {
			if (!current(signal)) return;
			failure = review ? 'refresh' : 'read';
			review = undefined;
		} finally {
			if (current(signal)) loading = false;
		}
	}

	async function submit(request: OutlookImportRequest) {
		const signal = session?.controller.signal;
		const { batchId, idempotencyKey } = request;
		if (!signal || !current(signal) || loading || review?.batch.batchId !== batchId) throw new Error();
		const header = { 'Idempotency-Key': idempotencyKey };
		const params = { path: { batchId }, header };
		let data: components['schemas']['Notes.ImportResult'] | undefined;
		if (request.kind === 'correct' || request.kind === 'resolve') {
			const itemParams = { path: { batchId, itemId: request.itemId }, header };
			const result = request.kind === 'correct'
				? await edge.PATCH('/api/notes/imports/{batchId}/items/{itemId}', {
					signal, params: itemParams, body: request.body
				})
				: await edge.POST('/api/notes/imports/{batchId}/items/{itemId}/resolve', {
					signal, params: itemParams, body: request.body
				});
			if (!current(signal)) return;
			if (request.kind === 'correct' && [400, 413, 422].includes(result.response.status)) {
				return 'invalid' as const;
			}
			data = result.data;
			if (!data || data.itemId !== request.itemId || (request.kind === 'correct'
				&& (!Number.isSafeInteger(data.itemRevision) || data.itemRevision !== request.body.expectedRevision + 1
					|| data.status !== 'running' || data.outcome !== 'staged'))) throw new Error();
		} else {
			const result = await edge.POST(`/api/notes/imports/{batchId}/${request.kind}`, {
				signal, params, body: request.body
			});
			data = result.data;
		}
		if (!current(signal)) return;
		if (!data || data.batchId !== batchId || !Number.isSafeInteger(data.revision)
			|| data.revision <= review.batch.revision) throw new Error();
		// A failed read after acceptance must never offer to replay the write.
		await openBatch(batchId, data.revision);
	}
</script>

<h1 class="sr-only">{msg('Outlook note imports', 'Outlook 便笺导入', 'Importe von Outlook-Notizen')}</h1>
{#if owner}
	<div class="imports">
		<Card title={msg('Outlook imports', 'Outlook 导入记录', 'Outlook-Importe')}>
			{#snippet actions()}
				<Button variant="secondary" disabled={loading || !!review} onclick={reload}>
					{msg('Refresh', '刷新', 'Aktualisieren')}
				</Button>
			{/snippet}
			{#if failure}
				<div role="alert">
					{failure === 'refresh'
						? msg('Request accepted. Reload to see the latest status.', '请求已受理。请重新加载以查看最新状态。', 'Anfrage angenommen. Laden Sie den aktuellen Stand neu.')
						: msg('Could not load imports.', '无法加载导入记录。', 'Importe konnten nicht geladen werden.')}
					<Button onclick={reload}>{t('common.retry')}</Button>
				</div>
			{:else if loading && !batches.length}
				<ListSkeleton />
			{:else if !batches.length}
				<EmptyState title={msg('No Outlook note imports yet', '尚无 Outlook 便笺导入记录', 'Noch keine Importe von Outlook-Notizen')} />
			{:else}
				<ul>
					{#each batches as batch, index (batch.batchId)}
						<li>
							<div>
								<strong>{msg('Import', '导入批次', 'Import')} {index + 1}</strong>
								{#key $locale}
									<time datetime={batch.createdAt}>{formatDateTime(batch.createdAt)}</time>
								{/key}
							</div>
							<span>{statusLabel(batch.status)}</span>
							<span>{msg('Imported', '已导入', 'Importiert')} {batch.importedCount} / {batch.totalItems}</span>
							{#if batch.conflictCount}
								<span>{msg('Conflicts', '冲突', 'Konflikte')} {batch.conflictCount}</span>
							{/if}
							{#if batch.invalidCount}
								<span>{msg('Invalid', '无效', 'Ungültig')} {batch.invalidCount}</span>
							{/if}
							<Button variant="secondary" aria-haspopup="dialog"
								aria-label={msg('Review import', '查看导入批次', 'Import prüfen') + ' ' + (index + 1)}
								aria-disabled={loading}
								onclick={() => void openBatch(batch.batchId, batch.revision)}>
								{msg('Review', '查看', 'Prüfen')}
							</Button>
						</li>
					{/each}
				</ul>
				{#if loading && !review}
					<p role="status">{t('common.loading')}</p>
				{:else if nextCursor}
					<Button variant="ghost" onclick={() => void loadBatches()}>
						{msg('Load more imports', '加载更多导入记录', 'Weitere Importe laden')}
					</Button>
				{/if}
			{/if}
		</Card>
	</div>
	{#if review}
		<NotesOutlookImportDialog batch={review.batch} items={review.items}
			onSubmit={submit} onClose={() => { review = undefined; }} />
	{/if}
{/if}

<style>
	.imports {
		flex: 1;
		min-width: 0;
		overflow: auto;
		padding: var(--space-4);
		color: var(--text-primary);
	}
	ul { list-style: none; }
	li, [role="alert"] {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
		padding-block: var(--space-3);
	}
	li + li { border-top: 1px solid var(--border-default); }
	li div { margin-inline-end: auto; }
	time { display: block; color: var(--text-caption); font-size: var(--text-sm); }

	@media (pointer: coarse), (max-width: 767px) {
		.imports :global(.sj-btn) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		li + li { border-color: ButtonBorder; }
	}
</style>
