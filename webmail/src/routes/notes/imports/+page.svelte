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
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';

	type Batch = components['schemas']['Notes.ImportBatch'];
	type Item = components['schemas']['Notes.ImportItem'];
	type Review = { batch: Batch; items: Item[] };
	const edge = createEdgeClient({ cache: 'no-store', timeoutMs: 120_000 });
	const allowed = $derived($sessionResolved && !!$user && $user.accountType !== 'guest'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('notes'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision } : null);

	let batches = $state.raw<Batch[]>([]);
	let nextCursor = $state<string | null>(null);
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
		return !!batch.batchId && Number.isFinite(Date.parse(batch.createdAt))
			&& Number.isSafeInteger(batch.revision) && batch.revision > 0
			&& Number.isSafeInteger(batch.conflictCount) && batch.conflictCount >= 0
			&& batch.conflictCount <= batch.totalItems;
	}

	function clear() {
		session?.controller.abort();
		session = undefined;
		batches = [];
		nextCursor = null;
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
		untrack(reload);
		const off = getWebmailSyncCoordinator('member').onNotesInvalidated(reload);
		const restore = (event: PageTransitionEvent) => {
			if (event.persisted) reload();
		};
		window.addEventListener('pagehide', clear);
		window.addEventListener('pageshow', restore);
		return () => {
			off();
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
			const rows = [...batches, ...data.items];
			if (new SvelteSet(rows.map(row => row.batchId)).size !== rows.length) throw new Error();
			batches = rows;
			nextCursor = data.nextCursor;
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

			// Only conflicts need raw note content. Publish the complete review together.
			const items: Item[] = [];
			let cursor: number | undefined;
			while (items.length < batch.conflictCount) {
				const { data } = await edge.GET('/api/notes/imports/{batchId}/items', {
					signal, params: { path, query: { state: 'conflict_diff', limit: 100, cursor } }
				});
				if (!current(signal)) return;
				if (!data?.items.length || data.items.some(item => item.state !== 'conflict_diff')) throw new Error();
				items.push(...data.items);
				if (data.nextCursor === null) break;
				if (items.length >= batch.conflictCount || data.nextCursor <= (cursor ?? 0)) throw new Error();
				cursor = data.nextCursor;
			}
			if (items.length !== batch.conflictCount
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
		const { data } = request.kind === 'resolve'
			? await edge.POST('/api/notes/imports/{batchId}/items/{itemId}/resolve', {
				signal, params: { path: { batchId, itemId: request.itemId }, header }, body: request.body
			})
			: await edge.POST(`/api/notes/imports/{batchId}/${request.kind}`, {
				signal, params, body: request.body
			});
		if (!current(signal)) return;
		if (!data || data.batchId !== batchId || !Number.isSafeInteger(data.revision)
			|| data.revision <= review.batch.revision
			|| (request.kind === 'resolve' && data.itemId !== request.itemId)) throw new Error();
		// A failed read after acceptance must never offer to replay the write.
		await openBatch(batchId, data.revision);
	}
</script>

<h1 class="sr-only">{msg('Outlook note imports', 'Outlook 便笺导入', 'Importe von Outlook-Notizen')}</h1>
{#if allowed}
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
