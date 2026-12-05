// The native mail cache shares the online coordinator. One registration owns the
// primary mailbox. Delegated mailbox views have their own in-memory adapters.
import { getNative, isNative } from '$lib/native';
import { emailChanges, emailGetWithState, emailQuery, JmapMethodError } from '$lib/jmap/client';
import type { JmapSession } from '$lib/types/jmap';
import type { SyncCoordinator } from '$lib/sync/core/coordinator';
import { createAttachmentPrefetchAdapter, fetchAttachmentRange } from '$lib/sync/webmail/adapters/attachmentPrefetch';
import { createOfflineMailSyncAdapter } from '$lib/sync/webmail/adapters/offlineMail';
import { createDurableJobPersistence, durableJobPersistenceAvailable } from './jobStore';
import { getStore } from './store';
import { offline } from './state.svelte';
import { parsePreviewProjection, type E5PreviewProjection } from './e5AdminPreview';

export type NetworkCost = 'metered' | 'unmetered' | 'unknown';

export function permitsAutomaticWork(policy: E5PreviewProjection | null, cost: NetworkCost, work: 'metadata' | 'attachment'): boolean {
	if (!policy?.allowed || !policy.backgroundAllowed || policy.maxOfflineDays <= 0) return false;
	const limit = work === 'metadata' ? policy.effective.automaticNetwork : policy.effective.attachmentPrefetch;
	return limit === 'any' || limit === 'always' || (limit === 'unmetered' && cost === 'unmetered');
}

let manualRefresh: (() => void) | undefined;
export function refreshOfflineMail(): void {
	manualRefresh?.();
}

export function registerOfflineMail(coordinator: SyncCoordinator, session: JmapSession | null): (() => void) | undefined {
	if (!isNative()) return;
	const native = getNative();
	const store = getStore();
	const accountId = session?.primaryAccounts?.['urn:ietf:params:jmap:mail'];
	const policy = parsePreviewProjection(session?.effectiveCapabilities?.offline);
	if (!accountId || !native.db || !store || !policy || !durableJobPersistenceAvailable(native.db)) return;
	let valid = true;
	const currentPolicy = () => valid && offline.capsAllowed && !offline.workOffline && navigator.onLine ? policy : null;
	const mayRun = async (work: 'metadata' | 'attachment') => {
		if (!currentPolicy()?.backgroundAllowed) return false;
		const cost = await native.networkCost?.().catch(() => 'unknown' as const) ?? 'unknown';
		return permitsAutomaticWork(currentPolicy(), cost, work);
	};
	const readOptions = { accountId, errorPolicy: 'throw' as const };
	const adapter = createOfflineMailSyncAdapter({
		mailboxScopeId: accountId, store, jobs: createDurableJobPersistence(native.db),
		maxOfflineDays: policy.maxOfflineDays,
		onAttachmentsChanged() {
			if (prefetch) coordinator.trigger(prefetch.scope, { consumerId: prefetch.consumerId });
		},
		maySync: () => mayRun('metadata'),
		client: {
			emailGet: (args, cancellation) => emailGetWithState(args.ids, args.properties, cancellation?.signal, readOptions),
			emailQuery: (filter, sort, limit, position, cancellation) => emailQuery(filter, sort, limit, position, cancellation?.signal, readOptions),
			async emailChanges(args, cancellation) {
				try {
					return await emailChanges(args.sinceState, args.maxChanges, cancellation?.signal, readOptions);
				} catch (e) {
					if (e instanceof JmapMethodError) throw Object.assign(new Error(e.message), { type: e.jmapType });
					throw e;
				}
			},
		},
	});
	const db = native.db;
	const prefetch = native.recoveryBlob && createAttachmentPrefetchAdapter({
		accountId, vault: native.recoveryBlob, mayPrefetch: () => mayRun('attachment'),
		async nextMessage(offset) {
			await store.init();
			const cutoff = Date.now() - policy.maxOfflineDays * 86_400_000;
			const rows = await db.query<{ id: string }>('mail',
				'SELECT id FROM messages WHERE has_attachment = 1 AND received_at >= ? ORDER BY received_at DESC, id LIMIT 1 OFFSET ?',
				[cutoff, offset]);
			return rows[0]?.id ?? null;
		},
		async attachments(id, signal) {
			const { list } = await emailGetWithState([id], ['id', 'attachments'], signal, readOptions);
			return list[0]?.attachments ?? [];
		},
		fetchRange: (sha, size, start, length, signal) => fetchAttachmentRange(accountId, sha, size, start, length, signal),
	});
	const unregisterPrefetch = prefetch && coordinator.register(prefetch);
	const unregister = coordinator.register(adapter);
	const trigger = () => {
		coordinator.trigger(adapter.scope, { consumerId: adapter.consumerId });
		if (prefetch) coordinator.trigger(prefetch.scope, { consumerId: prefetch.consumerId });
	};
	manualRefresh = trigger;
	window.addEventListener('focus', trigger);
	trigger();
	return () => {
		valid = false;
		unregisterPrefetch?.();
		unregister();
		if (manualRefresh === trigger) manualRefresh = undefined;
		window.removeEventListener('focus', trigger);
	};
}
