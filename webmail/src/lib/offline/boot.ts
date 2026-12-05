// The native mail cache shares the online coordinator. One registration owns the
// primary mailbox. Delegated mailbox views have their own in-memory adapters.
import { get } from 'svelte/store';
import { jmapSession } from '$lib/stores/session';
import { untrack } from 'svelte';
import { e5ui } from './e5ui.svelte';
import { getNative, isNative } from '$lib/native';
import { emailChanges, emailGetWithState, emailQuery, JmapMethodError } from '$lib/jmap/client';
import type { JmapSession } from '$lib/types/jmap';
import type { SyncCoordinator } from '$lib/sync/core/coordinator';
import { createAttachmentPrefetchAdapter, fetchAttachmentRange } from '$lib/sync/webmail/adapters/attachmentPrefetch';
import { createRecoveryCaptureAdapter } from '$lib/sync/webmail/adapters/recoveryCapture';
import { createOfflineMailSyncAdapter } from '$lib/sync/webmail/adapters/offlineMail';
import { createDurableJobPersistence, durableJobPersistenceAvailable } from './jobStore';
import { getStore } from './store';
import { offline } from './state.svelte';
import { parsePreviewProjection, type E5PreviewProjection } from './e5AdminPreview';

export type NetworkCost = 'metered' | 'unmetered' | 'unknown';

export function permitsCacheWork(policy: E5PreviewProjection | null, cost: NetworkCost, work: 'metadata' | 'attachment', userInitiated = false): boolean {
	if (!policy?.allowed || (!policy.backgroundAllowed && !(userInitiated && work === 'metadata')) || policy.maxOfflineDays <= 0) return false;
	const limit = work === 'metadata' ? policy.effective.automaticNetwork : policy.effective.attachmentPrefetch;
	return limit === 'any' || limit === 'always' || (limit === 'unmetered' && cost === 'unmetered');
}

let manualRefresh: (() => Promise<boolean>) | undefined;
export async function refreshOfflineMail(): Promise<boolean> {
	return manualRefresh ? manualRefresh() : false;
}

export function registerOfflineMail(coordinator: SyncCoordinator, session: JmapSession | null): (() => void) | undefined {
	if (!isNative()) return;
	const native = getNative();
	const store = getStore();
	const accountId = session?.primaryAccounts?.['urn:ietf:params:jmap:mail'];
	const policy = parsePreviewProjection(session?.effectiveCapabilities?.offline);
	if (!accountId || !native.db || !store || !policy || !durableJobPersistenceAvailable(native.db)) return;
	let valid = true;
	let completed = 0;
	const active = () => valid && get(jmapSession)?.effectiveCapabilities?.offline === session?.effectiveCapabilities?.offline;
	const currentPolicy = () => active() && offline.capsAllowed && !offline.workOffline && navigator.onLine ? policy : null;
	const mayRun = async (work: 'metadata' | 'attachment', userInitiated = false) => {
		if (!currentPolicy()?.allowed) return false;
		const cost = await native.networkCost?.().catch(() => 'unknown' as const) ?? 'unknown';
		return permitsCacheWork(currentPolicy(), cost, work, userInitiated);
	};
	const readOptions = { accountId, errorPolicy: 'throw' as const };
	const adapter = createOfflineMailSyncAdapter({
		mailboxScopeId: accountId, store, jobs: createDurableJobPersistence(native.db),
		maxOfflineDays: policy.maxOfflineDays,
		onSyncing() { offline.setSyncPhase('syncing'); },
		onCommitted(done, complete) {
			offline.setSyncProgress(done, done);
			if (complete) { completed++; offline.setSyncPhase('idle'); }
		},
		onFailure(error) { offline.setSyncError(error instanceof Error ? error.message : String(error)); },
		onMessagesCommitted(hasAttachments) {
			if (recovery) coordinator.trigger(recovery.scope, { consumerId: recovery.consumerId });
			if (hasAttachments && prefetch) coordinator.trigger(prefetch.scope, { consumerId: prefetch.consumerId });
		},
		mayMaintain: () => active() && policy.allowed && offline.capsAllowed,
		maySync: userInitiated => mayRun('metadata', userInitiated),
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
		async nextMessage(offset, assertActive) {
			await store.init(assertActive);
			assertActive();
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
	const recovery = native.recoveryBlob && createRecoveryCaptureAdapter({
		accountId, db, vault: native.recoveryBlob, init: check => store.init(check),
		mayRun: async hasAttachments => await mayRun('metadata') && (!hasAttachments || await mayRun('attachment')),
		cutoff: () => Date.now() - policy.maxOfflineDays * 86_400_000,
	});
	const unregisterRecovery = recovery && coordinator.register(recovery);
	const unregisterPrefetch = prefetch && coordinator.register(prefetch);
	const unregister = coordinator.register(adapter);
	const trigger = () => {
		if (recovery) coordinator.trigger(recovery.scope, { consumerId: recovery.consumerId });
		coordinator.trigger(adapter.scope, { consumerId: adapter.consumerId });
		if (prefetch) coordinator.trigger(prefetch.scope, { consumerId: prefetch.consumerId });
	};
	offline.featureEnabled = policy.allowed;
	e5ui.setCacheActive(policy.allowed);
	const refresh = async () => {
		const before = completed;
		coordinator.trigger(adapter.scope, { consumerId: adapter.consumerId, userInitiated: true, clearStorageFull: true });
		await coordinator.flush(adapter.scope, adapter.consumerId);
		return active() && completed > before;
	};
	manualRefresh = refresh;
	window.addEventListener('focus', trigger);
	untrack(trigger);
	return () => {
		offline.featureEnabled = false;
		e5ui.setCacheActive(false);
		valid = false;
		unregisterPrefetch?.();
		unregisterRecovery?.();
		unregister();
		if (manualRefresh === refresh) manualRefresh = undefined;
		window.removeEventListener('focus', trigger);
	};
}
