// The native mail cache shares the online coordinator. One registration owns the
// primary mailbox. Delegated mailbox views have their own in-memory adapters.
import { get } from 'svelte/store';
import { jmapSession } from '$lib/stores/session';
import { untrack } from 'svelte';
import { cacheActivity } from './cacheActivity.svelte';
import { getNative, isNative } from '$lib/native';
import { emailChanges, emailGetWithState, emailQuery, JmapMethodError } from '$lib/jmap/client';
import type { JmapSession } from '$lib/types/jmap';
import type { SyncCoordinator } from '$lib/sync/core/coordinator';
import { createAttachmentPrefetchAdapter } from '$lib/sync/webmail/adapters/attachmentPrefetch';
import { createOfflineMailSyncAdapter, type OfflineMailSyncAdapterOptions } from '$lib/sync/webmail/adapters/offlineMail';
import { createDurableJobPersistence, durableJobPersistenceAvailable } from './jobStore';
import { getStore } from './store';
import { offline } from './state.svelte';
import { captureMailLogin, refreshPersonalMailbox, registerPersonalMailbox } from './personalSession';
import { parsePreviewProjection, type E5PreviewProjection } from './e5AdminPreview';

export type NetworkCost = 'metered' | 'unmetered' | 'unknown';

export function permitsCacheWork(policy: E5PreviewProjection | null, cost: NetworkCost, work: 'metadata' | 'attachment', userInitiated = false): boolean {
	if (!policy?.allowed || (!policy.backgroundAllowed && !(userInitiated && work === 'metadata')) || policy.maxOfflineDays <= 0) return false;
	const limit = work === 'metadata' ? policy.effective.automaticNetwork : policy.effective.attachmentPrefetch;
	return limit === 'any' || limit === 'always' || (limit === 'unmetered' && cost === 'unmetered');
}

// The regular and metadata-only adapters share the same typed JMAP reads.
// The latter must still own its open store at dispatch and after the reply.
export function mailSyncClient(
	accountId: string, guard?: { current(): boolean; ready(): Promise<boolean> },
): OfflineMailSyncAdapterOptions['client'] {
	const options = { accountId, errorPolicy: 'throw' as const, ...(guard && { stillCurrent: guard.current }) };
	async function read<T>(operation: () => Promise<T>): Promise<T> {
		if (guard && (!await guard.ready() || !guard.current())) throw new Error('Mail cache unavailable');
		const value = await operation();
		if (guard && !guard.current()) throw new Error('Mail cache changed');
		return value;
	}
	return {
		emailGet: (args, cancellation) => read(() =>
			emailGetWithState(args.ids, args.properties, cancellation?.signal, options)),
		emailQuery: (filter, sort, limit, position, cancellation) => read(() =>
			emailQuery(filter, sort, limit, position, cancellation?.signal, options)),
		async emailChanges(args, cancellation) {
			try {
				return await read(() => emailChanges(args.sinceState, args.maxChanges, cancellation?.signal, options));
			} catch (e) {
				if (e instanceof JmapMethodError) throw Object.assign(new Error(e.message), { type: e.jmapType });
				throw e;
			}
		},
	};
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
	if (!session || !accountId || !native.db || !store || !policy || !durableJobPersistenceAvailable(native.db)) return;
	const sameLogin = captureMailLogin();
	let valid = true;
	let completed = 0;
	const active = () => valid && sameLogin() && get(jmapSession) === session;
	const currentPolicy = () => active() && offline.capsAllowed && !offline.workOffline && navigator.onLine ? policy : null;
	const mayRun = async (work: 'metadata' | 'attachment', userInitiated = false) => {
		if (!currentPolicy()?.allowed) return false;
		const cost = await native.networkCost?.().catch(() => 'unknown' as const) ?? 'unknown';
		return permitsCacheWork(currentPolicy(), cost, work, userInitiated);
	};
	const adapter = createOfflineMailSyncAdapter({
		mailboxScopeId: accountId, store, jobs: createDurableJobPersistence(native.db),
		maxOfflineDays: policy.maxOfflineDays,
		onSyncing() { if (active()) offline.setSyncPhase('syncing'); },
		onCommitted(done, complete) {
			if (!active()) return;
			offline.setSyncProgress(done, done);
			if (complete) {
				completed++;
				offline.setSyncPhase('idle');
				refreshPersonalMailbox();
			}
		},
		onFailure(error) {
			if (active()) offline.setSyncError(error instanceof Error ? error.message : String(error));
		},
		onMessagesCommitted(hasAttachments) {
			if (hasAttachments && prefetch) coordinator.trigger(prefetch.scope, { consumerId: prefetch.consumerId });
		},
		mayMaintain: () => active() && policy.allowed && offline.capsAllowed,
		maySync: userInitiated => mayRun('metadata', userInitiated),
		client: mailSyncClient(accountId),
	});
	const db = native.db;
	const prefetch = native.capabilities.includes('attachmentCache') && native.attachmentTransfer && native.attachmentCache && createAttachmentPrefetchAdapter({
		accountId, cache: native.attachmentCache, mayPrefetch: () => mayRun('attachment'),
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
			const { list } = await emailGetWithState([id], ['id', 'attachments'], signal, {
				accountId, errorPolicy: 'throw',
			});
			return list[0]?.attachments ?? [];
		},
	});
	const unregisterPrefetch = prefetch ? coordinator.register(prefetch) : undefined;
	const unregister = coordinator.register(adapter);
	const trigger = () => {
		coordinator.trigger(adapter.scope, { consumerId: adapter.consumerId });
		if (prefetch) coordinator.trigger(prefetch.scope, { consumerId: prefetch.consumerId });
	};
	offline.featureEnabled = policy.allowed;
	cacheActivity.active = policy.allowed;
	const unregisterPersonal = untrack(() => registerPersonalMailbox(session, store, () =>
		active() && getStore() === store && offline.controlsActive && offline.lockState === 'unlocked'));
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
		valid = false;
		unregisterPersonal();
		unregisterPrefetch?.();
		unregister();
		if (manualRefresh === refresh) {
			manualRefresh = undefined;
			offline.featureEnabled = false;
			cacheActivity.active = false;
		}
		window.removeEventListener('focus', trigger);
	};
}
