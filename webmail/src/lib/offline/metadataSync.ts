// A metadata-only bridge can keep a server-approved cursor moving. This
// owner has no offline controls and cannot authorize an outbox operation.
import type { SyncCoordinator } from '$lib/sync/core/coordinator';
import type { SyncScopeAdapter, SyncStepContext } from '$lib/sync/core/types';
import { createOfflineMailSyncAdapter } from '$lib/sync/webmail/adapters/offlineMail';
import { subscribeControl, subscribeReconnect } from '$lib/jmap/websocket';
import { metadataSession, refreshMetadataSession, type MetadataSession } from '$lib/stores/session';
import { createMetadataAccess, metadataHostCurrent } from './metadataBridge';
import { mailSyncClient, permitsCacheWork } from './boot';
import { captureMailLogin, captureMetadataMember } from './personalSession';
import { offline } from './state.svelte';
import { getStore } from './store';

// A revoked discovery cannot become active again on a layout remount.
// Only a new authorization response can register a new consumer.
const revoked = new WeakSet<MetadataSession>();

function attach(coordinator: SyncCoordinator, proof: MetadataSession, live: () => boolean) {
	let attached = true;
	let step: SyncStepContext | undefined;
	const current = () => attached && live() && proof.current() &&
		(!step || (!step.signal.aborted && step.fence.isCommitAllowed()));
	const { store, jobs, networkCost, initIfOpen } = createMetadataAccess(current);
	const online = () => current() && navigator.onLine && !offline.workOffline;
	const ready = async () => online() && await store.isOpen() && online();
	const adapter = createOfflineMailSyncAdapter({
		mailboxScopeId: proof.mailboxId, store, jobs, initIfOpen,
		canReleaseLease: current,
		maxOfflineDays: proof.policy.maxOfflineDays,
		async maySync(userInitiated) {
			if (!await ready()) return false;
			const cost = await networkCost();
			return await ready() && permitsCacheWork(proof.policy, cost, 'metadata', userInitiated);
		},
		client: mailSyncClient(proof.mailboxId, { current: online, ready }),
	});

	// The coordinator serializes a consumer's steps. Keep its revocation
	// fence live during the last async isOpen check before each native call.
	function guarded(run: SyncScopeAdapter['runDeltaStep']): SyncScopeAdapter['runDeltaStep'] {
		return async ctx => {
			if (step || !current()) return { kind: 'deferred' };
			step = ctx;
			try {
				return await run(ctx);
			} finally {
				step = undefined;
			}
		};
	}

	const trigger = () => {
		if (current()) coordinator.trigger(adapter.scope, { consumerId: adapter.consumerId });
	};
	const unregister = coordinator.register({
		...adapter,
		runDeltaStep: guarded(adapter.runDeltaStep),
		runFullResyncStep: adapter.runFullResyncStep && guarded(adapter.runFullResyncStep),
		// Keep the existing coordinator-owned scope purge, outside the
		// restricted page writer. A late purge cannot target a new login.
		async purgeScopeCache(event) {
			if (event.scopeKind !== 'mailbox' || event.scopeId !== proof.mailboxId ||
				!attached || !live() || !proof.current()) return;
			revoked.add(proof);
			attached = false;
			await getStore()?.wipe();
		},
	});
	window.addEventListener('focus', trigger);
	trigger();
	return () => {
		attached = false;
		window.removeEventListener('focus', trigger);
		unregister();
	};
}

export function installMetadataSync(coordinator: SyncCoordinator): () => void {
	if (!metadataHostCurrent()) return () => {};
	const owner = captureMailLogin();
	const member = captureMetadataMember();
	if (!member) return () => {};
	let active = true;
	const live = () => active && owner() && member();
	let detach: (() => void) | undefined;
	const stop = metadataSession.subscribe(proof => {
		detach?.();
		detach = undefined;
		if (live() && proof?.current() && !revoked.has(proof)) detach = attach(coordinator, proof, live);
	});
	const refresh = () => {
		if (live()) void refreshMetadataSession(live);
	};
	const stopCaps = subscribeControl('capsChanged', refresh);
	const stopReconnect = subscribeReconnect(refresh);
	return () => {
		if (!active) return;
		active = false;
		stop();
		stopCaps();
		stopReconnect();
		detach?.();
	};
}
