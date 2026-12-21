import { BRIDGE_VERSION, NATIVE_CAPABILITIES, type OfflineDbBridge } from '$lib/native/types';
import { createDurableJobPersistence, type JobPersistence } from './jobStore';
import { applyMailMigrations, MAIL_SCHEMA_VERSION } from './migrations';
import { makeNativeStore } from './store-native';
import type { OfflineStore } from './store';

type Cost = 'metered' | 'unmetered' | 'unknown';
type Fence = () => void;

const privileged = ['vault', 'attachmentTransfer', 'attachmentCache'];

function hostedOrigin(): string | null {
	const url = new URL(location.href);
	if (url.username || url.password || url.origin !== location.origin) return null;
	if (url.protocol === 'https:') return url.origin;
	return url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
		? url.origin : null;
}

// Classify exactly once, before any pairing, discovery or registration attempt.
// A failed full-shell check can never cause reclassification.
function startupHost() {
	try {
		const host = typeof window !== 'undefined' && window.setjoinNative;
		if (!host || host.version !== BRIDGE_VERSION || !Array.isArray(host.capabilities)) return null;
		const origin = hostedOrigin();
		const { capabilities, db, networkCost } = host;
		const names = Object.freeze([...capabilities]);
		if (!origin || !names.includes('mailDb') || new Set(names).size !== names.length ||
			names.some(name => privileged.includes(name) || !NATIVE_CAPABILITIES.includes(name)) ||
			privileged.some(name => Reflect.has(host, name)) ||
			!db || typeof networkCost !== 'function') return null;
		const { isOpen, migrateStore, transactionBatch, query } = db;
		if (typeof isOpen !== 'function' || typeof migrateStore !== 'function' ||
			typeof transactionBatch !== 'function' || typeof query !== 'function') return null;
		return Object.freeze({
			host, origin, capabilities, names, db, networkCost, isOpen, migrateStore, transactionBatch, query,
			open: db.open, exec: db.exec, wipe: db.wipe, execSchemaInit: db.execSchemaInit
		});
	} catch {
		return null;
	}
}

const startup = startupHost();
export const metadataOnlyHost = startup !== null;
let intact = metadataOnlyHost;

export function metadataHostCurrent(): boolean {
	if (!startup || !intact) return false;
	try {
		const { host, db, names, capabilities } = startup;
		intact = window.setjoinNative === host && hostedOrigin() === startup.origin &&
			host.version === BRIDGE_VERSION && host.capabilities === capabilities &&
			names.length === capabilities.length && names.every((name, i) => name === capabilities[i]) &&
			!privileged.some(name => Reflect.has(host, name)) && host.db === db &&
			host.networkCost === startup.networkCost && db.isOpen === startup.isOpen &&
			db.query === startup.query && db.migrateStore === startup.migrateStore &&
			db.transactionBatch === startup.transactionBatch && db.open === startup.open &&
			db.exec === startup.exec && db.wipe === startup.wipe && db.execSchemaInit === startup.execSchemaInit;
	} catch {
		intact = false;
	}
	return intact;
}

function unavailable(): never {
	throw new Error('Mail metadata access unavailable');
}

async function denied(): Promise<never> {
	unavailable();
}

class InitiallyClosed extends Error {}

export function createMetadataAccess(current: () => boolean): {
	store: OfflineStore;
	jobs: JobPersistence;
	networkCost(): Promise<Cost>;
	initIfOpen(assertCurrent: Fence): Promise<boolean>;
} {
	if (!startup || !metadataHostCurrent()) unavailable();
	const original = startup;
	const queryMail = original.query.bind(original.db);

	function check(fence?: Fence) {
		fence?.();
		const active = current();
		if (!metadataHostCurrent() || !active) unavailable();
	}

	async function isOpen(fence?: Fence) {
		check(fence);
		const open = await original.isOpen.call(original.db, 'mail');
		check(fence);
		return open === true;
	}

	async function whileOpen<T>(invoke: () => Promise<T>, fence?: Fence): Promise<T> {
		if (!await isOpen(fence)) throw new InitiallyClosed('Mail store closed');
		check(fence);
		const result = await invoke();
		check(fence);
		if (!await isOpen(fence)) unavailable();
		check(fence);
		return result;
	}

	// Only the fixed mail-page and job builders receive this bridge. Keep each
	// migration fence local to its invocation, never to the next coordinator step.
	function guardedBridge(fence?: Fence): OfflineDbBridge {
		return {
			open: denied, exec: denied, execSchemaInit: denied, wipe: denied,
			isOpen: app => app === 'mail' ? isOpen(fence) : denied(),
			migrateStore(app, version) {
				if (app !== 'mail' || version !== MAIL_SCHEMA_VERSION) return denied();
				return whileOpen(() => original.migrateStore.call(original.db, app, version), fence);
			},
			query<T>(app: string, sql: string, params?: unknown[]) {
				if (app !== 'mail' || !/^\s*SELECT\b/i.test(sql)) return denied();
				return whileOpen(() => queryMail<T>('mail', sql, params), fence);
			},
			transactionBatch(app, statements, budget) {
				if (app !== 'mail') return denied();
				return whileOpen(() => original.transactionBatch.call(original.db, app, statements, budget), fence);
			}
		};
	}

	async function initIfOpen(fence?: Fence): Promise<boolean> {
		try {
			await applyMailMigrations(guardedBridge(fence));
			check(fence);
			return true;
		} catch (error) {
			if (error instanceof InitiallyClosed) return false;
			throw error;
		}
	}

	async function networkCost(): Promise<Cost> {
		try {
			const cost = await whileOpen(() => original.networkCost.call(original.host).catch(() => 'unknown'));
			return cost === 'metered' || cost === 'unmetered' ? cost : 'unknown';
		} catch (error) {
			if (error instanceof InitiallyClosed) return 'unknown';
			throw error;
		}
	}

	const guarded = guardedBridge();
	const native = makeNativeStore(guarded);
	const store: OfflineStore = {
		isOpen: () => isOpen(),
		async init(fence) {
			if (!await initIfOpen(fence)) unavailable();
		},
		commitMailPage: native.commitMailPage,
		hasAtomicRestore() {
			check();
			return native.hasAtomicRestore();
		},
		getMessage: native.getMessage,
		getVersion: native.getVersion,
		listByReceivedDesc: native.listByReceivedDesc,
		listExpiredMessageIds: native.listExpiredMessageIds,
		getMeta: key => key.startsWith('idmap:') ? native.getMeta(key) : denied(),
		// Never borrow a personal lease. Ambiguous or marked work blocks F2.
		pendingMessageIds: () => native.pendingMessageIds(),
		upsertMessage: denied, deleteMessage: denied, deleteOutOfWindow: denied,
		mergeServerDelta: denied, restoreFieldsIfUnchanged: denied, bumpLocalVersion: denied,
		clearDirty: denied, enqueueOptimisticEdit: denied, listPendingOps: denied,
		ackOp: denied, failOp: denied, searchBody: denied, setMeta: denied,
		recordSyncIssue: denied, listSyncIssues: denied, clearSyncIssue: denied, wipe: denied
	};

	// Keep revocation and account-wide purge with the trusted coordinator.
	const jobs = createDurableJobPersistence(guarded);
	return {
		store, networkCost, initIfOpen,
		jobs: {
			enqueueJob: jobs.enqueueJob, readJob: jobs.readJob,
			claimLease: jobs.claimLease, releaseLease: jobs.releaseLease,
			reclaimExpiredLeases: jobs.reclaimExpiredLeases,
			commitCheckpoint: jobs.commitCheckpoint,
			listDue: denied, listByAccount: denied, readJobResult: denied,
			recordResult: denied, cancelAccountJobs: denied, purgeTerminalBefore: denied
		}
	};
}
