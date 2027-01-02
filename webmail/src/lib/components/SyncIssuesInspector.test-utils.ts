// #756 / ARCH-003 / ARCH-016. Only synthetic discovery and public bridge
// results are injected. The real lease issuer and component gates still run.
import { get } from 'svelte/store';
import { onTestFinished, vi } from 'vitest';
import type { OfflineDbBridge } from '$lib/native/types';
import { offline } from '$lib/offline/state.svelte';
import { getStore, type OfflineStore } from '$lib/offline/store';
import type { PersonalIssue, PersonalQueue } from '$lib/offline/personalQueue';
import {
	captureMailRequest, endMailLogin, pairedDiscovery, personalLease, publishMailPolicy,
	registerPersonalMailbox, updateMailIdentity
} from '$lib/offline/personalSession';

export function issue(id: number, subject?: string, kind: PersonalIssue['kind'] = 'stale'): PersonalIssue {
	return Object.freeze({ id, at: id, actionType: 'emailSetUpdate', kind, subject });
}

export async function openMailbox(rows: PersonalIssue[] = [], userId = 19) {
	const list = vi.fn<PersonalQueue['issues']>().mockResolvedValue({ rows, incomplete: false });
	const retry = vi.fn<PersonalQueue['retry']>().mockResolvedValue('committed');
	const discard = vi.fn<PersonalQueue['discard']>().mockResolvedValue('committed');
	const open = vi.fn(async () => true);
	const store = {
		isOpen: open, personalQueue: { issues: list, retry, discard },
		listSyncIssues: vi.fn(), clearSyncIssue: vi.fn(), enqueueOptimisticEdit: vi.fn()
	} as unknown as OfflineStore;
	const mailbox = await openMailboxWithStore(userId, String(userId + 23), store, {
		isOpen: open, query: vi.fn().mockResolvedValue([{ value: '3' }]), transactionBatch: vi.fn(), migrateStore: vi.fn()
	});
	return { ...mailbox, list, retry, discard, store, open };
}

export async function openMailboxWithStore(
	userId: number, mailboxId: string, store: OfflineStore,
	db: Pick<OfflineDbBridge, 'isOpen' | 'query' | 'transactionBatch' | 'migrateStore'>
) {
	const origin = 'https://mail.example.test';
	const email = 'member-' + userId + '@example.test';
	const prefs = { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' };
	const session = {
		username: email, apiUrl: origin + '/jmap', state: 'fixture', capabilities: {},
		downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		primaryAccounts: { 'urn:ietf:params:jmap:mail': mailboxId },
		accounts: { [mailboxId]: { isPersonal: true, name: email, accountCapabilities: {} } },
		effectiveCapabilities: { apps: { mail: true }, features: {}, offline: {
			allowed: true, approvalState: 'approved', maxOfflineDays: 30, wipeOnLogout: 'never',
			requireApproval: false, syncQoS: { schemaVersion: 1, backgroundAllowed: false,
				requested: { ...prefs, backgroundSyncEnabled: true }, effective: prefs }
		} }
	};
	vi.mocked(getStore).mockReturnValue(store);
	vi.stubGlobal('location', new URL(origin));
	vi.stubGlobal('setjoinNative', {
		version: 2, capabilities: ['mailDb', 'vault', 'attachmentCache'],
		db,
		vault: { version: 2, isUnlocked: async () => true },
		attachmentTransfer: { context: async () => ({ origin }) }
	});
	onTestFinished(() => {
		endMailLogin();
		offline.resetIssueCount();
		vi.mocked(getStore).mockReturnValue(null);
		offline.capsAllowed = false;
		offline.featureEnabled = false;
		offline.setLockState('unlocked');
		vi.unstubAllGlobals();
	});
	offline.setLockState('unlocked');
	updateMailIdentity({ userId, email, accountType: 'member', hasMailbox: true }, true, false);
	async function readmit() {
		const proof = await pairedDiscovery(async () => ({ ...session }), captureMailRequest());
		if (!proof || !publishMailPolicy(proof, session)) throw new Error('Synthetic discovery failed');
		offline.featureEnabled = true;
		offline.capsAllowed = true;
		const dispose = registerPersonalMailbox(session, store, () => getStore() === store && offline.controlsActive);
		onTestFinished(dispose);
		return vi.waitFor(() => {
			const admitted = get(personalLease);
			if (!admitted) throw new Error('Waiting for personal mailbox');
			return admitted;
		});
	}
	const lease = await readmit();
	return { lease, readmit };
}
