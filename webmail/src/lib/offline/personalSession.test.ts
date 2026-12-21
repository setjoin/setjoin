// #756, ARCH-003, ARCH-016 and ARCH-032. Synthetic identities only.
// A shared device, a delegated mailbox and a cached response grant no personal access.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import type { JmapSession } from '$lib/types/jmap';
import type { OfflineStore } from './store';
import {
	acceptsPersonalDiscovery, beginPersonalOperation, captureMailLogin, captureMailRequest,
	controlLogin, endMailLogin, mailAuthorityRevision, mailLoginGeneration, pairedDiscovery, personalLease,
	publishMailPolicy, registerPersonalMailbox, rotateMailCredentials, setMailLock,
	readPersonalIssues, resolvePersonalIssue, setPersonalIssueView, updateMailIdentity, verifyPersonalLease
} from './personalSession';

const origin = 'https://mail.example.test';
const member = { email: 'member@example.test', userId: 19, accountType: 'member', hasMailbox: true } as const;
const mail = 'urn:ietf:params:jmap:mail';
const prefs = { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' };
function discovery(): JmapSession {
	return {
		username: member.email, apiUrl: origin + '/jmap', state: 'fixture',
		downloadUrl: '', uploadUrl: '', eventSourceUrl: '', capabilities: {},
		primaryAccounts: { [mail]: '42' },
		accounts: {
			'1': { name: 'shared', isPersonal: false, accountCapabilities: {} },
			'42': { name: member.email, isPersonal: true, accountCapabilities: {} }
		},
		effectiveCapabilities: { apps: { mail: true }, features: {}, offline: {
			allowed: true, approvalState: 'approved', maxOfflineDays: 30,
			wipeOnLogout: 'never', requireApproval: false,
			syncQoS: { schemaVersion: 1, backgroundAllowed: false,
				requested: { ...prefs, backgroundSyncEnabled: false }, effective: prefs }
		} }
	};
}

const context = vi.fn(async () => ({ origin }));
const open = vi.fn(async () => true);
const schema = vi.fn(async () => [{ value: '3' }]);
const unlocked = vi.fn(async () => true);
const store = { personalQueue: {} } as OfflineStore;
let dispose: (() => void) | undefined;

beforeEach(() => {
	context.mockReset();
	open.mockReset();
	schema.mockReset();
	unlocked.mockReset();
	vi.stubGlobal('location', new URL(origin));
	vi.stubGlobal('setjoinNative', {
		version: 2, capabilities: ['mailDb', 'vault', 'attachmentCache'],
		db: { isOpen: open, query: schema, transactionBatch: vi.fn(), migrateStore: vi.fn() },
		vault: { version: 2, isUnlocked: unlocked },
		attachmentTransfer: { context }
	});
	setMailLock(false);
	updateMailIdentity(member, true, false);
});

afterEach(() => {
	dispose?.();
	dispose = undefined;
	endMailLogin();
	vi.unstubAllGlobals();
});

async function start(session = discovery(), target = store) {
	const res = await pairedDiscovery(async () => session, captureMailRequest());
	if (!res || !publishMailPolicy(res, session)) return false;
	dispose = registerPersonalMailbox(session, target, () => true);
	return true;
}

async function admitted(target = store) {
	expect(await start(discovery(), target)).toBe(true);
	await vi.waitFor(() => expect(get(personalLease)).not.toBeNull());
	return get(personalLease)!;
}

describe('personal mailbox admission', () => {
	it('binds just the verified primary, rechecks pairing and permits no forged lease', async () => {
		const lease = await admitted();
		expect(lease).toMatchObject({ origin, userId: 19, mailboxId: '42' });
		expect(Object.isFrozen(lease)).toBe(true);
		expect(acceptsPersonalDiscovery(lease, discovery())).toBe(true);
		expect(await verifyPersonalLease({ ...lease })).toBe(false);
		expect(beginPersonalOperation({ ...lease })).toBeNull();
		context.mockResolvedValue({ origin: 'https://elsewhere.example.test' });
		expect(await verifyPersonalLease(lease)).toBe(false);
		expect(lease.isCurrent()).toBe(false);
		expect(get(personalLease)).toBeNull();
	});

	it.each([
		['missing primary', (s: JmapSession) => { s.primaryAccounts = {}; }],
		['delegated primary', (s: JmapSession) => { s.primaryAccounts[mail] = '1'; }],
		['noncanonical ID', (s: JmapSession) => { s.primaryAccounts[mail] = '042'; }],
		['overflow', (s: JmapSession) => { s.primaryAccounts[mail] = '9223372036854775808'; }],
		['guest', (s: JmapSession) => { s.isGuest = true; }],
		['member mismatch', (s: JmapSession) => { s.username = 'other@example.test'; }],
		['HTTP', (s: JmapSession) => { s.apiUrl = 'http://mail.example.test/jmap'; }],
		['origin mismatch', (s: JmapSession) => { s.apiUrl = origin + ':444/jmap'; }],
		['default port alias', (s: JmapSession) => { s.apiUrl = origin + ':443/jmap'; }],
		['normalized path', (s: JmapSession) => { s.apiUrl = origin + '/folder/../jmap'; }],
		['inherited personal flag', (s: JmapSession) => {
			s.accounts['42'] = Object.create(s.accounts['42']);
		}],
		['inherited primary', (s: JmapSession) => {
			const prior = s.primaryAccounts;
			Reflect.deleteProperty(s, 'primaryAccounts');
			Object.setPrototypeOf(s, { primaryAccounts: prior });
		}],
		['invalid path', (s: JmapSession) => { s.apiUrl = origin + '/jmap?account=1'; }],
		['contacts alone', (s: JmapSession) => { s.effectiveCapabilities!.apps = { contacts: true }; }],
		['no device policy', (s: JmapSession) => { s.effectiveCapabilities!.offline = undefined; }]
	] as const)('refuses %s', async (_, mutate) => {
		const response = discovery();
		mutate(response);
		expect(await start(response)).toBe(false);
		expect(get(personalLease)).toBeNull();
		expect(open).not.toHaveBeenCalled();
	});

	it('does not confer authority on invalid profiles, guest, impersonation or offline-only sign-in', async () => {
		for (const invalid of [{ ...member, userId: 0 }, { ...member, userId: 1.5 },
			{ ...member, accountType: 'guest' as const }, { ...member, hasMailbox: false }]) {
			updateMailIdentity(invalid, true, false);
			expect(await start()).toBe(false);
		}
		updateMailIdentity(member, true, true);
		expect(await start()).toBe(false);
		updateMailIdentity(member, false, false);
		expect(await start()).toBe(false);
		expect(open).not.toHaveBeenCalled();
	});

	it('invalidates discovery on rotation without revoking a same-member lease', async () => {
		const lease = await admitted();
		const request = captureMailRequest();
		const current = captureMailLogin();
		const revision = get(mailAuthorityRevision);
		rotateMailCredentials();
		expect(request()).toBe(false);
		expect(current()).toBe(true);
		expect(get(mailAuthorityRevision)).toBe(revision);
		expect(await verifyPersonalLease(lease)).toBe(true);
	});

	it.each(['read', 'retry', 'discard', 'closed'] as const)('suppresses a late %s result after leaving the personal view', async operation => {
		const gate = Promise.withResolvers<void>();
		const row = { id: 12, actionType: 'emailSetUpdate', kind: 'stale' as const, at: 55 };
		const use = vi.fn(() => gate.promise);
		const resolve = async () => { await use(); return 'committed' as const; };
		const queue = {
			...store.personalQueue!, retry: resolve, discard: resolve,
			async issues() { await use(); return { rows: [row], incomplete: false }; }
		};
		const lease = await admitted({ ...store, personalQueue: queue });
		let visible = true;
		const pending = operation === 'retry' || operation === 'discard'
			? resolvePersonalIssue(lease, row, operation, () => visible)
			: readPersonalIssues(lease, () => visible);
		await vi.waitFor(() => expect(use).toHaveBeenCalledOnce());
		if (operation === 'closed') visible = false;
		else {
			setPersonalIssueView(false);
			setPersonalIssueView(true);
		}
		gate.resolve();
		await expect(pending).rejects.toThrow('Personal mailbox changed');
		expect(lease.isCurrent()).toBe(true);
		expect(use).toHaveBeenCalledOnce();
	});

	it.each([
		['before load', 'foreign'], ['before load', 'drift'],
		['after load', 'invalid'], ['after load', 'foreign'], ['after load', 'drift']
	])('revokes %s pairing evidence for %s even when credentials rotate', async (stage, fault) => {
		const lease = await admitted();
		const revision = get(mailAuthorityRevision);
		const response = Promise.withResolvers<{ origin: string }>();
		const load = vi.fn(async () => discovery());
		if (stage === 'after load') context.mockResolvedValueOnce({ origin });
		const blocked = vi.fn(() => response.promise);
		context.mockImplementationOnce(blocked);
		const pending = pairedDiscovery(load, captureMailRequest());
		await vi.waitFor(() => expect(blocked).toHaveBeenCalledOnce());
		rotateMailCredentials();
		if (fault === 'drift') window.setjoinNative!.db = { ...window.setjoinNative!.db! };
		response.resolve({ origin: fault === 'invalid' ? origin + '/sub' :
			fault === 'foreign' ? 'https://other.example.test' : origin });
		await expect(pending).resolves.toBeNull();
		expect(load).toHaveBeenCalledTimes(stage === 'after load' ? 1 : 0);
		expect(get(mailAuthorityRevision)).toBeGreaterThan(revision);
		expect(get(personalLease)).toBeNull();
		expect(lease.isCurrent()).toBe(false);
	});

	it.each(['guest', 'offline', 'impersonation', 'no mailbox', 'unclassified'])(
		'retains the control login on a continuing %s check only', mode => {
			const profile = {
				...member, hasMailbox: mode !== 'no mailbox',
				accountType: mode === 'guest' ? 'guest' as const : mode === 'unclassified' ? undefined : member.accountType
			};
			const update = () => updateMailIdentity({ ...profile }, mode !== 'offline', mode === 'impersonation');
			update();
			const original = captureMailLogin();
			update();
			expect(original()).toBe(true);
			expect(get(personalLease)).toBeNull();
			endMailLogin();
			const retired = captureMailLogin();
			update();
			expect(original()).toBe(false);
			expect(retired()).toBe(false);
			expect(get(personalLease)).toBeNull();
		}
	);

	it('withdraws a personal lease before synchronous control logout notifications', async () => {
		const lease = await admitted();
		const events: boolean[] = [];
		const stop = controlLogin.subscribe(value => {
			if (value === null) events.push(!lease.isCurrent() && get(personalLease) === null);
		});
		endMailLogin();
		stop();
		expect(events).toEqual([true]);
	});

	it('does not reuse an open lease after the native database handle changes', async () => {
		const lease = await admitted();
		const native = window.setjoinNative!;
		native.db = { ...native.db! };
		expect(lease.isCurrent()).toBe(false);
		expect(await verifyPersonalLease(lease)).toBe(false);
		expect(get(personalLease)).toBeNull();
	});

	it('rejects late pairing changes during discovery and cannot admit a copied session', async () => {
		const response = discovery();
		expect(publishMailPolicy({ ...response }, response)).toBe(false);
		context.mockResolvedValueOnce({ origin }).mockResolvedValueOnce({ origin: 'https://other.example.test' });
		expect(await start(response)).toBe(false);
		expect(open).not.toHaveBeenCalled();
	});

	it('does not let an early caps response undo a more recent mail denial', async () => {
		const early = await pairedDiscovery(async () => discovery(), captureMailRequest());
		const denied = discovery();
		denied.effectiveCapabilities!.apps.mail = false;
		const current = await pairedDiscovery(async () => denied, captureMailRequest());
		expect(publishMailPolicy(early!, current!)).toBe(false);
		expect(get(personalLease)).toBeNull();
		const fresh = await pairedDiscovery(async () => discovery(), captureMailRequest());
		expect(publishMailPolicy(fresh!, current!)).toBe(true);
	});

	it('distinguishes transient missing pairing from an authenticated policy rejection', async () => {
		const revision = get(mailAuthorityRevision);
		context.mockRejectedValueOnce(new Error('not ready'));
		expect(await start()).toBe(false);
		expect(get(mailAuthorityRevision)).toBe(revision);
		const denied = discovery();
		denied.effectiveCapabilities!.apps.mail = false;
		expect(await start(denied)).toBe(false);
		expect(get(mailAuthorityRevision)).toBeGreaterThan(revision);
	});

	it('withdraws local authority when replay discovery denies the active mailbox', async () => {
		const lease = await admitted();
		const revoked = discovery();
		revoked.effectiveCapabilities!.apps.mail = false;
		expect(acceptsPersonalDiscovery(lease, revoked)).toBe(false);
		expect(lease.isCurrent()).toBe(false);
		expect(get(personalLease)).toBeNull();
		expect(beginPersonalOperation(lease)).toBeNull();
		const successor = await admitted();
		expect(acceptsPersonalDiscovery(lease, revoked)).toBe(false);
		expect(successor.isCurrent()).toBe(true);
	});

	it('preserves the new registration when an older listener is disposed', async () => {
		const old = await admitted();
		const staleDisposer = dispose!;
		expect(await start()).toBe(true);
		staleDisposer();
		await vi.waitFor(() => expect(get(personalLease)).not.toBeNull());
		expect(old.isCurrent()).toBe(false);
		expect(get(personalLease)?.isCurrent()).toBe(true);
	});

	it('pauses locally and does not revive the old ticket when unlocked', async () => {
		const lease = await admitted();
		const generation = get(mailLoginGeneration);
		setMailLock(true);
		expect(get(personalLease)).toBeNull();
		expect(lease.isCurrent()).toBe(false);
		setMailLock(false);
		await vi.waitFor(() => expect(get(personalLease)).not.toBeNull());
		expect(get(personalLease)).not.toBe(lease);
		expect(get(mailLoginGeneration)).toBe(generation);
	});

	it('blocks a new login while old IPC is pending and rejects a late A → B → A result', async () => {
		const old = await admitted();
		const stillA = captureMailLogin();
		const release = beginPersonalOperation(old)!;
		updateMailIdentity({ ...member, userId: 20 }, true, false);
		updateMailIdentity(member, true, false);
		expect(stillA()).toBe(false);
		expect(old.isCurrent()).toBe(false);
		expect(await start()).toBe(true);
		expect(get(personalLease)).toBeNull();
		release();
		release();
		await vi.waitFor(() => expect(get(personalLease)).not.toBeNull());
		expect(get(personalLease)).not.toBe(old);
	});

	it('does not publish a lease after a delayed store-open result and logout', async () => {
		const deferred = Promise.withResolvers<boolean>();
		open.mockReturnValueOnce(deferred.promise);
		await start();
		await vi.waitFor(() => expect(open).toHaveBeenCalled());
		endMailLogin();
		deferred.resolve(true);
		await deferred.promise;
		expect(get(personalLease)).toBeNull();
		expect(schema).not.toHaveBeenCalled();
	});

	it('disallows a locked vault, wrong schema and rejected store checks without opening anything', async () => {
		const lease = await admitted();
		schema.mockResolvedValue([{ value: '2' }]);
		expect(await verifyPersonalLease(lease)).toBe(false);
		schema.mockResolvedValue([{ value: '3' }]);
		unlocked.mockResolvedValue(false);
		expect(await start()).toBe(true);
		await vi.waitFor(() => expect(unlocked).toHaveReturned());
		expect(get(personalLease)).toBeNull();
		unlocked.mockResolvedValue(true);
		open.mockRejectedValue(new Error('unavailable'));
		await start();
		expect(get(personalLease)).toBeNull();
	});
});
