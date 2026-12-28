// #756, ARCH-003, ARCH-016 and ARCH-032. Synthetic identities only.
// A shared device, a delegated mailbox and a cached response grant no personal access.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import type { JmapAccount, JmapSession } from '$lib/types/jmap';
import type { OfflineStore } from './store';
import {
	acceptsPersonalDiscovery, allowsDelegatedMail, beginPersonalOperation, captureMailLogin, captureMailRequest,
	controlLogin, endMailLogin, mailAuthorityRevision, mailLoginGeneration, onlineMailPrimary, pairedDiscovery, personalLease,
	publishMailPolicy, registerPersonalMailbox, rotateMailCredentials, setMailLock,
	readPersonalIssues, reminderSessionKey, resolvePersonalIssue, setPersonalIssueView, updateMailIdentity, verifyPersonalLease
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

// #756.9. The server's JMAP discovery and Gate::Mutate / Gate::Submit
// distinguish permission to change mail from permission to submit it.
const vendor = 'urn:setjoin:params:jmap:mail';
const submission = 'urn:ietf:params:jmap:submission';

function delegated(grants = ['full_access', 'send_as']): JmapAccount {
	return {
		name: 'shared', isPersonal: false, isReadOnly: !grants.includes('full_access'),
		accountCapabilities: { [mail]: {}, [vendor]: { delegateGrants: grants }, [submission]: {} }
	};
}

async function withDelegates(response: JmapSession, registration = discovery()) {
	const paired = await pairedDiscovery(async () => response, captureMailRequest());
	expect(paired).toBe(response);
	expect(publishMailPolicy(paired!, registration)).toBe(true);
	dispose = registerPersonalMailbox(registration, store, () => true);
	await vi.waitFor(() => expect(get(personalLease)).not.toBeNull());
	return get(personalLease)!;
}

describe('delegated offline mail admission', () => {
	it('allows full-access edits but requires a separate send grant at pairing and replay', async () => {
		const paired = discovery();
		const fresh = discovery();
		paired.accounts['1'] = delegated(['full_access']);
		paired.accounts['2'] = delegated(['full_access', 'send_on_behalf']);
		fresh.accounts['1'] = delegated(['full_access', 'send_as']);
		fresh.accounts['2'] = delegated(['full_access']);
		const lease = await withDelegates(paired);
		expect(allowsDelegatedMail(lease, '1', true)).toBe(false);
		expect(allowsDelegatedMail(lease, '2', true)).toBe(true);
		for (const id of ['1', '2']) {
			expect(allowsDelegatedMail(lease, id, false, fresh)).toBe(true);
			expect(allowsDelegatedMail(lease, id, true, fresh)).toBe(false);
		}
	});

	it('uses only the paired response and snapshots grants before exposing it to callers', async () => {
		const response = discovery();
		const rights = ['send_as'];
		response.accounts['1'] = delegated(rights);
		response.accounts['2'] = delegated();
		const paired = await pairedDiscovery(async () => response, captureMailRequest());
		expect(paired).toBe(response);
		rights[0] = 'full_access';
		response.accounts['1'].isReadOnly = false;
		delete response.accounts['2'];
		const registration = discovery();
		registration.accounts['1'] = delegated();
		registration.accounts['3'] = delegated();
		expect(publishMailPolicy(paired!, registration)).toBe(true);
		dispose = registerPersonalMailbox(registration, store, () => true);
		await vi.waitFor(() => expect(get(personalLease)).not.toBeNull());
		const lease = get(personalLease)!;
		expect(allowsDelegatedMail(lease, '1', false)).toBe(false);
		expect(allowsDelegatedMail(lease, '1', true)).toBe(true);
		expect(allowsDelegatedMail(lease, '2', false)).toBe(true);
		expect(allowsDelegatedMail(lease, '3', true)).toBe(false);
		expect(allowsDelegatedMail(lease, '3', true, registration)).toBe(false);
		expect(allowsDelegatedMail({ ...lease }, '2', false)).toBe(false);
	});

	it('requires the right for this operation in both discoveries and isolates withdrawn neighbors', async () => {
		const paired = discovery();
		const fresh = discovery();
		const max = '9223372036854775807';
		const full = delegated();
		const noSend = delegated();
		delete noSend.accountCapabilities[submission];
		Object.assign(paired.accounts, {
			'1': full, '2': delegated(['read', 'send_as']), '3': delegated(['send_on_behalf']),
			'4': delegated(['read']), '5': noSend, '6': { ...full, isReadOnly: true }, [max]: full
		});
		Object.assign(fresh.accounts, {
			'1': delegated(['read']), '2': full, '3': delegated(['send_on_behalf']),
			'4': full, '5': full, '6': full, [max]: full
		});
		const lease = await withDelegates(paired);
		const permissions = (id: string, latest?: JmapSession) =>
			[allowsDelegatedMail(lease, id, false, latest), allowsDelegatedMail(lease, id, true, latest)];
		expect(permissions('1')).toEqual([true, true]);
		expect(permissions('1', fresh)).toEqual([false, false]);
		expect(permissions('2', fresh)).toEqual([false, true]);
		expect(permissions('3', fresh)).toEqual([false, true]);
		expect(permissions('4', fresh)).toEqual([false, false]);
		expect(permissions('5', fresh)).toEqual([true, false]);
		expect(allowsDelegatedMail(lease, '6', false)).toBe(false);
		expect(permissions(max, fresh)).toEqual([true, true]);
		delete fresh.accounts[max].accountCapabilities[submission];
		expect(permissions(max, fresh)).toEqual([true, false]);
		expect(lease.isCurrent()).toBe(true);
	});

	it('refuses primary overrides and noncanonical target IDs even when present in accounts', async () => {
		const response = discovery();
		const invalid = ['', '0', '-1', '+1', '01', ' 1', '1 ', '1.0', '9223372036854775808'];
		for (const id of [...invalid, '1']) response.accounts[id] = delegated();
		const lease = await withDelegates(response);
		for (const id of [...invalid, '42', 1 as never]) {
			expect(allowsDelegatedMail(lease, id, false)).toBe(false);
			expect(allowsDelegatedMail(lease, id, true)).toBe(false);
		}
		expect(allowsDelegatedMail(lease, '1', false)).toBe(true);
	});

	it('refuses missing, malformed and inherited evidence on either side of replay', async () => {
		const full = delegated();
		const caps = full.accountCapabilities;
		const malformed: JmapAccount[] = [
			{ ...full, isPersonal: true },
			{ ...full, accountCapabilities: { [vendor]: caps[vendor], [submission]: {} } },
			{ ...full, accountCapabilities: { [mail]: {}, [submission]: {} } },
			{ ...full, accountCapabilities: { ...caps, [mail]: [] } },
			{ ...full, accountCapabilities: Object.create(caps) },
			{ ...full, accountCapabilities: { ...caps, [vendor]: Object.create(caps[vendor] as object) } },
			Object.create(full) as JmapAccount,
			...['full_access', [], ['full_access', 1], ['full_access', 'unknown']].map(delegateGrants => ({
				...full, accountCapabilities: { ...caps, [vendor]: { delegateGrants } }
			})),
		];
		const invalid = discovery();
		const valid = discovery();
		invalid.accounts['77'] = delegated();
		valid.accounts['77'] = delegated();
		for (const [index, account] of malformed.entries()) {
			invalid.accounts[String(index + 1)] = account;
			valid.accounts[String(index + 1)] = delegated();
		}
		const restricted = await withDelegates(invalid);
		expect(allowsDelegatedMail(restricted, '77', true, valid)).toBe(true);
		for (const index of malformed.keys()) {
			const id = String(index + 1);
			expect(allowsDelegatedMail(restricted, id, false)).toBe(false);
			expect(allowsDelegatedMail(restricted, id, true, valid)).toBe(false);
		}
		const allowed = await withDelegates(valid);
		for (const index of malformed.keys()) {
			const id = String(index + 1);
			expect(allowsDelegatedMail(allowed, id, false, invalid)).toBe(false);
			expect(allowsDelegatedMail(allowed, id, true, invalid)).toBe(false);
		}
		expect(allowsDelegatedMail(allowed, '1', true, valid)).toBe(true);
	});

	it('rechecks the actor, primary, origin and offline policy on the fresh session', async () => {
		const response = discovery();
		response.accounts['1'] = delegated();
		const lease = await withDelegates(response);
		const disabled = discovery();
		disabled.accounts['1'] = delegated();
		disabled.effectiveCapabilities!.offline = undefined;
		const inherited = discovery();
		delete inherited.accounts['1'];
		Object.setPrototypeOf(inherited.accounts, { '1': delegated() });
		for (const fresh of [
			discovery(), disabled, inherited, { ...response, isGuest: true }, { ...response, username: 'other@example.test' },
			{ ...response, apiUrl: origin + ':444/jmap' }, { ...response, primaryAccounts: { [mail]: '9' } },
			{ ...response, accounts: { '42': response.accounts['42'] } }
		]) {
			expect(allowsDelegatedMail(lease, '1', true, fresh)).toBe(false);
		}
		expect(allowsDelegatedMail(lease, '1', true, response)).toBe(true);
	});

	it('never carries target rights across a lock or a new login for the same shared mailbox', async () => {
		const response = discovery();
		response.accounts['1'] = delegated();
		const first = await withDelegates(response);
		setMailLock(true);
		expect(allowsDelegatedMail(first, '1', true, response)).toBe(false);
		updateMailIdentity({ ...member, userId: 20 }, true, false);
		setMailLock(false);
		const next = discovery();
		next.accounts['1'] = delegated(['send_as']);
		const second = await withDelegates(next);
		expect(allowsDelegatedMail(first, '1', true, discovery())).toBe(false);
		expect(allowsDelegatedMail(second, '1', false, response)).toBe(false);
		expect(allowsDelegatedMail(second, '1', true, next)).toBe(true);
		expect(get(personalLease)).toBe(second);
	});
});

describe('online personal list identity', () => {
	it('uses only the current member’s declared personal mailbox, independently of cache enrollment', () => {
		const own = discovery();
		expect(onlineMailPrimary(own)).toBe('42');
		expect(get(personalLease)).toBeNull();
		expect(onlineMailPrimary(null)).toBeNull();
		expect(onlineMailPrimary({ ...own, username: 'other@example.test' })).toBeNull();
		expect(onlineMailPrimary({ ...own, isGuest: true })).toBeNull();
		expect(onlineMailPrimary({ ...own, primaryAccounts: { [mail]: '1' } })).toBeNull();
		expect(onlineMailPrimary({ ...own, primaryAccounts: {} })).toBeNull();
		expect(onlineMailPrimary({ ...own, effectiveCapabilities: { apps: {}, features: {} } })).toBeNull();
		const incomplete = discovery();
		Reflect.deleteProperty(incomplete, 'username');
		expect(onlineMailPrimary(incomplete)).toBeNull();
		expect(onlineMailPrimary({ ...own, accounts: { '42': { ...own.accounts['42'], isPersonal: false } } })).toBeNull();
		updateMailIdentity({ ...member, accountType: 'guest' }, true, false);
		expect(onlineMailPrimary(own)).toBeNull();
		updateMailIdentity({ ...member, userId: 20, email: 'next@example.test' }, true, false);
		expect(onlineMailPrimary(own)).toBeNull();
	});
});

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

it('keeps seen reminders through a same-user reload and removes them on logout', async () => {
	const key = 'setjoin.reminders.seen.19';
	const seen = JSON.stringify(['42:2030-02-03T10:30:00Z']);
	expect(reminderSessionKey()).toBe(key);
	sessionStorage.setItem(key, seen);

	vi.resetModules();
	const reloaded = await import('./personalSession');
	expect(reloaded.reminderSessionKey()).toBeNull();
	reloaded.endMailLogin();
	reloaded.updateMailIdentity(member, true, false);
	expect(reloaded.reminderSessionKey()).toBe(key);
	expect(sessionStorage.getItem(key)).toBe(seen);

	reloaded.endMailLogin();
	expect(sessionStorage.getItem(key)).toBeNull();
});

it('clears the previous user’s reminder keys on an account switch', () => {
	const previous = reminderSessionKey()!;
	sessionStorage.setItem(previous, '["42:2030-02-03T10:30:00Z"]');
	updateMailIdentity({ ...member, userId: 20, email: 'other@example.test' }, true, false);
	expect(sessionStorage.getItem(previous)).toBeNull();
	expect(reminderSessionKey()).toBe('setjoin.reminders.seen.20');
});
