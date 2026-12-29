import { describe, expect, it } from 'vitest';
import {
	openOfflinePage, reconnectPage,
	type CachedPage, type OfflineGrant, type PageScope, type Resolution
} from './offlineConflictRecovery';

const scope: PageScope = {
	accountId: 'member-a', deviceId: 'desktop-a', mailboxId: 'box-a', itemId: 'page-8', surface: 'shared'
};
const now = Date.parse('2024-06-15T12:00:00Z');
const grant: OfflineGrant = { scope, permission: 'edit', expiresAtMs: now + 1000 };
const base: CachedPage['base'] = { revision: 7, body: 'Original' };
const local: NonNullable<CachedPage['local']> = { operationId: 'edit-1', body: 'Desktop' };
const remote: CachedPage['base'] = { revision: 9, body: 'Other device' };
const cached: CachedPage = { scope, base, local: null };
const edited: CachedPage = { ...cached, local };
const checked = { scope, permission: 'edit', remote, receipt: null } as const;
const hidden = { state: 'hidden' } as const;
const copy = {
	conflictCopyId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', conflictCopyRevision: 1, currentRevision: remote.revision
};

function review() {
	const result = reconnectPage(scope, edited, checked);
	if (result.state !== 'conflict') throw new Error('Expected two concurrent versions');
	return result.comparison;
}

function planned(choice?: Resolution) {
	const result = reconnectPage(scope, edited, choice ? checked : { ...checked, remote: base }, choice);
	if (result.state !== 'planned') throw new Error('Expected a conditional write');
	return result;
}

describe('offline note page access and editing', () => {
	it('requires an unexpired offline grant even for an existing draft', () => {
		expect(openOfflinePage(scope, edited, null, now)).toStrictEqual(hidden);
		for (const instant of [grant.expiresAtMs, grant.expiresAtMs + 1, NaN, -1]) {
			expect(openOfflinePage(scope, edited, grant, instant)).toStrictEqual(hidden);
		}
		expect(openOfflinePage(scope, edited, { ...grant, expiresAtMs: Infinity }, now)).toStrictEqual(hidden);
		expect(openOfflinePage(scope, edited, grant, now)).toStrictEqual({
			state: 'offline', page: edited, canEdit: true
		});
	});

	it('isolates the active account, device, mailbox, page and each source on both paths', () => {
		const others: readonly PageScope[] = [
			{ ...scope, accountId: 'member-b' }, { ...scope, deviceId: 'desktop-b' },
			{ ...scope, mailboxId: 'box-b' }, { ...scope, itemId: 'page-9' },
			{ ...scope, surface: 'private' }, { ...scope, surface: 'mail-reference' }
		];
		for (const other of others) {
			expect(openOfflinePage(other, edited, grant, now)).toStrictEqual(hidden);
			expect(openOfflinePage(scope, edited, { ...grant, scope: other }, now)).toStrictEqual(hidden);
			expect(openOfflinePage(other, edited, { ...grant, scope: other }, now)).toStrictEqual(hidden);
			expect(reconnectPage(other, edited, checked)).toStrictEqual(hidden);
			expect(reconnectPage(scope, edited, { ...checked, scope: other })).toStrictEqual(hidden);
			expect(reconnectPage(other, edited, { ...checked, scope: other })).toStrictEqual(hidden);
		}
	});

	it('requires independent mail access and never edits a reference', () => {
		const mail: PageScope = { ...scope, surface: 'mail-reference' };
		const reference = { ...cached, scope: mail };
		const ownGrant = { ...grant, scope: mail };
		expect(openOfflinePage(mail, reference, grant, now)).toStrictEqual(hidden);
		expect(openOfflinePage(mail, reference, ownGrant, now)).toMatchObject({ state: 'offline', canEdit: false });
		expect(openOfflinePage(mail, reference, ownGrant, now, local)).toStrictEqual({ state: 'edit-refused' });
		expect(reconnectPage(mail, reference, checked)).toStrictEqual(hidden);
		expect(reconnectPage(mail, { ...reference, local }, { ...checked, scope: mail }).state).toBe('read-only');
	});

	it('keeps the first base through successive edits including an intentional empty body', () => {
		const first = openOfflinePage(scope, cached, grant, now, local);
		if (first.state !== 'offline') throw new Error('Expected the first offline edit');
		const next = { operationId: 'edit-2', body: '' };
		const second = openOfflinePage(scope, first.page, grant, now, next);
		expect(second).toStrictEqual({ state: 'offline', page: { scope, base, local: next }, canEdit: true });
		expect(first.page).toStrictEqual(edited);
		expect(openOfflinePage(scope, first.page, grant, now, { ...local, body: 'Changed' }))
			.toStrictEqual({ state: 'edit-refused' });
		expect(openOfflinePage(scope, cached, { ...grant, permission: 'read' }, now, local))
			.toStrictEqual({ state: 'edit-refused' });
	});

	it('does not drop or replace a corrupt persisted draft on cold open or reconnect', () => {
		for (const fields of [
			{ local: undefined }, { local: false }, { local: '' }, { local: { body: 'Unbound' } },
			{ base: null }, { base: undefined }
		]) {
			const restored: CachedPage = JSON.parse(JSON.stringify({ ...edited, ...fields }));
			expect(openOfflinePage(scope, restored, grant, now)).toStrictEqual(hidden);
			expect(openOfflinePage(scope, restored, grant, now, local)).toStrictEqual(hidden);
			expect(reconnectPage(scope, restored, checked)).toStrictEqual({ state: 'inconsistent-revision' });
		}
		const unbound: CachedPage = JSON.parse(JSON.stringify({ base, local }));
		expect(openOfflinePage(scope, unbound, grant, now)).toStrictEqual(hidden);
		expect(reconnectPage(scope, unbound, checked)).toStrictEqual(hidden);
	});
});

describe('reconnect and conflict recovery', () => {
	it('withholds both ends and receipts until rechecked, including after a comparison', () => {
		const choice = { kind: 'keep-both', reviewed: review() } as const;
		const receipt = { ...planned(choice), ...copy };
		for (const access of [null, 'revoked'] as const) {
			expect(reconnectPage(scope, edited, access)).toStrictEqual(hidden);
			expect(reconnectPage(scope, edited, access, choice)).toStrictEqual(hidden);
		}
		expect(reconnectPage(scope, edited, { ...checked, scope: { ...scope, accountId: 'b' }, receipt }, choice))
			.toStrictEqual(hidden);
		expect(reconnectPage(scope, edited, { ...checked, permission: 'read' }, choice))
			.toStrictEqual({ state: 'read-only', comparison: choice.reviewed });
	});

	it('only proposes an ordinary update against the exact unmodified base', () => {
		expect(planned().write).toStrictEqual({
			kind: 'update', operationId: local.operationId, expectedRevision: base.revision, body: local.body
		});
		expect(reconnectPage(scope, cached, checked)).toStrictEqual({ state: 'current', remote });
		for (const body of [base.body, remote.body]) {
			const result = reconnectPage(scope, { ...edited, local: { ...local, body } }, checked);
			expect(result.state).toBe('no-change');
			expect(result).not.toHaveProperty('write');
		}
	});

	it('blocks corrupt bases, revision reuse, rollback and invalid draft identities', () => {
		for (const revision of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			const broken = { ...edited, base: { ...base, revision } };
			expect(openOfflinePage(scope, broken, grant, now)).toStrictEqual(hidden);
			expect(reconnectPage(scope, broken, checked).state).toBe('inconsistent-revision');
			expect(reconnectPage(scope, edited, { ...checked, remote: { ...remote, revision } }).state)
				.toBe('inconsistent-revision');
		}
		for (const revision of [6, 7]) {
			expect(reconnectPage(scope, edited, { ...checked, remote: { ...remote, revision } }))
				.toStrictEqual({ state: 'inconsistent-revision' });
		}
		expect(openOfflinePage(scope, cached, grant, now, { ...local, operationId: ' ' })).toStrictEqual(hidden);
	});

	it('preserves both ends without a write until a decision, even if remote text reverted', () => {
		for (const head of [remote, { ...remote, body: base.body }]) {
			expect(reconnectPage(scope, edited, { ...checked, remote: head })).toStrictEqual({
				state: 'conflict', comparison: { scope, base, local, remote: head }
			});
		}
	});

	it('binds each explicit choice to the compared head and retains the originals', () => {
		const reviewed = review();
		const expected = { operationId: local.operationId, expectedRevision: remote.revision };
		const merged = 'Other device\nDesktop';
		for (const [choice, kind, body] of [
			[{ kind: 'keep-local', reviewed }, 'update', local.body],
			[{ kind: 'keep-both', reviewed }, 'create-copy', local.body],
			[{ kind: 'merge', reviewed, body: merged }, 'update', merged]
		] as const) {
			const result = planned(choice);
			expect(result).toStrictEqual({ state: 'planned', comparison: reviewed, write: { ...expected, kind, body } });
			expect(planned(choice)).toStrictEqual(result);
		}
		expect(reconnectPage(scope, edited, checked, { kind: 'keep-remote', reviewed }))
			.toStrictEqual({ state: 'keep-remote', comparison: reviewed });
	});

	it('requires a new comparison after either end, scope or operation changes', () => {
		const reviewed = review();
		for (const changed of [
			{ ...reviewed, remote: { ...remote, revision: 8 } },
			{ ...reviewed, remote: { ...remote, body: 'Reused revision' } },
			{ ...reviewed, local: { ...local, body: 'Reused key' } },
			{ ...reviewed, local: { ...local, operationId: 'edit-2' } },
			{ ...reviewed, scope: { ...scope, itemId: 'page-9' } }
		]) {
			expect(reconnectPage(scope, edited, checked, { kind: 'keep-local', reviewed: changed }))
				.toStrictEqual({ state: 'stale-review', comparison: reviewed });
		}
	});

	it('rejects incomplete reviews and never plans a conflict copy against an unchanged base', () => {
		const reviewed = planned().comparison;
		const incomplete: Resolution = JSON.parse(JSON.stringify({ kind: 'keep-both', reviewed: { scope } }));
		expect(reconnectPage(scope, edited, checked, incomplete))
			.toStrictEqual({ state: 'stale-review', comparison: review() });
		expect(reconnectPage(scope, edited, { ...checked, remote: base }, { kind: 'keep-both', reviewed }))
			.toStrictEqual({ state: 'conflict', comparison: reviewed });
	});

	it('invalidates explicit resolutions even when the new head matches the draft', () => {
		const reviewed = review();
		const head = { revision: 10, body: local.body };
		const recheck = { ...checked, remote: head };
		const comparison = { ...reviewed, remote: head };
		for (const choice of [
			{ kind: 'merge', reviewed, body: 'Other device\nDesktop' },
			{ kind: 'keep-both', reviewed }
		] as const) {
			expect(reconnectPage(scope, edited, recheck, choice))
				.toStrictEqual({ state: 'stale-review', comparison });
			expect(reconnectPage(scope, edited, { ...recheck, permission: 'read' }, choice))
				.toStrictEqual({ state: 'read-only', comparison });
		}
	});

	it('requires a new review if the local draft reverted to the base', () => {
		const choice = { kind: 'keep-both', reviewed: review() } as const;
		const reverted = { ...edited, local: { operationId: 'edit-2', body: base.body } };
		expect(reconnectPage(scope, reverted, checked, choice))
			.toStrictEqual({ state: 'stale-review', comparison: { ...reverted, remote } });
	});

	it('reopens the same draft and operation after a snapshot round trip and replays one confirmed copy', () => {
		const first = openOfflinePage(scope, cached, grant, now, local);
		if (first.state !== 'offline') throw new Error('Expected an offline edit');
		// Simulate a cold open. Neither grants nor server receipts come from the snapshot.
		const restored: CachedPage = JSON.parse(JSON.stringify(first.page));
		expect(restored).toStrictEqual(edited);
		expect(openOfflinePage(scope, restored, null, now)).toStrictEqual(hidden);
		const reopened = openOfflinePage(scope, restored, grant, now + 1);
		if (reopened.state !== 'offline') throw new Error('Expected the restored draft');
		const { page } = reopened;
		const fork = reconnectPage(scope, page, checked);
		if (fork.state !== 'conflict') throw new Error('Expected a review after reconnect');
		const reviewed = fork.comparison;
		expect(reviewed).toStrictEqual({ scope, base, local, remote });
		const choice = { kind: 'keep-both', reviewed } as const;
		const proposal = reconnectPage(scope, page, checked, choice);
		if (proposal.state !== 'planned') throw new Error('Expected a copy proposal');
		expect(proposal.write).toStrictEqual({
			kind: 'create-copy', operationId: local.operationId, expectedRevision: remote.revision, body: local.body
		});
		expect(reconnectPage(scope, page, { ...checked, receipt: 'unknown' }, choice))
			.toStrictEqual({ state: 'await-receipt', comparison: reviewed });
		const newer = { ...remote, revision: 10, body: 'Later' };
		const recheck = { ...checked, receipt: { ...proposal, ...copy }, remote: newer };
		for (const retry of [choice, undefined]) {
			expect(reconnectPage(scope, page, recheck, retry)).toStrictEqual({
				state: 'replayed', comparison: { ...reviewed, remote: newer }, conflictCopyId: copy.conflictCopyId
			});
		}
		expect(reconnectPage(scope, page, recheck, { kind: 'keep-local', reviewed }).state)
			.toBe('operation-collision');
		expect(reconnectPage(scope, { ...edited, local: { ...local, body: 'Replacement' } }, recheck).state)
			.toBe('operation-collision');
	});

	it('never treats a copy proposal or a mismatched receipt as a commit or permission to write again', () => {
		const choice = { kind: 'keep-both', reviewed: review() } as const;
		const proposal = planned(choice);
		for (const receipt of [
			proposal, { ...proposal, ...copy, conflictCopyId: '' },
			{ ...proposal, ...copy, currentRevision: 8 },
			{ ...proposal, ...copy, write: { ...proposal.write, body: 'Unrelated' } }
		]) {
			for (const retry of [choice, undefined]) {
				expect(reconnectPage(scope, edited, { ...checked, receipt }, retry))
					.toStrictEqual({ state: 'operation-collision', comparison: choice.reviewed });
			}
		}
	});

	it('distinguishes a retry from a different merge with the same key', () => {
		const choice = { kind: 'merge', reviewed: review(), body: 'Combined' } as const;
		const recheck = { ...checked, receipt: planned(choice) };
		expect(reconnectPage(scope, edited, recheck, choice).state).toBe('replayed');
		expect(reconnectPage(scope, edited, recheck, { ...choice, body: 'Different' }).state)
			.toBe('operation-collision');
	});

	it('rejects invalid receipt heads even when the write targets the recorded revision', () => {
		const receipt = planned({ kind: 'keep-local', reviewed: review() });
		for (const head of [
			{ revision: 6, body: 'Before base' },
			{ revision: 10, body: 'Future' },
			{ revision: 8.5, body: 'Invalid revision' },
			{ revision: 8, body: null as unknown as string },
			{ ...base, body: 'Reused base revision' },
			{ ...remote, body: 'Reused head revision' }
		]) {
			const invalid = {
				comparison: { ...receipt.comparison, remote: head },
				write: { ...receipt.write, expectedRevision: head.revision }
			};
			expect(reconnectPage(scope, edited, { ...checked, receipt: invalid }).state)
				.toBe('operation-collision');
		}
	});

	it('requires a string update body when reopening a resolved conflict without the choice', () => {
		const receipt = planned({ kind: 'merge', reviewed: review(), body: 'Combined' });
		expect(reconnectPage(scope, edited, { ...checked, receipt }).state).toBe('replayed');
		const invalid = { ...receipt, write: { ...receipt.write, body: null as unknown as string } };
		expect(reconnectPage(scope, edited, { ...checked, receipt: invalid }).state)
			.toBe('operation-collision');
	});

	it('checks the original update payload after the server head advances', () => {
		const receipt = planned();
		expect(reconnectPage(scope, edited, { ...checked, receipt }).state).toBe('replayed');
		const mismatch = { ...receipt, write: { ...receipt.write, body: 'Unrelated' } };
		expect(reconnectPage(scope, edited, { ...checked, receipt: mismatch }).state).toBe('operation-collision');
	});

	it('returns detached, frozen snapshots without freezing caller data', () => {
		const input = { scope: { ...scope }, base: { ...base }, local: { ...local } };
		const head = { ...remote };
		const offline = openOfflinePage(scope, input, grant, now);
		if (offline.state !== 'offline') throw new Error('Expected a cached page');
		const result = reconnectPage(scope, input, { ...checked, remote: head }, { kind: 'keep-both', reviewed: review() });
		if (result.state !== 'planned') throw new Error('Expected a copy proposal');
		input.scope.itemId = 'changed';
		input.base.revision = 1;
		input.local.body = 'changed';
		head.body = 'changed';
		expect(offline.page).toStrictEqual(edited);
		expect(result.comparison).toStrictEqual({ scope, base, local, remote });
		const { comparison } = result;
		for (const value of [offline, offline.page, offline.page.scope, offline.page.base, offline.page.local,
			result, result.write, comparison, comparison.scope, comparison.base, comparison.local, comparison.remote]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});
