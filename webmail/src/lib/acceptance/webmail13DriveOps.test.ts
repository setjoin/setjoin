// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	auditStatus, confirmAccessChange, downloadRequest, downloadStatus, finishDriveRead, grantPicker,
	nodeAccessDrawer, operationReceipt, removalStatus, reviewGrant, reviewInheritance, reviewOperation,
	reviewRevoke, selectAuditMember, shareRecipients, startDriveRead, startGrantSearch, submitOperation,
	verifiedLock, webmail13, type DriveTarget, type DriveView,
} from './webmail13DriveOps';

type Reply = Parameters<typeof finishDriveRead>[2];
type Access = Extract<Reply, { kind: 'access' }>['access'];

function read(target: DriveTarget, reply: Reply) {
	const loading = startDriveRead(target);
	return finishDriveRead(loading, loading.target, reply);
}

function required<T>(value: T | null | undefined): T {
	if (value == null) throw new Error('Expected a current selection');
	return value;
}

const accountId = 'account-A';
const node = { spaceId: '7', nodeId: '12' } as const;
const now = Date.parse('2024-06-15T10:00:00Z');
const failed = { kind: 'failed', reason: 'unavailable' } as const;
const folder = { ...node, accountId, kind: 'folder' } as const;
const item = { ...node, nodeId: '13', name: 'Archive', kind: 'folder' } as const;
const listing = { ...node, kind: 'folder', writable: true, rows: [item] } as const;
const target = { ...node, accountId, userId: '91', kind: 'access' } as const;
const direct = {
	grantId: '31', subjectKind: 'user', subjectId: '22', subjectLabel: 'Alex', preset: 'editor',
	relation: 'direct', anchorNodeId: '12', anchorName: 'Plan.docx', propagation: 'self',
} as const;
const inherited = {
	grantId: '32', subjectKind: 'group', subjectId: '4', subjectLabel: 'Finance', preset: 'viewer',
	relation: 'inherited', anchorNodeId: '11', anchorName: 'Plans', propagation: 'subtree',
} as const;
const access: Access = {
	...node, nodeName: 'Plan.docx', nodeKind: 'file', epoch: '8', canManage: true, writesEnabled: true,
	governanceEnabled: true, inheritanceBroken: false, traverseOnly: false, presets: ['viewer', 'editor'],
	capabilities: ['preview', 'manage_acl'], grants: [direct, inherited],
	sources: [{ capability: 'preview', sourceKind: 'space_role' }, { capability: 'delete', sourceKind: 'direct' }],
};

function drawer(overrides: Partial<Access> = {}) {
	return read(target, { kind: 'access', access: { ...access, ...overrides } });
}

function firstItem(view: DriveView) {
	if (view.data?.kind !== 'folder' && view.data?.kind !== 'trash') throw new Error('Expected a listing');
	return required(view.data.rows[0]);
}

it('keeps W13 disabled by default', () => {
	expect(webmail13.enabled).toBe(false);
	expect(Object.isFrozen(webmail13)).toBe(true);
});

describe('W13 T23 · files, folders and receipts', () => {
	it('rejects late versions on switch, failure, retry and return to the same file', () => {
		const a = startDriveRead({ ...folder, kind: 'versions' });
		const b = startDriveRead({ ...folder, kind: 'versions', nodeId: '13' });
		const old = { ...node, kind: 'versions', versionIds: [1, 2] } as const;
		expect(finishDriveRead(a, a.target, { ...old, versionIds: new Array<number>(1) }).status).toBe('error');
		expect(finishDriveRead(b, a.target, old)).toBe(b);
		const error = finishDriveRead(b, b.target, failed);
		expect(error).toMatchObject({ status: 'error', data: null, target: b.target });
		expect(finishDriveRead(error, a.target, old)).toBe(error);
		const retry = startDriveRead(required(error.target));
		expect(finishDriveRead(retry, b.target, failed)).toBe(retry);
		expect(finishDriveRead(retry, retry.target, old).status).toBe('error');
		const ready = read(b.target, { ...old, nodeId: '13', versionIds: [3] });
		expect(ready.data).toMatchObject({ versionIds: [3] });
		const back = startDriveRead(a.target);
		expect(finishDriveRead(back, a.target, old)).toBe(back);
	});

	it('never exposes old children or write actions on navigation, scope change, failure or revocation', () => {
		const view = read(folder, listing);
		const upload = { action: 'upload', name: 'Report.pdf' } as const;
		const review = required(reviewOperation(view, upload, true));
		const next = { ...folder, nodeId: '14' };
		expect(read(next, listing).data).toBeNull();
		expect(read(next, failed)).toMatchObject({ status: 'error', target: next, data: null });
		expect(submitOperation(read(next, failed), review, 'confirm')).toBeNull();
		expect(reviewOperation(read(folder, { ...listing, writable: false }), upload, true)).toBeNull();
		const malformed = read(folder, { ...listing, writable: 'false' as unknown as boolean });
		expect(reviewOperation(malformed, upload, true)).toBeNull();
		const revoked = finishDriveRead(view, required(view.target), { kind: 'revoked' });
		expect(revoked.data).toBeNull();
		expect(submitOperation(revoked, review, 'confirm')).toBeNull();
		const scoped = startDriveRead({ kind: 'search', query: 'Arch', spaceId: '8', accountId });
		const all = startDriveRead({ kind: 'search', query: 'Arch', spaceId: null, accountId });
		const result = { kind: 'search', rows: [item] } as const;
		expect(finishDriveRead(scoped, all.target, result)).toBe(scoped);
		expect(read(scoped.target, result).status).toBe('error');
		expect(read(all.target, result).data).toEqual(result);
	});

	it('keeps the name on conflict, accepts edits and suppresses duplicate pending submissions', () => {
		const spaces = read({ accountId, kind: 'spaces' }, { kind: 'spaces', rows: [] });
		for (const action of ['create-folder', 'create-space'] as const) {
			const view = action === 'create-space' ? spaces : read(folder, listing);
			const review = required(reviewOperation(view, { action, name: 'Plans' }, true));
			const pending = required(submitOperation(view, review, 'confirm'));
			expect(submitOperation(view, pending, 'confirm')).toBeNull();
			expect(operationReceipt(view, pending, { request: pending, error: 'conflict' })).toMatchObject({
				name: 'Plans', error: 'conflict', status: 'failed',
			});
			const edit = required(reviewOperation(view, { action, name: 'Plans 2' }, true));
			const retry = required(submitOperation(view, edit, 'confirm'));
			expect(operationReceipt(view, retry, { request: pending, error: null })).toBe(retry);
			expect(operationReceipt(view, retry, { request: retry, error: null })?.status).toBe('confirmed');
		}
	});

	it('requires a nonblank space even when trash is empty', () => {
		const empty = { kind: 'trash', rows: [] } as const;
		for (const spaceId of ['', ' \t ']) {
			expect(read({ kind: 'trash', accountId, spaceId }, empty)).toMatchObject({
				status: 'error', reason: 'unverified-target', data: null,
			});
		}
		expect(read({ kind: 'trash', accountId, spaceId: '7' }, empty)).toMatchObject({ status: 'ready', data: empty });
	});

	it('blocks conflicting file and folder identities before reviewing deletion or restore', () => {
		const file = { ...item, kind: 'file', name: 'Report' } as const;
		for (const rows of [[file, item], [item, file]]) {
			const view = read(folder, { ...listing, rows });
			expect(reviewOperation(view, { action: 'trash', item: firstItem(view) }, true)).toBeNull();
			const trash = read({ kind: 'trash', accountId, spaceId: item.spaceId }, { kind: 'trash', rows });
			for (const action of ['restore', 'permanent-delete'] as const) {
				expect(reviewOperation(trash, { action, item: firstItem(trash) }, true)).toBeNull();
			}
		}
	});

	it('keeps named trash, pending restore and irreversible subtree deletion distinct', () => {
		const view = read(folder, listing);
		const move = required(reviewOperation(view, { action: 'trash', item: firstItem(view) }, true));
		const pending = required(submitOperation(view, move, 'confirm'));
		expect(operationReceipt(view, pending, { request: pending, error: null })).toMatchObject({
			action: 'trash', name: 'Archive', status: 'confirmed',
		});
		const trash = read({ kind: 'trash', accountId, spaceId: '7' }, { kind: 'trash', rows: [item] });
		const current = firstItem(trash);
		const restore = required(reviewOperation(trash, { action: 'restore', item: current }, true));
		expect(submitOperation(trash, restore, 'confirm')).toMatchObject({
			action: 'restore', irreversible: false, status: 'pending',
		});
		const destroy = { action: 'permanent-delete', item: current } as const;
		type Operation = Parameters<typeof reviewOperation>[1];
		for (const malformed of [{ action: 'permanent-delete', name: current.name }, { action: 'permanent-delete' }]) {
			expect(reviewOperation(view, malformed as unknown as Operation, true)).toBeNull();
		}
		expect(reviewOperation(trash, { action: 'upload', item: current } as unknown as Operation, true)).toBeNull();
		const conflicting = { ...destroy, name: 'Other folder' };
		expect(reviewOperation(trash, conflicting, true)).toBeNull();
		expect(reviewOperation(trash, destroy, false)).toBeNull();
		expect(reviewOperation(trash, destroy, 'false' as unknown as boolean)).toBeNull();
		expect(reviewOperation(trash, { ...destroy, item: firstItem(view) }, true)).toBeNull();
		const review = required(reviewOperation(trash, destroy, true));
		expect(review).toMatchObject({ name: 'Archive', irreversible: true, includesDescendants: true });
		expect(submitOperation(trash, review, 'cancel')).toBeNull();
		const unexpected = 'close' as unknown as Parameters<typeof submitOperation>[2];
		expect(submitOperation(trash, review, unexpected)).toBeNull();
		const request = required(submitOperation(trash, review, 'confirm'));
		expect(operationReceipt(trash, request, { request, error: 'retention' })).toMatchObject({
			status: 'failed', name: 'Archive', nodeId: '13', error: 'retention',
		});
	});
});

describe('W13 T24 · node access and explicit audiences', () => {
	it('retains only declared fields in the frozen access snapshot and its sources', () => {
		const source = { capability: 'preview', sourceKind: 'direct', sourceId: '31', anchorNodeId: null } as const;
		const extra = { detail: 'unrelated' };
		const reply = { ...access, extra, sources: [{ ...source, extra }] };
		const { data } = read(target, { kind: 'access', access: reply });
		if (data?.kind !== 'access') throw new Error('Expected an access snapshot');
		expect(data.access).toStrictEqual({ ...access, sources: [source] });
		expect(Object.isFrozen(data.access)).toBe(true);
		expect(Object.isFrozen(data.access.sources[0])).toBe(true);
		expect(Object.isFrozen(data.access.capabilities)).toBe(true);
		expect(Object.isFrozen(data.access.presets)).toBe(true);
	});

	it('keeps each preset with its subject and derives self only from effective capabilities and sources', () => {
		const grants = [direct, inherited];
		const view = drawer({ grants });
		grants.reverse();
		const projection = required(nodeAccessDrawer(view));
		expect(projection.self).toEqual({
			capabilities: ['preview', 'manage_acl'], sources: [{ capability: 'preview', sourceKind: 'space_role' }],
		});
		expect(projection.grants).toEqual([{ ...direct, canRevoke: true }, { ...inherited, canRevoke: false }]);
		expect(nodeAccessDrawer(drawer({ grants: [inherited], capabilities: [] }))?.self).toBeNull();
		expect(drawer({ grants: new Array<typeof direct>(1) }).status).toBe('error');
		expect(Object.isFrozen(projection)).toBe(true);
		expect(Object.isFrozen(projection.grants)).toBe(true);
		expect(Object.isFrozen(projection.grants[0])).toBe(true);
		expect(Object.isFrozen(projection.self?.sources)).toBe(true);
		expect(Object.isFrozen(grants)).toBe(false);
	});

	it('requires direct, current, writable review and distinguishes closing and cancellation from revoking', () => {
		const view = drawer();
		const review = reviewRevoke(view, '31');
		expect(review).toMatchObject({ nodeName: 'Plan.docx', expectedEpoch: '8', grant: direct });
		expect(confirmAccessChange(view, review, 'close')).toBe(false);
		expect(confirmAccessChange(view, review, 'cancel')).toBe(false);
		expect(confirmAccessChange(view, review, 'confirm')).toBe(true);
		expect(confirmAccessChange(drawer({ epoch: '9' }), review, 'confirm')).toBe(false);
		expect(reviewRevoke(view, '32')).toBeNull();
		expect(reviewRevoke(drawer({ writesEnabled: false }), '31')).toBeNull();
		expect(reviewRevoke(drawer({ capabilities: ['preview'] }), '31')).toBeNull();
		expect(nodeAccessDrawer(drawer({ nodeId: '13' }))).toBeNull();
		expect(nodeAccessDrawer(drawer({ traverseOnly: true }))).toBeNull();
		expect(nodeAccessDrawer(drawer({ traverseOnly: undefined }))).toBeNull();
		for (const flag of ['canManage', 'writesEnabled'] as const) {
			const malformed = drawer({ [flag]: 'false' as unknown as boolean });
			expect(reviewRevoke(malformed, '31')).toBeNull();
			expect(startGrantSearch(malformed, 'Alex')).toBeNull();
		}
	});

	it('evicts ready drawer data, drafts, picker and review on revocation and rejects late success', () => {
		const view = drawer();
		const request = required(view.target);
		const search = startGrantSearch(view, 'Alex');
		const review = reviewRevoke(view, '31');
		const draft = downloadRequest(view, 'For review');
		const revoked = finishDriveRead(view, request, { kind: 'revoked' });
		expect(revoked).toEqual({ status: 'revoked', data: null, target: null });
		expect(nodeAccessDrawer(revoked)).toBeNull();
		expect(grantPicker(revoked, search)).toMatchObject({ expanded: false, candidates: [], search: null });
		expect(confirmAccessChange(revoked, review, 'confirm')).toBe(false);
		expect(downloadStatus(revoked, draft, { draft, requestable: true })).toBe('blocked');
		expect(finishDriveRead(revoked, request, { kind: 'access', access })).toBe(revoked);
		const switched = startDriveRead({ ...target, accountId: 'account-B' });
		expect(finishDriveRead(switched, request, { kind: 'access', access })).toBe(switched);
	});

	it('distinguishes short, busy, empty and failed lookups and requires a current candidate and preset', () => {
		const view = drawer();
		expect(grantPicker(view, null)).toMatchObject({ expanded: false, focus: 'trigger' });
		expect(grantPicker(view, startGrantSearch(view, ' A '))).toMatchObject({
			status: 'too-short', minimum: 2, expanded: true, focus: 'input',
		});
		const request = startGrantSearch(view, ' Alex ');
		expect(grantPicker(view, request).status).toBe('loading');
		expect(grantPicker(view, request, { request, candidates: [] }).status).toBe('empty');
		expect(grantPicker(view, request, { request, candidates: null }).status).toBe('failed');
		expect(grantPicker(view, request, { request, candidates: new Array<never>(1) }).status).toBe('failed');
		const alex = { kind: 'user', id: '44', label: 'Alex' } as const;
		const ambiguous = grantPicker(view, request, { request, candidates: [alex, { ...alex, label: 'Sam' }] });
		expect(reviewGrant(view, ambiguous, required(ambiguous.candidates[0]), 'viewer', 'self')).toBeNull();
		const reply = { request, candidates: [alex] };
		expect(grantPicker(view, startGrantSearch(view, 'Alex'), reply).candidates).toEqual([]);
		const picker = grantPicker(view, request, reply);
		const picked = required(picker.candidates[0]);
		expect(reviewGrant(view, picker, alex, 'editor', 'self')).toBeNull();
		expect(reviewGrant(view, picker, picked, 'folder_manager', 'self')).toBeNull();
		expect(reviewGrant(view, picker, picked, 'viewer', 'subtree')).toBeNull();
		expect(reviewGrant(view, picker, picked, 'viewer', 'self')).toMatchObject({
			subjectKind: 'user', subjectId: '44', scope: 'self', preset: 'viewer', expectedEpoch: '8',
		});
		expect(reviewGrant(drawer(), picker, picked, 'viewer', 'self')).toBeNull();
	});

	it('allows a subtree grant for a folder', () => {
		const view = drawer({ nodeKind: 'folder', nodeName: 'Plans' });
		const request = startGrantSearch(view, 'Alex');
		const picker = grantPicker(view, request, { request, candidates: [{ kind: 'user', id: '44', label: 'Alex' }] });
		expect(reviewGrant(view, picker, required(picker.candidates[0]), 'viewer', 'subtree')).toMatchObject({
			subjectId: '44', scope: 'subtree', preset: 'viewer',
		});
	});

	it('binds self-download preview and pending receipt to the same file and trimmed draft', () => {
		const view = drawer();
		const short = downloadRequest(view, ' 1234567  ');
		expect(short?.error).toBe('reason-too-short');
		expect(downloadStatus(view, short, { draft: short, requestable: true })).toBe('blocked');
		const draft = downloadRequest(view, ' 12345678 ');
		expect(draft).toMatchObject({
			nodeName: 'Plan.docx', subjectKind: 'user', subjectId: '91', reason: '12345678',
			capabilities: ['download'], propagation: 'self', durationMinutes: 60, error: null,
		});
		const preview = { draft, requestable: true };
		expect(downloadStatus(view, draft, { draft, requestable: false })).toBe('blocked');
		expect(downloadStatus(view, draft, { draft: short, requestable: true })).toBe('blocked');
		expect(downloadStatus(view, draft, preview)).toBe('ready-to-request');
		expect(downloadStatus(view, draft, preview, { draft, requestId: '90', status: 'pending' })).toBe('requested');
		expect(nodeAccessDrawer(view)?.self?.capabilities).not.toContain('download');
		expect(downloadRequest(drawer({ governanceEnabled: false }), '12345678')).toBeNull();
		expect(downloadRequest(drawer({ governanceEnabled: 'false' as unknown as boolean }), '12345678')).toBeNull();
		expect(downloadRequest(drawer({ nodeKind: 'folder' }), '12345678')).toBeNull();
	});

	it('retains a retry reason and requires matching node, epoch, direction and confirmed impact', () => {
		const view = drawer();
		const error = reviewInheritance(view, true, 'Preview unavailable');
		expect(error).toMatchObject({ reason: 'Preview unavailable', retry: true });
		expect(confirmAccessChange(view, error, 'confirm')).toBe(false);
		const impact = {
			...node, epoch: '8', requestedBreak: true, currentBreak: false, changed: true,
			affectedNodeCount: 5, affectedPrincipalCount: 2, currentManagerSourceCount: 1, mayRemoveOfflineContent: true,
		};
		for (const mismatch of [
			{ nodeId: '99' }, { epoch: '7' }, { requestedBreak: false }, { affectedNodeCount: -1 },
			{ changed: 'false' as unknown as boolean },
		]) {
			const stale = reviewInheritance(view, true, { ...impact, ...mismatch });
			expect(confirmAccessChange(view, stale, 'confirm')).toBe(false);
		}
		const review = reviewInheritance(view, true, impact);
		expect(review).toMatchObject({ nodeName: 'Plan.docx', impact });
		expect(confirmAccessChange(view, review, 'cancel')).toBe(false);
		expect(confirmAccessChange(view, review, 'confirm')).toBe(true);
	});

	it('excludes independent grants, unlisted recipients, expired or revoked links and stale revisions', () => {
		const view = drawer();
		const ref = { ...node, linkId: 'link', revision: 3 };
		const member = { kind: 'member', id: '22' } as const;
		const outsider = { kind: 'external', id: '22' } as const;
		const limits = { expiresAt: now + 1000, canEdit: false, canDownload: true };
		const current = {
			ref, owner: { id: '91', ...limits, recipients: [member] },
			grants: [{ ...outsider, ...limits, source: 'direct', revoked: false }],
			link: { ...limits, recipients: [member, outsider], canEdit: true },
		} as const;
		const recipients = shareRecipients(view, current, ref, now);
		expect(recipients).toEqual([{ source: 'link', ...member, ...limits }]);
		expect(Object.isFrozen(recipients)).toBe(true);
		expect(shareRecipients(view, current, ref, now + 1000)).toEqual([]);
		expect(shareRecipients(view, current, { ...ref, revision: 2 }, now)).toEqual([]);
		expect(shareRecipients(view, { ...current, link: null }, ref, now)).toEqual([]);
		expect(shareRecipients(drawer({ canManage: false }), current, ref, now)).toEqual([]);
		expect(shareRecipients(read(target, { kind: 'revoked' }), current, ref, now)).toEqual([]);
	});
});

describe('W13 T38 · space locks and sharing administration', () => {
	it('only reports empty after success and retries the current space locks directly', () => {
		const spaces = startDriveRead({ kind: 'spaces', accountId });
		expect(spaces).toMatchObject({ status: 'loading', data: null });
		expect(read(spaces.target, failed)).toMatchObject({ status: 'error', data: null });
		expect(read(spaces.target, { kind: 'spaces', rows: [] })).toMatchObject({ status: 'ready', data: { rows: [] } });
		const a = startDriveRead({ kind: 'locks', spaceId: '7', accountId });
		const b = startDriveRead({ kind: 'locks', spaceId: '8', accountId });
		const lock = {
			nodeId: 12, name: 'Plan', holderId: 22, acquiredAt: '2024-06-15T09:00:00Z', expiresAt: '2024-06-15T11:00:00Z',
		};
		const reply = { kind: 'locks', spaceId: '7', rows: [lock] } as const;
		const old = finishDriveRead(a, a.target, reply);
		if (old.data?.kind !== 'locks') throw new Error('Expected locks in space 7');
		const selected = required(old.data.rows[0]);
		expect(verifiedLock(b, selected, true, now)).toBeNull();
		expect(finishDriveRead(b, a.target, reply)).toBe(b);
		const error = finishDriveRead(b, b.target, failed);
		expect(finishDriveRead(error, a.target, reply)).toBe(error);
		expect(verifiedLock(error, selected, true, now)).toBeNull();
		const retry = startDriveRead(required(error.target));
		expect(retry.target).toEqual({ kind: 'locks', spaceId: '8', accountId });
		expect(read(retry.target, reply).status).toBe('error');
		const current = finishDriveRead(retry, retry.target, { ...reply, spaceId: '8' });
		if (current.data?.kind !== 'locks') throw new Error('Expected locks in space 8');
		const fresh = required(current.data.rows[0]);
		expect(verifiedLock(current, selected, true, now)).toBeNull();
		expect(verifiedLock(current, fresh, false, now)).toBeNull();
		expect(verifiedLock(current, fresh, 'false' as unknown as boolean, now)).toBeNull();
		expect(verifiedLock(current, fresh, true, now + 0.5)).toBeNull();
		expect(verifiedLock(current, fresh, true, Date.parse(lock.expiresAt))).toBeNull();
		for (const change of [{ acquiredAt: '2024-06-15T09:30:00Z' }, { holderId: 23 }]) {
			const ambiguous = read(a.target, { ...reply, rows: [lock, { ...lock, ...change }] });
			if (ambiguous.data?.kind !== 'locks') throw new Error('Expected lock observations');
			for (const row of ambiguous.data.rows) expect(verifiedLock(ambiguous, row, true, now)).toBeNull();
		}
		for (const change of [
			{ acquiredAt: '2024-02-30T09:00:00Z' }, { expiresAt: '2025-02-29T11:00:00Z' },
			{ acquiredAt: '2024-06-15T10:00:00.000001Z' }, { holderId: Number.MAX_SAFE_INTEGER + 1 }
		]) {
			const invalid = read(a.target, { ...reply, rows: [{ ...lock, ...change }] });
			if (invalid.data?.kind !== 'locks') throw new Error('Expected lock observations');
			expect(verifiedLock(invalid, required(invalid.data.rows[0]), true, now)).toBeNull();
		}
		expect(verifiedLock(current, fresh, true, now)).toEqual({ spaceId: '8', nodeId: 12, holderId: 22 });
	});

	it('keeps no match, failure, explicit same-name selection, no records and cleared filter separate', () => {
		const search = { kind: 'members', accountId, query: 'Alex' } as const;
		const clear = startDriveRead({ ...search, query: '' });
		expect(auditStatus(clear)).toBe('idle');
		const none = read(search, { kind: 'members', rows: [] });
		expect(none.target).toEqual(search);
		expect(auditStatus(none)).toBe('try-full-email');
		expect(auditStatus(read(search, failed))).toBe('error');
		const people = [
			{ id: 1, displayName: 'Alex', email: 'one@example.test' },
			{ id: 2, displayName: 'Alex', email: 'two@example.test' },
		];
		const ambiguous = read(search, { kind: 'members', rows: people.map(person => ({ ...person, id: 1 })) });
		if (ambiguous.data?.kind !== 'members') throw new Error('Expected candidates');
		for (const person of ambiguous.data.rows) expect(selectAuditMember(ambiguous, person)).toBeNull();
		const matches = read(search, { kind: 'members', rows: people });
		expect(auditStatus(matches)).toBe('choose-member');
		if (matches.data?.kind !== 'members') throw new Error('Expected candidates');
		const first = required(selectAuditMember(matches, required(matches.data.rows[0])));
		const second = required(selectAuditMember(matches, required(matches.data.rows[1])));
		expect(second.target).toMatchObject({ userId: 2, email: 'two@example.test' });
		const records = { kind: 'audit', rows: [{ id: 9, userId: 1, action: 'sharing_default.created' }] } as const;
		expect(finishDriveRead(second, first.target, records)).toBe(second);
		expect(finishDriveRead(clear, first.target, records)).toBe(clear);
		expect(read(second.target, records).data).toBeNull();
		expect(auditStatus(read(second.target, { kind: 'audit', rows: [] }))).toBe('no-records');
		expect(auditStatus(read(first.target, records))).toBe('records');
		expect(auditStatus(read(first.target, { ...records, rows: new Array<typeof records.rows[number]>(1) }))).toBe('error');
	});

	it('reviews the exact audience and verifies the observed fallback separately for org and user removals', () => {
		for (const ownerScope of ['org', 'user'] as const) {
			const rule = {
				kind: 'default', accountId, id: 4, resource: 'calendar', ownerScope,
				ownerRef: ownerScope === 'org' ? 0 : 22, audience: 'group', audienceRef: 3,
			} as const;
			const fallback = ownerScope === 'org' ? 'none' : 'org freebusy';
			const view = read(rule, { kind: 'default', fallback });
			expect(removalStatus(view, false, 'confirm')).toBeNull();
			expect(removalStatus(view, 'false' as unknown as boolean, 'confirm')).toBeNull();
			expect(removalStatus(view, true, 'cancel')).toBeNull();
			expect(removalStatus(view, true, 'review')).toMatchObject({ rule, fallback, submit: false });
			expect(removalStatus(view, true, 'confirm')).toMatchObject({ submit: true, status: 'needs-reread' });
			const reread = { target: required(view.target), removed: true, effective: fallback };
			const malformed = { ...reread, removed: 'false' as unknown as boolean };
			expect(removalStatus(view, true, 'confirm', malformed)?.status).toBe('needs-reread');
			expect(removalStatus(view, true, 'confirm', { ...reread, effective: null })?.status).toBe('needs-reread');
			expect(removalStatus(view, true, 'confirm', { ...reread, target: rule })?.status).toBe('needs-reread');
			expect(removalStatus(view, true, 'confirm', reread)).toMatchObject({ submit: false, status: 'verified' });
		}
	});
});
