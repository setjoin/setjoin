// W13 (#903). Synthetic observations only. The server owns permissions and receipts.
import type {
	DriveACLGrant, DriveACLSubject, DriveAccessSource, DriveCapability, DriveInheritancePreview,
	DriveLockRow, DriveNodeAccess, DrivePreset,
} from '../drive/api';
import { effectiveAudience, type ShareRef, type ShareSnapshot } from '../drive/shareAudience';
import { hasMissingEntry } from './evidenceBounds';
import { compareInstants } from './evidenceTime';

export const webmail13 = Object.freeze({ enabled: false } as const);

type NodeRef = Readonly<{ spaceId: string; nodeId: string }>;
type Person = Readonly<{ id: number; email: string; displayName: string }>;
type Grant = Readonly<Pick<DriveACLGrant, 'grantId' | 'subjectKind' | 'subjectId' | 'subjectLabel'
	| 'preset' | 'relation' | 'anchorNodeId' | 'anchorName' | 'propagation'>>;
type Access = Readonly<Pick<DriveNodeAccess, 'nodeId' | 'spaceId' | 'nodeName' | 'nodeKind' | 'epoch'
	| 'canManage' | 'writesEnabled' | 'governanceEnabled' | 'inheritanceBroken' | 'traverseOnly'>> & Readonly<{
	capabilities: readonly DriveCapability[];
	sources: readonly Readonly<DriveAccessSource>[];
	grants: readonly Grant[];
	presets: readonly DrivePreset[];
}>;
type Lock = Readonly<Pick<DriveLockRow, 'nodeId' | 'name' | 'holderId' | 'acquiredAt' | 'expiresAt'>>;
type Item = NodeRef & Readonly<{ name: string; kind: 'file' | 'folder' }>;
type Rule = Readonly<{
	id: number; resource: string; ownerScope: 'org' | 'user'; ownerRef: number;
	audience: 'everyone' | 'ou' | 'group'; audienceRef: number;
}>;

export type DriveTarget = Readonly<{ accountId: string }> & (
	| Readonly<{ kind: 'spaces' }>
	| Readonly<{ kind: 'locks' | 'trash'; spaceId: string }>
	| Readonly<{ kind: 'folder' | 'versions' } & NodeRef>
	| Readonly<{ kind: 'access'; userId: string } & NodeRef>
	| Readonly<{ kind: 'search'; query: string; spaceId: string | null }>
	| Readonly<{ kind: 'members'; query: string }>
	| Readonly<{ kind: 'audit'; userId: number; email: string }>
	| Readonly<{ kind: 'default' } & Rule>
);

type Result =
	| Readonly<{ kind: 'spaces'; rows: readonly Readonly<{ id: string; name: string }>[] }>
	| Readonly<{ kind: 'locks'; spaceId: string; rows: readonly Lock[] }>
	| Readonly<{ kind: 'trash' | 'search'; rows: readonly Item[] }>
	| Readonly<{ kind: 'folder'; writable: boolean; rows: readonly Item[] } & NodeRef>
	| Readonly<{ kind: 'versions'; versionIds: readonly number[] } & NodeRef>
	| Readonly<{ kind: 'access'; access: Access }>
	| Readonly<{ kind: 'members'; rows: readonly Person[] }>
	| Readonly<{ kind: 'default'; fallback: string }>
	| Readonly<{ kind: 'audit'; rows: readonly Readonly<{ id: number; userId: number; action: string }>[] }>;

export type DriveView =
	| Readonly<{ status: 'revoked'; target: null; data: null }>
	| Readonly<{ status: 'loading' | 'idle'; target: DriveTarget; data: null }>
	| Readonly<{ status: 'error'; target: DriveTarget; data: null; reason: string }>
	| Readonly<{ status: 'ready'; target: DriveTarget; data: Result }>;

// Discard the whole affected view, including its request identity, on access loss.
export const revokedDriveView: DriveView = Object.freeze({ status: 'revoked', target: null, data: null });

/** Each start (including retry or A → B → A) has a fresh, in-memory request identity. */
export function startDriveRead(target: DriveTarget) {
	const idle = target.kind === 'members' && !target.query.trim();
	return Object.freeze({
		status: idle ? 'idle' as const : 'loading' as const,
		target: Object.freeze({ ...target }),
		data: null,
	});
}

function sameNode(a: NodeRef, b: NodeRef) {
	return !!a.nodeId.trim() && !!a.spaceId.trim() && a.spaceId === b.spaceId && a.nodeId === b.nodeId;
}

function rows<T extends object>(items: readonly T[]) {
	return Object.freeze(items.map(item => Object.freeze({ ...item })));
}

function snapshot(target: DriveTarget, result: Result): Result | null {
	if (target.kind !== result.kind || !target.accountId.trim()) return null;
	if ('rows' in result && hasMissingEntry(result.rows)) return null;
	switch (result.kind) {
		case 'access': {
			const a = result.access;
			if ([a.grants, a.sources, a.capabilities, a.presets].some(hasMissingEntry)) return null;
			if (target.kind !== 'access' || !sameNode(target, a) || !a.epoch.trim() || a.traverseOnly !== false) return null;
			const grants = a.grants.map(g => Object.freeze({
				grantId: g.grantId, subjectKind: g.subjectKind, subjectId: g.subjectId, subjectLabel: g.subjectLabel,
				preset: g.preset, relation: g.relation, anchorNodeId: g.anchorNodeId,
				anchorName: g.anchorName, propagation: g.propagation,
			}));
			const sources = a.sources.filter(s => a.capabilities.includes(s.capability)).map(s => Object.freeze({
				capability: s.capability, sourceKind: s.sourceKind,
				...(s.sourceId !== undefined && { sourceId: s.sourceId }),
				...(s.anchorNodeId !== undefined && { anchorNodeId: s.anchorNodeId }),
			}));
			return Object.freeze({ kind: 'access', access: Object.freeze({
				nodeId: a.nodeId, spaceId: a.spaceId, nodeName: a.nodeName, nodeKind: a.nodeKind, epoch: a.epoch,
				canManage: a.canManage, writesEnabled: a.writesEnabled, governanceEnabled: a.governanceEnabled,
				inheritanceBroken: a.inheritanceBroken, traverseOnly: a.traverseOnly,
				capabilities: Object.freeze([...a.capabilities]), presets: Object.freeze([...a.presets]),
				sources: Object.freeze(sources), grants: Object.freeze(grants),
			}) });
		}
		case 'versions':
			if (target.kind !== 'versions' || !sameNode(target, result) || hasMissingEntry(result.versionIds)) return null;
			return Object.freeze({ ...result, versionIds: Object.freeze([...result.versionIds]) });
		case 'folder':
			if (target.kind !== 'folder' || !sameNode(target, result) ||
				result.rows.some(row => row.spaceId !== target.spaceId)) return null;
			return Object.freeze({ ...result, rows: rows(result.rows) });
		case 'search':
		case 'trash':
			if ((target.kind !== 'search' && target.kind !== 'trash') ||
				(target.kind === 'trash' && !target.spaceId.trim()) ||
				result.rows.some(row => target.spaceId !== null && row.spaceId !== target.spaceId)) return null;
			return Object.freeze({ ...result, rows: rows(result.rows) });
		case 'locks':
			if (target.kind !== 'locks' || !target.spaceId.trim() || target.spaceId !== result.spaceId) return null;
			return Object.freeze({ ...result, rows: rows(result.rows) });
		case 'audit':
			if (target.kind !== 'audit' || result.rows.some(row => row.userId !== target.userId)) return null;
			return Object.freeze({ ...result, rows: rows(result.rows) });
		case 'members':
			return Object.freeze({ ...result, rows: rows(result.rows) });
		case 'default':
			return result.fallback.trim() ? Object.freeze({ ...result }) : null;
		case 'spaces':
			return Object.freeze({ ...result, rows: rows(result.rows) });
	}
}

export function finishDriveRead(
	view: DriveView, request: DriveTarget, result: Result | Readonly<{ kind: 'failed'; reason: string }> |
		Readonly<{ kind: 'revoked' }>,
): DriveView {
	if (view.target !== request) return view;
	if (result.kind === 'revoked') return revokedDriveView;
	if (view.status !== 'loading') return view;
	const data = result.kind === 'failed' ? null : snapshot(request, result);
	if (data) return Object.freeze({ status: 'ready', target: request, data });
	const reason = result.kind === 'failed' ? result.reason : 'unverified-target';
	return Object.freeze({ status: 'error', target: request, data: null, reason });
}

export function nodeAccessDrawer(view: DriveView) {
	if (view.data?.kind !== 'access') return null;
	const access = view.data.access;
	const canManage = access.canManage === true && access.writesEnabled === true && access.capabilities.includes('manage_acl');
	const self = access.capabilities.length
		? Object.freeze({ capabilities: access.capabilities, sources: access.sources }) : null;
	return Object.freeze({
		self, canManage, nodeName: access.nodeName, epoch: access.epoch,
		grants: Object.freeze(access.grants.map(grant => Object.freeze({
			...grant, canRevoke: canManage && grant.relation === 'direct' && grant.anchorNodeId === access.nodeId,
		}))),
	});
}

/** Use the search object as a fresh ticket even when the same term is retried. */
export function startGrantSearch(view: DriveView, query: string) {
	if (view.status !== 'ready' || !nodeAccessDrawer(view)?.canManage) return null;
	return Object.freeze({ target: view.target, query: query.trim() });
}

type GrantSearch = ReturnType<typeof startGrantSearch>;

export function grantPicker(
	view: DriveView, search: GrantSearch,
	reply?: Readonly<{ request: GrantSearch; candidates: readonly Readonly<DriveACLSubject>[] | null }>,
) {
	const expanded = search !== null && search.target === view.target && nodeAccessDrawer(view)?.canManage === true;
	const current = reply?.request === search ? reply : null;
	const status = !expanded ? 'closed' : [...search.query].length < 2 ? 'too-short' : !current ? 'loading'
		: !current.candidates || hasMissingEntry(current.candidates) ? 'failed' : current.candidates.length ? 'matches' : 'empty';
	return Object.freeze({
		search: expanded ? search : null, expanded, focus: expanded ? 'input' : 'trigger', minimum: 2, status,
		candidates: rows(status === 'matches' ? current?.candidates ?? [] : []),
	});
}

export function reviewGrant(
	view: DriveView, picker: ReturnType<typeof grantPicker>, subject: Readonly<DriveACLSubject>,
	preset: DrivePreset, scope: 'self' | 'subtree',
) {
	if (view.data?.kind !== 'access' || picker.search?.target !== view.target || !picker.candidates.includes(subject) ||
		picker.candidates.some(row => row !== subject && row.kind === subject.kind && row.id === subject.id) ||
		(scope === 'subtree' && view.data.access.nodeKind === 'file') ||
		!subject.id.trim() || !view.data.access.presets.includes(preset) || !nodeAccessDrawer(view)?.canManage) return null;
	return Object.freeze({
		target: view.target, expectedEpoch: view.data.access.epoch, subjectKind: subject.kind, subjectId: subject.id,
		subjectLabel: subject.label, preset, scope,
	});
}

export function reviewRevoke(view: DriveView, grantId: string) {
	const drawer = nodeAccessDrawer(view);
	const matches = drawer?.grants.filter(g => g.grantId === grantId);
	if (!drawer || !matches || matches.length !== 1) return null;
	const grant = matches[0];
	if (!grant?.canRevoke || !grant.subjectId.trim() || !grantId.trim()) return null;
	return Object.freeze({
		target: view.target, nodeName: drawer.nodeName, grant, expectedEpoch: drawer.epoch,
	});
}

export function reviewInheritance(
	view: DriveView, requestedBreak: boolean, preview: Readonly<DriveInheritancePreview> | string,
) {
	if (view.data?.kind !== 'access' || !nodeAccessDrawer(view)?.canManage) return null;
	const a = view.data.access;
	if (typeof preview === 'string' || !sameNode(a, preview) || preview.epoch !== a.epoch ||
		preview.requestedBreak !== requestedBreak || preview.currentBreak !== a.inheritanceBroken ||
		preview.changed !== true || requestedBreak === a.inheritanceBroken ||
		![preview.affectedNodeCount, preview.affectedPrincipalCount].every(n => Number.isSafeInteger(n) && n >= 0)) {
		return Object.freeze({
			target: null, retry: requestedBreak, reason: typeof preview === 'string' ? preview : 'stale-preview',
		});
	}
	return Object.freeze({ target: view.target, nodeName: a.nodeName, impact: Object.freeze({ ...preview }) });
}

export function confirmAccessChange(
	view: DriveView, review: ReturnType<typeof reviewRevoke | typeof reviewInheritance | typeof reviewGrant>,
	decision: 'confirm' | 'cancel' | 'close',
) {
	return decision === 'confirm' && view.status === 'ready' && review?.target === view.target &&
		nodeAccessDrawer(view)?.canManage === true;
}

export function downloadRequest(view: DriveView, reason: string) {
	if (view.status !== 'ready' || view.data.kind !== 'access' ||
		view.target.kind !== 'access' || !view.target.userId.trim()) return null;
	const a = view.data.access;
	if (a.nodeKind !== 'file' || a.governanceEnabled !== true) return null;
	const trimmed = reason.trim();
	return Object.freeze({
		target: view.target, nodeName: a.nodeName, subjectKind: 'user', subjectId: view.target.userId,
		capabilities: Object.freeze(['download'] as const), propagation: 'self', durationMinutes: 60,
		reason: trimmed, error: [...trimmed].length < 8 ? 'reason-too-short' : null,
	});
}

export function downloadStatus(
	view: DriveView, draft: ReturnType<typeof downloadRequest>,
	preview: Readonly<{ draft: ReturnType<typeof downloadRequest>; requestable: boolean }>,
	receipt?: Readonly<{ draft: ReturnType<typeof downloadRequest>; requestId: string; status: 'pending' }>,
) {
	if (!draft || view.target !== draft.target || view.data?.kind !== 'access' || draft.error ||
		preview.draft !== draft || preview.requestable !== true) {
		return 'blocked';
	}
	return receipt?.draft === draft && receipt.requestId.trim() && receipt.status === 'pending'
		? 'requested' : 'ready-to-request';
}

/** Show only explicit link recipients. Independent direct and inherited grants stay in the drawer. */
export function shareRecipients(view: DriveView, current: ShareSnapshot, expected: ShareRef, now: number) {
	if (view.data?.kind !== 'access' || !sameNode(view.data.access, expected) || !nodeAccessDrawer(view)?.canManage) {
		return Object.freeze([]);
	}
	return Object.freeze(effectiveAudience(current, expected, now).entries.filter(row => row.source === 'link'));
}

export function selectAuditMember(view: DriveView, selected: Person) {
	if (view.status !== 'ready' || view.data.kind !== 'members' || !selected.email.trim() || !Number.isSafeInteger(selected.id) ||
		selected.id <= 0 || !view.data.rows.includes(selected) ||
		view.data.rows.some(row => row !== selected && row.id === selected.id)) return null;
	return startDriveRead({
		kind: 'audit', accountId: view.target.accountId, userId: selected.id, email: selected.email,
	});
}

export function auditStatus(view: DriveView) {
	if (view.data?.kind === 'members') return view.data.rows.length ? 'choose-member' : 'try-full-email';
	if (view.data?.kind === 'audit') return view.data.rows.length ? 'records' : 'no-records';
	return view.status;
}

/** The fallback is a server observation for this rule, never inferred from remaining rule counts. */
export function removalStatus(
	view: DriveView, canManage: boolean, decision: 'review' | 'cancel' | 'confirm',
	reread?: Readonly<{ target: DriveTarget; removed: boolean; effective: string | null }>,
) {
	if (view.status !== 'ready' || view.target.kind !== 'default' || view.data.kind !== 'default' ||
		canManage !== true || decision === 'cancel') return null;
	const fallback = view.data.fallback;
	const confirmed = decision === 'confirm';
	const verified = confirmed && reread?.target === view.target && reread.removed === true && reread.effective === fallback;
	return Object.freeze({
		rule: view.target, fallback, submit: confirmed && !reread,
		status: !confirmed ? 'review' : verified ? 'verified' : 'needs-reread',
	});
}

export function verifiedLock(view: DriveView, selection: Lock, canBreak: boolean, now: number) {
	if (canBreak !== true || !Number.isSafeInteger(now) || view.data?.kind !== 'locks' || !view.data.rows.includes(selection) ||
		view.data.rows.some(row => row !== selection && row.nodeId === selection.nodeId && row.holderId === selection.holderId) ||
		!Number.isSafeInteger(selection.nodeId) || selection.nodeId <= 0 ||
		!Number.isSafeInteger(selection.holderId) || selection.holderId <= 0 ||
		!(compareInstants(selection.acquiredAt, now) <= 0 && compareInstants(selection.expiresAt, now) > 0)) return null;
	return Object.freeze({ spaceId: view.data.spaceId, nodeId: selection.nodeId, holderId: selection.holderId });
}

type Operation =
	| Readonly<{ action: 'create-space' | 'create-folder' | 'upload'; name: string }>
	| Readonly<{ action: 'trash' | 'restore' | 'permanent-delete'; item: Item }>;
type Dialog = Readonly<{
	target: DriveTarget;
	action: Operation['action'];
	name: string;
	nodeId: string | null;
	irreversible: boolean;
	includesDescendants: boolean;
	status: 'review' | 'pending' | 'failed' | 'confirmed';
	error: string | null;
}>;

/** permitted includes the existing action-specific capability and retention decision. */
export function reviewOperation(view: DriveView, operation: Operation, permitted: boolean): Dialog | null {
	if (permitted !== true || view.status !== 'ready') return null;
	const { action } = operation;
	if ('item' in operation && 'name' in operation) return null;
	const item = 'item' in operation ? operation.item : null;
	const name = 'name' in operation ? operation.name : item?.name;
	if (typeof name !== 'string' || !name.trim()) return null;
	if (action === 'create-space') {
		if (item || view.data.kind !== 'spaces') return null;
	} else if (item) {
		if (action !== 'trash' && action !== 'restore' && action !== 'permanent-delete') return null;
		if (view.data.kind !== 'folder' && view.data.kind !== 'trash') return null;
		if ((action === 'trash') !== (view.data.kind === 'folder') ||
			!view.data.rows.includes(item) || !item.nodeId.trim() ||
			view.data.rows.some(row => row !== item && row.nodeId === item.nodeId)) return null;
	} else if ((action !== 'create-folder' && action !== 'upload') ||
		view.data.kind !== 'folder' || view.data.writable !== true) return null;
	return Object.freeze({
		target: view.target, action, name, nodeId: item?.nodeId ?? null,
		irreversible: action === 'permanent-delete', includesDescendants: item?.kind === 'folder',
		status: 'review', error: null,
	});
}

export function submitOperation(view: DriveView, dialog: Dialog, decision: 'confirm' | 'cancel'): Dialog | null {
	if (view.status !== 'ready' || dialog.target !== view.target || decision !== 'confirm' ||
		(dialog.status !== 'review' && dialog.status !== 'failed')) return null;
	return Object.freeze({ ...dialog, status: 'pending', error: null });
}

export function operationReceipt(
	view: DriveView, pending: Dialog, receipt: Readonly<{ request: Dialog; error: string | null }>,
): Dialog | null {
	if (view.status !== 'ready' || view.target !== pending.target || pending.status !== 'pending') return null;
	if (receipt.request !== pending) return pending;
	return Object.freeze({
		...pending, status: receipt.error === null ? 'confirmed' : 'failed', error: receipt.error,
	});
}
