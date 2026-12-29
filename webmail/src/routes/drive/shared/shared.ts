import type { DriveNodeMeta, DriveQuickViewItem } from '$lib/drive/api';
import { projectDiscoveryView, type DiscoveryNode } from '$lib/drive/discoveryViews';
import {
	effectiveAudience, reissueShareLink, type ShareRef, type ShareSnapshot
} from '$lib/drive/shareAudience';

export const filters = ['shared', 'shares', 'recent', 'starred'] as const;
export type Filter = typeof filters[number];
export const driveSharing = Symbol('driveSharing');

export interface Scope {
	readonly accountId: string;
	readonly authGeneration: number;
	readonly discoveryRevision: number;
}

export interface SharedNode extends DiscoveryNode {
	/** Public describes who can open the link. Delivery still requires named recipients. */
	readonly sharing?: {
		readonly audience: 'named' | 'public';
		readonly expected: ShareRef;
		readonly current: ShareSnapshot;
	};
}

/** The host publishes a new snapshot on permission or link changes. Owner IDs
 * use authIdentity. The service must reauthorize and atomically check the
 * reviewed revision, rotate it and acknowledge delivery of that exact link. */
export interface SharedSnapshot extends Scope {
	readonly nodes: readonly SharedNode[];
	readonly resend?: (expected: ShareRef, signal: AbortSignal) => Promise<ShareRef>;
}

export function inScope(scope: Scope, snapshot: SharedSnapshot): boolean {
	return scope.accountId === snapshot.accountId && scope.authGeneration === snapshot.authGeneration
		&& scope.discoveryRevision === snapshot.discoveryRevision;
}

type SharedView = 'shared' | 'shares';

export function quickReferences(view: SharedView, rows: readonly DriveQuickViewItem[]) {
	return rows.filter(row => row.kind === (view === 'shared' ? 'shared' : 'share')
		&& [row.spaceId, row.nodeId].every(id => Number.isSafeInteger(Number(id))
			&& Number(id) > 0 && String(Number(id)) === id));
}

// Quick views are references only. Never infer recipients, stars or open times
// from an ACL grant, or display names from a previous permission snapshot.
export function resolveQuickView(
	accountId: string, view: SharedView, refs: readonly DriveQuickViewItem[], metadata: readonly DriveNodeMeta[]
): SharedNode[] {
	const candidates = quickReferences(view, refs);
	const matches = metadata.filter(node => candidates.some(ref => ref.nodeId === String(node.nodeId)
		&& ref.spaceId === String(node.spaceId) && ref.nodeKind === node.kind));
	const observations = Object.groupBy(matches, keyOf);
	return matches.filter(node => observations[keyOf(node)]?.length === 1
		&& Array.isArray(node.capabilities)
		&& (view !== 'shares' || node.capabilities.includes('manage_acl'))).map(node => ({
		accountId, nodeId: node.nodeId, spaceId: node.spaceId, parentId: node.parentId,
		name: node.name, kind: node.kind, deletedAt: node.deletedAt, traverseOnly: node.traverseOnly,
		headVersionId: node.headVersionId, capabilities: node.capabilities,
		sharedWithMe: view === 'shared', sharedByMe: view === 'shares',
		lastOpenedAtMs: null, favorite: false
	}));
}

function reviewLink(node: SharedNode, now: number) {
	const sharing = node.sharing;
	if (!sharing || !node.capabilities.includes('manage_acl')) return null;
	const { current, expected, audience } = sharing;
	if (expected?.spaceId !== String(node.spaceId) || expected.nodeId !== String(node.nodeId)
		|| current?.owner?.id !== node.accountId || (audience !== 'named' && audience !== 'public')) return null;

	const { linkStatus, linkExpiresAt, entries } = effectiveAudience(current, expected, now);
	if (linkStatus === 'revoked' || linkStatus === 'expired') return { status: linkStatus } as const;
	const blocked = { status: 'unverified', audience } as const;
	if (linkStatus !== 'active' || !current.link || linkExpiresAt === null
		|| linkExpiresAt > 8_640_000_000_000_000) return blocked;

	// An active subset is insufficient. Resending the original terms must fit
	// both the owner's current ceiling and the reviewed link in full.
	const owner = { kind: 'member', id: node.accountId, verified: true } as const;
	if (!reissueShareLink(current, expected, owner, current.link, now).ok) return blocked;
	const recipients = entries.filter(entry => entry.source === 'link');
	return {
		status: 'active', audience, ref: {
			spaceId: expected.spaceId, nodeId: expected.nodeId, linkId: expected.linkId, revision: expected.revision
		}, expiresAt: linkExpiresAt,
		recipients, external: recipients.some(entry => entry.kind === 'external'),
		canDownload: current.link.canDownload, canEdit: current.link.canEdit
	} as const;
}

const keyOf = (node: Pick<SharedNode, 'spaceId' | 'nodeId'>) => `${node.spaceId}:${node.nodeId}`;

export function projectRows(scope: Scope, snapshot: SharedSnapshot, filter: Filter, now: number) {
	if (!inScope(scope, snapshot)) return [];
	const nodes = new Map<string, SharedNode | null>();
	for (const node of snapshot.nodes) {
		if (node.accountId !== scope.accountId) continue;
		const key = keyOf(node);
		// Conflicting observations cannot establish current access.
		nodes.set(key, nodes.has(key) ? null : node);
	}
	const page = projectDiscoveryView({
		accountId: scope.accountId, references: snapshot.nodes, readLive: ref => nodes.get(keyOf(ref))
	}, { view: filter === 'starred' ? 'favorites' : filter, limit: Number.MAX_SAFE_INTEGER });

	return page.items.map(item => {
		const key = keyOf(item);
		const node = nodes.get(key);
		return {
			key, accountId: scope.accountId, authGeneration: scope.authGeneration,
			discoveryRevision: scope.discoveryRevision, filter, name: item.name, kind: item.kind,
			link: node ? reviewLink(node, now) : null
		};
	});
}

export type Row = ReturnType<typeof projectRows>[number];
export type ActiveLink = Extract<Row['link'], { status: 'active' }>;

/** Repeat the projection at click time, including if an expiry timer was delayed. */
export function confirmedResend(
	scope: Scope, snapshot: SharedSnapshot, filter: Filter, reviewed: Row, confirmed: boolean, now: number
): ShareRef | null {
	if (confirmed !== true || reviewed.link?.status !== 'active' || !snapshot.resend) return null;
	const live = projectRows(scope, snapshot, filter, now).find(row => row.key === reviewed.key);
	if (live?.link?.status !== 'active' || JSON.stringify(live) !== JSON.stringify(reviewed)) return null;
	return live.link.ref;
}

export function matchesReceipt(expected: ShareRef, receipt: ShareRef): boolean {
	return receipt?.spaceId === expected.spaceId && receipt.nodeId === expected.nodeId
		&& receipt.linkId === expected.linkId && receipt.revision === expected.revision + 1;
}
