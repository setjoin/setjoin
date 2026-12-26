// H02 (#1045). One approved synthetic cloud snapshot. No connector or write path.
export interface OneDriveSelection {
	readonly libraryId: string;
	readonly snapshotId: string;
	/** Exact manifest, including folders and tombstones. No subtree expansion. */
	readonly approvedObjectIds: readonly string[];
	readonly availableBytes: number;
	readonly maxVersions: number;
}

interface Version {
	readonly versionId: string;
	readonly digest: string | null;
	readonly bytes: number;
}

/** Already effective at the source. Keep each path's restrictions together. */
interface EffectivePermission {
	readonly principalId: string;
	readonly source: 'direct' | 'inherited';
	readonly external: boolean;
	readonly role: 'read' | 'edit' | 'owner';
	readonly canDownload: boolean;
}

interface SharingLink {
	readonly linkId: string;
	readonly audience: 'internal' | 'external' | 'anonymous' | 'unknown';
	readonly role: 'read' | 'edit';
	readonly canDownload: boolean;
}

export interface OneDriveItem {
	readonly libraryId: string;
	readonly objectId: string;
	readonly parentId: string | null;
	readonly name: string;
	readonly previousName: string | null;
	readonly kind: 'file' | 'folder' | 'unsupported';
	readonly deleted: boolean;
	readonly desktop: 'downloaded' | 'not-downloaded' | 'download-prohibited' | 'not-applicable';
	/** Newest first, including the current file. Folders have no content versions. */
	readonly versions: readonly Version[];
	readonly protection: 'clear' | 'protected' | 'unknown';
	readonly retention: 'clear' | 'conflict' | 'unknown';
	/** Null means unknown. An empty array confirms no effective entries. */
	readonly permissions: readonly EffectivePermission[] | null;
	readonly links: readonly SharingLink[] | null;
}

export interface OneDrivePage {
	readonly libraryId: string;
	readonly snapshotId: string;
	readonly cursor: string | null;
	readonly nextCursor: string | null;
	readonly items: readonly OneDriveItem[];
}

type Blocker =
	| 'unsupported' | 'deleted' | 'download-prohibited' | 'missing-content'
	| 'version-limit' | 'unknown-protection' | 'protected' | 'retention-conflict'
	| 'unknown-retention' | 'unknown-access' | 'external-principal' | 'external-link';

interface InventoryRow extends OneDriveItem {
	readonly path: string;
	readonly versionDepth: number;
	readonly blockers: readonly Blocker[];
}

interface PageStep {
	readonly next: string | null;
	readonly ids: readonly string[];
}

const posture = Object.freeze({
	enabled: false,
	liveScan: 'pending',
	comparison: 'pending',
	targetWrites: false,
	blocked: true,
} as const);

type Rejection =
	| 'invalid-selection' | 'outside-scope' | 'invalid-page' | 'conflicting-retry'
	| 'conflicting-object' | 'invalid-item' | 'invalid-hierarchy' | 'unsafe-total';

function reject(reason: Rejection) {
	return Object.freeze({ ...posture, status: 'rejected' as const, reason });
}

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9._!-]+$/.test(value);
}

function validName(value: string): boolean {
	return value.trim() !== '' && value !== '.' && value !== '..' &&
		!/[\\/\p{Cc}\p{Cf}]/u.test(value);
}

function validBytes(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

// Project only the synthetic fields. Fixed field order also makes replay comparison
// independent of input property order. Never carry a sharing URL into the report.
function snapshot(item: OneDriveItem): OneDriveItem | null {
	const { libraryId, objectId, parentId, name, previousName, kind, deleted, desktop,
		protection, retention, versions, permissions, links } = item;
	if (!validName(name) || (previousName !== null && !validName(previousName)) ||
		(kind === 'folder' && versions.length !== 0) ||
		new Set(versions.map(v => v.versionId)).size !== versions.length ||
		versions.some(v => !validId(v.versionId) || !validBytes(v.bytes) ||
			(v.digest !== null && !validId(v.digest))) ||
		permissions?.some(p => !validId(p.principalId)) ||
		links?.some(link => !validId(link.linkId))) return null;

	return Object.freeze({
		libraryId, objectId, parentId, name, previousName, kind, deleted, desktop,
		protection, retention,
		versions: Object.freeze(versions.map(({ versionId, bytes, digest }) =>
			Object.freeze({ versionId, bytes, digest }))),
		permissions: permissions === null ? null : Object.freeze(permissions.map(
			({ principalId, source, external, role, canDownload }) =>
				Object.freeze({ principalId, source, external, role, canDownload })
		)),
		links: links === null ? null : Object.freeze(links.map(
			({ linkId, audience, role, canDownload }) =>
				Object.freeze({ linkId, audience, role, canDownload })
		)),
	});
}

function pathFor(item: OneDriveItem, objects: ReadonlyMap<string, OneDriveItem>): string | null {
	const names = [item.name];
	const visited = new Set([item.objectId]);
	let parentId = item.parentId;
	while (parentId !== null) {
		const parent = objects.get(parentId);
		if (!parent || parent.kind !== 'folder' || visited.has(parentId) ||
			(parent.deleted && !item.deleted)) return null;
		visited.add(parentId);
		names.push(parent.name);
		parentId = parent.parentId;
	}
	return '/' + names.reverse().join('/');
}

function blockersFor(item: OneDriveItem, maxVersions: number): readonly Blocker[] {
	const issues: Blocker[] = [];
	if (item.kind === 'unsupported') issues.push('unsupported');
	if (item.deleted) issues.push('deleted');
	if (item.desktop === 'download-prohibited') issues.push('download-prohibited');
	if (item.kind === 'file' && !item.deleted &&
		(!item.versions.length || item.versions.some(v => v.digest === null))) {
		issues.push('missing-content');
	}
	if (item.versions.length > maxVersions) issues.push('version-limit');
	if (item.protection === 'unknown') issues.push('unknown-protection');
	if (item.protection === 'protected') issues.push('protected');
	if (item.retention === 'conflict') issues.push('retention-conflict');
	if (item.retention === 'unknown') issues.push('unknown-retention');
	if (item.permissions === null || item.links === null ||
		item.links.some(link => link.audience === 'unknown')) issues.push('unknown-access');
	if (item.permissions?.some(p => p.external)) issues.push('external-principal');
	if (item.links?.some(link => link.audience === 'external' || link.audience === 'anonymous')) {
		issues.push('external-link');
	}
	return Object.freeze(issues);
}

/** Supply successful pages in any arrival order, including retries. Null starts
 * the chain and a null nextCursor ends it. Never publish partial totals. */
export function assessOneDrivePreflightRisk(
	selection: OneDriveSelection,
	pages: readonly OneDrivePage[],
) {
	const { libraryId, snapshotId, approvedObjectIds, availableBytes, maxVersions } = selection;
	const approved = new Set(approvedObjectIds);
	if (!validId(libraryId) || !validId(snapshotId) || !approved.size ||
		approved.size !== approvedObjectIds.length || !approvedObjectIds.every(validId) ||
		!validBytes(availableBytes) || !Number.isSafeInteger(maxVersions) || maxVersions < 1) {
		return reject('invalid-selection');
	}

	const objects = new Map<string, OneDriveItem>();
	const chain = new Map<string | null, PageStep>();
	for (const page of pages) {
		if (page.libraryId !== libraryId || page.snapshotId !== snapshotId) return reject('outside-scope');
		const { cursor, nextCursor, items } = page;
		if ((cursor !== null && !validId(cursor)) || (nextCursor !== null && !validId(nextCursor))) {
			return reject('invalid-page');
		}
		for (const item of items) {
			if (item.libraryId !== libraryId || !approved.has(item.objectId) ||
				(item.parentId !== null && !approved.has(item.parentId))) return reject('outside-scope');
			const copy = snapshot(item);
			if (!copy) return reject('invalid-item');
			const existing = objects.get(item.objectId);
			if (existing && JSON.stringify(existing) !== JSON.stringify(copy)) {
				return reject('conflicting-object');
			}
			objects.set(item.objectId, copy);
		}
		const prior = chain.get(cursor);
		const ids = items.map(item => item.objectId);
		if (prior && (prior.next !== nextCursor || prior.ids.length !== ids.length ||
			prior.ids.some((id, index) => id !== ids[index]))) return reject('conflicting-retry');
		chain.set(cursor, { next: nextCursor, ids });
	}

	let cursor: string | null = null;
	const seen = new Set<string | null>();
	do {
		if (seen.has(cursor)) return reject('invalid-page');
		seen.add(cursor);
		const page: PageStep | undefined = chain.get(cursor);
		if (!page) return Object.freeze({ ...posture, status: 'incomplete' as const, retryCursor: cursor });
		cursor = page.next;
	} while (cursor !== null);
	if (seen.size !== chain.size) return reject('invalid-page');
	if (objects.size !== approved.size) {
		const missing = approvedObjectIds.filter(id => !objects.has(id));
		return Object.freeze({ ...posture, status: 'missing-objects' as const, missing: Object.freeze(missing) });
	}

	// Count all observed live content, even if blocked or absent on the desktop.
	// Retained tombstones stay visible but do not consume proposed target space.
	const rows: InventoryRow[] = [];
	let currentBytes = 0;
	let historyBytes = 0;
	let maxObservedVersionDepth = 0;
	let sizesKnown = true;
	for (const id of approvedObjectIds) {
		const item = objects.get(id);
		if (!item) return reject('invalid-item');
		const path = pathFor(item, objects);
		if (path === null) return reject('invalid-hierarchy');
		const versionDepth = item.versions.length;
		if (!item.deleted) {
			if (item.kind !== 'folder' && versionDepth === 0) sizesKnown = false;
			maxObservedVersionDepth = Math.max(maxObservedVersionDepth, versionDepth);
			for (const [index, version] of item.versions.entries()) {
				if (index === 0) currentBytes += version.bytes;
				else historyBytes += version.bytes;
			}
		}
		rows.push(Object.freeze({ ...item, path, versionDepth, blockers: blockersFor(item, maxVersions) }));
	}
	const knownBytes = currentBytes + historyBytes;
	if (!Number.isSafeInteger(knownBytes)) return reject('unsafe-total');
	const requiredBytes = sizesKnown ? knownBytes : null;
	const shortfallBytes = sizesKnown ? Math.max(0, knownBytes - availableBytes) : null;
	const affected = (reason: Blocker) =>
		Object.freeze(rows.filter(row => row.blockers.includes(reason)).map(row => row.objectId));
	return Object.freeze({
		...posture,
		status: 'assessed' as const,
		libraryId, snapshotId,
		rows: Object.freeze(rows),
		capacity: Object.freeze({ currentBytes, historyBytes, requiredBytes, availableBytes, shortfallBytes }),
		maxObservedVersionDepth, maxVersions,
		unknownProtection: affected('unknown-protection'),
		externalLinks: affected('external-link'),
		retentionConflicts: affected('retention-conflict'),
		blocked: shortfallBytes !== 0 || rows.some(row => row.blockers.length > 0),
	});
}
