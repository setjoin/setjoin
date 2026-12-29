// reconcile.ts — pure, fail-closed offline-restart reconciliation engine for
// the desktop Drive mirror (#1039 / F02). Candidate module: like
// `rootSelection.ts`, it deliberately contains NO filesystem, Electron, Node,
// Svelte or network imports. A native probe hands over immutable observations
// (identity, local scan, persisted mapping, remote cursor change feed and
// remote listing) and this module turns them into a deterministic plan.
//
// Contract and safety invariants:
//
// 1. **Identity and scope isolation.** Every run binds strictly to
//    `(accountId, spaceId, syncRootId, sourceOrigin)`. Missing, malformed or
//    contradictory identity fields (including an optional `RootBinding` from
//    `rootSelection.ts`) halt the run fail-closed with no actions.
// 2. **Offline local rescan.** Each run always performs an active local scan
//    and validates the remote cursor; it never waits for a new watch/FS event.
//    Untracked additions, content/mtime/size modifications, case/rename moves
//    and confirmed missing local entries are detected across client restarts.
// 3. **Remote cursor and mapping rebuild.** The remote change cursor is
//    validated before advancing. `cursor-expired` / `resync-required` /
//    `cursor-unavailable` responses trigger a mapping rebuild from the remote
//    listing: same-path/same-content rebinds are adopted, untracked local
//    additions are never dropped and missing responses never fabricate
//    deletes.
// 4. **Conflicts are explicit.** `local_modified_remote_modified`,
//    `local_deleted_remote_modified` and `local_modified_remote_deleted` (plus
//    addition/collision classes) are surfaced without silent overwrite.
// 5. **Fail-closed safety invariants (critical):**
//    - Disk read errors (`EACCES`/`EPERM`/`EBUSY`/locked/IO/unreadable dir)
//      are NEVER emitted as deletions. Affected entries are marked
//      `blocked_unreadable` (or `deferred`), their last-known mapping is
//      preserved and remote delete propagation is blocked.
//    - An empty local scan while the baseline or remote side still has tracked
//      entries halts the whole run with an explicit `empty_root_guard`
//      diagnostic; no remote mass-delete is ever planned.
//    - A partial/truncated remote listing never emits deletions (or local
//      removals) for omitted nodes.
// 6. **Sync never grants download permission.** Remote materialization
//    actions require an explicit server capability (`download` for files,
//    `read_metadata` for folders). Missing/unknown capabilities are excluded
//    and deferred; the decision always reports `grantsDownloadPermission:
//    false`.
//
// `reconcileOfflineRestart` is pure and total: it never throws for malformed
// policy input and never mutates its arguments. Applying actions and
// persisting the returned mapping are the caller's job.

import {
	canonicalStableId,
	isReservedRootEntryName,
	isSafeWindowsSegment,
	normalizeServerOrigin,
	type NodeSnapshot,
	type RootBinding,
} from './rootSelection.js';
import type { DriveChange, DriveOp } from './types.js';

/** Schema tag included in canonical identity keys and decisions. */
export const RECONCILE_SCHEMA = 'setjoin.drive-reconcile/1' as const;

/** Local filesystem read/access error codes that must never become deletes.
 *  Every scan issue is treated fail-closed regardless of code; the list names
 *  the common OS/lock failure modes for callers and tests. */
export const LOCAL_READ_ERROR_CODES: readonly string[] = Object.freeze([
	'EACCES',
	'EPERM',
	'EBUSY',
	'ETXTBSY',
	'EAGAIN',
	'EIO',
	'ELOCKED',
	'LOCKED',
	'UNREADABLE',
]);

const LOCAL_READ_ERROR_CODE_SET: ReadonlySet<string> = new Set(LOCAL_READ_ERROR_CODES);

/** True when `code` is one of the documented local read/lock error codes. */
export function isLocalReadErrorCode(code: string): boolean {
	return typeof code === 'string' && LOCAL_READ_ERROR_CODE_SET.has(code.toUpperCase());
}

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/i;
const MAX_REL_PATH_LENGTH = 32767;
const MAX_CURSOR_LENGTH = 4096;

const DRIVE_OPS: ReadonlySet<DriveOp> = new Set<DriveOp>([
	'create',
	'update',
	'move',
	'rename',
	'trash',
	'restore',
	'destroy',
	'member',
	'space',
]);

const LIVE_CHANGE_OPS: ReadonlySet<DriveOp> = new Set<DriveOp>([
	'create',
	'update',
	'move',
	'rename',
	'restore',
]);

// Ops that carry node existence/content/location lifecycle information for a
// node. Membership/space audit rows must never mask a pending delete/restore
// in `latestOpByNode`.
const LIFECYCLE_CHANGE_OPS: ReadonlySet<DriveOp> = new Set<DriveOp>([
	'create',
	'update',
	'move',
	'rename',
	'trash',
	'restore',
	'destroy',
]);

// ── identity ────────────────────────────────────────────────────────────────

export interface ReconcileIdentityInput {
	accountId?: string | number | null;
	spaceId?: string | number | null;
	syncRootId?: string | number | null;
	sourceOrigin?: string | null;
	/** Optional root-selection binding (`rootSelection.ts`); when present it
	 *  must agree with every identity field and name the same space object. */
	rootBinding?: RootBinding | null;
}

export interface CanonicalReconcileIdentity {
	schema: typeof RECONCILE_SCHEMA;
	accountId: string;
	spaceId: string;
	syncRootId: string;
	sourceOrigin: string;
}

export type IdentityValidation =
	| { ok: true; identity: CanonicalReconcileIdentity }
	| { ok: false; code: 'invalid_identity' | 'identity_mismatch'; detail: string };

export type IdentityBlockerCode = 'invalid_identity' | 'identity_mismatch';

/** Deterministic unambiguous key for one reconciliation scope. */
export function reconcileIdentityKey(identity: CanonicalReconcileIdentity): string {
	return JSON.stringify([
		'setjoin.drive-reconcile.identity/1',
		identity.sourceOrigin,
		identity.accountId,
		identity.spaceId,
		identity.syncRootId,
	]);
}

/** Validate and canonicalize untrusted identity input. Fail-closed: any
 *  missing/malformed field or any disagreement with `rootBinding` refuses the
 *  identity. */
export function canonicalizeReconcileIdentity(input: unknown): IdentityValidation {
	if (!isRecord(input)) {
		return { ok: false, code: 'invalid_identity', detail: 'reconcile identity must be an object' };
	}
	const accountId = canonicalStableId(input.accountId as string | number | null | undefined);
	const spaceId = canonicalStableId(input.spaceId as string | number | null | undefined);
	const syncRootId = canonicalStableId(input.syncRootId as string | number | null | undefined);
	const sourceOrigin =
		typeof input.sourceOrigin === 'string' ? normalizeServerOrigin(input.sourceOrigin) : null;
	if (accountId === null || spaceId === null || syncRootId === null || sourceOrigin === null) {
		return {
			ok: false,
			code: 'invalid_identity',
			detail:
				'accountId, spaceId, syncRootId and sourceOrigin must all be canonical stable identity fields',
		};
	}

	const rawBinding: unknown = input.rootBinding;
	if (rawBinding !== undefined && rawBinding !== null) {
		if (!isRecord(rawBinding)) {
			return { ok: false, code: 'invalid_identity', detail: 'rootBinding is not an object' };
		}
		const bindingOrigin =
			typeof rawBinding.serverOrigin === 'string'
				? normalizeServerOrigin(rawBinding.serverOrigin)
				: null;
		const bindingAccount = canonicalStableId(
			rawBinding.accountId as string | number | null | undefined,
		);
		const bindingSpace = canonicalStableId(rawBinding.spaceId as string | number | null | undefined);
		const rootObject: unknown = rawBinding.rootObject;
		if (
			bindingOrigin === null ||
			bindingAccount === null ||
			bindingSpace === null ||
			!isRecord(rootObject)
		) {
			return {
				ok: false,
				code: 'invalid_identity',
				detail: 'rootBinding is not a canonical root identity',
			};
		}
		if (rootObject.kind !== 'space') {
			return {
				ok: false,
				code: 'identity_mismatch',
				detail: 'rootBinding must name a space root object',
			};
		}
		const objectId = canonicalStableId(rootObject.id as string | number | null | undefined);
		if (objectId === null) {
			return {
				ok: false,
				code: 'invalid_identity',
				detail: 'rootBinding rootObject.id is not canonical',
			};
		}
		if (
			bindingOrigin !== sourceOrigin ||
			bindingAccount !== accountId ||
			bindingSpace !== spaceId ||
			objectId !== spaceId
		) {
			return {
				ok: false,
				code: 'identity_mismatch',
				detail:
					'rootBinding disagrees with the reconciliation identity (sourceOrigin/accountId/spaceId/rootObject)',
			};
		}
	}

	return {
		ok: true,
		identity: { schema: RECONCILE_SCHEMA, accountId, spaceId, syncRootId, sourceOrigin },
	};
}

// ── local scan and baseline ────────────────────────────────────────────────

export interface LocalScanEntry {
	/** POSIX-separated path relative to the sync root. */
	relPath: string;
	kind: 'file' | 'folder';
	sizeBytes?: number | null;
	mtimeMs?: number | null;
	contentSha256?: string | null;
}

export interface LocalScanIssue {
	/** Relative path of the unreadable/locked item, or `''` for the root. */
	relPath: string;
	/** OS error code (`EACCES`, `EPERM`, `EBUSY`, `EIO`, `LOCKED`, ...). */
	code: string;
	kind?: 'file' | 'folder';
	message?: string;
}

export interface LocalScanObservation {
	entries?: readonly LocalScanEntry[] | null;
	issues?: readonly LocalScanIssue[] | null;
	/** True only when the scanner traversed the entire root without omission
	 *  or truncation. Missing/non-boolean is treated as incomplete. */
	complete?: boolean;
}

/** Persisted local-to-remote mapping for one synced item. */
export interface TrackedEntry {
	relPath: string;
	nodeId: number;
	kind: 'file' | 'folder';
	headVersionId?: number | null;
	contentSha256?: string | null;
	sizeBytes?: number | null;
	mtimeMs?: number | null;
}

export interface ReconcileBaseline {
	entries?: readonly TrackedEntry[] | null;
	/** True when a previous reconciliation baseline had at least one entry. */
	wasNonEmpty?: boolean;
	/** True when a previous baseline completed for this root. */
	initialized?: boolean;
}

// ── remote observations ────────────────────────────────────────────────────

export interface RemoteChangeFeedOk {
	status: 'ok';
	changes: readonly DriveChange[];
	nextCursor: string;
}

export interface RemoteChangeFeedResync {
	status: 'cursor-expired' | 'resync-required' | 'cursor-unavailable';
	reason?: string;
	/** Optional fresh cursor returned with a resync; validated when present. */
	nextCursor?: string | null;
}

export type RemoteChangeFeed = RemoteChangeFeedOk | RemoteChangeFeedResync;

export interface RemoteListingObservation {
	nodes: readonly NodeSnapshot[];
	/** True only when the complete space listing (all pages) was returned. */
	complete: boolean;
	epoch?: string | null;
}

export interface RemoteObservation {
	/** Persisted remote change cursor for this scope; null/undefined on first sync. */
	cursor?: string | null;
	changeFeed?: RemoteChangeFeed | null;
	listing?: RemoteListingObservation | null;
}

export interface StartupObservation {
	trigger?: 'startup' | 'resume' | 'manual';
	/** Watch/FS events observed at startup; never required to be complete. */
	watchEvents?: readonly unknown[] | null;
	/** True when the caller knows watch/FS events were dropped or lost. */
	eventsDropped?: boolean;
}

export interface ReconcileRequest {
	identity?: ReconcileIdentityInput | null;
	localScan?: LocalScanObservation | null;
	baseline?: ReconcileBaseline | null;
	remote?: RemoteObservation | null;
	startup?: StartupObservation | null;
}

// ── decision types ─────────────────────────────────────────────────────────

export type ReconcileAction =
	| {
			kind: 'upload_new';
			relPath: string;
			entryKind: 'file' | 'folder';
			contentSha256: string | null;
			sizeBytes: number | null;
	  }
	| {
			kind: 'upload_modified';
			relPath: string;
			nodeId: number;
			contentSha256: string | null;
			sizeBytes: number | null;
	  }
	| { kind: 'move_rename'; nodeId: number; fromRelPath: string; toRelPath: string }
	| { kind: 'propagate_local_delete'; nodeId: number; relPath: string }
	| {
			kind: 'download_remote_new';
			nodeId: number;
			relPath: string;
			entryKind: 'file' | 'folder';
			headVersionId: number | null;
			contentSha256: string | null;
			sizeBytes: number | null;
	  }
	| {
			kind: 'download_remote_modified';
			nodeId: number;
			relPath: string;
			previousRelPath: string;
			headVersionId: number;
			contentSha256: string;
			sizeBytes: number;
	  }
	| {
			kind: 'apply_remote_move';
			nodeId: number;
			fromRelPath: string;
			toRelPath: string;
			entryKind: 'file' | 'folder';
	  }
	| { kind: 'apply_remote_delete'; nodeId: number; relPath: string }
	| { kind: 'rebuild_mapping'; nodeId: number; relPath: string; entryKind: 'file' | 'folder' };

export type ReconcileConflictKind =
	| 'local_modified_remote_modified'
	| 'local_deleted_remote_modified'
	| 'local_modified_remote_deleted'
	| 'local_added_remote_added'
	| 'local_added_remote_existing'
	| 'path_collision';

export interface ReconcileConflict {
	kind: ReconcileConflictKind;
	relPath: string;
	nodeId?: number;
	remotePath?: string;
	detail: string;
}

export type ReconcileBlockedStatus = 'blocked_unreadable' | 'deferred';

export interface ReconcileBlockedEntry {
	status: ReconcileBlockedStatus;
	relPath: string;
	nodeId?: number;
	code: string;
	detail: string;
}

export type ReconcileExcludedReason =
	| 'deleted'
	| 'traverse_only'
	| 'download_not_granted'
	| 'capabilities_unconfirmed'
	| 'content_unconfirmed'
	| 'size_unconfirmed'
	| 'unsafe_local_name'
	| 'reserved_local_name';

export interface ReconcileExcludedEntry {
	nodeId?: number;
	relPath: string;
	reason: ReconcileExcludedReason;
	detail?: string;
}

export type ReconcileDiagnosticCode =
	| 'invalid_identity'
	| 'identity_mismatch'
	| 'invalid_request'
	| 'scan_integrity'
	| 'mapping_integrity'
	| 'remote_snapshot_integrity'
	| 'remote_scope_mismatch'
	| 'invalid_change_feed'
	| 'invalid_cursor'
	| 'remote_partial_listing'
	| 'cursor_resync_rebuild'
	| 'empty_root_guard'
	| 'blocked_unreadable'
	| 'deferred'
	| 'ambiguous_move'
	| 'mapping_rebuilt'
	| 'download_not_granted'
	| 'reserved_local_name'
	| 'unsafe_local_name'
	| 'content_unconfirmed';

export interface ReconcileDiagnostic {
	code: ReconcileDiagnosticCode;
	detail: string;
	relPath?: string;
	nodeId?: number;
	errno?: string;
}

export type CursorAction = 'advanced' | 'unchanged' | 'rebuild' | 'halted';

export interface RemoteCursorAdvance {
	previous: string | null;
	next: string | null;
	advanced: boolean;
	action: CursorAction;
}

export interface ReconcileDecision {
	/** True when identity/observations are valid and the run was not halted.
	 *  Safe to apply `actions`; conflicts/blocked/excluded still need review. */
	ok: boolean;
	/** True when the run halted fail-closed (invalid identity/observations or
	 *  the empty-root guard); `actions` is always empty when halted. */
	halted: boolean;
	identity: CanonicalReconcileIdentity | null;
	scopeKey: string | null;
	cursor: RemoteCursorAdvance;
	/** True when the remote feed required a resync/mapping rebuild. */
	resyncRequired: boolean;
	/** Proposed mapping to persist once `actions` have been applied. Blocked /
	 *  deferred / conflicting entries preserve their last-known mapping; new
	 *  adopted/rebound/downloaded entries are included. */
	mapping: readonly TrackedEntry[];
	actions: readonly ReconcileAction[];
	conflicts: readonly ReconcileConflict[];
	blocked: readonly ReconcileBlockedEntry[];
	excluded: readonly ReconcileExcludedEntry[];
	diagnostics: readonly ReconcileDiagnostic[];
	/** Always true: a startup reconciliation actively rescans local + remote
	 *  state and never waits for a new watch/FS event trigger. */
	proactive: true;
	trigger: 'startup' | 'resume' | 'manual';
	/** True when the caller reported dropped watch events; the active rescan
	 *  still covers the gap. */
	watchGapCovered: boolean;
	/** Sync never grants download permission; remote materialization requires
	 *  an explicit server capability. Always false. */
	grantsDownloadPermission: false;
}

// ── small pure helpers ─────────────────────────────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function formatUntrustedValue(value: unknown): string {
	if (value === null) return 'null';
	if (value === undefined) return 'undefined';
	switch (typeof value) {
		case 'string':
			return JSON.stringify(value);
		case 'number':
		case 'boolean':
		case 'bigint':
			return String(value);
		default:
			return `<${typeof value}>`;
	}
}

function hasControlCharacter(value: string): boolean {
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		if (code < 0x20 || code === 0x7f) return true;
	}
	return false;
}

/** Exact 1-to-1 case folding for Windows comparison keys (mirrors
 *  `rootSelection.ts`): multi-code-point expansions are never applied. */
function foldWindowsCase(value: string): string {
	let folded = '';
	for (let i = 0; i < value.length; i++) {
		const unit = value[i];
		const upper = unit.toUpperCase();
		if (upper.length !== 1) {
			folded += unit;
			continue;
		}
		const lower = upper.toLowerCase();
		folded += lower.length === 1 ? lower : unit;
	}
	return folded;
}

function validSha(value: unknown): value is string {
	return typeof value === 'string' && SHA256_HEX_PATTERN.test(value);
}

function isValidRelPath(value: unknown): value is string {
	if (typeof value !== 'string' || value.length === 0 || value.length > MAX_REL_PATH_LENGTH) {
		return false;
	}
	if (value.includes('\\') || value.includes('\u0000')) return false;
	if (value.startsWith('/') || value.endsWith('/')) return false;
	const segments = value.split('/');
	for (const segment of segments) {
		if (!isSafeWindowsSegment(segment)) return false;
	}
	return true;
}

function relPathHasReservedSegment(relPath: string): boolean {
	return relPath.split('/').some((segment) => isReservedRootEntryName(segment));
}

function relPathHasUnsafeSegment(relPath: string): boolean {
	return relPath.split('/').some((segment) => !isSafeWindowsSegment(segment));
}

function isValidCursor(value: unknown): value is string {
	return (
		typeof value === 'string' &&
		value.length > 0 &&
		value.length <= MAX_CURSOR_LENGTH &&
		value === value.trim() &&
		!hasControlCharacter(value)
	);
}

function normalizedSize(value: unknown): number | null | undefined {
	if (value === undefined || value === null) return null;
	if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
	return undefined;
}

function normalizedMtime(value: unknown): number | null | undefined {
	if (value === undefined || value === null) return null;
	if (typeof value === 'number' && Number.isFinite(value)) return value;
	return undefined;
}

function normalizedSha(value: unknown): string | null | undefined {
	if (value === undefined || value === null) return null;
	if (validSha(value)) return value.toLowerCase();
	return undefined;
}

function normalizedHeadVersion(value: unknown): number | null | undefined {
	if (value === undefined || value === null) return null;
	if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return value;
	return undefined;
}

// ── normalized internal shapes ─────────────────────────────────────────────

interface NormalizedScanEntry {
	relPath: string;
	key: string;
	kind: 'file' | 'folder';
	sizeBytes: number | null;
	mtimeMs: number | null;
	contentSha256: string | null;
}

interface NormalizedScanIssue {
	relPath: string;
	/** Folded path key, or null when the issue covers the whole root. */
	key: string | null;
	code: string;
	detail: string;
}

interface NormalizedBaselineEntry extends TrackedEntry {
	key: string;
	headVersionId: number | null;
	contentSha256: string | null;
	sizeBytes: number | null;
	mtimeMs: number | null;
}

interface NormalizedRemoteNode {
	node: NodeSnapshot;
	nodeId: number;
	relPath: string | null;
	key: string | null;
	usable: boolean;
	/** Deleted explicitly (deletedAt on self/ancestor) or by change op. */
	effectiveDeleted: boolean;
	traverseOnly: boolean;
	capabilities: readonly string[] | null;
	reservedName: boolean;
	unsafeName: boolean;
}

interface ParsedFeed {
	ok: true;
	resyncRequired: boolean;
	changes: readonly DriveChange[];
	latestOpByNode: Map<number, { op: DriveOp; seq: number }>;
	previousCursor: string | null;
	nextCursor: string | null;
	cursorAction: CursorAction;
	advanced: boolean;
}

interface FeedError {
	ok: false;
	code: 'invalid_cursor' | 'invalid_change_feed';
	detail: string;
	previousCursor: string | null;
}

type LocalState =
	| { kind: 'blocked_read'; issues: NormalizedScanIssue[] }
	| { kind: 'deferred'; code: string; detail: string }
	| { kind: 'unchanged'; observed: NormalizedScanEntry; caseRenamed: boolean }
	| { kind: 'modified'; observed: NormalizedScanEntry; caseRenamed: boolean }
	| { kind: 'moved'; observed: NormalizedScanEntry; toRelPath: string; toKey: string }
	| { kind: 'deleted' };

type RemoteDisposition =
	| { kind: 'blocked'; code: string; detail: string }
	| { kind: 'deleted' }
	| {
			kind: 'modified';
			node: NormalizedRemoteNode;
			pathChanged: boolean;
			contentChanged: boolean;
	  }
	| { kind: 'unchanged'; node: NormalizedRemoteNode };

// ── request parsing ────────────────────────────────────────────────────────

interface ParsedLocalScan {
	ok: true;
	entries: Map<string, NormalizedScanEntry>;
	sortedEntries: NormalizedScanEntry[];
	issues: NormalizedScanIssue[];
	complete: boolean;
	integrityOk: boolean;
}

type ParseFailure = { ok: false; code: 'scan_integrity' | 'mapping_integrity' | 'invalid_request'; detail: string };

function parseLocalScan(raw: unknown, diagnostics: ReconcileDiagnostic[]): ParsedLocalScan | ParseFailure {
	if (!isRecord(raw)) {
		return { ok: false, code: 'invalid_request', detail: 'localScan observation must be an object' };
	}
	const rawEntries: unknown = raw.entries;
	if (!Array.isArray(rawEntries)) {
		return {
			ok: false,
			code: 'invalid_request',
			detail: 'localScan.entries must be an array; a missing scan must never be read as an empty root',
		};
	}
	const rawIssues: unknown = raw.issues;
	if (rawIssues !== undefined && rawIssues !== null && !Array.isArray(rawIssues)) {
		return { ok: false, code: 'scan_integrity', detail: 'localScan.issues must be an array when present' };
	}
	const complete = raw.complete === true;
	let integrityOk = true;
	const diagnosticsLocal = diagnostics;
	if (typeof raw.complete !== 'boolean') {
		integrityOk = false;
		diagnosticsLocal.push({
			code: 'scan_integrity',
			detail: 'localScan.complete was not explicitly supplied as a boolean; scan treated as incomplete',
		});
	}

	const issues: NormalizedScanIssue[] = [];
	if (Array.isArray(rawIssues)) {
		for (const rawIssue of rawIssues) {
			if (!isRecord(rawIssue)) {
				integrityOk = false;
				diagnosticsLocal.push({
					code: 'scan_integrity',
					detail: 'local scan issue entry is not an object',
				});
				issues.push({
					relPath: '',
					key: null,
					code: 'SCAN_MALFORMED',
					detail: 'malformed scan issue observation',
				});
				continue;
			}
			const rawPath: unknown = rawIssue.relPath;
			let relPath: string;
			let key: string | null;
			if (typeof rawPath === 'string' && (rawPath === '' || rawPath === '.')) {
				relPath = '';
				key = null;
			} else if (isValidRelPath(rawPath)) {
				relPath = rawPath;
				key = foldWindowsCase(rawPath);
			} else {
				integrityOk = false;
				relPath = '';
				key = null;
				diagnosticsLocal.push({
					code: 'scan_integrity',
					detail: `scan issue path is invalid: ${formatUntrustedValue(rawPath)}`,
				});
			}
			const code =
				typeof rawIssue.code === 'string' && rawIssue.code.length > 0
					? rawIssue.code
					: 'UNKNOWN';
			const message = typeof rawIssue.message === 'string' ? rawIssue.message : '';
			issues.push({
				relPath,
				key,
				code,
				detail: message.length > 0 ? message : `local scan reported ${code}`,
			});
		}
	}
	// Any scan issue is a blocked-unreadable signal: never a deletion.
	for (const issue of issues) {
		diagnosticsLocal.push({
			code: 'blocked_unreadable',
			detail: `local scan issue ${issue.code}: ${issue.detail}`,
			...(issue.relPath.length > 0 ? { relPath: issue.relPath } : {}),
			errno: issue.code,
		});
	}

	const entries = new Map<string, NormalizedScanEntry>();
	for (const rawEntry of rawEntries) {
		if (!isRecord(rawEntry)) {
			integrityOk = false;
			diagnosticsLocal.push({
				code: 'scan_integrity',
				detail: 'local scan entry is not an object',
			});
			continue;
		}
		const rawPath: unknown = rawEntry.relPath;
		if (!isValidRelPath(rawPath)) {
			integrityOk = false;
			diagnosticsLocal.push({
				code: 'scan_integrity',
				detail: `local scan entry has an invalid relative path: ${formatUntrustedValue(rawPath)}`,
			});
			continue;
		}
		if (relPathHasReservedSegment(rawPath)) {
			// The root marker and foreign sync-control markers are local control
			// names; they are never user content and must not be uploaded.
			continue;
		}
		const kind = rawEntry.kind;
		const sizeBytes = normalizedSize(rawEntry.sizeBytes);
		const mtimeMs = normalizedMtime(rawEntry.mtimeMs);
		const contentSha256 = normalizedSha(rawEntry.contentSha256);
		if (
			(kind !== 'file' && kind !== 'folder') ||
			sizeBytes === undefined ||
			mtimeMs === undefined ||
			contentSha256 === undefined
		) {
			integrityOk = false;
			const issue: NormalizedScanIssue = {
				relPath: rawPath,
				key: foldWindowsCase(rawPath),
				code: 'SCAN_MALFORMED',
				detail: 'local scan entry has malformed metadata',
			};
			issues.push(issue);
			diagnosticsLocal.push({
				code: 'blocked_unreadable',
				detail: `local scan issue ${issue.code}: ${issue.detail}`,
				relPath: rawPath,
				errno: issue.code,
			});
			continue;
		}
		const key = foldWindowsCase(rawPath);
		const existing = entries.get(key);
		if (existing !== undefined) {
			integrityOk = false;
			entries.delete(key);
			const issue: NormalizedScanIssue = {
				relPath: rawPath,
				key,
				code: 'SCAN_DUPLICATE',
				detail: `duplicate local scan entry for ${rawPath}`,
			};
			issues.push(issue);
			diagnosticsLocal.push({
				code: 'scan_integrity',
				detail: `duplicate local scan entry (case-insensitive collision): ${existing.relPath} / ${rawPath}`,
				relPath: rawPath,
			});
			diagnosticsLocal.push({
				code: 'blocked_unreadable',
				detail: `local scan issue ${issue.code}: ${issue.detail}`,
				relPath: rawPath,
				errno: issue.code,
			});
			continue;
		}
		entries.set(key, {
			relPath: rawPath,
			key,
			kind,
			sizeBytes,
			mtimeMs,
			contentSha256,
		});
	}

	const sortedEntries = [...entries.values()].sort(
		(a, b) => compareText(a.key, b.key) || compareText(a.relPath, b.relPath),
	);
	return { ok: true, entries, sortedEntries, issues, complete, integrityOk };
}

function parseBaseline(
	raw: unknown,
	diagnostics: ReconcileDiagnostic[],
): { ok: true; entries: NormalizedBaselineEntry[]; wasNonEmpty: boolean; initialized: boolean } | ParseFailure {
	const validated: NormalizedBaselineEntry[] = [];
	if (raw === undefined || raw === null) {
		return { ok: true, entries: validated, wasNonEmpty: false, initialized: false };
	}
	if (!isRecord(raw)) {
		return { ok: false, code: 'mapping_integrity', detail: 'baseline must be an object' };
	}
	const rawEntries: unknown = raw.entries;
	if (rawEntries !== undefined && rawEntries !== null && !Array.isArray(rawEntries)) {
		return { ok: false, code: 'mapping_integrity', detail: 'baseline.entries must be an array' };
	}
	const seenKeys = new Set<string>();
	const seenNodeIds = new Set<number>();
	let failed: ParseFailure | null = null;
	if (Array.isArray(rawEntries)) {
		for (const rawEntry of rawEntries) {
			if (!isRecord(rawEntry)) {
				failed = { ok: false, code: 'mapping_integrity', detail: 'baseline entry is not an object' };
				break;
			}
			const relPath = rawEntry.relPath;
			const nodeId = rawEntry.nodeId;
			const kind = rawEntry.kind;
			const headVersionId = normalizedHeadVersion(rawEntry.headVersionId);
			const contentSha256 = normalizedSha(rawEntry.contentSha256);
			const sizeBytes = normalizedSize(rawEntry.sizeBytes);
			const mtimeMs = normalizedMtime(rawEntry.mtimeMs);
			if (
				!isValidRelPath(relPath) ||
				relPathHasReservedSegment(relPath) ||
				typeof nodeId !== 'number' ||
				!Number.isSafeInteger(nodeId) ||
				nodeId <= 0 ||
				(kind !== 'file' && kind !== 'folder') ||
				headVersionId === undefined ||
				contentSha256 === undefined ||
				sizeBytes === undefined ||
				mtimeMs === undefined
			) {
				failed = {
					ok: false,
					code: 'mapping_integrity',
					detail: `baseline entry is malformed: ${formatUntrustedValue(relPath)}`,
				};
				break;
			}
			const key = foldWindowsCase(relPath);
			if (seenKeys.has(key)) {
				failed = {
					ok: false,
					code: 'mapping_integrity',
					detail: `baseline contains duplicate path ${relPath}`,
				};
				break;
			}
			if (seenNodeIds.has(nodeId)) {
				failed = {
					ok: false,
					code: 'mapping_integrity',
					detail: `baseline contains duplicate nodeId ${nodeId}`,
				};
				break;
			}
			seenKeys.add(key);
			seenNodeIds.add(nodeId);
			validated.push({
				relPath,
				key,
				nodeId,
				kind,
				headVersionId,
				contentSha256,
				sizeBytes,
				mtimeMs,
			});
		}
	}
	if (failed !== null) {
		diagnostics.push({ code: 'mapping_integrity', detail: failed.detail });
		return failed;
	}
	return {
		ok: true,
		entries: validated,
		wasNonEmpty: raw.wasNonEmpty === true,
		initialized: raw.initialized === true,
	};
}

function parseFeed(
	remote: Record<string, unknown>,
	diagnostics: ReconcileDiagnostic[],
): ParsedFeed | FeedError {
	const rawCursor: unknown = remote.cursor;
	let previousCursor: string | null = null;
	if (rawCursor !== undefined && rawCursor !== null) {
		if (!isValidCursor(rawCursor)) {
			diagnostics.push({
				code: 'invalid_cursor',
				detail: 'persisted remote change cursor is not a canonical opaque cursor string',
			});
			return {
				ok: false,
				code: 'invalid_cursor',
				detail: 'persisted remote change cursor is invalid',
				previousCursor: null,
			};
		}
		previousCursor = rawCursor;
	}
	const rawFeed: unknown = remote.changeFeed;
	if (!isRecord(rawFeed)) {
		const detail = 'remote changeFeed observation is missing or not an object';
		diagnostics.push({ code: 'invalid_change_feed', detail });
		return { ok: false, code: 'invalid_change_feed', detail, previousCursor };
	}
	const status = rawFeed.status;
	if (status === 'ok') {
		const rawChanges: unknown = rawFeed.changes;
		if (!Array.isArray(rawChanges)) {
			const detail = 'remote changeFeed.changes must be an array when status is ok';
			diagnostics.push({ code: 'invalid_change_feed', detail });
			return { ok: false, code: 'invalid_change_feed', detail, previousCursor };
		}
		const changes: DriveChange[] = [];
		const latestOpByNode = new Map<number, { op: DriveOp; seq: number }>();
		for (const rawChange of rawChanges) {
			if (!isRecord(rawChange)) {
				const detail = 'remote changeFeed contains a non-object change row';
				diagnostics.push({ code: 'invalid_change_feed', detail });
				return { ok: false, code: 'invalid_change_feed', detail, previousCursor };
			}
			const nodeId = rawChange.nodeId;
			const op = rawChange.op;
			const seq = rawChange.seq;
			if (
				typeof nodeId !== 'number' ||
				!Number.isSafeInteger(nodeId) ||
				nodeId <= 0 ||
				typeof op !== 'string' ||
				!DRIVE_OPS.has(op as DriveOp) ||
				typeof seq !== 'number' ||
				!Number.isSafeInteger(seq) ||
				seq < 0
			) {
				const detail = 'remote changeFeed contains a malformed change row';
				diagnostics.push({ code: 'invalid_change_feed', detail });
				return { ok: false, code: 'invalid_change_feed', detail, previousCursor };
			}
			const change: DriveChange = { nodeId, op: op as DriveOp, seq };
			changes.push(change);
			if (LIFECYCLE_CHANGE_OPS.has(change.op)) {
				const existing = latestOpByNode.get(nodeId);
				if (existing === undefined || seq >= existing.seq) {
					latestOpByNode.set(nodeId, { op: change.op, seq });
				}
			}
		}
		const nextCursorRaw: unknown = rawFeed.nextCursor;
		if (!isValidCursor(nextCursorRaw)) {
			const detail = 'remote changeFeed.nextCursor is missing or not a canonical opaque cursor';
			diagnostics.push({ code: 'invalid_cursor', detail });
			return { ok: false, code: 'invalid_cursor', detail, previousCursor };
		}
		const advanced = nextCursorRaw !== previousCursor;
		return {
			ok: true,
			resyncRequired: false,
			changes,
			latestOpByNode,
			previousCursor,
			nextCursor: nextCursorRaw,
			cursorAction: advanced ? 'advanced' : 'unchanged',
			advanced,
		};
	}
	if (
		status === 'cursor-expired' ||
		status === 'resync-required' ||
		status === 'cursor-unavailable'
	) {
		let nextCursor: string | null = null;
		if (rawFeed.nextCursor !== undefined && rawFeed.nextCursor !== null) {
			if (!isValidCursor(rawFeed.nextCursor)) {
				const detail = 'resync response nextCursor is not a canonical opaque cursor';
				diagnostics.push({ code: 'invalid_cursor', detail });
				return { ok: false, code: 'invalid_cursor', detail, previousCursor };
			}
			nextCursor = rawFeed.nextCursor;
		}
		const reason = typeof rawFeed.reason === 'string' ? rawFeed.reason : '';
		diagnostics.push({
			code: 'cursor_resync_rebuild',
			detail: `remote cursor ${status}${reason.length > 0 ? ` (${reason})` : ''}; rebuilding mapping from listing`,
		});
		return {
			ok: true,
			resyncRequired: true,
			changes: [],
			latestOpByNode: new Map(),
			previousCursor,
			nextCursor,
			cursorAction: 'rebuild',
			advanced: false,
		};
	}
	const detail = `remote changeFeed has unsupported status ${formatUntrustedValue(status)}`;
	diagnostics.push({ code: 'invalid_change_feed', detail });
	return { ok: false, code: 'invalid_change_feed', detail, previousCursor };
}

interface ParsedRemoteListing {
	ok: true;
	nodesById: Map<number, NormalizedRemoteNode>;
	liveUsable: NormalizedRemoteNode[];
	listingComplete: boolean;
	integrityOk: boolean;
	liveNodeCount: number;
	byPathKey: Map<string, NormalizedRemoteNode>;
	/** All live usable nodes grouped by folded path key, including groups
	 *  with more than one node (case-colliding remote paths stripped from
	 *  `byPathKey`). */
	pathGroups: Map<string, NormalizedRemoteNode[]>;
	/** Nodes whose listing resolution still marks them (or an ancestor)
	 *  deleted while the change feed reports a live change op, plus their
	 *  listing descendants. Deletion is suppressed for this subtree until the
	 *  listing snapshot catches up with the feed. */
	skewedDeletedNodeIds: ReadonlySet<number>;
	/** True when the change feed reports a trash/destroy for a node that the
	 *  listing snapshot still shows live. The planned delete is kept, but the
	 *  cursor must not advance past a stale live listing snapshot. */
	feedListingDeleteSkew: boolean;
}

function parseRemoteListing(
	raw: unknown,
	identity: CanonicalReconcileIdentity,
	feed: ParsedFeed,
	diagnostics: ReconcileDiagnostic[],
): ParsedRemoteListing | ParseFailure {
	if (!isRecord(raw)) {
		return { ok: false, code: 'invalid_request', detail: 'remote.listing observation must be an object' };
	}
	const rawNodes: unknown = raw.nodes;
	if (!Array.isArray(rawNodes)) {
		return { ok: false, code: 'invalid_request', detail: 'remote.listing.nodes must be an array' };
	}
	let integrityOk = true;
	const listingComplete = raw.complete === true;
	if (raw.complete !== true) {
		diagnostics.push({
			code: 'remote_partial_listing',
			detail:
				raw.complete === false
					? 'remote listing is marked incomplete; omitted nodes will never be treated as deleted'
					: 'remote listing completeness was not explicitly confirmed; omitted nodes will never be treated as deleted',
		});
		if (typeof raw.complete !== 'boolean') integrityOk = false;
	}

	interface RawValidNode {
		node: NodeSnapshot;
		nodeId: number;
		name: string;
		parentId: number | null;
		deletedAt: string | null;
	}
	const rawValidById = new Map<number, RawValidNode>();
	const seenNodeIds = new Set<number>();

	for (const rawNode of rawNodes) {
		if (!isRecord(rawNode)) {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: 'remote listing contains a non-object node row',
			});
			continue;
		}
		const nodeId = rawNode.nodeId;
		if (typeof nodeId !== 'number' || !Number.isSafeInteger(nodeId) || nodeId <= 0) {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote listing contains invalid nodeId ${formatUntrustedValue(nodeId)}`,
			});
			continue;
		}
		// Duplicate detection runs before any malformed-row `continue` so a
		// duplicate `nodeId` quarantines every row for that id (including an
		// earlier valid row) instead of leaving it active.
		if (seenNodeIds.has(nodeId)) {
			rawValidById.delete(nodeId);
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote listing contains duplicate nodeId ${nodeId}`,
				nodeId,
			});
			continue;
		}
		seenNodeIds.add(nodeId);
		const spaceId = canonicalStableId(rawNode.spaceId as string | number | null | undefined);
		if (spaceId !== identity.spaceId) {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_scope_mismatch',
				detail: `remote node ${nodeId} belongs to space ${formatUntrustedValue(rawNode.spaceId)}, not bound space ${identity.spaceId}`,
				nodeId,
			});
			continue;
		}
		const kind = rawNode.kind;
		const name = rawNode.name;
		if (kind !== 'file' && kind !== 'folder') {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote node ${nodeId} has invalid kind ${formatUntrustedValue(kind)}`,
				nodeId,
			});
			continue;
		}
		if (
			typeof name !== 'string' ||
			name.length === 0 ||
			name.length > 1024 ||
			name === '.' ||
			name === '..' ||
			name.includes('/') ||
			name.includes('\\') ||
			hasControlCharacter(name)
		) {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote node ${nodeId} has an unusable name`,
				nodeId,
			});
			continue;
		}
		if (!Object.hasOwn(rawNode, 'parentId')) {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote node ${nodeId} is missing parentId`,
				nodeId,
			});
			continue;
		}
		const parentIdRaw = rawNode.parentId;
		let parentId: number | null = null;
		if (parentIdRaw !== null) {
			if (typeof parentIdRaw !== 'number' || !Number.isSafeInteger(parentIdRaw) || parentIdRaw <= 0) {
				integrityOk = false;
				diagnostics.push({
					code: 'remote_snapshot_integrity',
					detail: `remote node ${nodeId} has invalid parentId ${formatUntrustedValue(parentIdRaw)}`,
					nodeId,
				});
				continue;
			}
			parentId = parentIdRaw;
		}
		const deletedAtRaw = rawNode.deletedAt;
		let deletedAt: string | null = null;
		if (deletedAtRaw !== undefined && deletedAtRaw !== null) {
			if (typeof deletedAtRaw !== 'string') {
				integrityOk = false;
				diagnostics.push({
					code: 'remote_snapshot_integrity',
					detail: `remote node ${nodeId} has invalid deletedAt`,
					nodeId,
				});
				continue;
			}
			deletedAt = deletedAtRaw;
		}
		const headVersionId = normalizedHeadVersion(rawNode.headVersionId);
		const contentSha256 = normalizedSha(rawNode.contentSha256);
		const sizeBytes = normalizedSize(rawNode.sizeBytes);
		const traverseOnlyRaw = rawNode.traverseOnly;
		if (
			headVersionId === undefined ||
			contentSha256 === undefined ||
			sizeBytes === undefined ||
			(traverseOnlyRaw !== undefined && typeof traverseOnlyRaw !== 'boolean')
		) {
			integrityOk = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote node ${nodeId} has malformed metadata`,
				nodeId,
			});
			continue;
		}
		const capsRaw = rawNode.capabilities;
		let capabilities: readonly string[] | null = null;
		if (capsRaw !== undefined && capsRaw !== null) {
			if (!Array.isArray(capsRaw) || !capsRaw.every((cap) => typeof cap === 'string')) {
				integrityOk = false;
				diagnostics.push({
					code: 'remote_snapshot_integrity',
					detail: `remote node ${nodeId} has malformed capabilities`,
					nodeId,
				});
				continue;
			}
			capabilities = [...capsRaw];
		}
		const node: NodeSnapshot = {
			nodeId,
			spaceId: identity.spaceId,
			parentId,
			kind,
			name,
			deletedAt,
			headVersionId,
			contentSha256,
			sizeBytes,
			...(capabilities !== null ? { capabilities } : {}),
			...(traverseOnlyRaw === true ? { traverseOnly: true } : {}),
		};
		rawValidById.set(nodeId, { node, nodeId, name, parentId, deletedAt });
	}

	interface ResolveOutcome {
		relPath: string | null;
		chainDeleted: boolean;
		listingDeleted: boolean;
		failure: 'missing_parent' | 'parent_not_folder' | 'cycle' | 'path_too_long' | null;
	}
	const changeOpDeleted = (nodeId: number): boolean => {
		const latest = feed.latestOpByNode.get(nodeId);
		return latest !== undefined && (latest.op === 'trash' || latest.op === 'destroy');
	};
	const resolveCache = new Map<number, ResolveOutcome>();
	const resolveNode = (nodeId: number): ResolveOutcome => {
		const cached = resolveCache.get(nodeId);
		if (cached !== undefined) return cached;
		const seen = new Set<number>();
		const chain: RawValidNode[] = [];
		let current = rawValidById.get(nodeId);
		let failure: ResolveOutcome['failure'] = null;
		while (current !== undefined) {
			if (seen.has(current.nodeId)) {
				failure = 'cycle';
				break;
			}
			seen.add(current.nodeId);
			chain.push(current);
			if (current.parentId === null) break;
			const parent = rawValidById.get(current.parentId);
			if (parent === undefined) {
				failure = 'missing_parent';
				break;
			}
			if (parent.node.kind !== 'folder') {
				failure = 'parent_not_folder';
				break;
			}
			current = parent;
		}
		const outcome: ResolveOutcome = {
			relPath: null,
			chainDeleted: false,
			listingDeleted: false,
			failure,
		};
		if (failure === null && chain.length > 0) {
			chain.reverse();
			const relPath = chain.map((entry) => entry.name).join('/');
			if (relPath.length <= MAX_REL_PATH_LENGTH) {
				outcome.relPath = relPath;
			} else {
				outcome.failure = 'path_too_long';
			}
			// A change-feed trash/destroy on any ancestor deletes the whole
			// subtree even when the listing snapshot still reports `deletedAt:
			// null` for the descendants.
			outcome.listingDeleted = chain.some((entry) => entry.deletedAt !== null);
			outcome.chainDeleted =
				outcome.listingDeleted || chain.some((entry) => changeOpDeleted(entry.nodeId));
		}
		resolveCache.set(nodeId, outcome);
		return outcome;
	};

	const resolvedById = new Map<number, NormalizedRemoteNode>();
	const pathGroups = new Map<string, NormalizedRemoteNode[]>();
	let feedListingDeleteSkew = false;
	for (const rawNode of rawValidById.values()) {
		const outcome = resolveNode(rawNode.nodeId);
		if (outcome.failure !== null) {
			if (outcome.failure === 'missing_parent') {
				if (listingComplete) {
					integrityOk = false;
					diagnostics.push({
						code: 'remote_snapshot_integrity',
						detail: `remote node ${rawNode.nodeId} references a missing parent folder`,
						nodeId: rawNode.nodeId,
					});
				}
			} else {
				integrityOk = false;
				diagnostics.push({
					code: 'remote_snapshot_integrity',
					detail: `remote node ${rawNode.nodeId} path cannot be resolved (${outcome.failure})`,
					nodeId: rawNode.nodeId,
				});
			}
		}
		const relPath = outcome.relPath;
		const key = relPath === null ? null : foldWindowsCase(relPath);
		const opDeleted = changeOpDeleted(rawNode.nodeId);
		const effectiveDeleted = rawNode.deletedAt !== null || outcome.chainDeleted || opDeleted;
		if (opDeleted && !outcome.listingDeleted) feedListingDeleteSkew = true;
		const reservedName = relPath !== null && relPathHasReservedSegment(relPath);
		const unsafeName = relPath !== null && relPathHasUnsafeSegment(relPath);
		const usable = outcome.failure === null && relPath !== null;
		const resolved: NormalizedRemoteNode = {
			node: rawNode.node,
			nodeId: rawNode.nodeId,
			relPath,
			key,
			usable,
			effectiveDeleted,
			traverseOnly: rawNode.node.traverseOnly === true,
			capabilities: rawNode.node.capabilities ?? null,
			reservedName,
			unsafeName,
		};
		resolvedById.set(rawNode.nodeId, resolved);
		// Only live nodes participate in path-uniqueness/integrity checks.
		// Deleted tombstones remain indexed by nodeId so moves/tombstones still
		// resolve, but a deleted+recreated path or multiple trashed nodes
		// sharing a path must not poison the live node at that path.
		if (usable && key !== null && !effectiveDeleted) {
			const group = pathGroups.get(key);
			if (group === undefined) pathGroups.set(key, [resolved]);
			else group.push(resolved);
		}
	}

	const byPathKey = new Map<string, NormalizedRemoteNode>();
	for (const [key, group] of pathGroups) {
		if (group.length > 1) {
			integrityOk = false;
			for (const node of group) node.usable = false;
			diagnostics.push({
				code: 'remote_snapshot_integrity',
				detail: `remote listing contains ${group.length} nodes at the same path`,
				relPath: group[0]?.relPath ?? undefined,
			});
			continue;
		}
		const only = group[0];
		if (only !== undefined) byPathKey.set(key, only);
	}

	// A live change for a node that is absent from the listing means the
	// listing/feed pair is not snapshotted consistently; suppress all
	// absence-based deletions fail-closed.
	const tombstonedAncestorIds = new Set<number>();
	for (const node of resolvedById.values()) {
		if (!node.effectiveDeleted) continue;
		let currentId = node.node.parentId;
		const seen = new Set<number>();
		while (currentId !== null && !seen.has(currentId)) {
			seen.add(currentId);
			tombstonedAncestorIds.add(currentId);
			const parent = resolvedById.get(currentId);
			if (parent === undefined) break;
			currentId = parent.node.parentId;
		}
	}
	const skewedDeletedNodeIds = new Set<number>();
	for (const [nodeId, latest] of feed.latestOpByNode) {
		if (!LIVE_CHANGE_OPS.has(latest.op)) continue;
		const resolved = resolvedById.get(nodeId);
		// Record skewed tombstones before the usability guard below: a
		// `!usable && effectiveDeleted` node (or an omitted ancestor folder
		// referenced by a tombstoned descendant) must still seed the skewed
		// subtree so its descendants never become absence deletions.
		if (resolved?.effectiveDeleted || tombstonedAncestorIds.has(nodeId)) {
			if (integrityOk) {
				diagnostics.push({
					code: 'remote_snapshot_integrity',
					detail: `change feed reports a live ${latest.op} for node ${nodeId} while the listing snapshot still marks it or an ancestor deleted; stale tombstones are not treated as deletions`,
					nodeId,
				});
			}
			integrityOk = false;
			skewedDeletedNodeIds.add(nodeId);
		}
		if (resolved === undefined || !resolved.usable || resolved.relPath === null) {
			if (integrityOk) {
				diagnostics.push({
					code: 'remote_snapshot_integrity',
					detail: `change feed reports a live change for node ${nodeId} that the listing does not resolve; absence deletions suppressed`,
					nodeId,
				});
			}
			integrityOk = false;
			continue;
		}
	}
	// Include every listing descendant of a skewed tombstoned node so a
	// restored/moved folder subtree is never deleted either.
	for (const node of resolvedById.values()) {
		if (skewedDeletedNodeIds.has(node.nodeId)) continue;
		let currentId: number | null = node.node.parentId;
		const seen = new Set<number>();
		while (currentId !== null) {
			if (skewedDeletedNodeIds.has(currentId)) {
				skewedDeletedNodeIds.add(node.nodeId);
				break;
			}
			if (seen.has(currentId)) break;
			seen.add(currentId);
			const parent = resolvedById.get(currentId);
			if (parent === undefined) break;
			currentId = parent.node.parentId;
		}
	}

	const liveUsable: NormalizedRemoteNode[] = [];
	let liveNodeCount = 0;
	for (const node of resolvedById.values()) {
		if (!node.effectiveDeleted) liveNodeCount++;
		if (node.usable && node.relPath !== null && !node.effectiveDeleted) liveUsable.push(node);
	}
	liveUsable.sort(
		(a, b) => compareText(a.key ?? '', b.key ?? '') || compareText(a.relPath ?? '', b.relPath ?? '') || a.nodeId - b.nodeId,
	);

	return {
		ok: true,
		nodesById: resolvedById,
		liveUsable,
		listingComplete,
		integrityOk,
		liveNodeCount,
		byPathKey,
		pathGroups,
		skewedDeletedNodeIds,
		feedListingDeleteSkew,
	};
}

// ── content comparison helpers ─────────────────────────────────────────────

function remoteDownloadable(node: NodeSnapshot): { ok: true } | { ok: false; reason: ReconcileExcludedReason; detail: string } {
	if (node.deletedAt !== null && node.deletedAt !== undefined) {
		return { ok: false, reason: 'deleted', detail: 'remote node is deleted' };
	}
	if (node.traverseOnly === true) {
		return { ok: false, reason: 'traverse_only', detail: 'remote node is traverse-only' };
	}
	const caps = node.capabilities;
	if (!Array.isArray(caps)) {
		return {
			ok: false,
			reason: 'capabilities_unconfirmed',
			detail: 'remote capabilities were not explicitly supplied',
		};
	}
	if (node.kind === 'file') {
		if (!caps.includes('download')) {
			return {
				ok: false,
				reason: 'download_not_granted',
				detail: 'remote file does not explicitly grant download capability; sync never grants it',
			};
		}
		return { ok: true };
	}
	if (!caps.includes('read_metadata')) {
		return {
			ok: false,
			reason: 'capabilities_unconfirmed',
			detail: 'remote folder does not explicitly grant read_metadata capability',
		};
	}
	return { ok: true };
}

function remoteFileContentConfirmed(
	node: NodeSnapshot,
): { ok: true; headVersionId: number; contentSha256: string; sizeBytes: number } | { ok: false; reason: ReconcileExcludedReason; detail: string } {
	if (node.kind !== 'file') {
		return { ok: false, reason: 'content_unconfirmed', detail: 'expected a file node' };
	}
	const headVersionId = node.headVersionId;
	const contentSha256 = node.contentSha256;
	const sizeBytes = node.sizeBytes;
	if (
		typeof headVersionId !== 'number' ||
		!Number.isSafeInteger(headVersionId) ||
		headVersionId <= 0 ||
		!validSha(contentSha256)
	) {
		return {
			ok: false,
			reason: 'content_unconfirmed',
			detail: 'remote file content identity (headVersionId/contentSha256) is incomplete',
		};
	}
	if (typeof sizeBytes !== 'number' || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
		return { ok: false, reason: 'size_unconfirmed', detail: 'remote file size is unconfirmed' };
	}
	return { ok: true, headVersionId, contentSha256, sizeBytes };
}

// An upload plan records the scanned bytes with the old head. Once the
// server confirms those bytes on the same file, preserve the local mtime.
function canRefreshFileHead(
	entry: NormalizedBaselineEntry,
	remote: NormalizedRemoteNode,
): boolean {
	return (
		entry.kind === 'file' &&
		entry.nodeId === remote.nodeId &&
		entry.relPath === remote.relPath &&
		entry.headVersionId !== null &&
		entry.headVersionId !== remote.node.headVersionId &&
		entry.contentSha256 !== null &&
		entry.contentSha256 === remote.node.contentSha256 &&
		entry.sizeBytes !== null &&
		entry.sizeBytes === remote.node.sizeBytes
	);
}

function localMetadataModified(
	baseline: NormalizedBaselineEntry,
	local: NormalizedScanEntry,
): boolean {
	if (baseline.kind !== local.kind) return true;
	// Folder metadata (`sizeBytes`/`contentSha256`) is not content identity:
	// POSIX/APFS directory st_size mutates as children change, so once the
	// kinds match a folder is never locally "modified".
	if (baseline.kind === 'folder') return false;
	if (baseline.contentSha256 !== local.contentSha256) return true;
	if (baseline.sizeBytes !== local.sizeBytes) return true;
	// OS directory mtime mutates whenever any child changes and folder
	// mappings persist `mtimeMs: null`, so a folder mtime difference is never
	// a content modification.
	if (baseline.mtimeMs !== local.mtimeMs) return true;
	return false;
}

function fieldsDiffer(a: string | number | null | undefined, b: string | number | null | undefined): boolean {
	const left = a ?? null;
	const right = b ?? null;
	return left !== right;
}

function contentKeyFor(kind: 'file' | 'folder', sha: string | null, size: number | null): string | null {
	if (kind !== 'file' || sha === null) return null;
	return `${sha}:${size === null ? '' : String(size)}`;
}

function contentMatches(
	kindA: 'file' | 'folder',
	shaA: string | null,
	sizeA: number | null,
	kindB: 'file' | 'folder',
	shaB: string | null,
	sizeB: number | null,
): boolean {
	if (kindA !== kindB) return false;
	if (kindA === 'folder') return true;
	if (shaA === null || shaB === null) return false;
	if (shaA !== shaB) return false;
	if (sizeA !== null && sizeB !== null && sizeA !== sizeB) return false;
	return true;
}

function pathKeyIsUnderOrEqual(pathKey: string, ancestorKey: string): boolean {
	return pathKey === ancestorKey || pathKey.startsWith(`${ancestorKey}/`);
}

/** Strict folded-path ancestors of `pathKey` (excluding the key itself), in
 *  shallow-to-deep order. */
function strictAncestorKeys(pathKey: string): string[] {
	const segments = pathKey.split('/');
	const ancestors: string[] = [];
	let prefix = '';
	for (let i = 0; i < segments.length - 1; i++) {
		const segment = segments[i] ?? '';
		prefix = prefix.length === 0 ? segment : `${prefix}/${segment}`;
		ancestors.push(prefix);
	}
	return ancestors;
}

// ── decision builder helpers ───────────────────────────────────────────────

interface DecisionAccumulator {
	identity: CanonicalReconcileIdentity | null;
	diagnostics: ReconcileDiagnostic[];
	actions: ReconcileAction[];
	conflicts: ReconcileConflict[];
	blocked: ReconcileBlockedEntry[];
	excluded: ReconcileExcludedEntry[];
	mapping: Map<number, TrackedEntry>;
	/** Set when a duplicate folded relPath key was detected while building the
	 *  target mapping; forces a fail-closed halted decision. */
	mappingIntegrityFailed: boolean;
}

const ACTION_ORDER: Record<ReconcileAction['kind'], number> = {
	rebuild_mapping: 0,
	upload_new: 1,
	move_rename: 2,
	upload_modified: 3,
	apply_remote_move: 4,
	download_remote_new: 5,
	download_remote_modified: 6,
	apply_remote_delete: 7,
	propagate_local_delete: 8,
};

function actionSortPath(action: ReconcileAction): string {
	switch (action.kind) {
		case 'move_rename':
		case 'apply_remote_move':
			return action.fromRelPath;
		case 'propagate_local_delete':
		case 'upload_modified':
		case 'download_remote_modified':
		case 'apply_remote_delete':
			return action.relPath;
		default:
			return action.relPath;
	}
}

function actionSortNodeId(action: ReconcileAction): number {
	return 'nodeId' in action ? action.nodeId : 0;
}

function finalizeDecision(params: {
	acc: DecisionAccumulator;
	ok: boolean;
	halted: boolean;
	cursor: RemoteCursorAdvance;
	resyncRequired: boolean;
	startup: { trigger: 'startup' | 'resume' | 'manual'; watchGapCovered: boolean };
}): ReconcileDecision {
	const { acc } = params;
	const seenActions = new Set<string>();
	const sortedActions = [...acc.actions]
		.sort(
			(a, b) =>
				ACTION_ORDER[a.kind] - ACTION_ORDER[b.kind] ||
				compareText(actionSortPath(a), actionSortPath(b)) ||
				actionSortNodeId(a) - actionSortNodeId(b) ||
				compareText(a.kind, b.kind),
		)
		.filter((action) => {
			const key = JSON.stringify(action);
			if (seenActions.has(key)) return false;
			seenActions.add(key);
			return true;
		});

	// Fail closed on any duplicate folded relPath key in the proposed mapping
	// instead of emitting a corrupt decision.mapping.
	const mappingEntries = [...acc.mapping.values()].sort(
		(a, b) => compareText(foldWindowsCase(a.relPath), foldWindowsCase(b.relPath)) || a.nodeId - b.nodeId,
	);
	const seenMappingKeys = new Map<string, TrackedEntry>();
	let duplicateMapping: { first: TrackedEntry; second: TrackedEntry } | null = null;
	for (const tracked of mappingEntries) {
		const key = foldWindowsCase(tracked.relPath);
		const existing = seenMappingKeys.get(key);
		if (existing !== undefined) {
			duplicateMapping = { first: existing, second: tracked };
			break;
		}
		seenMappingKeys.set(key, tracked);
	}
	if (duplicateMapping !== null) {
		acc.diagnostics.push({
			code: 'mapping_integrity',
			detail: `duplicate folded mapping path ${duplicateMapping.second.relPath} for nodes ${duplicateMapping.first.nodeId} and ${duplicateMapping.second.nodeId}; refusing to emit a corrupt mapping`,
			relPath: duplicateMapping.second.relPath,
			nodeId: duplicateMapping.second.nodeId,
		});
	}
	const mappingIntegrityFailed = acc.mappingIntegrityFailed || duplicateMapping !== null;
	const actions = mappingIntegrityFailed ? [] : sortedActions;

	const seenConflicts = new Set<string>();
	const conflicts = [...acc.conflicts]
		.sort(
			(a, b) =>
				compareText(a.relPath, b.relPath) ||
				compareText(a.kind, b.kind) ||
				(a.nodeId ?? 0) - (b.nodeId ?? 0),
		)
		.filter((conflict) => {
			const key = [conflict.kind, conflict.relPath, conflict.nodeId ?? '', conflict.remotePath ?? ''].join('|');
			if (seenConflicts.has(key)) return false;
			seenConflicts.add(key);
			return true;
		});

	const seenBlocked = new Set<string>();
	const blocked = [...acc.blocked]
		.sort(
			(a, b) =>
				compareText(a.relPath, b.relPath) ||
				compareText(a.status, b.status) ||
				compareText(a.code, b.code) ||
				(a.nodeId ?? 0) - (b.nodeId ?? 0),
		)
		.filter((entry) => {
			const key = [entry.status, entry.relPath, entry.nodeId ?? '', entry.code].join('|');
			if (seenBlocked.has(key)) return false;
			seenBlocked.add(key);
			return true;
		});

	const seenExcluded = new Set<string>();
	const excluded = [...acc.excluded]
		.sort(
			(a, b) =>
				compareText(a.relPath, b.relPath) ||
				compareText(a.reason, b.reason) ||
				(a.nodeId ?? 0) - (b.nodeId ?? 0),
		)
		.filter((entry) => {
			const key = [entry.reason, entry.relPath, entry.nodeId ?? ''].join('|');
			if (seenExcluded.has(key)) return false;
			seenExcluded.add(key);
			return true;
		});

	const seenDiagnostics = new Set<string>();
	const diagnostics = [...acc.diagnostics]
		.sort(
			(a, b) =>
				compareText(a.code, b.code) ||
				compareText(a.relPath ?? '', b.relPath ?? '') ||
				(a.nodeId ?? 0) - (b.nodeId ?? 0) ||
				compareText(a.detail, b.detail),
		)
		.filter((diag) => {
			const key = [diag.code, diag.relPath ?? '', diag.nodeId ?? '', diag.detail].join('|');
			if (seenDiagnostics.has(key)) return false;
			seenDiagnostics.add(key);
			return true;
		});

	const mapping = mappingIntegrityFailed ? [] : mappingEntries;
	const cursor = mappingIntegrityFailed
		? {
				previous: params.cursor.previous,
				next: params.cursor.previous,
				advanced: false,
				action: 'halted' as const,
			}
		: params.cursor;

	return {
		ok: mappingIntegrityFailed ? false : params.ok,
		halted: mappingIntegrityFailed ? true : params.halted,
		identity: acc.identity,
		scopeKey: acc.identity === null ? null : reconcileIdentityKey(acc.identity),
		cursor,
		resyncRequired: params.resyncRequired,
		mapping,
		actions,
		conflicts,
		blocked,
		excluded,
		diagnostics,
		proactive: true,
		trigger: params.startup.trigger,
		watchGapCovered: params.startup.watchGapCovered,
		grantsDownloadPermission: false,
	};
}

function haltedDecision(
	acc: DecisionAccumulator,
	previousCursor: string | null,
	resyncRequired: boolean,
	startup: { trigger: 'startup' | 'resume' | 'manual'; watchGapCovered: boolean },
): ReconcileDecision {
	return finalizeDecision({
		acc: { ...acc, actions: [] },
		ok: false,
		halted: true,
		cursor: { previous: previousCursor, next: previousCursor, advanced: false, action: 'halted' },
		resyncRequired,
		startup,
	});
}

// ── public reconciliation entry point ──────────────────────────────────────

/**
 * Plan one deterministic, fail-closed offline-restart reconciliation pass.
 *
 * Pure and total: never throws for malformed input, never mutates arguments.
 * See the module header for the invariants and the decision type for the
 * caller contract.
 */
export function reconcileOfflineRestart(request: ReconcileRequest): ReconcileDecision {
	const startupRaw: unknown = isRecord(request) ? request.startup : undefined;
	const startupRecord = isRecord(startupRaw) ? startupRaw : {};
	const triggerRaw = startupRecord.trigger;
	const trigger =
		triggerRaw === 'resume' || triggerRaw === 'manual' || triggerRaw === 'startup'
			? triggerRaw
			: 'startup';
	const watchGapCovered =
		startupRecord.eventsDropped === true ||
		(Array.isArray(startupRecord.watchEvents) && startupRecord.watchEvents.length === 0);
	const startup = { trigger, watchGapCovered } as const;

	const acc: DecisionAccumulator = {
		identity: null,
		diagnostics: [],
		actions: [],
		conflicts: [],
		blocked: [],
		excluded: [],
		mapping: new Map(),
		mappingIntegrityFailed: false,
	};

	if (!isRecord(request)) {
		acc.diagnostics.push({
			code: 'invalid_request',
			detail: 'reconcile request must be an object',
		});
		return haltedDecision(acc, null, false, startup);
	}

	// 1. Identity and scope isolation — fail-closed before any other read.
	const identityValidation = canonicalizeReconcileIdentity(request.identity);
	if (!identityValidation.ok) {
		acc.diagnostics.push({ code: identityValidation.code, detail: identityValidation.detail });
		return haltedDecision(acc, null, false, startup);
	}
	const identity = identityValidation.identity;
	acc.identity = identity;

	// 2. Baseline mapping.
	const baselineParsed = parseBaseline(request.baseline, acc.diagnostics);
	if (!baselineParsed.ok) {
		return haltedDecision(acc, null, false, startup);
	}
	const baseline = baselineParsed;
	for (const entry of baseline.entries) {
		acc.mapping.set(entry.nodeId, toTrackedEntry(entry));
	}

	// 3. Local scan observation.
	const scanParsed = parseLocalScan(request.localScan, acc.diagnostics);
	if (!scanParsed.ok) {
		acc.diagnostics.push({
			code: scanParsed.code,
			detail: scanParsed.detail,
		});
		return haltedDecision(acc, null, false, startup);
	}
	const scan = scanParsed;
	const scanTrusted = scan.complete && scan.integrityOk;

	// 4. Remote change feed + cursor.
	if (!isRecord(request.remote)) {
		acc.diagnostics.push({
			code: 'invalid_request',
			detail: 'remote observation must be an object',
		});
		return haltedDecision(acc, null, false, startup);
	}
	const remote = request.remote;
	const feedParsed = parseFeed(remote, acc.diagnostics);
	if (feedParsed.ok === false) {
		return haltedDecision(acc, feedParsed.previousCursor, false, startup);
	}
	const feed = feedParsed;

	// 5. Remote listing snapshot.
	const listingParsed = parseRemoteListing(remote.listing, identity, feed, acc.diagnostics);
	if (!listingParsed.ok) {
		acc.diagnostics.push({
			code: listingParsed.code === 'invalid_request' ? 'invalid_request' : 'remote_snapshot_integrity',
			detail: listingParsed.detail,
		});
		return haltedDecision(acc, feed.previousCursor, feed.resyncRequired, startup);
	}
	const listing = listingParsed;
	// A feed/listing skew (a delete op whose listing row is still live, or a
	// live feed op that the listing snapshot does not resolve) makes every
	// absence/propagation decision untrusted; fail closed across all mutations
	// and cursor advancement.
	let feedLiveOpAbsentFromListing = false;
	for (const [nodeId, latest] of feed.latestOpByNode) {
		if (!LIVE_CHANGE_OPS.has(latest.op)) continue;
		const resolved = listing.nodesById.get(nodeId);
		if (resolved === undefined || !resolved.usable || resolved.relPath === null) {
			feedLiveOpAbsentFromListing = true;
			break;
		}
	}
	const listingTrusted =
		listing.listingComplete &&
		listing.integrityOk &&
		!listing.feedListingDeleteSkew &&
		!feedLiveOpAbsentFromListing;

	const issuesForPath = (key: string): NormalizedScanIssue[] =>
		scan.issues.filter((issue) => issue.key === null || pathKeyIsUnderOrEqual(key, issue.key));
	// Destination/file-tree guard: an unreadable/locked item anywhere under a
	// destination folder (or on the destination/ancestor) must block remote
	// writes/moves into that folder.
	const issuesForPathTree = (key: string): NormalizedScanIssue[] =>
		scan.issues.filter(
			(issue) =>
				issue.key === null ||
				pathKeyIsUnderOrEqual(key, issue.key) ||
				pathKeyIsUnderOrEqual(issue.key, key),
		);
	type LocalWriteBlock = {
		status: ReconcileBlockedStatus;
		code: string;
		detail: string;
	};
	// Fail-closed guard for every remote-to-local write/move destination: an
	// issue on the destination or any ancestor, or an untrusted/incomplete
	// local scan, means the destination may contain unseen local data that
	// must never be overwritten.
	const localWriteBlockFor = (destKey: string): LocalWriteBlock | null => {
		const issues = issuesForPathTree(destKey);
		const first = issues[0];
		if (first !== undefined) {
			return {
				status: 'blocked_unreadable',
				code: first.code,
				detail: `destination has an unreadable/locked local path (${first.relPath.length > 0 ? first.relPath : first.code}, ${first.code}); remote write deferred to avoid overwriting unseen local data`,
			};
		}
		if (!scanTrusted || !scan.complete) {
			return {
				status: 'deferred',
				code: 'scan_incomplete',
				detail: scan.complete
					? 'local scan had integrity issues; remote write deferred because destination visibility is untrusted'
					: 'local scan was incomplete; remote write deferred because destination visibility is untrusted',
			};
		}
		return null;
	};
	const addLocalWriteBlocked = (nodeId: number, relPath: string, block: LocalWriteBlock): void => {
		acc.blocked.push({
			status: block.status,
			relPath,
			nodeId,
			code: block.code,
			detail: block.detail,
		});
		acc.diagnostics.push({
			code: block.status === 'blocked_unreadable' ? 'blocked_unreadable' : 'deferred',
			detail: block.detail,
			relPath,
			nodeId,
			...(block.status === 'blocked_unreadable' ? { errno: block.code } : {}),
		});
	};

	// 6. Empty-root guard: an empty local scan while prior baseline or remote
	//    state still has tracked entries must never mass-delete remote files.
	if (
		scan.entries.size === 0 &&
		(baseline.entries.length > 0 ||
			baseline.wasNonEmpty ||
			listing.liveNodeCount > 0)
	) {
		acc.diagnostics.push({
			code: 'empty_root_guard',
			detail: `local scan observed zero entries while baseline has ${baseline.entries.length} tracked entr${baseline.entries.length === 1 ? 'y' : 'ies'} and remote has ${listing.liveNodeCount} live node${listing.liveNodeCount === 1 ? '' : 's'}; halting to avoid mass deletion`,
		});
		for (const entry of baseline.entries) {
			const issues = issuesForPath(entry.key);
			const first = issues[0];
			if (first !== undefined) {
				acc.blocked.push({
					status: 'blocked_unreadable',
					relPath: entry.relPath,
					nodeId: entry.nodeId,
					code: first.code,
					detail: `local item is unreadable (${first.code}); last-known mapping preserved, remote delete blocked by empty-root guard`,
				});
			} else {
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: entry.nodeId,
					code: 'empty_root_guard',
					detail: 'empty local scan halted the run; last-known mapping preserved',
				});
			}
		}
		return haltedDecision(acc, feed.previousCursor, feed.resyncRequired, startup);
	}

	// ── local classification ───────────────────────────────────────────────
	const baselineByKey = new Map<string, NormalizedBaselineEntry>();
	const baselineByNodeId = new Map<number, NormalizedBaselineEntry>();
	for (const entry of baseline.entries) {
		baselineByKey.set(entry.key, entry);
		baselineByNodeId.set(entry.nodeId, entry);
	}

	const localStates = new Map<string, LocalState>();
	for (const entry of baseline.entries) {
		const issues = issuesForPath(entry.key);
		const observed = scan.entries.get(entry.key);
		if (issues.length > 0) {
			localStates.set(entry.key, { kind: 'blocked_read', issues });
			continue;
		}
		if (observed !== undefined) {
			if (observed.kind !== entry.kind) {
				localStates.set(entry.key, {
					kind: 'deferred',
					code: 'kind_mismatch',
					detail: `local item kind ${observed.kind} differs from mapped kind ${entry.kind}`,
				});
				continue;
			}
			const caseRenamed = observed.relPath !== entry.relPath;
			if (localMetadataModified(entry, observed)) {
				localStates.set(entry.key, { kind: 'modified', observed, caseRenamed });
			} else {
				localStates.set(entry.key, { kind: 'unchanged', observed, caseRenamed });
			}
			continue;
		}
		if (!scanTrusted) {
			localStates.set(entry.key, {
				kind: 'deferred',
				code: 'scan_incomplete',
				detail: scan.complete
					? 'local scan had integrity issues; missing entries cannot be confirmed as deletions'
					: 'local scan was incomplete; missing entries cannot be confirmed as deletions',
			});
			continue;
		}
		localStates.set(entry.key, { kind: 'deleted' });
	}

	// Untracked local entries (valid, non-reserved, not mapped by path).
	const untrackedByKey = new Map<string, NormalizedScanEntry>();
	const ambiguousUntrackedKeys = new Set<string>();
	for (const local of scan.sortedEntries) {
		if (baselineByKey.has(local.key)) continue;
		if (issuesForPath(local.key).length > 0) continue; // handled as blocked below
		untrackedByKey.set(local.key, local);
	}

	// Detect moves/renames by unique content identity (fail-closed on ambiguity).
	const consumedMoveTargets = new Set<string>();
	if (scanTrusted) {
		const missingByContent = new Map<string, NormalizedBaselineEntry[]>();
		for (const entry of baseline.entries) {
			const state = localStates.get(entry.key);
			if (state?.kind !== 'deleted') continue;
			const key = contentKeyFor(entry.kind, entry.contentSha256, entry.sizeBytes);
			if (key === null) continue;
			const group = missingByContent.get(key);
			if (group === undefined) missingByContent.set(key, [entry]);
			else group.push(entry);
		}
		const untrackedByContent = new Map<string, NormalizedScanEntry[]>();
		for (const local of untrackedByKey.values()) {
			const key = contentKeyFor(local.kind, local.contentSha256, local.sizeBytes);
			if (key === null) continue;
			const group = untrackedByContent.get(key);
			if (group === undefined) untrackedByContent.set(key, [local]);
			else group.push(local);
		}
		const allContentKeys = new Set([...missingByContent.keys(), ...untrackedByContent.keys()]);
		for (const contentKey of allContentKeys) {
			const missing = missingByContent.get(contentKey) ?? [];
			const untracked = untrackedByContent.get(contentKey) ?? [];
			if (missing.length === 0 || untracked.length === 0) continue;
			if (missing.length === 1 && untracked.length === 1) {
				const from = missing[0];
				const to = untracked[0];
				if (from !== undefined && to !== undefined) {
					localStates.set(from.key, {
						kind: 'moved',
						observed: to,
						toRelPath: to.relPath,
						toKey: to.key,
					});
					consumedMoveTargets.add(to.key);
				}
				continue;
			}
			// Ambiguous content match: do not guess a rename, preserve the
			// last-known mapping and defer both sides without deleting.
			acc.diagnostics.push({
				code: 'ambiguous_move',
				detail: `${missing.length} missing mapped item(s) and ${untracked.length} untracked local item(s) share content ${contentKey}; move/rename was not guessed`,
			});
			for (const entry of missing) {
				localStates.set(entry.key, {
					kind: 'deferred',
					code: 'ambiguous_move',
					detail: `ambiguous move/rename candidate for ${entry.relPath}`,
				});
			}
			for (const local of untracked) {
				ambiguousUntrackedKeys.add(local.key);
			}
		}
	}

	// Report local blocked entries (read errors on untracked items and local
	// state blockers for mapped entries).
	for (const local of scan.sortedEntries) {
		if (baselineByKey.has(local.key)) continue;
		const issues = issuesForPath(local.key);
		if (issues.length === 0) continue;
		const first = issues[0];
		acc.blocked.push({
			status: 'blocked_unreadable',
			relPath: local.relPath,
			code: first?.code ?? 'UNREADABLE',
			detail: `local item is unreadable (${first?.code ?? 'UNREADABLE'}); not treated as a deletion`,
		});
	}
	for (const entry of baseline.entries) {
		const state = localStates.get(entry.key);
		if (state?.kind === 'blocked_read') {
			const first = state.issues[0];
			acc.blocked.push({
				status: 'blocked_unreadable',
				relPath: entry.relPath,
				nodeId: entry.nodeId,
				code: first?.code ?? 'UNREADABLE',
				detail: `local item is unreadable (${first?.code ?? 'UNREADABLE'}); last-known mapping preserved, remote delete blocked`,
			});
		} else if (state?.kind === 'deferred') {
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: entry.nodeId,
				code: state.code,
				detail: state.detail,
			});
		}
	}

	// ── mapping rebind (resync / re-created node ids) ──────────────────────
	const reboundTargets = new Map<string, NormalizedRemoteNode>();
	const rejectedRebinds = new Map<
		string,
		{ reason: ReconcileExcludedReason; detail: string }
	>();
	const consumedRemoteIds = new Set<number>();
	for (const entry of baseline.entries) {
		const state = localStates.get(entry.key);
		// Only an unchanged local item may be rebound to a recreated node id.
		// Locally deleted/moved/modified items keep their original mapping so a
		// replacement remote node is never silently deleted or overwritten.
		if (state === undefined || state.kind !== 'unchanged') continue;
		// A locally case-renamed item is a pending local change, not an
		// unchanged item that may silently adopt a replacement remote node.
		if (state.caseRenamed) continue;
		const oldNode = listing.nodesById.get(entry.nodeId);
		const oldLiveUsable =
			oldNode !== undefined &&
			oldNode.usable &&
			oldNode.relPath !== null &&
			!oldNode.effectiveDeleted;
		if (oldLiveUsable) continue;
		if (entry.kind === 'folder') {
			// Never rebind a folder whose local subtree still has unresolved
			// local conflicts, untracked additions or read issues: the folder's
			// remote deletion must stay protected instead of silently adopting a
			// recreated remote folder at the same path.
			const prefix = `${entry.key}/`;
			const localDescendantConflict =
				scan.issues.some(
					(issue) =>
						issue.key === null ||
						issue.key === entry.key ||
						issue.key.startsWith(prefix),
				) ||
				scan.sortedEntries.some(
					(localEntry) => localEntry.key.startsWith(prefix) && !baselineByKey.has(localEntry.key),
				) ||
				baseline.entries.some((other) => {
					if (!other.key.startsWith(prefix)) return false;
					const otherState = localStates.get(other.key);
					return (
						otherState === undefined ||
						otherState.kind !== 'unchanged' ||
						otherState.caseRenamed
					);
				});
			if (localDescendantConflict) continue;
		}
		const candidate = listing.byPathKey.get(entry.key);
		if (
			candidate === undefined ||
			candidate.nodeId === entry.nodeId ||
			candidate.effectiveDeleted ||
			consumedRemoteIds.has(candidate.nodeId) ||
			baselineByNodeId.has(candidate.nodeId)
		) {
			continue;
		}
		// Never adopt a replacement node that sync would not be allowed to
		// materialize (object-scoped ACL / capability and content confirmation).
		if (candidate.node.kind === entry.kind) {
			const downloadable = remoteDownloadable(candidate.node);
			if (!downloadable.ok) {
				rejectedRebinds.set(entry.key, {
					reason: downloadable.reason,
					detail: `replacement remote node ${candidate.nodeId} at ${entry.relPath} is not adopted: ${downloadable.detail}`,
				});
				acc.excluded.push({
					nodeId: candidate.nodeId,
					relPath: candidate.relPath ?? entry.relPath,
					reason: downloadable.reason,
					detail: `replacement remote node was not adopted into the mapping: ${downloadable.detail}`,
				});
				continue;
			}
			if (entry.kind === 'file') {
				const contentConfirmed = remoteFileContentConfirmed(candidate.node);
				if (!contentConfirmed.ok) {
					rejectedRebinds.set(entry.key, {
						reason: contentConfirmed.reason,
						detail: `replacement remote node ${candidate.nodeId} at ${entry.relPath} is not adopted: ${contentConfirmed.detail}`,
					});
					acc.excluded.push({
						nodeId: candidate.nodeId,
						relPath: candidate.relPath ?? entry.relPath,
						reason: contentConfirmed.reason,
						detail: `replacement remote node was not adopted into the mapping: ${contentConfirmed.detail}`,
					});
					continue;
				}
			}
		}
		if (
			!contentMatches(
				entry.kind,
				entry.contentSha256,
				entry.sizeBytes,
				candidate.node.kind,
				candidate.node.contentSha256 ?? null,
				candidate.node.sizeBytes ?? null,
			)
		) {
			continue;
		}
		reboundTargets.set(entry.key, candidate);
		consumedRemoteIds.add(candidate.nodeId);
		acc.diagnostics.push({
			code: 'mapping_rebuilt',
			detail: `rebound ${entry.relPath} from node ${entry.nodeId} to node ${candidate.nodeId} by matching path/content`,
			relPath: entry.relPath,
			nodeId: candidate.nodeId,
		});
	}

	// ── remote disposition per mapped entry ────────────────────────────────
	const remoteDispositionFor = (
		entry: NormalizedBaselineEntry,
		effectiveNodeId: number,
	): RemoteDisposition => {
		const rejectedRebind = rejectedRebinds.get(entry.key);
		if (rejectedRebind !== undefined) {
			return {
				kind: 'blocked',
				code: rejectedRebind.reason,
				detail: rejectedRebind.detail,
			};
		}
		const resolved = listing.nodesById.get(effectiveNodeId);
		if (resolved !== undefined) {
			if (!resolved.usable || resolved.relPath === null) {
				return {
					kind: 'blocked',
					code: listing.listingComplete ? 'remote_snapshot_integrity' : 'remote_partial_listing',
					detail: listing.listingComplete
						? `remote node ${effectiveNodeId} path/identity could not be resolved`
						: `remote node ${effectiveNodeId} was not fully resolved in a partial listing`,
				};
			}
			if (resolved.effectiveDeleted) {
				if (listing.skewedDeletedNodeIds.has(effectiveNodeId)) {
					return {
						kind: 'blocked',
						code: 'remote_snapshot_integrity',
						detail: `change feed reports a live change for node ${effectiveNodeId} while the listing snapshot still marks it or an ancestor deleted; deletion suppressed until the listing catches up`,
					};
				}
				return { kind: 'deleted' };
			}
			const latest = feed.latestOpByNode.get(effectiveNodeId);
			const opChanged = latest !== undefined && LIVE_CHANGE_OPS.has(latest.op);
			const pathChanged = resolved.key !== entry.key;
			const isRebound = effectiveNodeId !== entry.nodeId;
			const contentChanged =
				resolved.node.kind !== entry.kind ||
				(!isRebound && fieldsDiffer(resolved.node.headVersionId ?? null, entry.headVersionId)) ||
				fieldsDiffer(resolved.node.contentSha256 ?? null, entry.contentSha256) ||
				fieldsDiffer(resolved.node.sizeBytes ?? null, entry.sizeBytes);
			if (pathChanged || contentChanged || opChanged) {
				return { kind: 'modified', node: resolved, pathChanged, contentChanged };
			}
			return { kind: 'unchanged', node: resolved };
		}
		// Node is absent from the listing.
		if (!listingTrusted) {
			return {
				kind: 'blocked',
				code: listing.listingComplete ? 'remote_snapshot_integrity' : 'remote_partial_listing',
				detail: listing.listingComplete
					? `remote node ${effectiveNodeId} is absent from an integrity-failed listing; absence is not treated as deletion`
					: `remote node ${effectiveNodeId} is absent from a partial listing; omissions are never treated as deletions`,
			};
		}
		const latest = feed.latestOpByNode.get(effectiveNodeId);
		if (latest !== undefined && LIVE_CHANGE_OPS.has(latest.op)) {
			return {
				kind: 'blocked',
				code: 'remote_snapshot_integrity',
				detail: `change feed reports a live change for node ${effectiveNodeId} that is absent from the complete listing`,
			};
		}
		return { kind: 'deleted' };
	};

	const effectiveNodeIdFor = (entry: NormalizedBaselineEntry): number =>
		reboundTargets.get(entry.key)?.nodeId ?? entry.nodeId;

	const remoteDispositions = new Map<string, RemoteDisposition>();
	for (const entry of baseline.entries) {
		remoteDispositions.set(entry.key, remoteDispositionFor(entry, effectiveNodeIdFor(entry)));
	}

	// ── remote additions ownership helpers ─────────────────────────────────
	const baselineNodeIds = new Set(baseline.entries.map((entry) => entry.nodeId));
	const adoptedMappingKeys = new Set<string>();

	const trackingFromBaseline = (
		entry: NormalizedBaselineEntry,
		updates: Partial<TrackedEntry> = {},
		useRebound = false,
	): TrackedEntry => {
		const rebound = useRebound ? reboundTargets.get(entry.key) : undefined;
		const base: TrackedEntry = {
			relPath: entry.relPath,
			nodeId: rebound?.nodeId ?? entry.nodeId,
			kind: entry.kind,
			headVersionId: rebound?.node.headVersionId ?? entry.headVersionId,
			contentSha256: rebound?.node.contentSha256 ?? entry.contentSha256,
			sizeBytes: rebound?.node.sizeBytes ?? entry.sizeBytes,
			mtimeMs: entry.mtimeMs,
		};
		return { ...base, ...updates };
	};

	// Folder-delete safety: defer deleting a missing folder while any mapped
	// descendant is not itself a confirmed local delete with an unchanged or
	// deleted remote state (including moved descendants).
	const folderDeleteSafe = (entry: NormalizedBaselineEntry): boolean => {
		const prefix = `${entry.key}/`;
		// Fail closed on any scan issue at or beneath the folder (for example a
		// locked/unreadable untracked child) or any live/untracked local entry
		// under the folder prefix.
		for (const issue of scan.issues) {
			if (issue.key === null || issue.key === entry.key || issue.key.startsWith(prefix)) {
				return false;
			}
		}
		for (const local of scan.sortedEntries) {
			if (local.key.startsWith(prefix)) return false;
		}
		for (const other of baseline.entries) {
			if (!other.key.startsWith(prefix)) continue;
			const state = localStates.get(other.key);
			if (state?.kind !== 'deleted') return false;
			const remote = remoteDispositions.get(other.key);
			if (remote === undefined || remote.kind === 'blocked' || remote.kind === 'modified') {
				return false;
			}
		}
		return true;
	};
	// Live remote descendants of a locally deleted folder must be checked across
	// ALL live listing nodes (not just `liveUsable`, which drops nodes whose
	// path could not be resolved) by walking each node's `parentId` chain up to
	// the folder. A remote-new/moved-in descendant blocks the folder delete, and
	// any live node whose parent chain or path cannot be resolved fails closed
	// because it cannot be proven to live outside the folder.
	type FolderRemoteDescendantBlocker = {
		node: NormalizedRemoteNode;
		reason: 'new_descendant' | 'unresolved_descendant' | 'unresolved_chain';
	};
	const folderRemoteDescendantBlocker = (
		entry: NormalizedBaselineEntry,
		folderNodeId: number,
	): FolderRemoteDescendantBlocker | undefined => {
		const folderPrefix = `${entry.key}/`;
		const liveNodes = [...listing.nodesById.values()]
			.filter((node) => !node.effectiveDeleted && node.nodeId !== folderNodeId)
			.sort((a, b) => a.nodeId - b.nodeId);
		for (const node of liveNodes) {
			let currentId: number | null = node.node.parentId;
			const seen = new Set<number>();
			let reachedFolder = false;
			while (currentId !== null) {
				if (currentId === folderNodeId) {
					reachedFolder = true;
					break;
				}
				if (seen.has(currentId)) break;
				seen.add(currentId);
				const parent = listing.nodesById.get(currentId);
				if (parent === undefined) break;
				currentId = parent.node.parentId;
			}
			if (!reachedFolder) {
				// A non-null `currentId` here means a cycle or an unknown parent
				// stopped the walk: treat the node as a fail-closed blocker.
				if (currentId !== null) return { node, reason: 'unresolved_chain' };
				if (node.key === null || !node.key.startsWith(folderPrefix)) continue;
			}
			if (node.key === null || node.relPath === null) {
				return { node, reason: 'unresolved_descendant' };
			}
			const baselineForNode = baselineByNodeId.get(node.nodeId);
			if (baselineForNode === undefined || !baselineForNode.key.startsWith(folderPrefix)) {
				return { node, reason: 'new_descendant' };
			}
		}
		return undefined;
	};
	// Symmetric folder-delete safety for a remotely deleted folder: any local
	// descendant that is locally modified, untracked/new, unreadable/locked,
	// deferred/conflicted or obscured by an untrusted/incomplete local scan
	// blocks removing the folder locally so protected children survive.
	const folderRemoteDeleteBlock = (entry: NormalizedBaselineEntry): LocalWriteBlock | null => {
		if (!scanTrusted || !scan.complete) {
			return {
				status: 'deferred',
				code: 'scan_incomplete',
				detail: scan.complete
					? 'local scan had integrity issues; folder remote deletion deferred because descendant state is untrusted'
					: 'local scan was incomplete; folder remote deletion deferred because descendant state is untrusted',
			};
		}
		const prefix = `${entry.key}/`;
		const issue = scan.issues.find(
			(candidate) => candidate.key === null || pathKeyIsUnderOrEqual(candidate.key, entry.key),
		);
		if (issue !== undefined) {
			return {
				status: 'blocked_unreadable',
				code: issue.code,
				detail: `local descendant ${issue.relPath.length > 0 ? issue.relPath : entry.relPath} is unreadable/locked (${issue.code}); folder remote deletion blocked to preserve it`,
			};
		}
		for (const local of scan.sortedEntries) {
			if (!local.key.startsWith(prefix)) continue;
			if (baselineByKey.has(local.key)) continue;
			return {
				status: 'deferred',
				code: 'folder_descendants_pending',
				detail: `untracked local descendant ${local.relPath} would be destroyed by folder remote deletion; folder preserved`,
			};
		}
		for (const other of baseline.entries) {
			if (!other.key.startsWith(prefix)) continue;
			const state = localStates.get(other.key);
			if (state === undefined) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local state for descendant ${other.relPath} is unresolved; folder remote deletion blocked`,
				};
			}
			if (state.kind === 'blocked_read') {
				return {
					status: 'blocked_unreadable',
					code: state.issues[0]?.code ?? 'UNREADABLE',
					detail: `local descendant ${other.relPath} is unreadable/locked; folder remote deletion blocked to preserve it`,
				};
			}
			if (state.kind === 'deferred') {
				return {
					status: 'deferred',
					code: state.code,
					detail: `local descendant ${other.relPath} is deferred (${state.code}); folder remote deletion blocked`,
				};
			}
			if (state.kind === 'modified' || state.kind === 'moved') {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local descendant ${other.relPath} is locally modified; folder remote deletion blocked to preserve the local_modified_remote_deleted conflict`,
				};
			}
			if (state.kind === 'unchanged' && state.caseRenamed) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local descendant ${other.relPath} has an unpropagated case rename; folder remote deletion blocked`,
				};
			}
			const remote = remoteDispositions.get(other.key);
			if (remote === undefined || remote.kind !== 'deleted') {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `remote state for descendant ${other.relPath} is not a confirmed delete; folder remote deletion blocked`,
				};
			}
		}
		return null;
	};
	// Remote folder move/rename safety: relocating a folder locally must not
	// displace locked/unreadable descendants, conflicted mapped descendants or
	// untracked local children (or collide with local/mapped content at the
	// destination folder).
	const folderMoveBlock = (
		entry: NormalizedBaselineEntry,
		node: NormalizedRemoteNode,
	): LocalWriteBlock | null => {
		if (!scanTrusted || !scan.complete) {
			return {
				status: 'deferred',
				code: 'scan_incomplete',
				detail: scan.complete
					? 'local scan had integrity issues; remote folder move deferred because descendant state is untrusted'
					: 'local scan was incomplete; remote folder move deferred because descendant state is untrusted',
			};
		}
		const sourceKey = entry.key;
		const destKey = node.key ?? sourceKey;
		const sourcePrefix = `${sourceKey}/`;
		const destPrefix = `${destKey}/`;
		const relatedIssue = scan.issues.find(
			(issue) =>
				issue.key === null ||
				pathKeyIsUnderOrEqual(issue.key, sourceKey) ||
				pathKeyIsUnderOrEqual(sourceKey, issue.key) ||
				pathKeyIsUnderOrEqual(issue.key, destKey) ||
				pathKeyIsUnderOrEqual(destKey, issue.key),
		);
		if (relatedIssue !== undefined) {
			return {
				status: 'blocked_unreadable',
				code: relatedIssue.code,
				detail: `local descendant ${relatedIssue.relPath.length > 0 ? relatedIssue.relPath : entry.relPath} is unreadable/locked (${relatedIssue.code}); remote folder move deferred to preserve it`,
			};
		}
		for (const local of scan.sortedEntries) {
			if (local.key.startsWith(destPrefix)) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local entry ${local.relPath} occupies the remote folder move destination; folder move deferred`,
				};
			}
			if (local.key.startsWith(sourcePrefix) && !baselineByKey.has(local.key)) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `untracked local descendant ${local.relPath} would be relocated by the remote folder move; folder move deferred`,
				};
			}
		}
		for (const other of baseline.entries) {
			if (other.nodeId === entry.nodeId) continue;
			if (other.key === destKey || other.key.startsWith(destPrefix)) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `mapped local entry ${other.relPath} occupies the remote folder move destination; folder move deferred`,
				};
			}
			if (!other.key.startsWith(sourcePrefix)) continue;
			const state = localStates.get(other.key);
			const remote = remoteDispositions.get(other.key);
			if (state === undefined) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local state for descendant ${other.relPath} is unresolved; folder move blocked`,
				};
			}
			if (state.kind === 'blocked_read') {
				return {
					status: 'blocked_unreadable',
					code: state.issues[0]?.code ?? 'UNREADABLE',
					detail: `local descendant ${other.relPath} is unreadable/locked; folder move blocked to preserve it`,
				};
			}
			if (state.kind === 'deferred') {
				return {
					status: 'deferred',
					code: state.code,
					detail: `local descendant ${other.relPath} is deferred (${state.code}); folder move blocked`,
				};
			}
			if (state.kind === 'modified' || state.kind === 'moved') {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local descendant ${other.relPath} is locally modified; folder move blocked to preserve its conflict`,
				};
			}
			if (state.kind === 'unchanged' && state.caseRenamed) {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `local descendant ${other.relPath} has an unpropagated case rename; folder move blocked`,
				};
			}
			if (state.kind === 'deleted') {
				if (remote === undefined || remote.kind !== 'deleted') {
					return {
						status: 'deferred',
						code: 'folder_descendants_pending',
						detail: `local descendant ${other.relPath} was deleted locally while its remote state is unresolved/modified; folder move blocked`,
					};
				}
				continue;
			}
			if (remote === undefined || remote.kind === 'blocked') {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `remote state for descendant ${other.relPath} is unresolved; folder move blocked`,
				};
			}
			if (remote.kind === 'deleted') {
				return {
					status: 'deferred',
					code: 'folder_descendants_pending',
					detail: `remote descendant ${other.relPath} was deleted while its parent folder moved; folder move blocked`,
				};
			}
			if (remote.kind === 'modified' || remote.kind === 'unchanged') {
				const expectedKey = `${destKey}${other.key.slice(sourceKey.length)}`;
				if (remote.node.key === null) {
					return {
						status: 'deferred',
						code: 'folder_descendants_pending',
						detail: `remote descendant ${other.relPath} has an unresolvable path while its parent folder moved; folder move blocked`,
					};
				}
				if (remote.node.key !== expectedKey) {
					if (pathKeyIsUnderOrEqual(remote.node.key, destKey) && remote.node.key !== destKey) {
						// Renamed/moved within the moved destination subtree: let the
						// ancestor folder move run first; baselineSorted defers this
						// descendant's own move to the next pass with a coherent
						// inherited mapping path, avoiding a deadlock or pre-creating
						// the destination folder.
						continue;
					}
					return {
						status: 'deferred',
						code: 'folder_descendants_pending',
						detail: `remote descendant ${other.relPath} resolved to ${remote.node.relPath ?? 'an unexpected path'} outside the moved folder; its evacuation is planned first and the folder move is deferred`,
					};
				}
				// This descendant rides along with the folder move
				// (`node.key === expectedKey`). Defer the folder move unless
				// every riding descendant can be materialized at the inherited
				// destination: otherwise baselineSorted would move the folder on
				// disk while resetting the child's mapping to its stale pre-move
				// path, desynchronizing `acc.mapping` from the filesystem.
				if (remote.node.reservedName || remote.node.unsafeName) {
					const reason = remote.node.reservedName ? 'reserved_local_name' : 'unsafe_local_name';
					return {
						status: 'deferred',
						code: 'folder_descendants_pending',
						detail: `remote descendant ${other.relPath} (now ${remote.node.relPath ?? expectedKey}) has an unusable local name (${reason}); folder move deferred`,
					};
				}
				const descendantDownloadable = remoteDownloadable(remote.node.node);
				if (!descendantDownloadable.ok) {
					return {
						status: 'deferred',
						code: 'folder_descendants_pending',
						detail: `remote descendant ${other.relPath} is not downloadable (${descendantDownloadable.reason}); folder move deferred`,
					};
				}
				if (remote.node.node.kind === 'file') {
					const descendantContent = remoteFileContentConfirmed(remote.node.node);
					if (!descendantContent.ok) {
						return {
							status: 'deferred',
							code: 'folder_descendants_pending',
							detail: `remote descendant ${other.relPath} content is unconfirmed (${descendantContent.reason}); folder move deferred`,
						};
					}
				}
			}
		}
		return null;
	};

	// Process mapped entries shallow-first so a planned ancestor folder delete
	// can absorb descendant deletes deterministically.
	const baselineSorted = [...baseline.entries].sort(
		(a, b) =>
			a.key.split('/').length - b.key.split('/').length ||
			compareText(a.key, b.key) ||
			a.nodeId - b.nodeId,
	);
	const plannedDeletedFolderKeys: string[] = [];
	const deferredDeletedFolderKeys: string[] = [];
	const protectedRemoteDeleteFolderKeys: string[] = [];
	const targetTracking = new Map<number, TrackedEntry>();
	const droppedBaselineNodeIds = new Set<number>();
	type PlannedRemoteMoveFolder = { destKey: string; destRelPath: string };
	const plannedRemoteMoveFolders = new Map<string, PlannedRemoteMoveFolder>();
	const deferredRemoteMoveFolders = new Set<string>();
	const pendingRemoteFolderKeys = new Set<string>();
	const deferredRemoteMoveDestFolders = new Map<string, string>();
	const matchesDeferredFolder = (key: string, folderKey: string): boolean =>
		key === folderKey || key.startsWith(`${folderKey}/`);
	const deferredFolderForSets = (
		key: string,
		sourceFolders: ReadonlySet<string>,
		destFolders: ReadonlyMap<string, string>,
		excludeSourceKey?: string,
	): string | undefined => {
		for (const folderKey of sourceFolders) {
			if (excludeSourceKey !== undefined && folderKey === excludeSourceKey) continue;
			if (matchesDeferredFolder(key, folderKey)) return folderKey;
		}
		for (const [folderKey, sourceKey] of destFolders) {
			if (excludeSourceKey !== undefined && sourceKey === excludeSourceKey) continue;
			if (matchesDeferredFolder(key, folderKey)) return folderKey;
		}
		return undefined;
	};
	// A deferred remote folder move reserves BOTH its stale source subtree and
	// its destination subtree until the move completes; otherwise a new remote
	// child under the destination would be materialized early and permanently
	// block the pending folder move.
	const deferRemoteMoveFolder = (sourceKey: string, destKey: string | null): void => {
		deferredRemoteMoveFolders.add(sourceKey);
		if (destKey !== null && destKey !== sourceKey) {
			deferredRemoteMoveDestFolders.set(destKey, sourceKey);
		}
	};
	const deferredMoveFolderFor = (key: string, excludeSourceKey?: string): string | undefined =>
		deferredFolderForSets(
			key,
			deferredRemoteMoveFolders,
			deferredRemoteMoveDestFolders,
			excludeSourceKey,
		);
	const mappingKeyReservedBy = (
		key: string,
		excludedNodeIds: readonly number[] = [],
	): TrackedEntry | undefined => {
		const excluded = new Set(excludedNodeIds);
		for (const [slotNodeId, tracked] of targetTracking) {
			if (excluded.has(slotNodeId) || excluded.has(tracked.nodeId)) continue;
			if (foldWindowsCase(tracked.relPath) === key) return tracked;
		}
		for (const [slotNodeId, tracked] of acc.mapping) {
			if (excluded.has(slotNodeId) || excluded.has(tracked.nodeId)) continue;
			if (droppedBaselineNodeIds.has(slotNodeId)) continue;
			if (foldWindowsCase(tracked.relPath) === key) return tracked;
		}
		return undefined;
	};
	const plannedAncestorMoveDestFrom = (
		planned: ReadonlyMap<string, PlannedRemoteMoveFolder>,
		entryKey: string,
		entryRelPath: string,
	): { destKey: string; destRelPath: string } | null => {
		for (const [fromKey, move] of planned) {
			if (entryKey.startsWith(`${fromKey}/`)) {
				const suffixKey = entryKey.slice(fromKey.length);
				const suffixRelPath = entryRelPath.slice(fromKey.length);
				return {
					destKey: `${move.destKey}${suffixKey}`,
					destRelPath: `${move.destRelPath}${suffixRelPath}`,
				};
			}
		}
		return null;
	};
	const plannedAncestorMoveDest = (
		entryKey: string,
		entryRelPath: string,
	): { destKey: string; destRelPath: string } | null =>
		plannedAncestorMoveDestFrom(plannedRemoteMoveFolders, entryKey, entryRelPath);
	const setTargetTracking = (slotNodeId: number, tracked: TrackedEntry): void => {
		const folded = foldWindowsCase(tracked.relPath);
		for (const [otherSlotNodeId, other] of targetTracking) {
			if (otherSlotNodeId === slotNodeId) continue;
			if (foldWindowsCase(other.relPath) !== folded) continue;
			acc.mappingIntegrityFailed = true;
			acc.diagnostics.push({
				code: 'mapping_integrity',
				detail: `duplicate folded mapping path ${tracked.relPath} for nodes ${other.nodeId} and ${tracked.nodeId}; refusing to overwrite`,
				relPath: tracked.relPath,
				nodeId: tracked.nodeId,
			});
			return;
		}
		targetTracking.set(slotNodeId, tracked);
	};
	const protectedRemoteDeleteFolderFor = (key: string): string | undefined =>
		protectedRemoteDeleteFolderKeys.find((folderKey) => pathKeyIsUnderOrEqual(key, folderKey));
	// Returns the source key of a planned folder move whose destination contains
	// `targetKey` while `entryKey` is not a descendant of that planned move.
	// Such non-descendant remote moves/downloads are deferred for one cycle so an
	// early write cannot materialize a non-empty directory at the destination
	// before the planned folder rename executes.
	const plannedMoveDestinationConflict = (
		planned: ReadonlyMap<string, PlannedRemoteMoveFolder>,
		entryKey: string,
		targetKey: string | null,
	): string | undefined => {
		if (targetKey === null) return undefined;
		for (const [sourceKey, move] of planned) {
			if (sourceKey === entryKey) continue;
			if (!pathKeyIsUnderOrEqual(targetKey, move.destKey)) continue;
			if (pathKeyIsUnderOrEqual(entryKey, sourceKey)) continue;
			return sourceKey;
		}
		return undefined;
	};
	const plannedFolderMoveTouchesKey = (key: string): boolean => {
		for (const [sourceKey, move] of plannedRemoteMoveFolders) {
			if (pathKeyIsUnderOrEqual(key, sourceKey)) return true;
			if (pathKeyIsUnderOrEqual(key, move.destKey)) return true;
		}
		return false;
	};
	const remoteNodeDescendsFromPlannedMoveSource = (
		node: NormalizedRemoteNode,
		sourceKey: string,
	): boolean => {
		const sourceEntry = baselineByKey.get(sourceKey);
		if (sourceEntry === undefined) return false;
		const sourceNodeId = reboundTargets.get(sourceKey)?.nodeId ?? sourceEntry.nodeId;
		let currentId: number | null = node.node.parentId;
		const seen = new Set<number>();
		while (currentId !== null && !seen.has(currentId)) {
			if (currentId === sourceNodeId) return true;
			seen.add(currentId);
			const parent = listing.nodesById.get(currentId);
			if (parent === undefined) break;
			currentId = parent.node.parentId;
		}
		return false;
	};
	// File-vs-folder prefix collision occupancy across local scan, remote
	// listing and preserved/planned mapping. A file cannot live under a folder
	// path (or an ancestor file path), and a file destination must not have
	// descendants. Used by every local/remote write and move destination.
	const localFileKeys = new Set<string>();
	const localKeysWithDescendants = new Set<string>();
	for (const localEntry of scan.sortedEntries) {
		if (localEntry.kind === 'file') localFileKeys.add(localEntry.key);
		for (const ancestor of strictAncestorKeys(localEntry.key)) {
			localKeysWithDescendants.add(ancestor);
		}
	}
	const remoteLiveFileKeys = new Set<string>();
	const remoteKeysWithDescendants = new Set<string>();
	for (const liveNode of listing.nodesById.values()) {
		if (liveNode.effectiveDeleted || liveNode.key === null) continue;
		if (liveNode.node.kind === 'file') remoteLiveFileKeys.add(liveNode.key);
		for (const ancestor of strictAncestorKeys(liveNode.key)) {
			remoteKeysWithDescendants.add(ancestor);
		}
	}
	const mappingOccupiesPath = (
		key: string,
		kind: 'file' | 'folder' | undefined,
		excludedNodeIds: readonly number[],
	): boolean => {
		const excluded = new Set(excludedNodeIds);
		const matches = (trackedEntry: TrackedEntry): boolean =>
			foldWindowsCase(trackedEntry.relPath) === key &&
			(kind === undefined || trackedEntry.kind === kind);
		for (const [slotNodeId, trackedEntry] of targetTracking) {
			if (excluded.has(slotNodeId) || excluded.has(trackedEntry.nodeId)) continue;
			if (matches(trackedEntry)) return true;
		}
		for (const [slotNodeId, trackedEntry] of acc.mapping) {
			if (excluded.has(slotNodeId) || excluded.has(trackedEntry.nodeId)) continue;
			if (targetTracking.has(slotNodeId)) continue;
			if (droppedBaselineNodeIds.has(slotNodeId)) continue;
			if (matches(trackedEntry)) return true;
		}
		return false;
	};
	const mappingHasDescendantPath = (
		key: string,
		excludedNodeIds: readonly number[],
	): boolean => {
		const excluded = new Set(excludedNodeIds);
		const prefix = `${key}/`;
		const matches = (trackedEntry: TrackedEntry): boolean =>
			foldWindowsCase(trackedEntry.relPath).startsWith(prefix);
		for (const [slotNodeId, trackedEntry] of targetTracking) {
			if (excluded.has(slotNodeId) || excluded.has(trackedEntry.nodeId)) continue;
			if (matches(trackedEntry)) return true;
		}
		for (const [slotNodeId, trackedEntry] of acc.mapping) {
			if (excluded.has(slotNodeId) || excluded.has(trackedEntry.nodeId)) continue;
			if (targetTracking.has(slotNodeId)) continue;
			if (droppedBaselineNodeIds.has(slotNodeId)) continue;
			if (matches(trackedEntry)) return true;
		}
		return false;
	};
	interface PrefixCollision {
		kind: 'ancestor_file' | 'descendant';
		key: string;
		source: 'local' | 'remote' | 'mapping';
	}
	const findFileFolderPrefixCollision = (
		key: string,
		kind: 'file' | 'folder',
		excludedNodeIds: readonly number[] = [],
	): PrefixCollision | null => {
		for (const ancestor of strictAncestorKeys(key)) {
			if (localFileKeys.has(ancestor)) {
				return { kind: 'ancestor_file', key: ancestor, source: 'local' };
			}
			if (remoteLiveFileKeys.has(ancestor)) {
				return { kind: 'ancestor_file', key: ancestor, source: 'remote' };
			}
			if (mappingOccupiesPath(ancestor, 'file', excludedNodeIds)) {
				return { kind: 'ancestor_file', key: ancestor, source: 'mapping' };
			}
		}
		if (kind === 'file') {
			if (localKeysWithDescendants.has(key)) {
				return { kind: 'descendant', key, source: 'local' };
			}
			if (remoteKeysWithDescendants.has(key)) {
				return { kind: 'descendant', key, source: 'remote' };
			}
			if (mappingHasDescendantPath(key, excludedNodeIds)) {
				return { kind: 'descendant', key, source: 'mapping' };
			}
		}
		return null;
	};

	// ── folder pre-pass ────────────────────────────────────────────────────
	// All folder-level decisions (protected remote deletes, planned remote
	// folder moves, deferred folder moves and inherited destination slots) are
	// computed before any file-level action so sort order can never let an
	// unrelated entry steal a destination or write into a preserved folder.
	const baselineFolderEntries = baselineSorted.filter((entry) => entry.kind === 'folder');
	for (const entry of baselineFolderEntries) {
		const localState = localStates.get(entry.key);
		if (localState === undefined) continue;
		// Include locally case-renamed unchanged folders: baselineSorted emits
		// `local_modified_remote_deleted` and preserves them in `acc.mapping`, so
		// their subtree must stay protected from writes just like other
		// preserved remotely deleted folders.
		if (localState.kind !== 'unchanged') continue;
		const remote = remoteDispositions.get(entry.key);
		if (remote === undefined || remote.kind !== 'deleted') continue;
		if (protectedRemoteDeleteFolderKeys.some((folderKey) => entry.key.startsWith(`${folderKey}/`))) {
			continue;
		}
		if (folderRemoteDeleteBlock(entry) !== null || localState.caseRenamed) {
			protectedRemoteDeleteFolderKeys.push(entry.key);
		}
	}

	type FolderMovePrepassStatus =
		| { kind: 'planned'; destKey: string; destRelPath: string }
		| { kind: 'deferred' }
		| { kind: 'inherited'; relPath: string }
		| { kind: 'inherited_deferred'; relPath: string };

	const reservationsEqual = (
		left: ReadonlyMap<number, TrackedEntry>,
		right: ReadonlyMap<number, TrackedEntry>,
	): boolean => {
		if (left.size !== right.size) return false;
		for (const [slotNodeId, tracked] of left) {
			const other = right.get(slotNodeId);
			if (
				other === undefined ||
				other.nodeId !== tracked.nodeId ||
				other.relPath !== tracked.relPath ||
				other.kind !== tracked.kind ||
				other.headVersionId !== tracked.headVersionId ||
				other.contentSha256 !== tracked.contentSha256 ||
				other.sizeBytes !== tracked.sizeBytes ||
				other.mtimeMs !== tracked.mtimeMs
			) {
				return false;
			}
		}
		return true;
	};
	const plannedMovesEqual = (
		left: ReadonlyMap<string, PlannedRemoteMoveFolder>,
		right: ReadonlyMap<string, PlannedRemoteMoveFolder>,
	): boolean => {
		if (left.size !== right.size) return false;
		for (const [key, move] of left) {
			const other = right.get(key);
			if (
				other === undefined ||
				other.destKey !== move.destKey ||
				other.destRelPath !== move.destRelPath
			) {
				return false;
			}
		}
		return true;
	};
	const stringSetsEqual = (left: ReadonlySet<string>, right: ReadonlySet<string>): boolean => {
		if (left.size !== right.size) return false;
		for (const value of left) if (!right.has(value)) return false;
		return true;
	};
	const stringMapsEqual = (
		left: ReadonlyMap<string, string>,
		right: ReadonlyMap<string, string>,
	): boolean => {
		if (left.size !== right.size) return false;
		for (const [key, value] of left) if (right.get(key) !== value) return false;
		return true;
	};
	const reservationsIncludeKey = (
		reservations: ReadonlyMap<number, TrackedEntry>,
		key: string,
		excludedNodeIds: readonly number[],
	): TrackedEntry | undefined => {
		const excluded = new Set(excludedNodeIds);
		for (const [slotNodeId, tracked] of reservations) {
			if (excluded.has(slotNodeId) || excluded.has(tracked.nodeId)) continue;
			if (foldWindowsCase(tracked.relPath) === key) return tracked;
		}
		return undefined;
	};
	const computeInheritedReservations = (
		planned: ReadonlyMap<string, PlannedRemoteMoveFolder>,
		deferredSources: ReadonlySet<string>,
		deferredDests: ReadonlyMap<string, string>,
		statuses: ReadonlyMap<string, FolderMovePrepassStatus>,
	): Map<number, TrackedEntry> => {
		const reservations = new Map<number, TrackedEntry>();
		// Reserve planned folder destinations themselves.
		for (const [sourceKey, move] of planned) {
			const entry = baselineByKey.get(sourceKey);
			if (entry === undefined) continue;
			reservations.set(
				entry.nodeId,
				trackingFromBaseline(entry, { relPath: move.destRelPath, mtimeMs: null }, true),
			);
		}
		for (const entry of baseline.entries) {
			const localState = localStates.get(entry.key);
			if (localState === undefined || localState.kind !== 'unchanged' || localState.caseRenamed) {
				continue;
			}
			const remote = remoteDispositions.get(entry.key);
			if (remote === undefined || remote.kind !== 'modified') continue;
			const inherited = plannedAncestorMoveDestFrom(planned, entry.key, entry.relPath);
			const status = statuses.get(entry.key);
			if (status?.kind === 'deferred') continue;
			const ancestorDeferred = deferredFolderForSets(
				entry.key,
				deferredSources,
				deferredDests,
				entry.key,
			);
			const node = remote.node;
			const targetDeferred =
				node.key === null
					? undefined
					: deferredFolderForSets(node.key, deferredSources, deferredDests, entry.key);
			if (ancestorDeferred !== undefined) {
				// Mirror baselineSorted's targetEscapesDeferredMove rule: a
				// descendant of an escaping planned folder move is not pinned to
				// the stale deferred ancestor path when its own target is not
				// deferred.
				const targetEscapesDeferredMove =
					remote.pathChanged && node.key !== null && targetDeferred === undefined;
				if (!targetEscapesDeferredMove) continue;
			} else if (targetDeferred !== undefined) {
				continue;
			}
			if (status?.kind === 'inherited_deferred') {
				// An inherited folder also renamed/moved within its planned
				// destination is deferred to the next pass, but its post-parent-
				// move path is still reserved so shallower entries cannot steal
				// or collide onto it.
				reservations.set(
					entry.nodeId,
					trackingFromBaseline(
						entry,
						{
							relPath: status.relPath,
							mtimeMs: entry.kind === 'folder' ? null : entry.mtimeMs,
						},
						true,
					),
				);
				continue;
			}
			if (inherited === null) continue;
			if (remote.pathChanged && node.key !== null && node.key !== inherited.destKey) {
				reservations.set(
					entry.nodeId,
					trackingFromBaseline(
						entry,
						{
							relPath: inherited.destRelPath,
							mtimeMs: entry.kind === 'folder' ? null : entry.mtimeMs,
						},
						true,
					),
				);
				continue;
			}
			if (node.key !== null && node.key === inherited.destKey) {
				reservations.set(
					entry.nodeId,
					trackingFromBaseline(
						entry,
						{
							relPath: node.relPath ?? inherited.destRelPath,
							mtimeMs: entry.kind === 'folder' ? null : entry.mtimeMs,
						},
						true,
					),
				);
			}
		}
		return reservations;
	};

	let finalPlannedMoves = new Map<string, PlannedRemoteMoveFolder>();
	let finalDeferredSources = new Set<string>();
	let finalDeferredDests = new Map<string, string>();
	let finalReservations = new Map<number, TrackedEntry>();
	const maxPrepassIterations = baselineFolderEntries.length * 2 + 6;
	for (let iteration = 0; iteration < maxPrepassIterations; iteration++) {
		const nextPlanned = new Map<string, PlannedRemoteMoveFolder>();
		const nextStatuses = new Map<string, FolderMovePrepassStatus>();
		const nextDeferredSources = new Set<string>();
		const nextDeferredDests = new Map<string, string>();
		const workingDeferredSources = new Set<string>(finalDeferredSources);
		const workingDeferredDests = new Map<string, string>(finalDeferredDests);
		const addPrepassDeferred = (sourceKey: string, destKey: string | null): void => {
			nextDeferredSources.add(sourceKey);
			workingDeferredSources.add(sourceKey);
			if (destKey !== null && destKey !== sourceKey) {
				// A deferred move whose destination lies inside another planned
				// folder move's destination must not re-add that destination as a
				// deferred folder destination: that would defer descendants
				// riding the planned move whose inherited paths live there.
				const insidePlannedDestination =
					plannedMoveDestinationConflict(finalPlannedMoves, sourceKey, destKey) !== undefined ||
					plannedMoveDestinationConflict(nextPlanned, sourceKey, destKey) !== undefined;
				if (!insidePlannedDestination) {
					nextDeferredDests.set(destKey, sourceKey);
					workingDeferredDests.set(destKey, sourceKey);
				}
			}
		};
		for (const entry of baselineFolderEntries) {
			const localState = localStates.get(entry.key);
			if (localState === undefined) continue;
			const remote = remoteDispositions.get(entry.key);
			if (remote === undefined) continue;
			if (localState.kind !== 'unchanged' || localState.caseRenamed) continue;
			if (remote.kind !== 'modified') continue;
			const node = remote.node;
			if (node.node.kind !== 'folder') continue;
			if (!remote.pathChanged) continue;
			const effectiveNodeId = reboundTargets.get(entry.key)?.nodeId ?? entry.nodeId;
			const destKey = node.key ?? entry.key;
			const destRelPath = node.relPath ?? entry.relPath;
			const deferredAncestor = deferredFolderForSets(
				entry.key,
				workingDeferredSources,
				workingDeferredDests,
				entry.key,
			);
			const deferredTarget =
				node.key === null
					? undefined
					: deferredFolderForSets(node.key, workingDeferredSources, workingDeferredDests, entry.key);
			// Mirror baselineSorted's targetEscapesDeferredMove rule: a folder
			// already planned to move in this iteration escapes a deferred
			// ancestor/source when its own destination is not deferred. Without
			// this, an escaping folder would be emitted while still listed in
			// deferredRemoteMoveFolders/DestFolders, pinning descendants to stale
			// pre-move paths.
			const targetEscapesDeferredMove =
				deferredAncestor !== undefined &&
				remote.pathChanged &&
				node.key !== null &&
				deferredTarget === undefined;
			if (deferredAncestor !== undefined && !targetEscapesDeferredMove) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			if (deferredTarget !== undefined) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			const inherited = plannedAncestorMoveDestFrom(nextPlanned, entry.key, entry.relPath);
			if (inherited !== null && node.key !== inherited.destKey) {
				nextStatuses.set(entry.key, {
					kind: 'inherited_deferred',
					relPath: inherited.destRelPath,
				});
				continue;
			}
			// Never plan a folder move out of or into a remotely deleted folder
			// whose local deletion is blocked/protected.
			if (
				protectedRemoteDeleteFolderFor(entry.key) !== undefined ||
				protectedRemoteDeleteFolderFor(destKey) !== undefined
			) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			const localBlock = localWriteBlockFor(destKey);
			if (localBlock !== null) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			const reserved =
				mappingKeyReservedBy(destKey, [entry.nodeId, effectiveNodeId]) ??
				reservationsIncludeKey(finalReservations, destKey, [entry.nodeId, effectiveNodeId]);
			if (reserved !== undefined) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			if (scan.entries.has(destKey)) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			if (findFileFolderPrefixCollision(destKey, 'folder', [entry.nodeId, effectiveNodeId]) !== null) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			const downloadable = remoteDownloadable(node.node);
			if (!downloadable.ok) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			if (node.reservedName || node.unsafeName) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			if (folderMoveBlock(entry, node) !== null) {
				nextStatuses.set(entry.key, { kind: 'deferred' });
				addPrepassDeferred(entry.key, destKey);
				continue;
			}
			if (inherited !== null) {
				nextStatuses.set(entry.key, {
					kind: 'inherited',
					relPath: node.relPath ?? inherited.destRelPath,
				});
				continue;
			}
			nextPlanned.set(entry.key, { destKey, destRelPath });
			nextStatuses.set(entry.key, { kind: 'planned', destKey, destRelPath });
		}
		// Defer a non-descendant planned folder move that targets inside another
		// planned folder move's destination. A folder move owning a destination
		// subtree takes precedence; mutual same-destination collisions keep the
		// earlier baseline entry deterministic.
		if (nextPlanned.size > 1) {
			const orderIndex = new Map<string, number>();
			baselineFolderEntries.forEach((entry, index) => orderIndex.set(entry.key, index));
			const toDefer: string[] = [];
			for (const [entryKey, move] of nextPlanned) {
				for (const [otherKey, otherMove] of nextPlanned) {
					if (otherKey === entryKey) continue;
					if (!pathKeyIsUnderOrEqual(move.destKey, otherMove.destKey)) continue;
					if (pathKeyIsUnderOrEqual(entryKey, otherKey)) continue;
					const mutual =
						pathKeyIsUnderOrEqual(otherMove.destKey, move.destKey) &&
						!pathKeyIsUnderOrEqual(otherKey, entryKey);
					if (
						mutual &&
						(orderIndex.get(otherKey) ?? 0) > (orderIndex.get(entryKey) ?? 0)
					) {
						continue;
					}
					toDefer.push(entryKey);
					break;
				}
			}
			for (const entryKey of toDefer) {
				nextPlanned.delete(entryKey);
				nextStatuses.set(entryKey, { kind: 'deferred' });
				nextDeferredSources.add(entryKey);
			}
		}
		for (const [destKey, sourceKey] of [...nextDeferredDests]) {
			if (plannedMoveDestinationConflict(nextPlanned, sourceKey, destKey) !== undefined) {
				nextDeferredDests.delete(destKey);
			}
		}
		const nextReservations = computeInheritedReservations(
			nextPlanned,
			nextDeferredSources,
			nextDeferredDests,
			nextStatuses,
		);
		const stable =
			plannedMovesEqual(nextPlanned, finalPlannedMoves) &&
			stringSetsEqual(nextDeferredSources, finalDeferredSources) &&
			stringMapsEqual(nextDeferredDests, finalDeferredDests) &&
			reservationsEqual(nextReservations, finalReservations);
		finalPlannedMoves = nextPlanned;
		finalDeferredSources = nextDeferredSources;
		finalDeferredDests = nextDeferredDests;
		finalReservations = nextReservations;
		if (stable) break;
	}
	for (const [sourceKey, move] of finalPlannedMoves) {
		plannedRemoteMoveFolders.set(sourceKey, move);
	}
	for (const sourceKey of finalDeferredSources) deferredRemoteMoveFolders.add(sourceKey);
	for (const [destKey, sourceKey] of finalDeferredDests) {
		deferredRemoteMoveDestFolders.set(destKey, sourceKey);
	}
	for (const [slotNodeId, tracked] of finalReservations) {
		setTargetTracking(slotNodeId, tracked);
	}

	for (const entry of baselineSorted) {
		const localState = localStates.get(entry.key);
		if (localState === undefined) continue;
		const rebound = reboundTargets.get(entry.key);
		const effectiveNodeId = rebound?.nodeId ?? entry.nodeId;

		if (localState.kind === 'blocked_read') {
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		if (localState.kind === 'deferred') {
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		const remote = remoteDispositions.get(entry.key);
		if (remote === undefined) continue;
		if (remote.kind === 'blocked') {
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: effectiveNodeId,
				code: remote.code,
				detail: remote.detail,
			});
			acc.diagnostics.push({
				code:
					remote.code === 'remote_partial_listing'
						? 'remote_partial_listing'
						: remote.code === 'download_not_granted'
							? 'download_not_granted'
							: remote.code === 'content_unconfirmed' || remote.code === 'size_unconfirmed'
								? 'content_unconfirmed'
								: remote.code === 'traverse_only' || remote.code === 'capabilities_unconfirmed'
									? 'deferred'
									: 'remote_snapshot_integrity',
				detail: remote.detail,
				relPath: entry.relPath,
				nodeId: effectiveNodeId,
			});
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}

		const localRelPath =
			localState.kind === 'moved'
				? localState.toRelPath
				: localState.kind === 'deleted'
					? entry.relPath
					: localState.observed.relPath;
		const localModified =
			localState.kind === 'modified' ||
			localState.kind === 'moved' ||
			(localState.kind === 'unchanged' && localState.caseRenamed);

		if (localState.kind === 'deleted') {
			if (remote.kind === 'deleted') {
				// Both sides confirmed deleted: drop mapping, no action.
				droppedBaselineNodeIds.add(entry.nodeId);
				continue;
			}
			if (remote.kind === 'modified') {
				acc.conflicts.push({
					kind: 'local_deleted_remote_modified',
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
					remotePath: remote.node.relPath ?? entry.relPath,
					detail: `local item was deleted while remote node ${effectiveNodeId} was modified; preserved without overwrite`,
				});
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
			const ancestorDeletePlanned = plannedDeletedFolderKeys.some((folderKey) =>
				entry.key.startsWith(`${folderKey}/`),
			);
			if (ancestorDeletePlanned) {
				// Covered by a confirmed ancestor folder delete; mapping is
				// dropped together with that pending action.
				droppedBaselineNodeIds.add(entry.nodeId);
				continue;
			}
			if (deferredDeletedFolderKeys.some((folderKey) => entry.key.startsWith(`${folderKey}/`))) {
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
					code: 'folder_descendants_pending',
					detail: 'descendant local deletion deferred while an ancestor folder deletion is blocked',
				});
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
			// Even a visible file row cannot confirm a safe delete on a partial or skewed snapshot.
			if (!listingTrusted) {
				const detail = listing.listingComplete
					? 'local deletion deferred because the remote listing failed integrity checks'
					: 'local deletion deferred because the remote listing is partial';
				const code = listing.listingComplete ? 'remote_snapshot_integrity' : 'remote_partial_listing';
				const pendingDescendants = entry.kind === 'folder' && listing.listingComplete;
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
					code: pendingDescendants ? 'folder_descendants_pending' : code,
					detail,
				});
				acc.diagnostics.push({
					code: pendingDescendants ? 'deferred' : code,
					detail,
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
				});
				if (entry.kind === 'folder') deferredDeletedFolderKeys.push(entry.key);
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
			if (entry.kind === 'folder') {
				const remoteNewDescendant = folderRemoteDescendantBlocker(entry, effectiveNodeId);
				if (remoteNewDescendant !== undefined) {
					const blockingNode = remoteNewDescendant.node;
					const remotePath = blockingNode.relPath ?? String(blockingNode.nodeId);
					const detail =
						remoteNewDescendant.reason === 'new_descendant'
							? `folder was deleted locally but remote child ${remotePath} was added or moved in remotely; folder deletion blocked and both sides preserved`
							: remoteNewDescendant.reason === 'unresolved_descendant'
								? `folder was deleted locally but live remote child ${remotePath} has an unresolvable path; folder deletion blocked fail-closed`
								: `folder was deleted locally but live remote node ${remotePath} has an unresolved parent chain; folder deletion blocked fail-closed`;
					acc.conflicts.push({
						kind: 'local_deleted_remote_modified',
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
						remotePath,
						detail,
					});
					acc.blocked.push({
						status: 'deferred',
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
						code: 'folder_descendants_pending',
						detail,
					});
					acc.diagnostics.push({
						code: 'deferred',
						detail,
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
					});
					deferredDeletedFolderKeys.push(entry.key);
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				if (!folderDeleteSafe(entry)) {
					acc.blocked.push({
						status: 'deferred',
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
						code: 'folder_descendants_pending',
						detail:
							'folder deletion deferred because mapped descendants are moved, blocked, deferred or conflicted',
					});
					acc.diagnostics.push({
						code: 'deferred',
						detail: 'folder deletion deferred while descendants remain unresolved',
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
					});
					deferredDeletedFolderKeys.push(entry.key);
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				plannedDeletedFolderKeys.push(entry.key);
				acc.actions.push({
					kind: 'propagate_local_delete',
					nodeId: effectiveNodeId,
					relPath: entry.relPath,
				});
				// Mapping is dropped once the delete action is applied.
				droppedBaselineNodeIds.add(entry.nodeId);
				continue;
			}
			acc.actions.push({
				kind: 'propagate_local_delete',
				nodeId: effectiveNodeId,
				relPath: entry.relPath,
			});
			droppedBaselineNodeIds.add(entry.nodeId);
			continue;
		}

		if (localModified) {
			if (remote.kind === 'deleted') {
				acc.conflicts.push({
					kind: 'local_modified_remote_deleted',
					relPath: localRelPath,
					nodeId: effectiveNodeId,
					remotePath: entry.relPath,
					detail: `local item was modified but remote node ${effectiveNodeId} was deleted; preserved without overwrite`,
				});
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
			if (remote.kind === 'modified') {
				acc.conflicts.push({
					kind: 'local_modified_remote_modified',
					relPath: localRelPath,
					nodeId: effectiveNodeId,
					remotePath: remote.node.relPath ?? entry.relPath,
					detail: `local item and remote node ${effectiveNodeId} were both modified; preserved without overwrite`,
				});
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
			// local modified/moved + remote unchanged -> push local change.
			if (localState.kind === 'moved' || localState.kind === 'unchanged') {
				const toRelPath = localRelPath;
				const destKey =
					localState.kind === 'moved' ? localState.toKey : localState.observed.key;
				const listingBlock = !listingTrusted
					? {
							code: listing.listingComplete ? 'remote_snapshot_integrity' : 'remote_partial_listing',
							detail: listing.listingComplete
								? 'local move/rename deferred because the remote listing failed integrity checks; destination occupancy is untrusted'
								: 'local move/rename deferred because the remote listing is partial; destination occupancy is untrusted',
						}
					: null;
				if (listingBlock !== null) {
					acc.blocked.push({
						status: 'deferred',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						code: listingBlock.code,
						detail: listingBlock.detail,
					});
					acc.diagnostics.push({
						code:
							listingBlock.code === 'remote_partial_listing'
								? 'remote_partial_listing'
								: 'remote_snapshot_integrity',
						detail: listingBlock.detail,
						relPath: toRelPath,
						nodeId: effectiveNodeId,
					});
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				const deferredMoveFolderKey =
					deferredMoveFolderFor(destKey) ?? deferredMoveFolderFor(entry.key);
				if (deferredMoveFolderKey !== undefined) {
					const detail = `local move/rename ${entry.relPath} -> ${toRelPath} targets or leaves a folder whose remote move is deferred (${deferredMoveFolderKey}); deferred to avoid writing at a stale remote path`;
					acc.blocked.push({
						status: 'deferred',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						code: 'folder_descendants_pending',
						detail,
					});
					acc.diagnostics.push({
						code: 'deferred',
						detail,
						relPath: toRelPath,
						nodeId: effectiveNodeId,
					});
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				const protectedFolderKey = protectedRemoteDeleteFolderKeys.find(
					(folderKey) =>
						destKey === folderKey ||
						destKey.startsWith(`${folderKey}/`) ||
						entry.key === folderKey ||
						entry.key.startsWith(`${folderKey}/`),
				);
				if (protectedFolderKey !== undefined) {
					const detail = `local move/rename ${entry.relPath} -> ${toRelPath} targets or leaves a folder whose remote deletion is blocked (${protectedFolderKey}); deferred to avoid writing into a remotely deleted folder`;
					acc.blocked.push({
						status: 'deferred',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						code: 'folder_descendants_pending',
						detail,
					});
					acc.diagnostics.push({
						code: 'deferred',
						detail,
						relPath: toRelPath,
						nodeId: effectiveNodeId,
					});
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				const reservedMapping = mappingKeyReservedBy(destKey, [entry.nodeId, effectiveNodeId]);
				if (reservedMapping !== undefined) {
					acc.conflicts.push({
						kind: 'path_collision',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						remotePath: reservedMapping.relPath,
						detail: `local move/rename destination ${toRelPath} collides with preserved mapping ${reservedMapping.nodeId} at ${reservedMapping.relPath}; deferred without overwrite`,
					});
					acc.blocked.push({
						status: 'deferred',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						code: 'path_collision',
						detail: 'local move/rename deferred because its destination path is reserved by a preserved mapping entry',
					});
					acc.diagnostics.push({
						code: 'deferred',
						detail: `local move/rename destination ${toRelPath} collides with preserved mapping ${reservedMapping.nodeId} at ${reservedMapping.relPath}`,
						relPath: toRelPath,
						nodeId: effectiveNodeId,
					});
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				const renamePrefixCollision = findFileFolderPrefixCollision(destKey, entry.kind, [
					entry.nodeId,
					effectiveNodeId,
				]);
				if (renamePrefixCollision !== null) {
					const detail =
						renamePrefixCollision.kind === 'ancestor_file'
							? `local move/rename destination ${toRelPath} lies under ${renamePrefixCollision.source} file ${renamePrefixCollision.key}; deferred without overwrite`
							: `local move/rename destination ${toRelPath} is a file while ${renamePrefixCollision.source} paths exist beneath ${renamePrefixCollision.key}; deferred without overwrite`;
					acc.conflicts.push({
						kind: 'path_collision',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						remotePath: toRelPath,
						detail,
					});
					acc.blocked.push({
						status: 'deferred',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						code: 'path_collision',
						detail: `local move/rename deferred because its destination has a ${renamePrefixCollision.source} file/folder prefix collision`,
					});
					acc.diagnostics.push({
						code: 'deferred',
						detail,
						relPath: toRelPath,
						nodeId: effectiveNodeId,
					});
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				const byPathDest = listing.byPathKey.get(destKey);
				const destGroup =
					listing.pathGroups.get(destKey) ?? (byPathDest !== undefined ? [byPathDest] : []);
				const remoteOccupant = destGroup.find(
					(candidate) =>
						candidate.nodeId !== effectiveNodeId &&
						candidate.nodeId !== entry.nodeId &&
						!candidate.effectiveDeleted,
				);
				if (remoteOccupant !== undefined) {
					acc.conflicts.push({
						kind: 'path_collision',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						remotePath: remoteOccupant.relPath ?? toRelPath,
						detail: `local move/rename destination ${toRelPath} collides with remote node ${remoteOccupant.nodeId}; deferred without overwrite`,
					});
					acc.blocked.push({
						status: 'deferred',
						relPath: toRelPath,
						nodeId: effectiveNodeId,
						code: 'path_collision',
						detail: 'local move/rename deferred because the remote destination path is occupied or colliding',
					});
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				acc.actions.push({
					kind: 'move_rename',
					nodeId: effectiveNodeId,
					fromRelPath: entry.relPath,
					toRelPath,
				});
				setTargetTracking(
					entry.nodeId,
					trackingFromBaseline(
						entry,
						{
							relPath: toRelPath,
							mtimeMs: localState.observed.mtimeMs,
						},
						true,
					),
				);
			} else {
				// localState.kind === 'modified'
				const observed = localState.observed;
				acc.actions.push({
					kind: 'upload_modified',
					relPath: observed.relPath,
					nodeId: effectiveNodeId,
					contentSha256: observed.contentSha256,
					sizeBytes: observed.sizeBytes,
				});
				setTargetTracking(
					entry.nodeId,
					trackingFromBaseline(entry, {
						relPath: observed.relPath,
						contentSha256: observed.contentSha256,
						sizeBytes: observed.sizeBytes,
						mtimeMs: observed.mtimeMs,
					}),
				);
			}
			continue;
		}

		// localState.kind === 'unchanged' (and no case rename path here; handled above)
		if (remote.kind === 'deleted') {
			if (
				protectedRemoteDeleteFolderKeys.some((folderKey) => entry.key.startsWith(`${folderKey}/`))
			) {
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
					code: 'folder_descendants_pending',
					detail: 'descendant remote deletion deferred while an ancestor folder deletion is blocked',
				});
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
			if (entry.kind === 'folder') {
				const block = folderRemoteDeleteBlock(entry);
				if (block !== null) {
					acc.blocked.push({
						status: block.status,
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
						code: block.code,
						detail: block.detail,
					});
					acc.diagnostics.push({
						code: block.status === 'blocked_unreadable' ? 'blocked_unreadable' : 'deferred',
						detail: block.detail,
						relPath: entry.relPath,
						nodeId: effectiveNodeId,
						...(block.status === 'blocked_unreadable' ? { errno: block.code } : {}),
					});
					if (!protectedRemoteDeleteFolderKeys.includes(entry.key)) {
						protectedRemoteDeleteFolderKeys.push(entry.key);
					}
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
			}
			acc.actions.push({
				kind: 'apply_remote_delete',
				nodeId: effectiveNodeId,
				relPath: entry.relPath,
			});
			// Mapping is dropped once the local removal is applied.
			droppedBaselineNodeIds.add(entry.nodeId);
			continue;
		}
		if (remote.kind === 'unchanged') {
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry, {}, true));
			continue;
		}

		// local unchanged + remote modified: requires explicit server capability.
		const node = remote.node;
		const deferredAncestorFolderKey = deferredMoveFolderFor(entry.key, entry.key);
		if (deferredAncestorFolderKey !== undefined) {
			// A descendant evacuated out of the deferred folder's subtree to a
			// folder that is not itself waiting on a deferred move may proceed
			// now; the ancestor folder move stays deferred for one cycle. This
			// breaks the parent-move/child-move mutual deadlock.
			const targetEscapesDeferredMove =
				remote.pathChanged &&
				node.key !== null &&
				deferredMoveFolderFor(node.key, entry.key) === undefined;
			if (!targetEscapesDeferredMove) {
				const detail = `remote update deferred because ancestor folder ${deferredAncestorFolderKey} remote move is deferred`;
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
					code: 'folder_descendants_pending',
					detail,
				});
				acc.diagnostics.push({
					code: 'deferred',
					detail,
					relPath: entry.relPath,
					nodeId: effectiveNodeId,
				});
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
		}
		const deferredTargetFolderKey =
			deferredAncestorFolderKey === undefined && node.key !== null
				? deferredMoveFolderFor(node.key, entry.key)
				: undefined;
		if (deferredTargetFolderKey !== undefined) {
			const detail = `remote update deferred because destination ${node.relPath ?? entry.relPath} lies under folder ${deferredTargetFolderKey} whose remote move is deferred`;
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: effectiveNodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath: entry.relPath,
				nodeId: effectiveNodeId,
			});
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		const sourceProtectedFolderKey = protectedRemoteDeleteFolderFor(entry.key);
		const targetProtectedFolderKey =
			node.key !== null ? protectedRemoteDeleteFolderFor(node.key) : undefined;
		const protectedFolderKey = sourceProtectedFolderKey ?? targetProtectedFolderKey;
		if (protectedFolderKey !== undefined) {
			// A child moving out of a remotely deleted (but locally preserved)
			// folder may be evacuated while the folder delete stays blocked for
			// this pass, provided its destination is strictly outside every
			// protected, deferred and planned folder. This breaks the
			// `del` + `del/saved.txt -> saved.txt` deadlock without touching the
			// protected folder itself.
			const evacuatesProtectedFolder =
				entry.kind === 'file' &&
				sourceProtectedFolderKey !== undefined &&
				targetProtectedFolderKey === undefined &&
				remote.pathChanged &&
				node.key !== null &&
				deferredMoveFolderFor(node.key, entry.key) === undefined &&
				!plannedFolderMoveTouchesKey(node.key);
			if (!evacuatesProtectedFolder) {
				const detail = `remote update ${entry.relPath} -> ${node.relPath ?? entry.relPath} targets or leaves folder ${protectedFolderKey} whose remote deletion is blocked; deferred to avoid writing into a remotely deleted folder`;
				acc.blocked.push({
					status: 'deferred',
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
					code: 'folder_descendants_pending',
					detail,
				});
				acc.diagnostics.push({
					code: 'deferred',
					detail,
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
				});
				if (node.node.kind === 'folder' && remote.pathChanged) {
					deferRemoteMoveFolder(entry.key, node.key);
				}
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
		}
		const inheritedDest = plannedAncestorMoveDest(entry.key, entry.relPath);
		const inheritedDestKey = inheritedDest?.destKey ?? null;
		if (inheritedDest !== null && node.key !== null && node.key !== inheritedDest.destKey) {
			if (entry.kind === 'folder') {
				// Both the inherited path and the final destination must wait for the rename.
				pendingRemoteFolderKeys.add(inheritedDest.destKey);
				pendingRemoteFolderKeys.add(node.key);
			}
			// The ancestor folder move relocates this descendant to its inherited
			// path first; a descendant rename/move inside the moved destination
			// subtree is applied on the next pass from that inherited path. This
			// guarantees progress without pre-creating the destination folder.
			const detail = `remote change for ${entry.relPath} (now ${node.relPath ?? entry.relPath}) deferred until the ancestor folder move relocates it to ${inheritedDest.destRelPath}`;
			acc.blocked.push({
				status: 'deferred',
				relPath: node.relPath ?? entry.relPath,
				nodeId: node.nodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath: entry.relPath,
				nodeId: node.nodeId,
			});
			setTargetTracking(
				entry.nodeId,
				trackingFromBaseline(
					entry,
					{
						relPath: inheritedDest.destRelPath,
						mtimeMs: entry.kind === 'folder' ? null : entry.mtimeMs,
					},
					true,
				),
			);
			continue;
		}
		const willWriteDestination = node.node.kind === 'file' || remote.pathChanged;
		if (willWriteDestination) {
			const localBlock = localWriteBlockFor(node.key ?? entry.key);
			if (localBlock !== null) {
				addLocalWriteBlocked(node.nodeId, node.relPath ?? entry.relPath, localBlock);
				if (node.node.kind === 'folder' && remote.pathChanged) {
					deferRemoteMoveFolder(entry.key, node.key);
				}
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
		}
		if (node.key !== null && node.key !== entry.key) {
			const reserved = mappingKeyReservedBy(node.key, [entry.nodeId, effectiveNodeId]);
			if (reserved !== undefined) {
				acc.conflicts.push({
					kind: 'path_collision',
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
					remotePath: reserved.relPath,
					detail: `remote update destination ${node.relPath ?? entry.relPath} collides with preserved mapping ${reserved.nodeId} at ${reserved.relPath}; preserved without overwrite`,
				});
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: node.nodeId,
					code: 'path_collision',
					detail: 'remote update deferred because its destination path is reserved by a preserved mapping entry',
				});
				if (node.node.kind === 'folder' && remote.pathChanged) {
					deferRemoteMoveFolder(entry.key, node.key);
				}
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
		}
		if (node.key !== null && node.key !== entry.key && scan.entries.has(node.key)) {
			acc.conflicts.push({
				kind: 'path_collision',
				relPath: node.relPath ?? entry.relPath,
				nodeId: node.nodeId,
				remotePath: node.relPath ?? entry.relPath,
				detail: `remote update destination ${node.relPath ?? entry.relPath} collides with an existing local path; preserved without overwrite`,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: node.nodeId,
				code: 'path_collision',
				detail: 'remote update deferred because its destination path is occupied locally',
			});
			if (node.node.kind === 'folder' && remote.pathChanged) {
				deferRemoteMoveFolder(entry.key, node.key);
			}
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		if (node.key !== null) {
			const updatePrefixCollision = findFileFolderPrefixCollision(node.key, node.node.kind, [
				entry.nodeId,
				effectiveNodeId,
			]);
			if (updatePrefixCollision !== null) {
				const detail =
					updatePrefixCollision.kind === 'ancestor_file'
						? `remote update destination ${node.relPath ?? entry.relPath} lies under ${updatePrefixCollision.source} file ${updatePrefixCollision.key}; preserved without overwrite`
						: `remote update destination ${node.relPath ?? entry.relPath} is a file while ${updatePrefixCollision.source} paths exist beneath ${updatePrefixCollision.key}; preserved without overwrite`;
				acc.conflicts.push({
					kind: 'path_collision',
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
					remotePath: node.relPath ?? entry.relPath,
					detail,
				});
				acc.blocked.push({
					status: 'deferred',
					relPath: entry.relPath,
					nodeId: node.nodeId,
					code: 'path_collision',
					detail: `remote update deferred because its destination has a ${updatePrefixCollision.source} file/folder prefix collision`,
				});
				acc.diagnostics.push({
					code: 'deferred',
					detail,
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
				});
				if (node.node.kind === 'folder' && remote.pathChanged) {
					deferRemoteMoveFolder(entry.key, node.key);
				}
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
				continue;
			}
		}
		const plannedDestOwner = plannedMoveDestinationConflict(
			plannedRemoteMoveFolders,
			entry.key,
			node.key,
		);
		if (plannedDestOwner !== undefined) {
			const detail = `remote update ${entry.relPath} -> ${node.relPath ?? entry.relPath} targets the destination of planned folder move ${plannedDestOwner}; deferred for this cycle so the folder move can run first`;
			acc.blocked.push({
				status: 'deferred',
				relPath: node.relPath ?? entry.relPath,
				nodeId: node.nodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath: node.relPath ?? entry.relPath,
				nodeId: node.nodeId,
			});
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		const downloadable = remoteDownloadable(node.node);
		if (!downloadable.ok) {
			acc.excluded.push({
				nodeId: node.nodeId,
				relPath: node.relPath ?? entry.relPath,
				reason: downloadable.reason,
				detail: downloadable.detail,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: node.nodeId,
				code: downloadable.reason,
				detail: `remote update deferred: ${downloadable.detail}`,
			});
			if (downloadable.reason === 'download_not_granted') {
				acc.diagnostics.push({
					code: 'download_not_granted',
					detail: downloadable.detail,
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
				});
			} else if (downloadable.reason !== 'deleted') {
				acc.diagnostics.push({
					code: 'deferred',
					detail: downloadable.detail,
					relPath: node.relPath ?? entry.relPath,
					nodeId: node.nodeId,
				});
			}
			if (node.node.kind === 'folder' && remote.pathChanged) {
				deferRemoteMoveFolder(entry.key, node.key);
			}
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		if (node.reservedName || node.unsafeName) {
			const reason: ReconcileExcludedReason = node.reservedName
				? 'reserved_local_name'
				: 'unsafe_local_name';
			const detail = node.reservedName
				? 'remote path contains a reserved local control name'
				: 'remote path contains a name Windows cannot safely materialize';
			acc.excluded.push({
				nodeId: node.nodeId,
				relPath: node.relPath ?? entry.relPath,
				reason,
				detail,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: node.nodeId,
				code: reason,
				detail,
			});
			acc.diagnostics.push({
				code: node.reservedName ? 'reserved_local_name' : 'unsafe_local_name',
				detail,
				relPath: node.relPath ?? entry.relPath,
				nodeId: node.nodeId,
			});
			if (node.node.kind === 'folder' && remote.pathChanged) {
				deferRemoteMoveFolder(entry.key, node.key);
			}
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		if (node.node.kind === 'folder') {
			if (remote.pathChanged) {
				const moveBlock = folderMoveBlock(entry, node);
				if (moveBlock !== null) {
					acc.blocked.push({
						status: moveBlock.status,
						relPath: node.relPath ?? entry.relPath,
						nodeId: node.nodeId,
						code: moveBlock.code,
						detail: moveBlock.detail,
					});
					acc.diagnostics.push({
						code: moveBlock.status === 'blocked_unreadable' ? 'blocked_unreadable' : 'deferred',
						detail: moveBlock.detail,
						relPath: node.relPath ?? entry.relPath,
						nodeId: node.nodeId,
						...(moveBlock.status === 'blocked_unreadable' ? { errno: moveBlock.code } : {}),
					});
					deferRemoteMoveFolder(entry.key, node.key);
					setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
					continue;
				}
				if (inheritedDestKey !== null && node.key === inheritedDestKey) {
					// An ancestor folder move already relocates this folder locally.
					setTargetTracking(
						entry.nodeId,
						trackingFromBaseline(entry, {
							relPath: node.relPath ?? entry.relPath,
							mtimeMs: null,
						}, true),
					);
					continue;
				}
				plannedRemoteMoveFolders.set(entry.key, {
					destKey: node.key ?? entry.key,
					destRelPath: node.relPath ?? entry.relPath,
				});
				// An escaping folder is emitted here; never leave its own source
				// or destination in the deferred move sets, or its descendants
				// would be deferred/pinned to stale pre-move paths even though
				// this action physically relocates them.
				deferredRemoteMoveFolders.delete(entry.key);
				if (node.key !== null && deferredRemoteMoveDestFolders.get(node.key) === entry.key) {
					deferredRemoteMoveDestFolders.delete(node.key);
				}
				acc.actions.push({
					kind: 'apply_remote_move',
					nodeId: node.nodeId,
					fromRelPath: entry.relPath,
					toRelPath: node.relPath ?? entry.relPath,
					entryKind: 'folder',
				});
				setTargetTracking(
					entry.nodeId,
					trackingFromBaseline(entry, {
						relPath: node.relPath ?? entry.relPath,
						mtimeMs: null,
					}, true),
				);
			} else {
				setTargetTracking(entry.nodeId, trackingFromBaseline(entry, {}, true));
			}
			continue;
		}
		const contentConfirmed = remoteFileContentConfirmed(node.node);
		if (!contentConfirmed.ok) {
			acc.excluded.push({
				nodeId: node.nodeId,
				relPath: node.relPath ?? entry.relPath,
				reason: contentConfirmed.reason,
				detail: contentConfirmed.detail,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath: entry.relPath,
				nodeId: node.nodeId,
				code: contentConfirmed.reason,
				detail: contentConfirmed.detail,
			});
			acc.diagnostics.push({
				code: contentConfirmed.reason === 'content_unconfirmed' ? 'content_unconfirmed' : 'deferred',
				detail: contentConfirmed.detail,
				relPath: node.relPath ?? entry.relPath,
				nodeId: node.nodeId,
			});
			setTargetTracking(entry.nodeId, trackingFromBaseline(entry));
			continue;
		}
		if (listingTrusted && canRefreshFileHead(entry, node)) {
			setTargetTracking(
				entry.nodeId,
				trackingFromBaseline(entry, { headVersionId: contentConfirmed.headVersionId }),
			);
			continue;
		}
		if (remote.pathChanged && !remote.contentChanged) {
			if (inheritedDestKey !== null && node.key === inheritedDestKey) {
				// An ancestor folder move already relocates this file locally.
				setTargetTracking(
					entry.nodeId,
					trackingFromBaseline(entry, {
						relPath: node.relPath ?? entry.relPath,
						headVersionId: contentConfirmed.headVersionId,
						contentSha256: contentConfirmed.contentSha256,
						sizeBytes: contentConfirmed.sizeBytes,
						mtimeMs: entry.mtimeMs,
					}, true),
				);
				continue;
			}
			acc.actions.push({
				kind: 'apply_remote_move',
				nodeId: node.nodeId,
				fromRelPath: entry.relPath,
				toRelPath: node.relPath ?? entry.relPath,
				entryKind: 'file',
			});
			setTargetTracking(
				entry.nodeId,
				trackingFromBaseline(entry, {
					relPath: node.relPath ?? entry.relPath,
					headVersionId: contentConfirmed.headVersionId,
					contentSha256: contentConfirmed.contentSha256,
					sizeBytes: contentConfirmed.sizeBytes,
					mtimeMs: entry.mtimeMs,
				}, true),
			);
			continue;
		}
		acc.actions.push({
			kind: 'download_remote_modified',
			nodeId: node.nodeId,
			relPath: node.relPath ?? entry.relPath,
			previousRelPath: entry.relPath,
			headVersionId: contentConfirmed.headVersionId,
			contentSha256: contentConfirmed.contentSha256,
			sizeBytes: contentConfirmed.sizeBytes,
		});
		setTargetTracking(
			entry.nodeId,
			trackingFromBaseline(entry, {
				relPath: node.relPath ?? entry.relPath,
				headVersionId: contentConfirmed.headVersionId,
				contentSha256: contentConfirmed.contentSha256,
				sizeBytes: contentConfirmed.sizeBytes,
				mtimeMs: null,
			}, true),
		);
	}

	// Copy processed mapped tracking into final mapping (dropping omitted
	// confirmed deletes; preserving blocked/deferred/conflicting entries).
	for (const tracked of targetTracking.values()) {
		acc.mapping.set(tracked.nodeId, tracked);
	}
	// Remove baseline entries that were confirmed both-side deleted or planned
	// for deletion (they are intentionally absent from targetTracking).
	for (const entry of baseline.entries) {
		const tracked = targetTracking.get(entry.nodeId);
		if (tracked === undefined) {
			acc.mapping.delete(entry.nodeId);
			const reboundNodeId = reboundTargets.get(entry.key)?.nodeId;
			if (reboundNodeId !== undefined) acc.mapping.delete(reboundNodeId);
			continue;
		}
		if (tracked.nodeId !== entry.nodeId) {
			acc.mapping.delete(entry.nodeId);
		}
		acc.mapping.set(tracked.nodeId, tracked);
	}

	// ── untracked local additions vs remote nodes ──────────────────────────
	// Local adoption failures and incomplete remote observations need a retry.
	// Explicit denials for remote-only items do not hold the cursor.
	const excludeAddition = (
		nodeId: number,
		relPath: string,
		{ reason, detail }: { reason: ReconcileExcludedReason; detail: string },
		localPresent: boolean,
	): void => {
		acc.excluded.push({ nodeId, relPath, reason, detail });
		if (
			localPresent ||
			reason === 'capabilities_unconfirmed' ||
			reason === 'content_unconfirmed' ||
			reason === 'size_unconfirmed'
		) {
			acc.blocked.push({ status: 'deferred', nodeId, relPath, code: reason, detail });
		}
		acc.diagnostics.push({
			code: reason === 'download_not_granted' || reason === 'content_unconfirmed'
				? reason : 'deferred',
			nodeId,
			relPath,
			detail,
		});
	};

	const accountedRemoteIds = new Set<number>([...consumedRemoteIds]);
	for (const entry of baseline.entries) accountedRemoteIds.add(entry.nodeId);

	const untrackedSorted = [...untrackedByKey.values()]
		.filter((local) => !consumedMoveTargets.has(local.key) && !ambiguousUntrackedKeys.has(local.key))
		.sort((a, b) => compareText(a.key, b.key) || compareText(a.relPath, b.relPath));

	for (const local of untrackedSorted) {
		const deferredFolderKey = deferredMoveFolderFor(local.key);
		if (deferredFolderKey !== undefined) {
			const detail = `local addition ${local.relPath} lies under folder ${deferredFolderKey} whose remote move was deferred; upload deferred to avoid writing at the stale or destination path before the move completes`;
			acc.blocked.push({
				status: 'deferred',
				relPath: local.relPath,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath: local.relPath,
			});
			continue;
		}
		const protectedFolderKey = protectedRemoteDeleteFolderKeys.find(
			(folderKey) => local.key === folderKey || local.key.startsWith(`${folderKey}/`),
		);
		if (protectedFolderKey !== undefined) {
			const detail = `local addition ${local.relPath} lies under folder ${protectedFolderKey} whose remote deletion is blocked; upload deferred to avoid writing into a remotely deleted folder`;
			acc.blocked.push({
				status: 'deferred',
				relPath: local.relPath,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath: local.relPath,
			});
			continue;
		}
		const remoteAtPath = listing.byPathKey.get(local.key);
		if (remoteAtPath !== undefined && !remoteAtPath.effectiveDeleted) {
			if (accountedRemoteIds.has(remoteAtPath.nodeId) || baselineNodeIds.has(remoteAtPath.nodeId)) {
				acc.conflicts.push({
					kind: 'local_added_remote_existing',
					relPath: local.relPath,
					nodeId: remoteAtPath.nodeId,
					remotePath: remoteAtPath.relPath ?? local.relPath,
					detail: `local addition collides with already-mapped remote node ${remoteAtPath.nodeId}; preserved without overwrite`,
				});
				accountedRemoteIds.add(remoteAtPath.nodeId);
				continue;
			}
			if (
				contentMatches(
					local.kind,
					local.contentSha256,
					local.sizeBytes,
					remoteAtPath.node.kind,
					remoteAtPath.node.contentSha256 ?? null,
					remoteAtPath.node.sizeBytes ?? null,
				)
			) {
				const downloadable = remoteDownloadable(remoteAtPath.node);
				const confirmation = downloadable.ok && remoteAtPath.node.kind === 'file'
					? remoteFileContentConfirmed(remoteAtPath.node)
					: downloadable;
				if (!confirmation.ok) {
					excludeAddition(remoteAtPath.nodeId, local.relPath, confirmation, true);
					accountedRemoteIds.add(remoteAtPath.nodeId);
					continue;
				}
				// Mapping rebuild: same-path/same-content remote node is adopted
				// without uploading or downloading duplicate bytes.
				acc.actions.push({
					kind: 'rebuild_mapping',
					nodeId: remoteAtPath.nodeId,
					relPath: local.relPath,
					entryKind: local.kind,
				});
				const adopted: TrackedEntry = {
					relPath: local.relPath,
					nodeId: remoteAtPath.nodeId,
					kind: local.kind,
					headVersionId: remoteAtPath.node.headVersionId ?? null,
					contentSha256: remoteAtPath.node.contentSha256 ?? null,
					sizeBytes: remoteAtPath.node.sizeBytes ?? local.sizeBytes,
					mtimeMs: local.mtimeMs,
				};
				acc.mapping.set(adopted.nodeId, adopted);
				adoptedMappingKeys.add(local.key);
				accountedRemoteIds.add(remoteAtPath.nodeId);
				acc.diagnostics.push({
					code: 'mapping_rebuilt',
					detail: `adopted untracked local item ${local.relPath} into existing remote node ${remoteAtPath.nodeId} by matching path/content`,
					relPath: local.relPath,
					nodeId: remoteAtPath.nodeId,
				});
				continue;
			}
			acc.conflicts.push({
				kind: 'local_added_remote_added',
				relPath: local.relPath,
				nodeId: remoteAtPath.nodeId,
				remotePath: remoteAtPath.relPath ?? local.relPath,
				detail: `untracked local item and remote node ${remoteAtPath.nodeId} differ at the same path; preserved without overwrite`,
			});
			accountedRemoteIds.add(remoteAtPath.nodeId);
			continue;
		}
		const remoteGroup = listing.pathGroups.get(local.key);
		if (remoteAtPath === undefined && remoteGroup !== undefined && remoteGroup.length > 1) {
			// Case-colliding live remote nodes at this path are stripped from
			// `byPathKey`; never upload onto a known colliding remote path.
			acc.conflicts.push({
				kind: 'path_collision',
				relPath: local.relPath,
				nodeId: remoteGroup[0]?.nodeId,
				remotePath: remoteGroup[0]?.relPath ?? local.relPath,
				detail: `local addition collides with ${remoteGroup.length} case-colliding remote nodes at the same folded path; preserved without overwrite`,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath: local.relPath,
				code: 'path_collision',
				detail: 'local upload deferred because the remote path has case-colliding nodes',
				...(remoteGroup[0] !== undefined ? { nodeId: remoteGroup[0].nodeId } : {}),
			});
			for (const node of remoteGroup) accountedRemoteIds.add(node.nodeId);
			continue;
		}
		if (!listingTrusted) {
			const detail = listing.listingComplete
				? 'local upload deferred because the remote listing failed integrity checks; destination occupancy is untrusted'
				: 'local upload deferred because the remote listing is partial; destination occupancy is untrusted';
			acc.blocked.push({
				status: 'deferred',
				relPath: local.relPath,
				code: listing.listingComplete ? 'remote_snapshot_integrity' : 'remote_partial_listing',
				detail,
			});
			acc.diagnostics.push({
				code: listing.listingComplete ? 'remote_snapshot_integrity' : 'remote_partial_listing',
				detail,
				relPath: local.relPath,
			});
			continue;
		}
		const uploadPrefixCollision = findFileFolderPrefixCollision(local.key, local.kind);
		if (uploadPrefixCollision !== null) {
			const detail =
				uploadPrefixCollision.kind === 'ancestor_file'
					? `local upload ${local.relPath} lies under ${uploadPrefixCollision.source} file ${uploadPrefixCollision.key}; preserved without overwrite`
					: `local upload ${local.relPath} is a file while ${uploadPrefixCollision.source} paths exist beneath ${uploadPrefixCollision.key}; preserved without overwrite`;
			acc.conflicts.push({
				kind: 'path_collision',
				relPath: local.relPath,
				remotePath: uploadPrefixCollision.key,
				detail,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath: local.relPath,
				code: 'path_collision',
				detail: `local upload deferred because its destination has a ${uploadPrefixCollision.source} file/folder prefix collision`,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath: local.relPath,
			});
			continue;
		}
		// An incomplete scan skipped move detection. Creating a file here could
		// duplicate a tracked node whose old path was omitted from the scan.
		if (local.kind === 'file' && !scanTrusted) {
			acc.blocked.push({
				status: 'deferred',
				relPath: local.relPath,
				code: 'scan_incomplete',
				detail: 'local upload deferred until a complete scan can distinguish a new file from a move',
			});
			continue;
		}
		// No live remote node at this path: upload the new local item.
		acc.actions.push({
			kind: 'upload_new',
			relPath: local.relPath,
			entryKind: local.kind,
			contentSha256: local.contentSha256,
			sizeBytes: local.sizeBytes,
		});
	}

	// ── remote-only additions ──────────────────────────────────────────────
	const localPathKeys = new Set(scan.entries.keys());
	// liveUsable is sorted by folded path, so parents precede their children.
	for (const node of listing.liveUsable) {
		const relPath = node.relPath;
		if (relPath === null || node.key === null) continue;
		if (node.effectiveDeleted) continue;
		if (node.node.kind === 'folder') {
			// A preserved mapping at another path cannot stand in for this
			// ancestor. New folders stay pending until their download is planned.
			const tracked = acc.mapping.get(node.nodeId);
			if (tracked?.kind !== 'folder' || foldWindowsCase(tracked.relPath) !== node.key) {
				pendingRemoteFolderKeys.add(node.key);
			}
		}
		if (accountedRemoteIds.has(node.nodeId)) continue;
		if (baselineByNodeId.has(node.nodeId)) continue;
		if (adoptedMappingKeys.has(node.key)) continue;
		const deferredFolderKey = deferredMoveFolderFor(node.key);
		if (deferredFolderKey !== undefined) {
			const detail = `remote addition ${relPath} lies under folder ${deferredFolderKey} whose remote move was deferred; download deferred to avoid writing at the stale or destination path before the move completes`;
			acc.blocked.push({
				status: 'deferred',
				relPath,
				nodeId: node.nodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath,
				nodeId: node.nodeId,
			});
			continue;
		}
		const plannedDestOwner = plannedMoveDestinationConflict(
			plannedRemoteMoveFolders,
			node.key,
			node.key,
		);
		if (
			plannedDestOwner !== undefined &&
			!remoteNodeDescendsFromPlannedMoveSource(node, plannedDestOwner)
		) {
			const detail = `remote addition ${relPath} targets the destination of planned folder move ${plannedDestOwner}; deferred for this cycle so the folder move can run first`;
			acc.blocked.push({
				status: 'deferred',
				relPath,
				nodeId: node.nodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath,
				nodeId: node.nodeId,
			});
			continue;
		}
		const downloadPrefixCollision = findFileFolderPrefixCollision(node.key, node.node.kind, [
			node.nodeId,
		]);
		if (downloadPrefixCollision !== null) {
			const detail =
				downloadPrefixCollision.kind === 'ancestor_file'
					? `remote node ${node.nodeId} at ${relPath} lies under ${downloadPrefixCollision.source} file ${downloadPrefixCollision.key}; preserved without overwrite`
					: `remote node ${node.nodeId} at ${relPath} is a file while ${downloadPrefixCollision.source} paths exist beneath ${downloadPrefixCollision.key}; preserved without overwrite`;
			acc.conflicts.push({
				kind: 'path_collision',
				relPath,
				nodeId: node.nodeId,
				remotePath: relPath,
				detail,
			});
			acc.blocked.push({
				status: 'deferred',
				relPath,
				nodeId: node.nodeId,
				code: 'path_collision',
				detail: `remote download deferred because its destination has a ${downloadPrefixCollision.source} file/folder prefix collision`,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath,
				nodeId: node.nodeId,
			});
			continue;
		}
		const localBlock = localWriteBlockFor(node.key);
		if (localBlock !== null) {
			addLocalWriteBlocked(node.nodeId, relPath, localBlock);
			continue;
		}
		const pendingAncestor = strictAncestorKeys(node.key).find(
			(key) => pendingRemoteFolderKeys.has(key) || !listing.byPathKey.has(key),
		);
		if (pendingAncestor !== undefined) {
			const detail = `remote addition ${relPath} deferred until folder ${pendingAncestor} is resolved`;
			acc.blocked.push({
				status: 'deferred',
				relPath,
				nodeId: node.nodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({ code: 'deferred', detail, relPath, nodeId: node.nodeId });
			continue;
		}
		const reserved = mappingKeyReservedBy(node.key, [node.nodeId]);
		if (reserved !== undefined) {
			acc.conflicts.push({
				kind: 'path_collision',
				relPath,
				nodeId: node.nodeId,
				remotePath: reserved.relPath,
				detail: `remote node ${node.nodeId} collides with preserved mapping ${reserved.nodeId} at ${reserved.relPath}; preserved without overwrite`,
			});
			continue;
		}
		if (localPathKeys.has(node.key)) {
			// A mapped local path already collided above; never overwrite it.
			acc.conflicts.push({
				kind: 'path_collision',
				relPath,
				nodeId: node.nodeId,
				remotePath: relPath,
				detail: `remote node ${node.nodeId} collides with an existing local path; preserved without overwrite`,
			});
			continue;
		}
		const protectedFolderKey = protectedRemoteDeleteFolderFor(node.key);
		if (protectedFolderKey !== undefined) {
			const detail = `remote addition ${relPath} lies under folder ${protectedFolderKey} whose remote deletion is blocked; download deferred to avoid writing into a remotely deleted folder`;
			acc.blocked.push({
				status: 'deferred',
				relPath,
				nodeId: node.nodeId,
				code: 'folder_descendants_pending',
				detail,
			});
			acc.diagnostics.push({
				code: 'deferred',
				detail,
				relPath,
				nodeId: node.nodeId,
			});
			continue;
		}
		if (node.reservedName || node.unsafeName) {
			const reason: ReconcileExcludedReason = node.reservedName
				? 'reserved_local_name'
				: 'unsafe_local_name';
			const detail = node.reservedName
				? 'remote path contains a reserved local control name'
				: 'remote path contains a name Windows cannot safely materialize';
			acc.excluded.push({ nodeId: node.nodeId, relPath, reason, detail });
			acc.diagnostics.push({
				code: node.reservedName ? 'reserved_local_name' : 'unsafe_local_name',
				detail,
				relPath,
				nodeId: node.nodeId,
			});
			continue;
		}
		const downloadable = remoteDownloadable(node.node);
		if (!downloadable.ok) {
			excludeAddition(node.nodeId, relPath, downloadable, false);
			continue;
		}
		if (node.node.kind === 'folder') {
			pendingRemoteFolderKeys.delete(node.key);
			acc.actions.push({
				kind: 'download_remote_new',
				nodeId: node.nodeId,
				relPath,
				entryKind: 'folder',
				headVersionId: null,
				contentSha256: null,
				sizeBytes: null,
			});
			acc.mapping.set(node.nodeId, {
				relPath,
				nodeId: node.nodeId,
				kind: 'folder',
				headVersionId: node.node.headVersionId ?? null,
				contentSha256: node.node.contentSha256 ?? null,
				sizeBytes: node.node.sizeBytes ?? null,
				mtimeMs: null,
			});
			continue;
		}
		const contentConfirmed = remoteFileContentConfirmed(node.node);
		if (!contentConfirmed.ok) {
			excludeAddition(node.nodeId, relPath, contentConfirmed, false);
			continue;
		}
		acc.actions.push({
			kind: 'download_remote_new',
			nodeId: node.nodeId,
			relPath,
			entryKind: 'file',
			headVersionId: contentConfirmed.headVersionId,
			contentSha256: contentConfirmed.contentSha256,
			sizeBytes: contentConfirmed.sizeBytes,
		});
		acc.mapping.set(node.nodeId, {
			relPath,
			nodeId: node.nodeId,
			kind: 'file',
			headVersionId: contentConfirmed.headVersionId,
			contentSha256: contentConfirmed.contentSha256,
			sizeBytes: contentConfirmed.sizeBytes,
			mtimeMs: null,
		});
	}

	const remoteScopeMismatch = acc.diagnostics.some((diag) => diag.code === 'remote_scope_mismatch');
	const cursorSafe =
		listingTrusted &&
		!listing.feedListingDeleteSkew &&
		scanTrusted &&
		scan.issues.length === 0 &&
		!remoteScopeMismatch &&
		acc.blocked.length === 0 &&
		acc.conflicts.length === 0;
	const cursor: RemoteCursorAdvance = cursorSafe
		? {
				previous: feed.previousCursor,
				next: feed.nextCursor,
				advanced: feed.advanced,
				action: feed.cursorAction,
			}
		: {
				previous: feed.previousCursor,
				next: feed.previousCursor,
				advanced: false,
				action: feed.resyncRequired ? 'rebuild' : 'unchanged',
			};

	return finalizeDecision({
		acc,
		ok: true,
		halted: false,
		cursor,
		resyncRequired: feed.resyncRequired,
		startup,
	});
}

function toTrackedEntry(entry: NormalizedBaselineEntry): TrackedEntry {
	return {
		relPath: entry.relPath,
		nodeId: entry.nodeId,
		kind: entry.kind,
		headVersionId: entry.headVersionId,
		contentSha256: entry.contentSha256,
		sizeBytes: entry.sizeBytes,
		mtimeMs: entry.mtimeMs,
	};
}
