// revocation.ts — pure, deterministic, fail-closed Drive sync revocation,
// session-epoch fencing and account-switch isolation (F05 / #1041).
// Candidate module: like `rootSelection.ts` and `reconcile.ts`, it deliberately
// contains NO filesystem, Electron, Node, Svelte or network imports.
//
// Contract and safety invariants:
//
// 1. **Monotonic session-epoch fencing.** Every transfer, cursor, cached blob
//    and receipt is bound to `(accountId, sourceOrigin, spaceId,
//    sessionEpoch)`. The state machine keeps a monotonic `lastEpoch` and
//    refuses to reuse or decrease it; each valid session attach allocates a
//    strictly newer epoch (or accepts an explicit strictly newer one). A user
//    who switches out of account A and back into account A therefore gets a
//    new epoch, so every in-flight response/receipt created for the previous
//    session of account A is deterministically rejected as `stale_session`.
//    Cross-account or same-directory-name switches isolate pending queues,
//    cursors and cached blobs strictly by epoch+identity; the local directory
//    path is display/reporting metadata only and never enters a scope key.
// 2. **Re-attach validates origin and the live server authorization grant.**
//    `attachSession` always canonicalizes the current origin, validates the
//    live grant's identity/session epoch/state/expiry/generation and required
//    capabilities, and ends the previous active session before any transfer
//    can be authorized. Missing, denied, revoked, expired, stale or
//    malformed grants fail closed and leave no active session. Sync never
//    grants or widens download/read/write permission: capabilities come only
//    from the server-observed grant.
// 3. **Controlled cache vs exported plaintext copy.** Only
//    `controlled_cache` items are purgeable on revocation. `exported_local_copy`
//    items are explicitly recorded with `remotelyRevocable: false` and
//    reported to the user; they are never claimed wiped/revoked remotely.
//    Unknown or contradictory classifications fail closed to
//    `exported_local_copy` (never purgeable).
// 4. **Revocation stop transition.** Revoking a `(sourceOrigin, accountId,
//    spaceId)` grant immediately ends its active session, halts queued and
//    in-flight transfers, invalidates its cursors, emits purge intents ONLY
//    for `controlled_cache` items of that identity, reports non-revocable
//    `exported_local_copy` items explicitly, and leaves every other account /
//    space / local path untouched. All subsequent reads/writes/transfers and
//    late receipts under the revoked fence or grant are refused.
//
// Every exported function is pure and total: it never throws for malformed
// input and never mutates its arguments. Applying purge intents to disk or
// showing the user report is the caller's job.

import {
	canonicalStableId,
	isReservedRootEntryName,
	isSafeWindowsSegment,
	normalizeServerOrigin,
} from './rootSelection.js';

/** Schema tag included in fences, state and state-aware decisions. */
export const REVOCATION_SCHEMA = 'setjoin.drive-revocation/1' as const;

/** Schema tag for the explicit user-facing revocation report. */
export const REVOCATION_REPORT_SCHEMA = 'setjoin.drive-revocation.report/1' as const;

/** Server-granted capability vocabulary mirrored from Drive ACL/visibility
 *  capability rows (`$lib/drive/api.ts`). This module never adds capabilities;
 *  it only checks the observed server grant. */
export const SYNC_CAPABILITY_READ = 'read_metadata';
export const SYNC_CAPABILITY_DOWNLOAD = 'download';
export const SYNC_CAPABILITY_WRITE = 'modify_content';

export type SyncAccessOperation = 'read' | 'write' | 'transfer';

/** Capability required for each sync access operation. A download transfer
 *  requires an explicit `download` capability; metadata reads require
 *  `read_metadata`; writes require `modify_content`. Missing capability is
 *  always refused (fail closed) and is never inferred from role/name/sync. */
export const REQUIRED_GRANT_CAPABILITIES: Readonly<Record<SyncAccessOperation, readonly string[]>> =
	Object.freeze({
		read: Object.freeze([SYNC_CAPABILITY_READ]),
		write: Object.freeze([SYNC_CAPABILITY_WRITE]),
		transfer: Object.freeze([SYNC_CAPABILITY_DOWNLOAD]),
	});

/** Minimum server capability a live grant must expose to attach a session:
 *  a grant that cannot even read metadata cannot authorize a Drive sync. */
export const ATTACH_REQUIRED_CAPABILITIES: readonly string[] = Object.freeze([SYNC_CAPABILITY_READ]);

/** Explicit user notice attached to every exported plaintext copy. */
export const EXPORTED_COPY_NOTICE =
	'Exported local copy: this file stays on this device and cannot be revoked or wiped remotely.';

/** Detail included in revocation reports for retained exported copies. */
export const EXPORTED_COPY_REVOCATION_DETAIL =
	'Access was revoked, but previously exported plaintext copies cannot be revoked or wiped remotely and remain on this device.';

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/i;
const MAX_CURSOR_LENGTH = 4096;
const MAX_PATH_LENGTH = 32767;
const MAX_REASON_LENGTH = 256;

// ── shared value guards ────────────────────────────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasControlCharacter(value: string): boolean {
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		if (code < 0x20 || code === 0x7f) return true;
	}
	return false;
}

/** Describe an untrusted value without invoking coercion hooks that could
 *  throw (`toString`/`valueOf`/`Symbol.toPrimitive`). */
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

function isPositiveSafeInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function compareText(a: unknown, b: unknown): number {
	if (typeof a !== 'string' || typeof b !== 'string') {
		const left = formatUntrustedValue(a);
		const right = formatUntrustedValue(b);
		return left < right ? -1 : left > right ? 1 : 0;
	}
	return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeOptionalNodeId(value: unknown): number | null {
	return isPositiveSafeInteger(value) ? value : null;
}

function normalizeOptionalSha(value: unknown): string | null {
	return typeof value === 'string' && SHA256_HEX_PATTERN.test(value) ? value.toLowerCase() : null;
}

function normalizeOptionalSize(value: unknown): number | null {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function normalizeReportPath(value: unknown): string | null {
	if (typeof value !== 'string') return null;
	if (value.length === 0 || value.length > MAX_PATH_LENGTH || value.includes('\u0000')) return null;
	return value;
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

/** POSIX-separated sync-relative path: safe Windows segments, no traversal,
 *  and no reserved sync-control marker names (the same reservation enforced by
 *  root selection/reconciliation). */
function isValidRelPath(value: unknown): value is string {
	if (typeof value !== 'string' || value.length === 0 || value.length > MAX_PATH_LENGTH) return false;
	if (value.includes('\u0000') || value.startsWith('/') || value.endsWith('/')) return false;
	const segments = value.split('/');
	if (segments.length === 0) return false;
	for (const segment of segments) {
		if (segment.length === 0) return false;
		if (!isSafeWindowsSegment(segment)) return false;
		if (isReservedRootEntryName(segment)) return false;
	}
	return true;
}

/** Exact 1-to-1 case fold with Windows comparison parity (mirrors the helper
 *  in `rootSelection.ts`): multi-code-point expansions are not applied, and
 *  non-ASCII volume-specific equality stays the native probe's job. */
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

/** Canonical case-folded comparison key for a copy path. Legacy loaded
 *  records may contain backslashes, repeated separators or `.`/`..` segments;
 *  normalize all of them lexically so they cannot evade collision checks
 *  against strict `/`-separated paths. `..` never escapes above the root:
 *  unresolvable leading `..` segments are retained so they cannot alias a
 *  root-relative path. */
function copyPathComparisonKey(localPath: unknown): string | null {
	if (typeof localPath !== 'string' || localPath.length === 0) return null;
	const segments: string[] = [];
	for (const segment of localPath.replace(/\\/g, '/').split('/')) {
		if (segment.length === 0 || segment === '.') continue;
		if (segment === '..') {
			if (segments.length > 0 && segments[segments.length - 1] !== '..') {
				segments.pop();
			} else {
				segments.push('..');
			}
			continue;
		}
		segments.push(segment);
	}
	return foldWindowsCase(segments.join('/'));
}

function normalizeReason(value: unknown): string {
	if (typeof value !== 'string') return 'grant_revoked';
	const trimmed = value.trim();
	if (trimmed.length === 0 || trimmed.length > MAX_REASON_LENGTH || hasControlCharacter(trimmed)) {
		return 'grant_revoked';
	}
	return trimmed;
}

// ── session fence identity ─────────────────────────────────────────────────

export interface SessionFenceInput {
	schema?: string | null;
	sourceOrigin?: string | null;
	accountId?: string | number | null;
	spaceId?: string | number | null;
	sessionEpoch?: number | null;
}

/** Canonical fence bound to `(accountId, sourceOrigin, spaceId, sessionEpoch)`.
 *  The local directory path/name is intentionally absent: two users pointing
 *  at the same local directory name still have distinct fences. */
export interface CanonicalSessionFence {
	schema: typeof REVOCATION_SCHEMA;
	sourceOrigin: string;
	accountId: string;
	spaceId: string;
	sessionEpoch: number;
}

export type SessionFenceErrorCode = 'invalid_fence' | 'invalid_identity' | 'invalid_session_epoch';

export type SessionFenceValidation =
	| { ok: true; fence: CanonicalSessionFence }
	| { ok: false; code: SessionFenceErrorCode; detail: string };

/** Validate and canonicalize an untrusted session fence. Fail closed: the
 *  origin must be a bare http(s) origin, account/space ids must be canonical
 *  stable ids and `sessionEpoch` must be a positive safe integer. */
export function canonicalizeSessionFence(input: unknown): SessionFenceValidation {
	if (!isRecord(input)) {
		return { ok: false, code: 'invalid_fence', detail: 'session fence must be an object' };
	}
	if (input.schema !== undefined && input.schema !== REVOCATION_SCHEMA) {
		return { ok: false, code: 'invalid_fence', detail: 'session fence schema is not supported' };
	}
	const sourceOrigin =
		typeof input.sourceOrigin === 'string' ? normalizeServerOrigin(input.sourceOrigin) : null;
	const accountId = canonicalStableId(input.accountId as string | number | null | undefined);
	const spaceId = canonicalStableId(input.spaceId as string | number | null | undefined);
	if (sourceOrigin === null || accountId === null || spaceId === null) {
		return {
			ok: false,
			code: 'invalid_identity',
			detail: 'sourceOrigin, accountId and spaceId must all be canonical identity fields',
		};
	}
	const sessionEpoch = input.sessionEpoch;
	if (!isPositiveSafeInteger(sessionEpoch)) {
		return {
			ok: false,
			code: 'invalid_session_epoch',
			detail: 'sessionEpoch must be a positive safe integer',
		};
	}
	return {
		ok: true,
		fence: { schema: REVOCATION_SCHEMA, sourceOrigin, accountId, spaceId, sessionEpoch },
	};
}

/** Unambiguous canonical key for one session scope. Every queue, cursor and
 *  cached blob is partitioned by this key; display names/paths never enter. */
export function sessionFenceKey(fence: CanonicalSessionFence): string {
	return JSON.stringify([
		'setjoin.drive-revocation.fence/1',
		fence.sourceOrigin,
		fence.accountId,
		fence.spaceId,
		fence.sessionEpoch,
	]);
}

/** Canonical identity key WITHOUT the session epoch: `(sourceOrigin,
 *  accountId, spaceId)`. Used for revocation matching (all sessions of the
 *  revoked space/account) and grant-generation floors. */
export function sessionIdentityKey(input: {
	sourceOrigin: string;
	accountId: string;
	spaceId: string;
}): string {
	return JSON.stringify([
		'setjoin.drive-revocation.identity/1',
		input.sourceOrigin,
		input.accountId,
		input.spaceId,
	]);
}

type FenceRelation = 'same' | 'stale_session' | 'cross_identity';

function relateFenceToActive(
	candidate: CanonicalSessionFence,
	activeFence: CanonicalSessionFence,
): FenceRelation {
	if (sessionFenceKey(candidate) === sessionFenceKey(activeFence)) return 'same';
	if (sessionIdentityKey(candidate) === sessionIdentityKey(activeFence)) return 'stale_session';
	return 'cross_identity';
}

// ── live server authorization grant ────────────────────────────────────────

export interface LiveGrantObservation {
	sourceOrigin?: string | null;
	accountId?: string | number | null;
	spaceId?: string | number | null;
	/** Session epoch this grant was captured for. Must equal the fence epoch;
	 *  a grant captured for an earlier login is stale. */
	sessionEpoch?: number | null;
	/** Server authorization/ACL generation for this identity. Must be a
	 *  positive safe integer; revocation fences compare against it. */
	grantEpoch?: number | null;
	/** Explicit live authorization state. Only `'active'` is accepted. */
	state?: string | null;
	/** Explicit server capabilities granted for this space. */
	capabilities?: readonly string[] | null;
	/** Optional absolute expiry (epoch ms). When present, a valid `nowMs`
	 *  strictly before it is required. */
	expiresAtMs?: number | null;
}

export interface CanonicalGrant {
	sourceOrigin: string;
	accountId: string;
	spaceId: string;
	sessionEpoch: number;
	grantEpoch: number;
	state: 'active';
	capabilities: readonly string[];
	expiresAtMs: number | null;
}

export type GrantErrorCode =
	| 'fence_invalid'
	| 'grant_missing'
	| 'grant_invalid'
	| 'grant_identity_mismatch'
	| 'grant_session_stale'
	| 'grant_not_active'
	| 'grant_revoked'
	| 'grant_expired'
	| 'grant_capabilities_unconfirmed'
	| 'grant_clock_unconfirmed';

export type GrantValidation =
	| { ok: true; grant: CanonicalGrant }
	| { ok: false; code: GrantErrorCode; detail: string };

export interface ValidateGrantOptions {
	nowMs?: number | null;
	requiredCapabilities?: readonly string[];
}

/** Validate an untrusted live server grant against a canonical session fence.
 *  Fail closed on missing, malformed, mismatched, stale-session, non-active,
 *  expired, unconfirmed-capability or unverifiable-expiry observations. */
export function validateLiveGrant(
	grant: unknown,
	fenceInput: unknown,
	options: ValidateGrantOptions | null = {},
): GrantValidation {
	const optionRecord: ValidateGrantOptions = isRecord(options) ? options : {};
	const fenceResult = canonicalizeSessionFence(fenceInput);
	if (!fenceResult.ok) {
		return { ok: false, code: 'fence_invalid', detail: 'session fence for grant validation is invalid' };
	}
	const fence = fenceResult.fence;
	if (grant === null || grant === undefined) {
		return { ok: false, code: 'grant_missing', detail: 'live server authorization grant was not observed' };
	}
	if (!isRecord(grant)) {
		return { ok: false, code: 'grant_invalid', detail: 'live server authorization grant is not an object' };
	}
	const sourceOrigin =
		typeof grant.sourceOrigin === 'string' ? normalizeServerOrigin(grant.sourceOrigin) : null;
	const accountId = canonicalStableId(grant.accountId as string | number | null | undefined);
	const spaceId = canonicalStableId(grant.spaceId as string | number | null | undefined);
	const sessionEpoch = grant.sessionEpoch;
	const grantEpoch = grant.grantEpoch;
	if (sourceOrigin === null || accountId === null || spaceId === null) {
		return {
			ok: false,
			code: 'grant_invalid',
			detail: 'grant identity fields must be canonical (sourceOrigin, accountId, spaceId)',
		};
	}
	if (!isPositiveSafeInteger(sessionEpoch) || !isPositiveSafeInteger(grantEpoch)) {
		return {
			ok: false,
			code: 'grant_invalid',
			detail: 'grant sessionEpoch and grantEpoch must be positive safe integers',
		};
	}
	if (
		sourceOrigin !== fence.sourceOrigin ||
		accountId !== fence.accountId ||
		spaceId !== fence.spaceId
	) {
		return {
			ok: false,
			code: 'grant_identity_mismatch',
			detail: 'grant identity does not match the session fence (sourceOrigin, accountId, spaceId)',
		};
	}
	if (sessionEpoch !== fence.sessionEpoch) {
		return {
			ok: false,
			code: 'grant_session_stale',
			detail: 'grant was captured for a different (stale) session epoch',
		};
	}
	if (grant.state !== 'active') {
		if (grant.state === 'revoked') {
			return { ok: false, code: 'grant_revoked', detail: 'live grant state is revoked' };
		}
		if (grant.state === 'expired') {
			return { ok: false, code: 'grant_expired', detail: 'live grant state is expired' };
		}
		return {
			ok: false,
			code: 'grant_not_active',
			detail: `live grant state is ${formatUntrustedValue(grant.state)}, not active`,
		};
	}
	const rawCapabilities = grant.capabilities;
	if (!Array.isArray(rawCapabilities)) {
		return {
			ok: false,
			code: 'grant_capabilities_unconfirmed',
			detail: 'grant capabilities were not explicitly supplied as an array',
		};
	}
	const capabilities = new Set<string>();
	for (const capability of rawCapabilities) {
		if (
			typeof capability !== 'string' ||
			capability.length === 0 ||
			capability.length > 128 ||
			hasControlCharacter(capability)
		) {
			return { ok: false, code: 'grant_invalid', detail: 'grant capabilities contain an invalid entry' };
		}
		capabilities.add(capability);
	}
	const required = optionRecord.requiredCapabilities;
	if (required !== undefined) {
		if (!Array.isArray(required)) {
			return {
				ok: false,
				code: 'grant_capabilities_unconfirmed',
				detail: 'required capability list is not an array',
			};
		}
		for (const needed of required) {
			if (typeof needed !== 'string' || needed.length === 0) {
				return {
					ok: false,
					code: 'grant_capabilities_unconfirmed',
					detail: 'required capability list contains an invalid entry',
				};
			}
			if (!capabilities.has(needed)) {
				return {
					ok: false,
					code: 'grant_capabilities_unconfirmed',
					detail: `grant does not include required capability ${needed}`,
				};
			}
		}
	}
	const rawExpiresAtMs = grant.expiresAtMs;
	let expiresAtMs: number | null = null;
	if (rawExpiresAtMs !== undefined && rawExpiresAtMs !== null) {
		if (!isPositiveSafeInteger(rawExpiresAtMs)) {
			return {
				ok: false,
				code: 'grant_invalid',
				detail: 'grant expiresAtMs must be a positive safe integer when supplied',
			};
		}
		expiresAtMs = rawExpiresAtMs;
	}
	if (expiresAtMs !== null) {
		const nowMs = optionRecord.nowMs;
		if (typeof nowMs !== 'number' || !Number.isSafeInteger(nowMs) || nowMs < 0) {
			return {
				ok: false,
				code: 'grant_clock_unconfirmed',
				detail: 'grant expiry cannot be checked without a valid observation time',
			};
		}
		if (nowMs >= expiresAtMs) {
			return { ok: false, code: 'grant_expired', detail: 'live grant has expired' };
		}
	}
	return {
		ok: true,
		grant: {
			sourceOrigin,
			accountId,
			spaceId,
			sessionEpoch,
			grantEpoch,
			state: 'active',
			capabilities: [...capabilities].sort(compareText),
			expiresAtMs,
		},
	};
}

// ── copy classification (controlled cache vs exported local copy) ──────────

export type CopyClassificationKind = 'controlled_cache' | 'exported_local_copy';

export type CopyClassificationReason =
	| 'controlled_cache_declared'
	| 'exported_copy_declared'
	| 'exported_by_user'
	| 'unclassified_fail_closed'
	| 'invalid_classification'
	| 'invalid_export_flag'
	| 'contradictory_revocability';

export interface CopyClassificationInput {
	copyId?: string | null;
	fence?: SessionFenceInput | null;
	/** Declared storage class. Only exact `'controlled_cache'` or
	 *  `'exported_local_copy'` are recognized; anything else fails closed to
	 *  `exported_local_copy`. */
	classification?: string | null;
	/** True (or malformed truthy) when the user exported/saved the bytes
	 *  outside the managed cache boundary. Forces `exported_local_copy`. */
	exportedByUser?: boolean | null;
	/** Caller revocability claim. Exported copies always report `false`; a
	 *  contradictory claim is downgraded fail-closed and reported. */
	remotelyRevocable?: boolean | null;
	localPath?: string | null;
	nodeId?: number | null;
	contentSha256?: string | null;
	sizeBytes?: number | null;
}

interface CopyClassificationCommon {
	/** True when an unsupported/contradictory claim was downgraded fail-closed. */
	downgraded: boolean;
	reason: CopyClassificationReason;
	/** Classification metadata never grants or widens access. */
	grantsDownloadPermission: false;
	widensAccess: false;
	/** Explicit user-facing notice for exported copies; null for cache. */
	userNotice: string | null;
	localPath: string | null;
	nodeId: number | null;
	contentSha256: string | null;
	sizeBytes: number | null;
}

export type CopyClassificationDecision =
	| (CopyClassificationCommon & {
			classification: 'controlled_cache';
			remotelyRevocable: true;
			purgeableOnRevocation: true;
	  })
	| (CopyClassificationCommon & {
			classification: 'exported_local_copy';
			remotelyRevocable: false;
			purgeableOnRevocation: false;
	  });

/** Classify stored bytes as controlled cache or an exported local copy.
 *  Fail-closed rules: unknown/missing classifications, user-exported flags and
 *  contradictory revocability claims all become `exported_local_copy` with
 *  literal `remotelyRevocable: false` and are never purgeable. Only an
 *  explicit, uncontradicted `controlled_cache` declaration is purgeable. */
export function classifyCopy(input: unknown): CopyClassificationDecision {
	const record = isRecord(input) ? input : {};
	const common = {
		grantsDownloadPermission: false as const,
		widensAccess: false as const,
		localPath: normalizeReportPath(record.localPath),
		nodeId: normalizeOptionalNodeId(record.nodeId),
		contentSha256: normalizeOptionalSha(record.contentSha256),
		sizeBytes: normalizeOptionalSize(record.sizeBytes),
	};

	const classificationRaw = record.classification;
	const exportedRaw = record.exportedByUser;
	const revocableRaw = record.remotelyRevocable;

	const declaredControlled = classificationRaw === 'controlled_cache';
	const declaredExport = classificationRaw === 'exported_local_copy';
	const hasClassificationValue = classificationRaw !== undefined && classificationRaw !== null;
	const unknownClassification = !declaredControlled && !declaredExport;

	// Any non-false exported flag forces export; only explicit true/false are
	// well-formed, any other non-null value is a malformed claim treated as
	// export and flagged as downgraded.
	const exportFlagForces = exportedRaw !== undefined && exportedRaw !== null && exportedRaw !== false;
	const exportFlagInvalid = exportFlagForces && exportedRaw !== true;

	const revocableClaimValid =
		revocableRaw === undefined ||
		revocableRaw === null ||
		typeof revocableRaw === 'boolean';
	const revocableClaimedTrue = revocableRaw === true;
	const revocableClaimedFalse = revocableRaw === false;

	if (
		declaredControlled &&
		!exportFlagForces &&
		revocableClaimValid &&
		!revocableClaimedFalse
	) {
		return {
			...common,
			classification: 'controlled_cache',
			remotelyRevocable: true,
			purgeableOnRevocation: true,
			downgraded: false,
			reason: 'controlled_cache_declared',
			userNotice: null,
		};
	}

	// Everything below fails closed to exported_local_copy / non-revocable.
	let reason: CopyClassificationReason;
	let downgraded: boolean;
	if (exportFlagForces) {
		reason = exportFlagInvalid ? 'invalid_export_flag' : 'exported_by_user';
		downgraded =
			exportFlagInvalid ||
			declaredControlled ||
			(unknownClassification && hasClassificationValue) ||
			revocableClaimedTrue ||
			!revocableClaimValid;
	} else if (declaredExport) {
		const contradiction = revocableClaimedTrue || !revocableClaimValid;
		reason = contradiction ? 'contradictory_revocability' : 'exported_copy_declared';
		downgraded = contradiction;
	} else if (declaredControlled) {
		// Explicit controlled_cache that also claimed non-revocable/invalid
		// revocability is contradictory and must never be purgeable.
		reason = 'contradictory_revocability';
		downgraded = true;
	} else {
		reason = hasClassificationValue ? 'invalid_classification' : 'unclassified_fail_closed';
		downgraded = true;
	}

	return {
		...common,
		classification: 'exported_local_copy',
		remotelyRevocable: false,
		purgeableOnRevocation: false,
		downgraded,
		reason,
		userNotice: EXPORTED_COPY_NOTICE,
	};
}

// ── persistent pure state ──────────────────────────────────────────────────

export type TransferDirection = 'upload' | 'download';
export type TransferStatus = 'queued' | 'in_flight' | 'halted' | 'completed';
export type TransferHaltReason = 'grant_revoked' | 'session_superseded' | 'account_switch';

export interface PendingTransfer {
	transferId: string;
	fence: CanonicalSessionFence;
	scopeKey: string;
	direction: TransferDirection;
	relPath: string;
	nodeId: number | null;
	status: TransferStatus;
	haltedReason: TransferHaltReason | null;
}

export interface ScopedCursor {
	fence: CanonicalSessionFence;
	scopeKey: string;
	cursor: string;
}

export interface ControlledCacheRecord {
	copyId: string;
	classification: 'controlled_cache';
	remotelyRevocable: true;
	fence: CanonicalSessionFence;
	scopeKey: string;
	localPath: string | null;
	nodeId: number | null;
	contentSha256: string | null;
	sizeBytes: number | null;
	/** Absent/`'active'` is a normal cache item. `'purge_pending'` means a
	 *  purge intent was emitted but its local deletion outcome is not yet
	 *  acknowledged; `'quarantined'` means purge failed or the digest
	 *  mismatched and manual review is required. */
	purgeState?: ControlledCachePurgeState;
}

export type ControlledCachePurgeState = 'active' | 'purge_pending' | 'quarantined';

export interface ExportedCopyRecord {
	copyId: string;
	classification: 'exported_local_copy';
	remotelyRevocable: false;
	fence: CanonicalSessionFence;
	scopeKey: string;
	localPath: string | null;
	nodeId: number | null;
	contentSha256: string | null;
	sizeBytes: number | null;
	userNotice: string;
}

export interface RevokedGrantRecord {
	sourceOrigin: string;
	accountId: string;
	spaceId: string;
	identityKey: string;
	/** Highest revoked server grant generation for this identity. Any grant
	 *  at or below this generation is refused as revoked/stale. */
	grantEpoch: number;
	/** Monotonic session epoch observed when the revocation was recorded. */
	revokedAtSessionEpoch: number;
	reason: string;
}

export interface ObservedGrantEpochRecord {
	sourceOrigin: string;
	accountId: string;
	spaceId: string;
	identityKey: string;
	/** Highest server grant generation observed for this identity, including
	 *  revoked/denied grant observations. Never reduced. */
	grantEpoch: number;
}

export interface ActiveSession {
	fence: CanonicalSessionFence;
	grant: CanonicalGrant;
	/** Local target path/name for reporting only; never part of identity. */
	localPath: string | null;
}

export interface RevocationState {
	schema: typeof REVOCATION_SCHEMA;
	/** Highest session epoch ever allocated/accepted (monotonic, starts 0). */
	lastEpoch: number;
	/** Current attached session, or null when signed out/revoked/never attached. */
	active: ActiveSession | null;
	revocations: readonly RevokedGrantRecord[];
	/** High-water observed grant generations per identity, retained across
	 *  account switches and failed/revoked attach attempts so revoking an
	 *  inactive identity can never fail open with an epoch-0 floor. */
	observedGrantEpochs: readonly ObservedGrantEpochRecord[];
	transfers: readonly PendingTransfer[];
	cursors: readonly ScopedCursor[];
	controlledCache: readonly ControlledCacheRecord[];
	exportedCopies: readonly ExportedCopyRecord[];
}

/** Empty initial state. */
export function createRevocationState(): RevocationState {
	return {
		schema: REVOCATION_SCHEMA,
		lastEpoch: 0,
		active: null,
		revocations: [],
		observedGrantEpochs: [],
		transfers: [],
		cursors: [],
		controlledCache: [],
		exportedCopies: [],
	};
}

function readActiveSession(value: unknown): ActiveSession | null | 'invalid' {
	if (value === null || value === undefined) return null;
	if (!isRecord(value)) return 'invalid';
	const fenceResult = canonicalizeSessionFence(value.fence);
	if (!fenceResult.ok) return 'invalid';
	const fence = fenceResult.fence;
	const grant = value.grant;
	if (!isRecord(grant)) return 'invalid';
	if (grant.state !== 'active') return 'invalid';
	if (!isPositiveSafeInteger(grant.grantEpoch)) return 'invalid';
	if (
		grant.sourceOrigin !== fence.sourceOrigin ||
		grant.accountId !== fence.accountId ||
		grant.spaceId !== fence.spaceId ||
		grant.sessionEpoch !== fence.sessionEpoch
	) {
		return 'invalid';
	}
	if (!Array.isArray(grant.capabilities)) return 'invalid';
	for (const capability of grant.capabilities) {
		if (typeof capability !== 'string' || capability.length === 0) return 'invalid';
	}
	if (
		grant.expiresAtMs !== null &&
		(typeof grant.expiresAtMs !== 'number' ||
			!Number.isSafeInteger(grant.expiresAtMs) ||
			grant.expiresAtMs <= 0)
	) {
		return 'invalid';
	}
	if (value.localPath !== null && value.localPath !== undefined && typeof value.localPath !== 'string') {
		return 'invalid';
	}
	return {
		fence,
		grant: {
			sourceOrigin: fence.sourceOrigin,
			accountId: fence.accountId,
			spaceId: fence.spaceId,
			sessionEpoch: fence.sessionEpoch,
			grantEpoch: grant.grantEpoch,
			state: 'active',
			capabilities: grant.capabilities as readonly string[],
			expiresAtMs: grant.expiresAtMs as number | null,
		},
		localPath: typeof value.localPath === 'string' ? value.localPath : null,
	};
}

function readState(value: unknown): RevocationState | null {
	if (!isRecord(value)) return null;
	if (value.schema !== REVOCATION_SCHEMA) return null;
	if (typeof value.lastEpoch !== 'number' || !Number.isSafeInteger(value.lastEpoch) || value.lastEpoch < 0) {
		return null;
	}
	const lastEpoch = value.lastEpoch;
	for (const collection of [
		value.revocations,
		value.transfers,
		value.cursors,
		value.controlledCache,
		value.exportedCopies,
	]) {
		if (!Array.isArray(collection)) return null;
	}
	const active = readActiveSession(value.active);
	if (active === 'invalid') return null;
	if (active !== null && active.fence.sessionEpoch !== lastEpoch) return null;
	const revocations: RevokedGrantRecord[] = [];
	for (const raw of value.revocations as readonly unknown[]) {
		const record = readRevokedGrantRecord(raw, lastEpoch);
		if (record === null) return null;
		revocations.push(record);
	}
	const sortedRevocations = sortRevocations(revocations);
	for (let index = 1; index < sortedRevocations.length; index++) {
		if (sortedRevocations[index]!.identityKey === sortedRevocations[index - 1]!.identityKey) {
			return null;
		}
	}
	const transfers: PendingTransfer[] = [];
	for (const raw of value.transfers as readonly unknown[]) {
		const record = readTransferRecord(raw, lastEpoch);
		if (record === null) return null;
		transfers.push(record);
	}
	const cursors: ScopedCursor[] = [];
	for (const raw of value.cursors as readonly unknown[]) {
		const record = readCursorRecord(raw, lastEpoch);
		if (record === null) return null;
		cursors.push(record);
	}
	const controlledCache: ControlledCacheRecord[] = [];
	for (const raw of value.controlledCache as readonly unknown[]) {
		const record = readControlledCacheRecord(raw, lastEpoch);
		if (record === null) return null;
		controlledCache.push(record);
	}
	const exportedCopies: ExportedCopyRecord[] = [];
	for (const raw of value.exportedCopies as readonly unknown[]) {
		const record = readExportedCopyRecord(raw, lastEpoch);
		if (record === null) return null;
		exportedCopies.push(record);
	}
	// Restored ids must be unambiguous, including across both copy classifications.
	const copies = [...controlledCache, ...exportedCopies];
	const copyKeys = new Set(copies.map(({ scopeKey, copyId }) => JSON.stringify([scopeKey, copyId])));
	const transferKeys = new Set(transfers.map(({ scopeKey, transferId }) => JSON.stringify([scopeKey, transferId])));
	if (copyKeys.size !== copies.length || transferKeys.size !== transfers.length) return null;
	if (new Set(cursors.map((record) => record.scopeKey)).size !== cursors.length) return null;
	const observedGrantEpochs = readObservedGrantEpochRecords(value.observedGrantEpochs);
	if (observedGrantEpochs === null) return null;
	return {
		schema: REVOCATION_SCHEMA,
		lastEpoch,
		active,
		revocations: sortedRevocations,
		observedGrantEpochs,
		transfers: sortTransfers(transfers),
		cursors: sortCursors(cursors),
		controlledCache: sortControlledCache(controlledCache),
		exportedCopies: sortExportedCopies(exportedCopies),
	};
}

function canonicalizeRecordFence(
	value: unknown,
	scopeKey: unknown,
	lastEpoch: number,
): CanonicalSessionFence | null {
	if (typeof scopeKey !== 'string') return null;
	const fenceResult = canonicalizeSessionFence(value);
	if (!fenceResult.ok) return null;
	const fence = fenceResult.fence;
	if (fence.sessionEpoch > lastEpoch) return null;
	if (scopeKey !== sessionFenceKey(fence)) return null;
	return fence;
}

function readRevokedGrantRecord(value: unknown, lastEpoch: number): RevokedGrantRecord | null {
	if (!isRecord(value)) return null;
	const identity = canonicalIdentityParts(
		value.sourceOrigin,
		value.accountId,
		value.spaceId,
	);
	if (identity === null || value.identityKey !== identity.identityKey) return null;
	if (!isPositiveSafeInteger(value.grantEpoch)) return null;
	const revokedAtSessionEpoch = value.revokedAtSessionEpoch;
	if (
		typeof revokedAtSessionEpoch !== 'number' ||
		!Number.isSafeInteger(revokedAtSessionEpoch) ||
		revokedAtSessionEpoch < 0
	) {
		return null;
	}
	if (revokedAtSessionEpoch > lastEpoch) return null;
	if (typeof value.reason !== 'string') return null;
	return {
		sourceOrigin: identity.sourceOrigin,
		accountId: identity.accountId,
		spaceId: identity.spaceId,
		identityKey: identity.identityKey,
		grantEpoch: value.grantEpoch,
		revokedAtSessionEpoch,
		reason: value.reason,
	};
}

function readObservedGrantEpochRecords(value: unknown): ObservedGrantEpochRecord[] | null {
	if (value === undefined) return [];
	if (!Array.isArray(value)) return null;
	const records: ObservedGrantEpochRecord[] = [];
	for (const item of value as readonly unknown[]) {
		if (!isRecord(item)) return null;
		const identity = canonicalIdentityParts(
			item.sourceOrigin,
			item.accountId,
			item.spaceId,
		);
		if (identity === null || item.identityKey !== identity.identityKey) return null;
		if (!isPositiveSafeInteger(item.grantEpoch)) return null;
		records.push({
			sourceOrigin: identity.sourceOrigin,
			accountId: identity.accountId,
			spaceId: identity.spaceId,
			identityKey: identity.identityKey,
			grantEpoch: item.grantEpoch,
		});
	}
	records.sort((a, b) => compareText(a.identityKey, b.identityKey));
	for (let index = 1; index < records.length; index++) {
		if (records[index]!.identityKey === records[index - 1]!.identityKey) return null;
	}
	return records;
}

function readTransferRecord(value: unknown, lastEpoch: number): PendingTransfer | null {
	if (!isRecord(value)) return null;
	const fence = canonicalizeRecordFence(value.fence, value.scopeKey, lastEpoch);
	if (fence === null) return null;
	if (typeof value.transferId !== 'string' || value.transferId.length === 0) return null;
	if (typeof value.relPath !== 'string' || value.relPath.length === 0) return null;
	const direction = value.direction;
	if (direction !== 'upload' && direction !== 'download') return null;
	const status = value.status;
	if (
		status !== 'queued' &&
		status !== 'in_flight' &&
		status !== 'halted' &&
		status !== 'completed'
	) {
		return null;
	}
	const haltedReason = value.haltedReason;
	if (
		haltedReason !== null &&
		haltedReason !== 'grant_revoked' &&
		haltedReason !== 'session_superseded' &&
		haltedReason !== 'account_switch'
	) {
		return null;
	}
	const nodeId = value.nodeId;
	if (nodeId !== null && !isPositiveSafeInteger(nodeId)) return null;
	return {
		transferId: value.transferId,
		fence,
		scopeKey: sessionFenceKey(fence),
		direction,
		relPath: value.relPath,
		nodeId: nodeId as number | null,
		status,
		haltedReason: haltedReason as TransferHaltReason | null,
	};
}

function readCursorRecord(value: unknown, lastEpoch: number): ScopedCursor | null {
	if (!isRecord(value)) return null;
	const fence = canonicalizeRecordFence(value.fence, value.scopeKey, lastEpoch);
	if (fence === null) return null;
	if (!isValidCursor(value.cursor)) return null;
	return { fence, scopeKey: sessionFenceKey(fence), cursor: value.cursor };
}

function readControlledCacheRecord(
	value: unknown,
	lastEpoch: number,
): ControlledCacheRecord | null {
	if (!isRecord(value)) return null;
	const fence = canonicalizeRecordFence(value.fence, value.scopeKey, lastEpoch);
	if (fence === null) return null;
	if (typeof value.copyId !== 'string' || value.copyId.length === 0) return null;
	if (value.classification !== 'controlled_cache') return null;
	if (value.remotelyRevocable !== true) return null;
	const localPath = value.localPath;
	if (localPath !== null && typeof localPath !== 'string') return null;
	const nodeId = value.nodeId;
	if (nodeId !== null && !isPositiveSafeInteger(nodeId)) return null;
	const contentSha256 = value.contentSha256;
	if (contentSha256 !== null && typeof contentSha256 !== 'string') return null;
	const sizeBytes = value.sizeBytes;
	if (
		sizeBytes !== null &&
		(typeof sizeBytes !== 'number' || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0)
	) {
		return null;
	}
	const purgeState = value.purgeState;
	if (
		purgeState !== undefined &&
		purgeState !== 'active' &&
		purgeState !== 'purge_pending' &&
		purgeState !== 'quarantined'
	) {
		return null;
	}
	const record: ControlledCacheRecord = {
		copyId: value.copyId,
		classification: 'controlled_cache',
		remotelyRevocable: true,
		fence,
		scopeKey: sessionFenceKey(fence),
		localPath: localPath as string | null,
		nodeId: nodeId as number | null,
		contentSha256: contentSha256 as string | null,
		sizeBytes: sizeBytes as number | null,
	};
	if (purgeState !== undefined) record.purgeState = purgeState;
	return record;
}

function readExportedCopyRecord(value: unknown, lastEpoch: number): ExportedCopyRecord | null {
	if (!isRecord(value)) return null;
	const fence = canonicalizeRecordFence(value.fence, value.scopeKey, lastEpoch);
	if (fence === null) return null;
	if (typeof value.copyId !== 'string' || value.copyId.length === 0) return null;
	if (value.classification !== 'exported_local_copy') return null;
	if (value.remotelyRevocable !== false) return null;
	const localPath = value.localPath;
	if (localPath !== null && typeof localPath !== 'string') return null;
	const nodeId = value.nodeId;
	if (nodeId !== null && !isPositiveSafeInteger(nodeId)) return null;
	const contentSha256 = value.contentSha256;
	if (contentSha256 !== null && typeof contentSha256 !== 'string') return null;
	const sizeBytes = value.sizeBytes;
	if (
		sizeBytes !== null &&
		(typeof sizeBytes !== 'number' || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0)
	) {
		return null;
	}
	if (typeof value.userNotice !== 'string') return null;
	return {
		copyId: value.copyId,
		classification: 'exported_local_copy',
		remotelyRevocable: false,
		fence,
		scopeKey: sessionFenceKey(fence),
		localPath: localPath as string | null,
		nodeId: nodeId as number | null,
		contentSha256: contentSha256 as string | null,
		sizeBytes: sizeBytes as number | null,
		userNotice: value.userNotice,
	};
}

function sortTransfers(list: readonly PendingTransfer[]): PendingTransfer[] {
	return [...list].sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.transferId, b.transferId),
	);
}

function sortCursors(list: readonly ScopedCursor[]): ScopedCursor[] {
	return [...list].sort((a, b) => compareText(a.scopeKey, b.scopeKey));
}

function sortControlledCache(list: readonly ControlledCacheRecord[]): ControlledCacheRecord[] {
	return [...list].sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.copyId, b.copyId),
	);
}

function sortExportedCopies(list: readonly ExportedCopyRecord[]): ExportedCopyRecord[] {
	return [...list].sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.copyId, b.copyId),
	);
}

function sortRevocations(list: readonly RevokedGrantRecord[]): RevokedGrantRecord[] {
	return [...list].sort((a, b) => compareText(a.identityKey, b.identityKey));
}

function recordIdentityKeyFromFence(fence: unknown): string | null {
	const fenceResult = canonicalizeSessionFence(fence);
	if (!fenceResult.ok) return null;
	return sessionIdentityKey(fenceResult.fence);
}

function recordIdentityKeyFromParts(
	sourceOrigin: unknown,
	accountId: unknown,
	spaceId: unknown,
): string | null {
	const identity = canonicalIdentityParts(sourceOrigin, accountId, spaceId);
	return identity === null ? null : identity.identityKey;
}

function canonicalIdentityParts(
	sourceOrigin: unknown,
	accountId: unknown,
	spaceId: unknown,
): { sourceOrigin: string; accountId: string; spaceId: string; identityKey: string } | null {
	const origin = typeof sourceOrigin === 'string' ? normalizeServerOrigin(sourceOrigin) : null;
	const account = canonicalStableId(accountId as string | number | null | undefined);
	const space = canonicalStableId(spaceId as string | number | null | undefined);
	if (origin === null || account === null || space === null) return null;
	return {
		sourceOrigin: origin,
		accountId: account,
		spaceId: space,
		identityKey: sessionIdentityKey({ sourceOrigin: origin, accountId: account, spaceId: space }),
	};
}

function revokedGrantEpochFor(
	revocations: readonly RevokedGrantRecord[],
	identityKey: string,
): number | null {
	let floor: number | null = null;
	for (const record of revocations) {
		if (!isRecord(record)) continue;
		const recordKey = recordIdentityKeyFromParts(
			record.sourceOrigin,
			record.accountId,
			record.spaceId,
		);
		if (recordKey !== identityKey) continue;
		const grantEpoch = record.grantEpoch;
		if (typeof grantEpoch !== 'number' || !Number.isSafeInteger(grantEpoch) || grantEpoch < 0) continue;
		floor = floor === null ? grantEpoch : Math.max(floor, grantEpoch);
	}
	return floor;
}

function observedGrantEpochFor(
	observed: readonly ObservedGrantEpochRecord[],
	identityKey: string,
): number | null {
	let high: number | null = null;
	for (const record of observed) {
		if (!isRecord(record) || record.identityKey !== identityKey) continue;
		const grantEpoch = record.grantEpoch;
		if (!isPositiveSafeInteger(grantEpoch)) continue;
		high = high === null ? grantEpoch : Math.max(high, grantEpoch);
	}
	return high;
}

interface ObservedGrantOffer {
	grantEpoch: number;
	state: 'active' | 'revoked' | 'denied' | 'expired';
}

function observedGrantOffer(
	grant: unknown,
	fence: CanonicalSessionFence,
): ObservedGrantOffer | null {
	if (!isRecord(grant)) return null;
	const grantIdentity = canonicalIdentityParts(
		grant.sourceOrigin,
		grant.accountId,
		grant.spaceId,
	);
	if (grantIdentity === null) return null;
	if (
		grantIdentity.sourceOrigin !== fence.sourceOrigin ||
		grantIdentity.accountId !== fence.accountId ||
		grantIdentity.spaceId !== fence.spaceId
	) {
		return null;
	}
	// Structural validation only: a malformed grant with an inflated
	// grantEpoch must never poison the observed high-water floor. Recognized
	// non-active states (revoked/denied/expired) are still recorded because
	// they are genuine server observations.
	if (!isPositiveSafeInteger(grant.sessionEpoch) || grant.sessionEpoch !== fence.sessionEpoch) {
		return null;
	}
	const grantEpoch = grant.grantEpoch;
	if (!isPositiveSafeInteger(grantEpoch)) return null;
	const state = grant.state;
	if (
		state !== 'active' &&
		state !== 'revoked' &&
		state !== 'denied' &&
		state !== 'expired'
	) {
		return null;
	}
	// Inactive offers can omit capabilities. Active offers still require an array.
	const rawCapabilities = state === 'active' ? grant.capabilities : (grant.capabilities ?? []);
	if (!Array.isArray(rawCapabilities)) return null;
	for (const capability of rawCapabilities) {
		if (
			typeof capability !== 'string' ||
			capability.length === 0 ||
			capability.length > 128 ||
			hasControlCharacter(capability)
		) {
			return null;
		}
	}
	const rawExpiresAtMs = grant.expiresAtMs;
	if (
		rawExpiresAtMs !== undefined &&
		rawExpiresAtMs !== null &&
		!isPositiveSafeInteger(rawExpiresAtMs)
	) {
		return null;
	}
	return { grantEpoch, state };
}

function recordObservedGrantEpoch(
	observed: readonly ObservedGrantEpochRecord[],
	identity: { sourceOrigin: string; accountId: string; spaceId: string },
	grantEpoch: number,
): ObservedGrantEpochRecord[] {
	const identityKey = sessionIdentityKey(identity);
	const existingHigh = observedGrantEpochFor(observed, identityKey);
	if (existingHigh !== null && grantEpoch <= existingHigh) return [...observed];
	const next = observed.filter((record) => !isRecord(record) || record.identityKey !== identityKey);
	next.push({
		sourceOrigin: identity.sourceOrigin,
		accountId: identity.accountId,
		spaceId: identity.spaceId,
		identityKey,
		grantEpoch,
	});
	return next.sort((a, b) => compareText(a.identityKey, b.identityKey));
}

function recordRevokedGrant(
	revocations: readonly RevokedGrantRecord[],
	identity: { sourceOrigin: string; accountId: string; spaceId: string },
	grantEpoch: number,
	revokedAtSessionEpoch: number,
	reason: string,
): RevokedGrantRecord[] {
	const identityKey = sessionIdentityKey(identity);
	const existing = revocations.find(
		(record) => isRecord(record) && record.identityKey === identityKey,
	);
	if (existing !== undefined) {
		const nextGrantEpoch = Math.max(existing.grantEpoch, grantEpoch);
		const nextRevokedAt = Math.max(existing.revokedAtSessionEpoch, revokedAtSessionEpoch);
		if (nextGrantEpoch === existing.grantEpoch && nextRevokedAt === existing.revokedAtSessionEpoch) {
			return [...revocations];
		}
		return sortRevocations([
			...revocations.filter(
				(record) => !(isRecord(record) && record.identityKey === identityKey),
			),
			{ ...existing, grantEpoch: nextGrantEpoch, revokedAtSessionEpoch: nextRevokedAt },
		]);
	}
	return sortRevocations([
		...revocations,
		{
			sourceOrigin: identity.sourceOrigin,
			accountId: identity.accountId,
			spaceId: identity.spaceId,
			identityKey,
			grantEpoch,
			revokedAtSessionEpoch,
			reason,
		},
	]);
}

function haltTransfersForFence(
	transfers: readonly PendingTransfer[],
	fence: CanonicalSessionFence,
	reason: TransferHaltReason,
): { transfers: PendingTransfer[]; haltedTransferIds: string[] } {
	const scopeKey = sessionFenceKey(fence);
	const halted: string[] = [];
	const next: PendingTransfer[] = [];
	for (const transfer of transfers) {
		if (
			isRecord(transfer) &&
			transfer.scopeKey === scopeKey &&
			(transfer.status === 'queued' || transfer.status === 'in_flight')
		) {
			halted.push(transfer.transferId);
			next.push({ ...transfer, status: 'halted', haltedReason: reason });
		} else {
			next.push(transfer);
		}
	}
	return {
		transfers: next.length > 0 ? sortTransfers(next) : [],
		haltedTransferIds: [...new Set(halted)].sort(compareText),
	};
}

// ── attach / re-attach ─────────────────────────────────────────────────────

export interface AttachSessionInput {
	sourceOrigin?: string | null;
	accountId?: string | number | null;
	spaceId?: string | number | null;
	/** Explicit strictly-increasing epoch, or omitted/null to allocate
	 *  `lastEpoch + 1` deterministically. */
	sessionEpoch?: number | null;
	grant?: LiveGrantObservation | null;
	nowMs?: number | null;
	/** Local directory path/name for reporting only; never identity. */
	localPath?: string | null;
}

export type AttachDenyCode =
	| 'invalid_state'
	| SessionFenceErrorCode
	| GrantErrorCode
	| 'stale_session_epoch'
	| 'grant_epoch_stale'
	| 'epoch_exhausted';

export interface AttachSessionDecision {
	ok: boolean;
	code: AttachDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	previousFence: CanonicalSessionFence | null;
	localPath: string | null;
	haltedTransferIds: readonly string[];
	/** Attaching never grants or widens capabilities; the server grant is the
	 *  sole authority. */
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface AttachSessionResult {
	state: RevocationState;
	decision: AttachSessionDecision;
}

function attachDenied(
	state: RevocationState,
	code: AttachDenyCode,
	detail: string,
	options: {
		previousFence?: CanonicalSessionFence | null;
		localPath?: string | null;
		haltedTransferIds?: readonly string[];
	} = {},
): AttachSessionResult {
	return {
		state,
		decision: {
			ok: false,
			code,
			detail,
			fence: null,
			previousFence: options.previousFence ?? null,
			localPath: options.localPath ?? null,
			haltedTransferIds: options.haltedTransferIds ?? [],
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

/**
 * Attach/re-attach a sync session. Always ends the previous active session and
 * halts its queued/in-flight transfers before validating the live server grant;
 * a failed grant leaves `active: null`. A stale explicit epoch is rejected
 * without disturbing a newer active session. Same-account re-login always
 * allocates a strictly newer epoch so old receipts can never be accepted.
 */
export function attachSession(stateInput: RevocationState, input: unknown): AttachSessionResult {
	const state = readState(stateInput);
	if (state === null) {
		return attachDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	}
	const request = isRecord(input) ? input : {};
	const previousFence = state.active?.fence ?? null;
	const sourceOrigin =
		typeof request.sourceOrigin === 'string' ? normalizeServerOrigin(request.sourceOrigin) : null;
	const accountId = canonicalStableId(request.accountId as string | number | null | undefined);
	const spaceId = canonicalStableId(request.spaceId as string | number | null | undefined);
	if (sourceOrigin === null || accountId === null || spaceId === null) {
		// Fail closed: an invalid identity/origin cannot be confirmed as the
		// current session, so end the active session and halt its transfers
		// before reporting the rejection.
		let active = state.active;
		let transfers = state.transfers;
		let observedGrantEpochs = state.observedGrantEpochs;
		let haltedTransferIds: string[] = [];
		if (state.active !== null) {
			const halted = haltTransfersForFence(transfers, state.active.fence, 'account_switch');
			transfers = halted.transfers;
			haltedTransferIds = halted.haltedTransferIds;
			observedGrantEpochs = recordObservedGrantEpoch(
				observedGrantEpochs,
				state.active.fence,
				state.active.grant.grantEpoch,
			);
			active = null;
		}
		return attachDenied(
			{ ...state, active, transfers, observedGrantEpochs },
			'invalid_identity',
			'sourceOrigin, accountId and spaceId must all be canonical identity fields',
			{ previousFence, haltedTransferIds },
		);
	}

	const rawEpoch = request.sessionEpoch;
	let candidateEpoch: number;
	if (rawEpoch === undefined || rawEpoch === null) {
		if (state.lastEpoch >= Number.MAX_SAFE_INTEGER) {
			return attachDenied(
				state,
				'epoch_exhausted',
				'session epoch space is exhausted; refusing to reuse an epoch',
				{ previousFence },
			);
		}
		candidateEpoch = state.lastEpoch + 1;
	} else {
		if (!isPositiveSafeInteger(rawEpoch)) {
			return attachDenied(
				state,
				'invalid_session_epoch',
				'explicit sessionEpoch must be a positive safe integer',
				{ previousFence },
			);
		}
		if (rawEpoch <= state.lastEpoch) {
			return attachDenied(
				state,
				'stale_session_epoch',
				'explicit sessionEpoch must strictly exceed the last issued epoch',
				{ previousFence },
			);
		}
		candidateEpoch = rawEpoch;
	}

	const fence: CanonicalSessionFence = {
		schema: REVOCATION_SCHEMA,
		sourceOrigin,
		accountId,
		spaceId,
		sessionEpoch: candidateEpoch,
	};
	const localPath = normalizeReportPath(request.localPath);

	// A genuine new session attempt always stops the previous active session
	// and halts its pending transfers before grant validation.
	let transfers = state.transfers;
	let haltedTransferIds: string[] = [];
	if (state.active !== null) {
		const reason: TransferHaltReason =
			sessionIdentityKey(state.active.fence) === sessionIdentityKey(fence)
				? 'session_superseded'
				: 'account_switch';
		const halted = haltTransfersForFence(transfers, state.active.fence, reason);
		transfers = halted.transfers;
		haltedTransferIds = halted.haltedTransferIds;
	}
	// Record every attributable grant observation (including revoked/denied
	// responses and the previous active session being superseded) as a
	// high-water mark before grant validation can reject the new attempt.
	let observedGrantEpochs = state.observedGrantEpochs;
	let revocations = state.revocations;
	if (state.active !== null) {
		observedGrantEpochs = recordObservedGrantEpoch(
			observedGrantEpochs,
			state.active.fence,
			state.active.grant.grantEpoch,
		);
	}
	const observedGrant = observedGrantOffer(request.grant, fence);
	if (observedGrant !== null) {
		observedGrantEpochs = recordObservedGrantEpoch(
			observedGrantEpochs,
			fence,
			observedGrant.grantEpoch,
		);
		if (observedGrant.state === 'revoked') {
			// A server-revoked grant observation becomes a revoked generation
			// floor too, so only a strictly newer grant generation can restore
			// access (never the same generation observed as revoked).
			revocations = recordRevokedGrant(
				revocations,
				fence,
				observedGrant.grantEpoch,
				candidateEpoch,
				'grant_revoked',
			);
		}
	}
	const baseState: RevocationState = {
		...state,
		lastEpoch: candidateEpoch,
		active: null,
		revocations,
		observedGrantEpochs,
		transfers,
	};

	const grantValidation = validateLiveGrant(request.grant, fence, {
		nowMs: request.nowMs as number | null | undefined,
		requiredCapabilities: ATTACH_REQUIRED_CAPABILITIES,
	});
	if (!grantValidation.ok) {
		return {
			state: baseState,
			decision: {
				ok: false,
				code: grantValidation.code,
				detail: grantValidation.detail,
				fence: null,
				previousFence,
				localPath,
				haltedTransferIds,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}

	const identityKey = sessionIdentityKey(fence);
	const revokedFloor = revokedGrantEpochFor(baseState.revocations, identityKey);
	if (revokedFloor !== null && grantValidation.grant.grantEpoch <= revokedFloor) {
		return {
			state: baseState,
			decision: {
				ok: false,
				code: 'grant_revoked',
				detail: `grant generation ${grantValidation.grant.grantEpoch} is at or below revoked generation ${revokedFloor}`,
				fence: null,
				previousFence,
				localPath,
				haltedTransferIds,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}
	const observedFloor = observedGrantEpochFor(baseState.observedGrantEpochs, identityKey);
	if (observedFloor !== null && grantValidation.grant.grantEpoch < observedFloor) {
		return {
			state: baseState,
			decision: {
				ok: false,
				code: 'grant_epoch_stale',
				detail: `grant generation ${grantValidation.grant.grantEpoch} is below observed generation ${observedFloor}`,
				fence: null,
				previousFence,
				localPath,
				haltedTransferIds,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}

	const active: ActiveSession = {
		fence,
		grant: grantValidation.grant,
		localPath,
	};
	return {
		state: { ...baseState, active },
		decision: {
			ok: true,
			code: null,
			detail: null,
			fence,
			previousFence,
			localPath,
			haltedTransferIds,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

// ── access authorization (reads/writes/transfers) ──────────────────────────

export interface AccessRequest {
	fence?: SessionFenceInput | null;
	operation?: string | null;
	nowMs?: number | null;
}

export type AccessDenyCode =
	| 'invalid_state'
	| SessionFenceErrorCode
	| 'unsupported_operation'
	| 'no_active_session'
	| 'stale_session'
	| 'cross_identity'
	| 'grant_revoked'
	| 'grant_expired'
	| 'grant_clock_unconfirmed'
	| 'missing_capability';

export interface AccessDecision {
	allowed: boolean;
	code: AccessDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	operation: SyncAccessOperation | null;
	activeFence: CanonicalSessionFence | null;
	grantEpoch: number | null;
	/** Authorization never grants/widens capabilities. */
	grantsDownloadPermission: false;
	widensAccess: false;
}

function isSyncAccessOperation(value: unknown): value is SyncAccessOperation {
	return value === 'read' || value === 'write' || value === 'transfer';
}

function accessDenied(
	code: AccessDenyCode,
	detail: string,
	options: {
		fence?: CanonicalSessionFence | null;
		operation?: SyncAccessOperation | null;
		activeFence?: CanonicalSessionFence | null;
		grantEpoch?: number | null;
	} = {},
): AccessDecision {
	return {
		allowed: false,
		code,
		detail,
		fence: options.fence ?? null,
		operation: options.operation ?? null,
		activeFence: options.activeFence ?? null,
		grantEpoch: options.grantEpoch ?? null,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}

/** Decide whether one read/write/transfer is authorized under the current
 *  active session and live grant. Pure and read-only. Fails closed on any
 *  missing/mismatched/stale/revoked/expired grant or missing capability. */
export function authorizeAccess(stateInput: RevocationState, request: unknown): AccessDecision {
	const state = readState(stateInput);
	if (state === null) return accessDenied('invalid_state', 'revocation state is invalid');
	const input = isRecord(request) ? request : {};
	const fenceResult = canonicalizeSessionFence(input.fence);
	if (!fenceResult.ok) {
		return accessDenied(fenceResult.code, fenceResult.detail);
	}
	const fence = fenceResult.fence;
	const rawOperation = input.operation;
	if (!isSyncAccessOperation(rawOperation)) {
		return accessDenied(
			'unsupported_operation',
			`unsupported sync access operation ${formatUntrustedValue(rawOperation)}`,
			{ fence },
		);
	}
	const operation = rawOperation;
	if (state.active === null) {
		return accessDenied('no_active_session', 'no authorized session is attached', { fence, operation });
	}
	const active = state.active;
	const activeFence = active.fence;
	const relation = relateFenceToActive(fence, activeFence);
	if (relation === 'stale_session') {
		return accessDenied(
			'stale_session',
			'fence session epoch does not match the active session (stale session)',
			{ fence, operation, activeFence, grantEpoch: active.grant.grantEpoch },
		);
	}
	if (relation === 'cross_identity') {
		return accessDenied(
			'cross_identity',
			'fence belongs to a different account/origin/space than the active session',
			{ fence, operation, activeFence, grantEpoch: active.grant.grantEpoch },
		);
	}
	const revokedFloor = revokedGrantEpochFor(
		state.revocations,
		sessionIdentityKey(activeFence),
	);
	if (revokedFloor !== null && active.grant.grantEpoch <= revokedFloor) {
		return accessDenied(
			'grant_revoked',
			`active grant generation ${active.grant.grantEpoch} is at or below revoked generation ${revokedFloor}`,
			{ fence, operation, activeFence, grantEpoch: active.grant.grantEpoch },
		);
	}
	if (active.grant.expiresAtMs !== null) {
		const nowMs = input.nowMs;
		if (typeof nowMs !== 'number' || !Number.isSafeInteger(nowMs) || nowMs < 0) {
			return accessDenied(
				'grant_clock_unconfirmed',
				'grant expiry cannot be checked without a valid observation time',
				{ fence, operation, activeFence, grantEpoch: active.grant.grantEpoch },
			);
		}
		if (nowMs >= active.grant.expiresAtMs) {
			return accessDenied('grant_expired', 'active grant has expired', {
				fence,
				operation,
				activeFence,
				grantEpoch: active.grant.grantEpoch,
			});
		}
	}
	const required = REQUIRED_GRANT_CAPABILITIES[operation];
	const capabilities = new Set(active.grant.capabilities);
	for (const needed of required) {
		if (!capabilities.has(needed)) {
			return accessDenied(
				'missing_capability',
				`active grant does not include required capability ${needed} for ${operation}`,
				{ fence, operation, activeFence, grantEpoch: active.grant.grantEpoch },
			);
		}
	}
	return {
		allowed: true,
		code: null,
		detail: null,
		fence,
		operation,
		activeFence,
		grantEpoch: active.grant.grantEpoch,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}

// ── revocation stop transition ─────────────────────────────────────────────

export interface RevokeGrantInput {
	sourceOrigin?: string | null;
	accountId?: string | number | null;
	spaceId?: string | number | null;
	/** Server grant generation being revoked. When omitted, the revoked
	 *  generation is derived from the active session, the identity's
	 *  high-water observed grant epoch and any existing revocation floor.
	 *  When no positive floor can be established the revocation is refused
	 *  fail-closed (`missing_grant_epoch`) rather than writing an epoch-0
	 *  record that would fail open. */
	grantEpoch?: number | null;
	reason?: string | null;
}

export interface PurgeIntent {
	kind: 'purge_controlled_cache';
	copyId: string;
	classification: 'controlled_cache';
	remotelyRevocable: true;
	fence: CanonicalSessionFence;
	fenceKey: string;
	scopeKey: string;
	localPath: string | null;
	nodeId: number | null;
	contentSha256: string;
	/** Mandatory precondition the executor must re-verify before deleting the
	 *  local path: the exact 64-hex digest recorded for this cache item. */
	expectedContentSha256: string;
	sizeBytes: number | null;
	reason: 'grant_revoked';
}

export type PurgeBlockedCode =
	| 'missing_content_sha256'
	| 'invalid_content_sha256'
	| 'invalid_local_path'
	| 'path_collision_other_identity'
	| 'path_collision_exported_copy'
	| 'path_collision_pending_purge'
	| 'path_collision_same_identity';

/** Explicit manual-review item emitted instead of a destructive purge intent
 *  when a controlled-cache record cannot be proven safe to purge. The local
 *  path is preserved untouched and the record stays in state. */
export interface PurgeBlockedReport {
	kind: 'purge_blocked';
	action: 'manual_review';
	code: PurgeBlockedCode;
	detail: string;
	manualReviewRequired: true;
	pathPreserved: true;
	copyId: string;
	classification: 'controlled_cache';
	remotelyRevocable: true;
	fence: CanonicalSessionFence;
	fenceKey: string;
	scopeKey: string;
	localPath: string | null;
	nodeId: number | null;
	contentSha256: string | null;
	sizeBytes: number | null;
}

export interface NonRevocableExportReport {
	copyId: string;
	classification: 'exported_local_copy';
	remotelyRevocable: false;
	action: 'retained_and_reported';
	fence: CanonicalSessionFence;
	fenceKey: string;
	scopeKey: string;
	localPath: string | null;
	nodeId: number | null;
	contentSha256: string | null;
	sizeBytes: number | null;
	userNotice: string;
	detail: string;
}

export interface CursorInvalidation {
	fence: CanonicalSessionFence;
	fenceKey: string;
	scopeKey: string;
	cursor: string;
	reason: 'grant_revoked';
}

export interface HaltedTransferReport {
	transferId: string;
	direction: TransferDirection;
	relPath: string;
	fence: CanonicalSessionFence;
	scopeKey: string;
	haltedReason: 'grant_revoked';
}

export type RevokeDenyCode =
	| 'invalid_state'
	| SessionFenceErrorCode
	| 'invalid_grant_epoch'
	| 'missing_grant_epoch';

export interface RevocationUserReport {
	schema: typeof REVOCATION_REPORT_SCHEMA;
	/** Cache items whose deletion was acknowledged as deleted/missing. */
	controlledCachePurged: number;
	/** Cache items with an emitted purge intent awaiting outcome
	 *  acknowledgement; they remain retained/blocking until acknowledged. */
	controlledCachePurgePending: number;
	exportedLocalCopiesRetained: number;
	/** Literal fact: exported plaintext copies are never remotely revocable. */
	exportedLocalCopiesRemotelyRevocable: false;
	hasNonRevocableExports: boolean;
	code: 'revoked_no_exports' | 'revoked_with_non_revocable_exports';
	detail: string;
}

export interface RevocationDecision {
	ok: boolean;
	code: RevokeDenyCode | null;
	detail: string | null;
	revoked: {
		sourceOrigin: string;
		accountId: string;
		spaceId: string;
		identityKey: string;
		grantEpoch: number;
		revokedAtSessionEpoch: number;
		reason: string;
	} | null;
	previousActiveFence: CanonicalSessionFence | null;
	activeSessionEnded: boolean;
	haltedTransfers: readonly HaltedTransferReport[];
	haltedTransferIds: readonly string[];
	purgeIntents: readonly PurgeIntent[];
	/** Controlled-cache items whose purge was blocked for manual review. */
	blockedPurges: readonly PurgeBlockedReport[];
	/** True when any path was withheld from purge for manual review. */
	manualReviewRequired: boolean;
	nonRevocableExports: readonly NonRevocableExportReport[];
	invalidatedCursors: readonly CursorInvalidation[];
	userReport: RevocationUserReport;
	/** Revocation never grants or widens any access. */
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface RevocationTransition {
	state: RevocationState;
	decision: RevocationDecision;
}

function emptyUserReport(
	code: RevocationUserReport['code'],
	detail: string,
	controlledCachePurged = 0,
	controlledCachePurgePending = 0,
	exportedLocalCopiesRetained = 0,
): RevocationUserReport {
	return {
		schema: REVOCATION_REPORT_SCHEMA,
		controlledCachePurged,
		controlledCachePurgePending,
		exportedLocalCopiesRetained,
		exportedLocalCopiesRemotelyRevocable: false,
		hasNonRevocableExports: exportedLocalCopiesRetained > 0,
		code,
		detail,
	};
}

function revokeDenied(
	state: RevocationState,
	code: RevokeDenyCode,
	detail: string,
	previousActiveFence: CanonicalSessionFence | null = null,
): RevocationTransition {
	return {
		state,
		decision: {
			ok: false,
			code,
			detail,
			revoked: null,
			previousActiveFence,
			activeSessionEnded: false,
			haltedTransfers: [],
			haltedTransferIds: [],
			purgeIntents: [],
			blockedPurges: [],
			manualReviewRequired: false,
			nonRevocableExports: [],
			invalidatedCursors: [],
			userReport: emptyUserReport('revoked_no_exports', 'revocation was not applied'),
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

/**
 * Apply a revocation stop transition for `(sourceOrigin, accountId, spaceId)`:
 * end the matching active session, halt its queued/in-flight transfers,
 * invalidate its cursors, emit purge intents ONLY for `controlled_cache`
 * items of the revoked identity, and explicitly report retained
 * `exported_local_copy` items as non-remotely-revocable. Other identities
 * (including a different account pointed at the same local directory path)
 * are untouched. Invalid input fails closed with no state change and no
 * purge intents.
 */
export function revokeGrant(stateInput: RevocationState, input: unknown): RevocationTransition {
	const state = readState(stateInput);
	if (state === null) {
		return revokeDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	}
	const previousActiveFence = state.active?.fence ?? null;
	const request = isRecord(input) ? input : {};
	const sourceOrigin =
		typeof request.sourceOrigin === 'string' ? normalizeServerOrigin(request.sourceOrigin) : null;
	const accountId = canonicalStableId(request.accountId as string | number | null | undefined);
	const spaceId = canonicalStableId(request.spaceId as string | number | null | undefined);
	if (sourceOrigin === null || accountId === null || spaceId === null) {
		return revokeDenied(
			state,
			'invalid_identity',
			'sourceOrigin, accountId and spaceId must all be canonical identity fields',
			previousActiveFence,
		);
	}
	const rawGrantEpoch = request.grantEpoch;
	let requestedGrantEpoch: number | null = null;
	if (rawGrantEpoch !== undefined && rawGrantEpoch !== null) {
		if (!isPositiveSafeInteger(rawGrantEpoch)) {
			return revokeDenied(
				state,
				'invalid_grant_epoch',
				'grantEpoch must be a positive safe integer when supplied',
				previousActiveFence,
			);
		}
		requestedGrantEpoch = rawGrantEpoch;
	}
	const identityKey = sessionIdentityKey({ sourceOrigin, accountId, spaceId });
	const activeMatches =
		state.active !== null &&
		sessionIdentityKey(state.active.fence) === identityKey;
	const existingGrantEpoch = revokedGrantEpochFor(state.revocations, identityKey) ?? 0;
	let existingRevokedAt = 0;
	for (const record of state.revocations) {
		if (!isRecord(record)) continue;
		const recordIdentity = recordIdentityKeyFromParts(
			record.sourceOrigin,
			record.accountId,
			record.spaceId,
		);
		if (recordIdentity !== identityKey) continue;
		const revokedAt = record.revokedAtSessionEpoch;
		if (
			typeof revokedAt === 'number' &&
			Number.isSafeInteger(revokedAt) &&
			revokedAt >= 0 &&
			revokedAt > existingRevokedAt
		) {
			existingRevokedAt = revokedAt;
		}
	}
	let grantEpochFloor = existingGrantEpoch;
	if (requestedGrantEpoch !== null) grantEpochFloor = Math.max(grantEpochFloor, requestedGrantEpoch);
	if (activeMatches && state.active !== null) {
		grantEpochFloor = Math.max(grantEpochFloor, state.active.grant.grantEpoch);
	}
	const observedGrantEpoch = observedGrantEpochFor(state.observedGrantEpochs, identityKey);
	if (observedGrantEpoch !== null) {
		grantEpochFloor = Math.max(grantEpochFloor, observedGrantEpoch);
	}
	if (requestedGrantEpoch === null && grantEpochFloor < 1) {
		return revokeDenied(
			state,
			'missing_grant_epoch',
			'grantEpoch is required when no active or previously observed positive grant generation exists for this identity',
			previousActiveFence,
		);
	}
	const revokedAtSessionEpoch = Math.max(existingRevokedAt, state.lastEpoch);
	const reason = normalizeReason(request.reason);
	const revocationRecord: RevokedGrantRecord = {
		sourceOrigin,
		accountId,
		spaceId,
		identityKey,
		grantEpoch: grantEpochFloor,
		revokedAtSessionEpoch,
		reason,
	};
	const revocations = sortRevocations([
		...state.revocations.filter(
			(record) =>
				!(isRecord(record) &&
					recordIdentityKeyFromParts(record.sourceOrigin, record.accountId, record.spaceId) ===
						identityKey),
		),
		revocationRecord,
	]);

	// Halt queued/in-flight transfers of the revoked identity (all epochs).
	const haltedTransfers: HaltedTransferReport[] = [];
	const nextTransfers: PendingTransfer[] = [];
	for (const transfer of state.transfers) {
		if (!isRecord(transfer)) {
			nextTransfers.push(transfer);
			continue;
		}
		const transferIdentity = recordIdentityKeyFromFence(transfer.fence);
		if (
			transferIdentity === identityKey &&
			(transfer.status === 'queued' || transfer.status === 'in_flight')
		) {
			haltedTransfers.push({
				transferId: transfer.transferId,
				direction: transfer.direction,
				relPath: transfer.relPath,
				fence: transfer.fence,
				scopeKey: transfer.scopeKey,
				haltedReason: 'grant_revoked',
			});
			nextTransfers.push({ ...transfer, status: 'halted', haltedReason: 'grant_revoked' });
		} else {
			nextTransfers.push(transfer);
		}
	}
	haltedTransfers.sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.transferId, b.transferId),
	);

	// Purge intents ONLY for controlled_cache of the revoked identity, and ONLY
	// when the record still carries a valid content digest and its canonical
	// local path does not collide with another identity, any exported copy or
	// a conflicting same-identity record. Anything unproven is withheld as an
	// explicit manual-review report and the record/path are preserved untouched.
	const purgeIntents: PurgeIntent[] = [];
	const blockedPurges: PurgeBlockedReport[] = [];
	const nextControlledCache: ControlledCacheRecord[] = [];
	const findPurgePathCollision = (
		item: ControlledCacheRecord,
		itemPathKey: string,
	): { code: PurgeBlockedCode; detail: string } | null => {
		let found: { code: PurgeBlockedCode; detail: string } | null = null;
		const inspect = (other: unknown, otherIsExportList: boolean): void => {
			if (found !== null && found.code === 'path_collision_exported_copy') return;
			if (!isRecord(other) || (other as unknown) === item) return;
			const otherPathKey = copyPathComparisonKey(other.localPath);
			if (otherPathKey === null || otherPathKey !== itemPathKey) return;
			const otherIsExport =
				otherIsExportList || other.classification === 'exported_local_copy';
			if (otherIsExport) {
				found = {
					code: 'path_collision_exported_copy',
					detail: `localPath collides (case-folded) with exported_local_copy record ${formatUntrustedValue(other.copyId)}`,
				};
				return;
			}
			const otherIdentity = recordIdentityKeyFromFence(other.fence);
			if (otherIdentity === null || otherIdentity !== identityKey) {
				if (found === null) {
					found = {
						code: 'path_collision_other_identity',
						detail: `localPath collides (case-folded) with a controlled_cache record of another identity (${formatUntrustedValue(other.copyId)})`,
					};
				}
				return;
			}
			if (other.purgeState === 'purge_pending' || other.purgeState === 'quarantined') {
				if (found === null) {
					found = {
						code: 'path_collision_pending_purge',
						detail: `localPath collides (case-folded) with ${other.purgeState} controlled_cache record ${formatUntrustedValue(other.copyId)}`,
					};
				}
			}
		};
		for (const other of state.controlledCache) inspect(other, false);
		for (const other of state.exportedCopies) inspect(other, true);
		return found;
	};
	interface PurgeCandidate {
		item: ControlledCacheRecord;
		fenceKey: string;
		rawSha: unknown;
		pathKey: string | null;
		ownCode: PurgeBlockedCode | null;
		ownDetail: string;
		validSha: string | null;
	}
	const candidates: PurgeCandidate[] = [];
	for (const item of state.controlledCache) {
		if (
			!isRecord(item) ||
			item.classification !== 'controlled_cache' ||
			item.remotelyRevocable !== true ||
			recordIdentityKeyFromFence(item.fence) !== identityKey
		) {
			nextControlledCache.push(item);
			continue;
		}
		// A purge intent already emitted (or a failed/digest-mismatched purge
		// quarantined for manual review) stays retained and blocking until its
		// outcome is explicitly acknowledged via `acknowledgePurge`.
		if (item.purgeState === 'purge_pending' || item.purgeState === 'quarantined') {
			nextControlledCache.push(item);
			continue;
		}
		let ownCode: PurgeBlockedCode | null = null;
		let ownDetail = '';
		const rawSha: unknown = item.contentSha256;
		let validSha: string | null = null;
		if (rawSha === undefined || rawSha === null) {
			ownCode = 'missing_content_sha256';
			ownDetail = 'controlled_cache record has no contentSha256; purge blocked for manual review';
		} else if (typeof rawSha !== 'string' || !SHA256_HEX_PATTERN.test(rawSha)) {
			ownCode = 'invalid_content_sha256';
			ownDetail = 'controlled_cache record contentSha256 is not a valid 64-character hex digest; purge blocked for manual review';
		} else {
			validSha = rawSha.toLowerCase();
		}
		let pathKey: string | null = null;
		const rawLocalPath: unknown = item.localPath;
		if (rawLocalPath !== undefined && rawLocalPath !== null) {
			pathKey = copyPathComparisonKey(rawLocalPath);
			if (!isValidRelPath(rawLocalPath)) {
				if (ownCode === null) {
					ownCode = 'invalid_local_path';
					ownDetail = 'controlled_cache localPath is not a normalized root-relative path; purge blocked for manual review';
				}
			}
		}
		candidates.push({
			item,
			fenceKey: sessionFenceKey(item.fence),
			rawSha,
			pathKey,
			ownCode,
			ownDetail,
			validSha,
		});
	}
	// Group active same-identity records by canonical path. Two records sharing
	// a path may both be purged only when they carry the same valid digest;
	// any conflicting or missing digest fails closed for every record at that
	// path so no destructive intent can coexist with a preserved path.
	const candidatesByPath = new Map<string, PurgeCandidate[]>();
	for (const candidate of candidates) {
		if (candidate.pathKey === null) continue;
		const group = candidatesByPath.get(candidate.pathKey);
		if (group === undefined) candidatesByPath.set(candidate.pathKey, [candidate]);
		else group.push(candidate);
	}
	const groupBlocked = new Map<PurgeCandidate, { code: PurgeBlockedCode; detail: string }>();
	for (const [pathKey, group] of candidatesByPath) {
		if (group.length < 2) continue;
		const shas = new Set<string | null>();
		for (const candidate of group) shas.add(candidate.validSha);
		const conflicting =
			shas.size > 1 ||
			group.some((candidate) => candidate.validSha === null || candidate.ownCode !== null);
		if (!conflicting) continue;
		const collidingIds = group
			.map((candidate) => formatUntrustedValue(candidate.item.copyId))
			.sort(compareText)
			.join(', ');
		for (const candidate of group) {
			if (candidate.ownCode !== null) continue;
			groupBlocked.set(candidate, {
				code: 'path_collision_same_identity',
				detail: `localPath collides (case-folded) with conflicting active same-identity controlled_cache records (${collidingIds}) for ${JSON.stringify(pathKey)}; purge blocked for manual review`,
			});
		}
	}
	for (const candidate of candidates) {
		const { item, fenceKey, rawSha, pathKey, validSha } = candidate;
		let blockedCode = candidate.ownCode;
		let blockedDetail = candidate.ownDetail;
		const groupedCollision = groupBlocked.get(candidate);
		if (blockedCode === null && groupedCollision !== undefined) {
			blockedCode = groupedCollision.code;
			blockedDetail = groupedCollision.detail;
		}
		if (blockedCode === null && pathKey !== null) {
			const collision = findPurgePathCollision(item, pathKey);
			if (collision !== null) {
				blockedCode = collision.code;
				blockedDetail = collision.detail;
			}
		}
		if (blockedCode !== null) {
			nextControlledCache.push(item);
			blockedPurges.push({
				kind: 'purge_blocked',
				action: 'manual_review',
				code: blockedCode,
				detail: blockedDetail,
				manualReviewRequired: true,
				pathPreserved: true,
				copyId: item.copyId,
				classification: 'controlled_cache',
				remotelyRevocable: true,
				fence: item.fence,
				fenceKey,
				scopeKey: item.scopeKey,
				localPath: item.localPath,
				nodeId: item.nodeId,
				contentSha256: typeof rawSha === 'string' ? rawSha : null,
				sizeBytes: item.sizeBytes,
			});
			continue;
		}
		const expectedContentSha256 = validSha as string;
		nextControlledCache.push({ ...item, purgeState: 'purge_pending' });
		purgeIntents.push({
			kind: 'purge_controlled_cache',
			copyId: item.copyId,
			classification: 'controlled_cache',
			remotelyRevocable: true,
			fence: item.fence,
			fenceKey,
			scopeKey: item.scopeKey,
			localPath: item.localPath,
			nodeId: item.nodeId,
			contentSha256: expectedContentSha256,
			expectedContentSha256,
			sizeBytes: item.sizeBytes,
			reason: 'grant_revoked',
		});
	}
	purgeIntents.sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.copyId, b.copyId),
	);
	blockedPurges.sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.copyId, b.copyId),
	);

	// Report non-revocable exported copies explicitly; never purge or claim
	// remote wipe for them.
	const nonRevocableExports: NonRevocableExportReport[] = [];
	for (const item of state.exportedCopies) {
		if (!isRecord(item) || recordIdentityKeyFromFence(item.fence) !== identityKey) continue;
		nonRevocableExports.push({
			copyId: item.copyId,
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			action: 'retained_and_reported',
			fence: item.fence,
			fenceKey: sessionFenceKey(item.fence),
			scopeKey: item.scopeKey,
			localPath: item.localPath,
			nodeId: item.nodeId,
			contentSha256: item.contentSha256,
			sizeBytes: item.sizeBytes,
			userNotice: item.userNotice,
			detail: EXPORTED_COPY_REVOCATION_DETAIL,
		});
	}
	nonRevocableExports.sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.copyId, b.copyId),
	);

	// Invalidate cursors of the revoked identity across all epochs.
	const invalidatedCursors: CursorInvalidation[] = [];
	const nextCursors: ScopedCursor[] = [];
	for (const cursor of state.cursors) {
		if (!isRecord(cursor) || recordIdentityKeyFromFence(cursor.fence) !== identityKey) {
			nextCursors.push(cursor);
			continue;
		}
		invalidatedCursors.push({
			fence: cursor.fence,
			fenceKey: sessionFenceKey(cursor.fence),
			scopeKey: cursor.scopeKey,
			cursor: cursor.cursor,
			reason: 'grant_revoked',
		});
	}
	invalidatedCursors.sort(
		(a, b) => compareText(a.scopeKey, b.scopeKey) || compareText(a.fenceKey, b.fenceKey),
	);

	const activeSessionEnded = activeMatches;
	const baseUserReportDetail =
		nonRevocableExports.length > 0
			? `Grant revoked for space ${spaceId} account ${accountId}: ${purgeIntents.length} controlled cache item(s) scheduled for local purge; ${nonRevocableExports.length} exported local copy(ies) cannot be revoked remotely and remain on this device.`
			: `Grant revoked for space ${spaceId} account ${accountId}: ${purgeIntents.length} controlled cache item(s) scheduled for local purge; no exported local copies reported.`;
	const userReportDetail =
		blockedPurges.length > 0
			? `${baseUserReportDetail} ${blockedPurges.length} controlled cache item(s) blocked from purge for manual review with their paths preserved.`
			: baseUserReportDetail;
	const nextState: RevocationState = {
		...state,
		active: activeMatches ? null : state.active,
		revocations,
		transfers: sortTransfers(nextTransfers),
		cursors: sortCursors(nextCursors),
		controlledCache: sortControlledCache(nextControlledCache),
		exportedCopies: state.exportedCopies,
	};

	return {
		state: nextState,
		decision: {
			ok: true,
			code: null,
			detail: null,
			revoked: {
				sourceOrigin,
				accountId,
				spaceId,
				identityKey,
				grantEpoch: grantEpochFloor,
				revokedAtSessionEpoch,
				reason,
			},
			previousActiveFence,
			activeSessionEnded,
			haltedTransfers,
			haltedTransferIds: haltedTransfers.map((transfer) => transfer.transferId),
			purgeIntents,
			blockedPurges,
			manualReviewRequired: blockedPurges.length > 0,
			nonRevocableExports,
			invalidatedCursors,
			userReport: emptyUserReport(
				nonRevocableExports.length > 0
					? 'revoked_with_non_revocable_exports'
					: 'revoked_no_exports',
				userReportDetail,
				0,
				purgeIntents.length,
				nonRevocableExports.length,
			),
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

// ── purge outcome acknowledgement ──────────────────────────────────────────

export type PurgeAckOutcome = 'deleted' | 'missing' | 'failed' | 'digest_mismatch';

export interface AcknowledgePurgeInput {
	/** Canonical scope key of the emitted purge intent. Required unless
	 *  `fence` is supplied. */
	scopeKey?: string | null;
	/** Session fence of the emitted purge intent. Required unless `scopeKey`
	 *  is supplied; matched together with `copyId`/`localPath`. */
	fence?: SessionFenceInput | null;
	copyId?: string | null;
	localPath?: string | null;
	outcome?: string | null;
}

export type AcknowledgePurgeDenyCode =
	| 'invalid_state'
	| 'invalid_purge_acknowledgement'
	| 'purge_record_not_found'
	| 'ambiguous_purge_record';

export interface AcknowledgePurgeDecision {
	ok: boolean;
	code: AcknowledgePurgeDenyCode | null;
	detail: string | null;
	copyId: string | null;
	localPath: string | null;
	outcome: PurgeAckOutcome | null;
	/** True only when a confirmed `deleted`/`missing` outcome removed the
	 *  purge-pending record from state. */
	removed: boolean;
	/** True when the outcome was `failed`/`digest_mismatch`; the record stays
	 *  retained and quarantined for manual review. */
	manualReviewRequired: boolean;
	purgeState: ControlledCachePurgeState | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface AcknowledgePurgeTransition {
	state: RevocationState;
	decision: AcknowledgePurgeDecision;
}

function acknowledgePurgeDenied(
	state: RevocationState,
	code: AcknowledgePurgeDenyCode,
	detail: string,
	options: {
		copyId?: string | null;
		localPath?: string | null;
		outcome?: PurgeAckOutcome | null;
	} = {},
): AcknowledgePurgeTransition {
	return {
		state,
		decision: {
			ok: false,
			code,
			detail,
			copyId: options.copyId ?? null,
			localPath: options.localPath ?? null,
			outcome: options.outcome ?? null,
			removed: false,
			manualReviewRequired: false,
			purgeState: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

/**
 * Apply the local executor's outcome for an emitted purge intent. Only a
 * confirmed `deleted` or `missing` outcome removes the `purge_pending` record
 * from `controlledCache`; `failed` and `digest_mismatch` keep it quarantined
 * for manual review (preserving its path/collision blocking). Pure and total:
 * invalid input fails closed with no state change.
 */
export function acknowledgePurge(
	stateInput: RevocationState,
	input: unknown,
): AcknowledgePurgeTransition {
	const state = readState(stateInput);
	if (state === null) {
		return acknowledgePurgeDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	}
	const request = isRecord(input) ? input : {};
	const rawOutcome = request.outcome;
	if (
		rawOutcome !== 'deleted' &&
		rawOutcome !== 'missing' &&
		rawOutcome !== 'failed' &&
		rawOutcome !== 'digest_mismatch'
	) {
		return acknowledgePurgeDenied(
			state,
			'invalid_purge_acknowledgement',
			'outcome must be one of deleted, missing, failed or digest_mismatch',
		);
	}
	const outcome: PurgeAckOutcome = rawOutcome;
	let copyId: string | null = null;
	const rawCopyId = request.copyId;
	if (rawCopyId !== undefined && rawCopyId !== null) {
		copyId = canonicalStableId(rawCopyId as string | number | null | undefined);
		if (copyId === null) {
			return acknowledgePurgeDenied(
				state,
				'invalid_purge_acknowledgement',
				'copyId must be a canonical stable identifier when supplied',
				{ outcome },
			);
		}
	}
	let localPath: string | null = null;
	const rawLocalPath = request.localPath;
	if (rawLocalPath !== undefined && rawLocalPath !== null) {
		localPath = normalizeReportPath(rawLocalPath);
		if (localPath === null) {
			return acknowledgePurgeDenied(
				state,
				'invalid_purge_acknowledgement',
				'localPath must be a non-empty bounded path when supplied',
				{ copyId, outcome },
			);
		}
	}
	if (copyId === null && localPath === null) {
		return acknowledgePurgeDenied(
			state,
			'invalid_purge_acknowledgement',
			'copyId or localPath is required to acknowledge a purge outcome',
			{ outcome },
		);
	}
	let fence: CanonicalSessionFence | null = null;
	const rawFence = request.fence;
	if (rawFence !== undefined && rawFence !== null) {
		const fenceResult = canonicalizeSessionFence(rawFence);
		if (!fenceResult.ok) {
			return acknowledgePurgeDenied(
				state,
				'invalid_purge_acknowledgement',
				fenceResult.detail,
				{ copyId, localPath, outcome },
			);
		}
		fence = fenceResult.fence;
	}
	let scopeKey: string | null = null;
	const rawScopeKey = request.scopeKey;
	if (rawScopeKey !== undefined && rawScopeKey !== null) {
		if (
			typeof rawScopeKey !== 'string' ||
			rawScopeKey.length === 0 ||
			rawScopeKey.length > MAX_CURSOR_LENGTH ||
			hasControlCharacter(rawScopeKey)
		) {
			return acknowledgePurgeDenied(
				state,
				'invalid_purge_acknowledgement',
				'scopeKey must be a bounded non-empty scope key when supplied',
				{ copyId, localPath, outcome },
			);
		}
		scopeKey = rawScopeKey;
	}
	if (fence !== null) {
		const fenceScopeKey = sessionFenceKey(fence);
		if (scopeKey !== null && scopeKey !== fenceScopeKey) {
			return acknowledgePurgeDenied(
				state,
				'invalid_purge_acknowledgement',
				'scopeKey does not match the supplied fence',
				{ copyId, localPath, outcome },
			);
		}
		scopeKey = fenceScopeKey;
	}
	if (scopeKey === null) {
		return acknowledgePurgeDenied(
			state,
			'invalid_purge_acknowledgement',
			'fence or scopeKey is required to acknowledge a purge outcome',
			{ copyId, localPath, outcome },
		);
	}
	const targetPathKey = localPath === null ? null : copyPathComparisonKey(localPath);
	const matches: ControlledCacheRecord[] = [];
	for (const item of state.controlledCache) {
		if (item.purgeState !== 'purge_pending' && item.purgeState !== 'quarantined') continue;
		if (item.scopeKey !== scopeKey) continue;
		if (copyId !== null && item.copyId !== copyId) continue;
		if (targetPathKey !== null) {
			const itemPathKey = copyPathComparisonKey(item.localPath);
			if (itemPathKey === null || itemPathKey !== targetPathKey) continue;
		}
		matches.push(item);
	}
	if (matches.length === 0) {
		return acknowledgePurgeDenied(
			state,
			'purge_record_not_found',
			'no purge-pending controlled_cache record matches the acknowledgement',
			{ copyId, localPath, outcome },
		);
	}
	if (matches.length > 1) {
		return acknowledgePurgeDenied(
			state,
			'ambiguous_purge_record',
			'multiple purge-pending controlled_cache records match in this scope; supply copyId and/or localPath to disambiguate',
			{ copyId, localPath, outcome },
		);
	}
	const target = matches[0]!;
	const removed = outcome === 'deleted' || outcome === 'missing';
	let nextList: ControlledCacheRecord[];
	if (removed) {
		nextList = state.controlledCache.filter((item) => item !== target);
	} else {
		nextList = state.controlledCache.map((item) =>
			item === target ? { ...item, purgeState: 'quarantined' } : item,
		);
	}
	const nextState: RevocationState = {
		...state,
		controlledCache: sortControlledCache(nextList),
	};
	return {
		state: nextState,
		decision: {
			ok: true,
			code: null,
			detail: null,
			copyId: target.copyId,
			localPath: target.localPath,
			outcome,
			removed,
			manualReviewRequired: !removed,
			purgeState: removed ? null : 'quarantined',
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

// ── copy registration (cache vs export) ────────────────────────────────────

export interface RegisterCopyInput extends CopyClassificationInput {
	nowMs?: number | null;
}

export type RegisterCopyDenyCode =
	| AccessDenyCode
	| 'invalid_copy_id'
	| 'invalid_copy_metadata'
	| 'classification_conflict'
	| 'local_path_collision';

export interface RegisterCopyDecision {
	ok: boolean;
	code: RegisterCopyDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	copyId: string | null;
	classification: CopyClassificationKind | null;
	remotelyRevocable: boolean | null;
	purgeableOnRevocation: boolean | null;
	downgraded: boolean;
	classificationReason: CopyClassificationReason | null;
	userNotice: string | null;
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface RegisterCopyResult {
	state: RevocationState;
	decision: RegisterCopyDecision;
}

function registerCopyDenied(
	state: RevocationState,
	code: RegisterCopyDenyCode,
	detail: string,
	options: {
		fence?: CanonicalSessionFence | null;
		copyId?: string | null;
		accessCode?: AccessDenyCode | null;
	} = {},
): RegisterCopyResult {
	return {
		state,
		decision: {
			ok: false,
			code,
			detail,
			fence: options.fence ?? null,
			copyId: options.copyId ?? null,
			classification: null,
			remotelyRevocable: null,
			purgeableOnRevocation: null,
			downgraded: false,
			classificationReason: null,
			userNotice: null,
			accessCode: options.accessCode ?? null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

function validateCopyMetadata(input: Record<string, unknown>):
	| {
			ok: true;
			localPath: string | null;
			nodeId: number | null;
			contentSha256: string | null;
			sizeBytes: number | null;
	  }
	| { ok: false; detail: string } {
	const rawLocalPath = input.localPath;
	let localPath: string | null = null;
	if (rawLocalPath !== undefined && rawLocalPath !== null) {
		if (!isValidRelPath(rawLocalPath)) {
			return {
				ok: false,
				detail:
					'localPath must be a normalized root-relative path with safe Windows segments and no drive letters, leading slashes, traversal, NUL/control characters or reserved names',
			};
		}
		localPath = rawLocalPath;
	}
	const rawNodeId = input.nodeId;
	let nodeId: number | null = null;
	if (rawNodeId !== undefined && rawNodeId !== null) {
		if (!isPositiveSafeInteger(rawNodeId)) {
			return { ok: false, detail: 'nodeId must be a positive safe integer when supplied' };
		}
		nodeId = rawNodeId;
	}
	const rawSha = input.contentSha256;
	let contentSha256: string | null = null;
	if (rawSha !== undefined && rawSha !== null) {
		if (typeof rawSha !== 'string' || !SHA256_HEX_PATTERN.test(rawSha)) {
			return { ok: false, detail: 'contentSha256 must be a 64-character hexadecimal digest when supplied' };
		}
		contentSha256 = rawSha.toLowerCase();
	}
	const rawSize = input.sizeBytes;
	let sizeBytes: number | null = null;
	if (rawSize !== undefined && rawSize !== null) {
		if (typeof rawSize !== 'number' || !Number.isSafeInteger(rawSize) || rawSize < 0) {
			return { ok: false, detail: 'sizeBytes must be a non-negative safe integer when supplied' };
		}
		sizeBytes = rawSize;
	}
	return { ok: true, localPath, nodeId, contentSha256, sizeBytes };
}

/** Find a colliding occupant of `localPath` (case-folded for Windows parity):
 *  any record belonging to a different identity, any `exported_local_copy`,
 *  any `purge_pending`/`quarantined` controlled-cache record, or any other
 *  active same-identity controlled-cache record with a different `copyId` or
 *  content digest blocks the registration. Registering an
 *  `exported_local_copy` over an active same-identity controlled-cache path
 *  is a `classification_conflict`. Re-registering the same `scopeKey` +
 *  `copyId` replaces its own active record and is not a collision with
 *  itself, while cross-epoch same-identity same-`copyId` records may share a
 *  path only when they carry the same valid digest. */
function findCopyLocalPathCollision(
	state: RevocationState,
	fence: CanonicalSessionFence,
	localPath: string,
	copyId: string,
	incomingClassification: CopyClassificationKind,
	incomingContentSha: string | null,
): {
	code:
		| 'different_identity'
		| 'exported_copy'
		| 'pending_purge'
		| 'classification_conflict'
		| 'conflicting_record';
	detail: string;
} | null {
	const identityKey = sessionIdentityKey(fence);
	const scopeKey = sessionFenceKey(fence);
	const newKey = copyPathComparisonKey(localPath);
	if (newKey === null) return null;
	let exportCollision: { code: 'exported_copy'; detail: string } | null = null;
	let pendingCollision: { code: 'pending_purge'; detail: string } | null = null;
	let classificationCollision: { code: 'classification_conflict'; detail: string } | null = null;
	let conflictingRecordCollision: { code: 'conflicting_record'; detail: string } | null = null;
	const inspect = (
		items: readonly unknown[],
		exportList: boolean,
	): { code: 'different_identity'; detail: string } | null => {
		for (const item of items) {
			if (!isRecord(item)) continue;
			if (item.scopeKey === scopeKey && item.copyId === copyId) continue;
			const key = copyPathComparisonKey(item.localPath);
			if (key === null || key !== newKey) continue;
			const isExport = exportList || item.classification === 'exported_local_copy';
			if (isExport) {
				if (exportCollision === null) {
					exportCollision = {
						code: 'exported_copy',
						detail: `localPath collides (case-folded) with exported_local_copy record ${formatUntrustedValue(item.copyId)}`,
					};
				}
				continue;
			}
			const itemIdentity = recordIdentityKeyFromFence(item.fence);
			if (itemIdentity === null || itemIdentity !== identityKey) {
				return {
					code: 'different_identity',
					detail: `localPath collides (case-folded) with a record of another identity (${formatUntrustedValue(item.copyId)})`,
				};
			}
			if (item.purgeState === 'purge_pending' || item.purgeState === 'quarantined') {
				if (pendingCollision === null) {
					pendingCollision = {
						code: 'pending_purge',
						detail: `localPath collides (case-folded) with ${item.purgeState} controlled_cache record ${formatUntrustedValue(item.copyId)}`,
					};
				}
				continue;
			}
			if (incomingClassification === 'exported_local_copy' && classificationCollision === null) {
				classificationCollision = {
					code: 'classification_conflict',
					detail: `an exported_local_copy cannot be registered over the same-identity controlled_cache path of record ${formatUntrustedValue(item.copyId)}`,
				};
				continue;
			}
			if (incomingClassification === 'controlled_cache' && conflictingRecordCollision === null) {
				const itemSha = normalizeOptionalSha(item.contentSha256);
				if (
					!isValidRelPath(item.localPath) ||
					item.copyId !== copyId ||
					itemSha === null ||
					incomingContentSha === null ||
					itemSha !== incomingContentSha
				) {
					conflictingRecordCollision = {
						code: 'conflicting_record',
						detail: `localPath collides (case-folded) with active same-identity controlled_cache record ${formatUntrustedValue(item.copyId)} whose copyId, contentSha256 or localPath conflicts (or is unproven)`,
					};
				}
			}
		}
		return null;
	};
	// Controlled-cache partition first, then exported copies.
	const controlledCollision = inspect(state.controlledCache, false);
	if (controlledCollision !== null) return controlledCollision;
	const exportListCollision = inspect(state.exportedCopies, true);
	if (exportListCollision !== null) return exportListCollision;
	if (exportCollision !== null) return exportCollision;
	if (pendingCollision !== null) return pendingCollision;
	if (classificationCollision !== null) return classificationCollision;
	if (conflictingRecordCollision !== null) return conflictingRecordCollision;
	return null;
}

/**
 * Track a stored byte copy inside the state, classified fail-closed. Requires
 * the exact active authorized fence (operation `transfer`); an unknown or
 * contradictory classification is stored as `exported_local_copy` with literal
 * `remotelyRevocable: false` and an explicit user notice. Identical copy ids
 * under distinct fences (accounts/epochs) coexist isolated; reclassifying the
 * same copy id under the same fence is refused.
 */
export function registerCopy(stateInput: RevocationState, input: unknown): RegisterCopyResult {
	const state = readState(stateInput);
	if (state === null) {
		return registerCopyDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	}
	const request = isRecord(input) ? input : {};
	const fenceResult = canonicalizeSessionFence(request.fence);
	if (!fenceResult.ok) {
		return registerCopyDenied(state, fenceResult.code, fenceResult.detail);
	}
	const fence = fenceResult.fence;
	const copyId = canonicalStableId(request.copyId as string | number | null | undefined);
	if (copyId === null) {
		return registerCopyDenied(state, 'invalid_copy_id', 'copyId must be a canonical stable identifier', {
			fence,
		});
	}
	const metadata = validateCopyMetadata(request);
	if (!metadata.ok) {
		return registerCopyDenied(state, 'invalid_copy_metadata', metadata.detail, { fence, copyId });
	}
	const classification = classifyCopy({
		classification: request.classification,
		exportedByUser: request.exportedByUser,
		remotelyRevocable: request.remotelyRevocable,
		localPath: metadata.localPath,
		nodeId: metadata.nodeId,
		contentSha256: metadata.contentSha256,
		sizeBytes: metadata.sizeBytes,
	});
	const access = authorizeAccess(state, {
		fence,
		operation: 'transfer',
		nowMs: request.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return registerCopyDenied(
			state,
			access.code ?? 'no_active_session',
			access.detail ?? 'copy registration is not authorized',
			{ fence, copyId, accessCode: access.code },
		);
	}
	const scopeKey = sessionFenceKey(fence);
	const existingControlled = state.controlledCache.find(
		(item) =>
			isRecord(item) && item.scopeKey === scopeKey && item.copyId === copyId,
	);
	const existingExported = state.exportedCopies.find(
		(item) =>
			isRecord(item) && item.scopeKey === scopeKey && item.copyId === copyId,
	);
	if (classification.classification === 'controlled_cache' && existingExported !== undefined) {
		return registerCopyDenied(
			state,
			'classification_conflict',
			'an exported local copy cannot be reclassified as a purgeable controlled cache item',
			{ fence, copyId },
		);
	}
	if (classification.classification === 'exported_local_copy' && existingControlled !== undefined) {
		return registerCopyDenied(
			state,
			'classification_conflict',
			'a controlled cache item cannot be reclassified as an exported local copy under the same copy id',
			{ fence, copyId },
		);
	}
	const existingCopy = existingControlled ?? existingExported;
	if (existingCopy !== undefined) {
		const existingPathKey = copyPathComparisonKey(existingCopy.localPath);
		const incomingPathKey = copyPathComparisonKey(metadata.localPath);
		if (existingPathKey !== incomingPathKey) {
			return registerCopyDenied(
				state,
				'local_path_collision',
				`cannot overwrite an existing ${existingCopy.classification} path with a different path without confirming removal of the original copy`,
				{ fence, copyId },
			);
		}
	}
	if (
		classification.classification === 'controlled_cache' &&
		existingControlled !== undefined &&
		(existingControlled.purgeState === 'purge_pending' ||
			existingControlled.purgeState === 'quarantined')
	) {
		return registerCopyDenied(
			state,
			'local_path_collision',
			`cannot overwrite ${existingControlled.purgeState} controlled_cache record for the same copy id`,
			{ fence, copyId },
		);
	}
	if (classification.classification === 'controlled_cache' && metadata.contentSha256 === null) {
		return registerCopyDenied(
			state,
			'invalid_copy_metadata',
			'controlled_cache registration requires a valid 64-character hexadecimal contentSha256',
			{ fence, copyId },
		);
	}
	if (metadata.localPath !== null) {
		const collision = findCopyLocalPathCollision(
			state,
			fence,
			metadata.localPath,
			copyId,
			classification.classification,
			metadata.contentSha256,
		);
		if (collision !== null) {
			return registerCopyDenied(
				state,
				collision.code === 'classification_conflict'
					? 'classification_conflict'
					: 'local_path_collision',
				collision.detail,
				{
					fence,
					copyId,
				},
			);
		}
	}

	let nextState: RevocationState;
	if (classification.classification === 'controlled_cache') {
		const record: ControlledCacheRecord = {
			copyId,
			classification: 'controlled_cache',
			remotelyRevocable: true,
			fence,
			scopeKey,
			localPath: metadata.localPath,
			nodeId: metadata.nodeId,
			contentSha256: metadata.contentSha256,
			sizeBytes: metadata.sizeBytes,
		};
		const nextList = state.controlledCache.filter(
			(item) => !(isRecord(item) && item.scopeKey === scopeKey && item.copyId === copyId),
		);
		nextList.push(record);
		nextState = { ...state, controlledCache: sortControlledCache(nextList) };
	} else {
		const record: ExportedCopyRecord = {
			copyId,
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			fence,
			scopeKey,
			localPath: metadata.localPath,
			nodeId: metadata.nodeId,
			contentSha256: metadata.contentSha256,
			sizeBytes: metadata.sizeBytes,
			userNotice: EXPORTED_COPY_NOTICE,
		};
		const nextList = state.exportedCopies.filter(
			(item) => !(isRecord(item) && item.scopeKey === scopeKey && item.copyId === copyId),
		);
		nextList.push(record);
		nextState = { ...state, exportedCopies: sortExportedCopies(nextList) };
	}
	return {
		state: nextState,
		decision: {
			ok: true,
			code: null,
			detail: null,
			fence,
			copyId,
			classification: classification.classification,
			remotelyRevocable: classification.remotelyRevocable,
			purgeableOnRevocation: classification.purgeableOnRevocation,
			downgraded: classification.downgraded,
			classificationReason: classification.reason,
			userNotice: classification.userNotice,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

// ── pending transfer queue ─────────────────────────────────────────────────

export interface EnqueueTransferInput {
	transferId?: string | null;
	fence?: SessionFenceInput | null;
	direction?: string | null;
	relPath?: string | null;
	nodeId?: number | null;
	nowMs?: number | null;
}

export interface BeginTransferInput {
	transferId?: string | null;
	fence?: SessionFenceInput | null;
	nowMs?: number | null;
}

export type TransferFailureCode =
	| AccessDenyCode
	| 'invalid_transfer_id'
	| 'invalid_direction'
	| 'invalid_rel_path'
	| 'invalid_node_id'
	| 'duplicate_transfer'
	| 'transfer_not_found'
	| 'transfer_halted'
	| 'transfer_completed'
	| 'transfer_already_in_flight';

export interface TransferDecision {
	ok: boolean;
	code: TransferFailureCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	transferId: string | null;
	direction: TransferDirection | null;
	status: TransferStatus | null;
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface TransferTransition {
	state: RevocationState;
	decision: TransferDecision;
}

function transferDenied(
	state: RevocationState,
	code: TransferFailureCode,
	detail: string,
	options: {
		fence?: CanonicalSessionFence | null;
		transferId?: string | null;
		direction?: TransferDirection | null;
		status?: TransferStatus | null;
		accessCode?: AccessDenyCode | null;
	} = {},
): TransferTransition {
	return {
		state,
		decision: {
			ok: false,
			code,
			detail,
			fence: options.fence ?? null,
			transferId: options.transferId ?? null,
			direction: options.direction ?? null,
			status: options.status ?? null,
			accessCode: options.accessCode ?? null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

/**
 * Enqueue one pending transfer under the exact active authorized fence.
 * Downloads require the `transfer` (explicit `download`) capability; uploads
 * require `write` (`modify_content`). Same transfer id under a different
 * fence (account/epoch) is a distinct isolated queue entry.
 */
export function enqueueTransfer(
	stateInput: RevocationState,
	input: unknown,
): TransferTransition {
	const state = readState(stateInput);
	if (state === null) return transferDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	const request = isRecord(input) ? input : {};
	const fenceResult = canonicalizeSessionFence(request.fence);
	if (!fenceResult.ok) return transferDenied(state, fenceResult.code, fenceResult.detail);
	const fence = fenceResult.fence;
	const transferId = canonicalStableId(request.transferId as string | number | null | undefined);
	if (transferId === null) {
		return transferDenied(state, 'invalid_transfer_id', 'transferId must be a canonical stable identifier', {
			fence,
		});
	}
	const rawDirection = request.direction;
	if (rawDirection !== 'upload' && rawDirection !== 'download') {
		return transferDenied(
			state,
			'invalid_direction',
			`transfer direction ${formatUntrustedValue(rawDirection)} is not supported`,
			{ fence, transferId },
		);
	}
	const direction: TransferDirection = rawDirection;
	const rawRelPath = request.relPath;
	if (!isValidRelPath(rawRelPath)) {
		return transferDenied(
			state,
			'invalid_rel_path',
			'relPath must be a safe sync-relative path without reserved control names',
			{ fence, transferId, direction },
		);
	}
	const rawNodeId = request.nodeId;
	let nodeId: number | null = null;
	if (rawNodeId !== undefined && rawNodeId !== null) {
		if (!isPositiveSafeInteger(rawNodeId)) {
			return transferDenied(
				state,
				'invalid_node_id',
				'nodeId must be a positive safe integer when supplied',
				{ fence, transferId, direction },
			);
		}
		nodeId = rawNodeId;
	}
	const operation: SyncAccessOperation = direction === 'download' ? 'transfer' : 'write';
	const access = authorizeAccess(state, {
		fence,
		operation,
		nowMs: request.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return transferDenied(
			state,
			access.code ?? 'no_active_session',
			access.detail ?? 'transfer enqueue is not authorized',
			{ fence, transferId, direction, accessCode: access.code },
		);
	}
	const scopeKey = sessionFenceKey(fence);
	const duplicate = state.transfers.find(
		(transfer) =>
			isRecord(transfer) &&
			transfer.scopeKey === scopeKey &&
			transfer.transferId === transferId,
	);
	if (duplicate !== undefined) {
		return transferDenied(
			state,
			'duplicate_transfer',
			'transferId already exists in this session scope',
			{ fence, transferId, direction },
		);
	}
	const record: PendingTransfer = {
		transferId,
		fence,
		scopeKey,
		direction,
		relPath: rawRelPath,
		nodeId,
		status: 'queued',
		haltedReason: null,
	};
	const nextState: RevocationState = {
		...state,
		transfers: sortTransfers([...state.transfers, record]),
	};
	return {
		state: nextState,
		decision: {
			ok: true,
			code: null,
			detail: null,
			fence,
			transferId,
			direction,
			status: 'queued',
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

/** Transition one queued transfer to `in_flight`, re-checking authorization. */
export function beginTransfer(stateInput: RevocationState, input: unknown): TransferTransition {
	const state = readState(stateInput);
	if (state === null) return transferDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	const request = isRecord(input) ? input : {};
	const fenceResult = canonicalizeSessionFence(request.fence);
	if (!fenceResult.ok) return transferDenied(state, fenceResult.code, fenceResult.detail);
	const fence = fenceResult.fence;
	const transferId = canonicalStableId(request.transferId as string | number | null | undefined);
	if (transferId === null) {
		return transferDenied(state, 'invalid_transfer_id', 'transferId must be a canonical stable identifier', {
			fence,
		});
	}
	const scopeKey = sessionFenceKey(fence);
	const existing = state.transfers.find(
		(transfer) =>
			isRecord(transfer) &&
			transfer.scopeKey === scopeKey &&
			transfer.transferId === transferId,
	);
	const operation: SyncAccessOperation = existing?.direction === 'upload' ? 'write' : 'transfer';
	const access = authorizeAccess(state, {
		fence,
		operation,
		nowMs: request.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return transferDenied(
			state,
			access.code ?? 'no_active_session',
			access.detail ?? 'transfer start is not authorized',
			{
				fence,
				transferId,
				direction: existing?.direction ?? null,
				status: existing?.status ?? null,
				accessCode: access.code,
			},
		);
	}
	if (existing === undefined) {
		return transferDenied(state, 'transfer_not_found', 'transfer does not exist in this session scope', {
			fence,
			transferId,
		});
	}
	if (existing.status === 'halted') {
		return transferDenied(state, 'transfer_halted', 'transfer was halted and cannot start', {
			fence,
			transferId,
			direction: existing.direction,
			status: existing.status,
		});
	}
	if (existing.status === 'completed') {
		return transferDenied(state, 'transfer_completed', 'transfer is already completed', {
			fence,
			transferId,
			direction: existing.direction,
			status: existing.status,
		});
	}
	if (existing.status === 'in_flight') {
		return transferDenied(state, 'transfer_already_in_flight', 'transfer is already in flight', {
			fence,
			transferId,
			direction: existing.direction,
			status: existing.status,
		});
	}
	const nextTransfers = state.transfers.map((transfer) =>
		isRecord(transfer) &&
		transfer.scopeKey === scopeKey &&
		transfer.transferId === transferId
			? { ...transfer, status: 'in_flight' as const, haltedReason: null }
			: transfer,
	);
	return {
		state: { ...state, transfers: sortTransfers(nextTransfers) },
		decision: {
			ok: true,
			code: null,
			detail: null,
			fence,
			transferId,
			direction: existing.direction,
			status: 'in_flight',
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

// ── receipts / late responses ──────────────────────────────────────────────

export interface ReceiptInput {
	receiptId?: string | null;
	fence?: SessionFenceInput | null;
	transferId?: string | null;
	cursor?: string | null;
	contentSha256?: string | null;
	nowMs?: number | null;
}

export type ReceiptDenyCode =
	| AccessDenyCode
	| 'invalid_receipt'
	| 'invalid_transfer_id'
	| 'unknown_transfer'
	| 'transfer_halted'
	| 'transfer_already_completed'
	| 'invalid_cursor'
	| 'invalid_content_sha256';

export interface ReceiptDecision {
	accepted: boolean;
	code: ReceiptDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	transferId: string | null;
	completedTransfer: boolean;
	appliedCursor: boolean;
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface ReceiptTransition {
	state: RevocationState;
	decision: ReceiptDecision;
}

function receiptDenied(
	state: RevocationState,
	code: ReceiptDenyCode,
	detail: string,
	options: {
		fence?: CanonicalSessionFence | null;
		transferId?: string | null;
		accessCode?: AccessDenyCode | null;
	} = {},
): ReceiptTransition {
	return {
		state,
		decision: {
			accepted: false,
			code,
			detail,
			fence: options.fence ?? null,
			transferId: options.transferId ?? null,
			completedTransfer: false,
			appliedCursor: false,
			accessCode: options.accessCode ?? null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

/**
 * Evaluate and, only if accepted, apply an in-flight response/receipt. The
 * receipt fence must exactly equal the currently active authorized fence
 * (including sessionEpoch), so receipts from a previous session of the same
 * account, a previous account, or any revoked grant are rejected with state
 * left untouched. Accepted receipts may complete a queued/in-flight transfer
 * of that same fence and advance its scoped cursor.
 */
export function applyReceipt(
	stateInput: RevocationState,
	input: unknown,
): ReceiptTransition {
	const state = readState(stateInput);
	if (state === null) return receiptDenied(stateInput, 'invalid_state', 'revocation state is invalid');
	if (!isRecord(input)) {
		return receiptDenied(state, 'invalid_receipt', 'receipt must be an object');
	}
	const fenceResult = canonicalizeSessionFence(input.fence);
	if (!fenceResult.ok) return receiptDenied(state, fenceResult.code, fenceResult.detail);
	const fence = fenceResult.fence;
	const rawReceiptId = input.receiptId;
	if (rawReceiptId !== undefined && rawReceiptId !== null) {
		if (canonicalStableId(rawReceiptId as string | number | null | undefined) === null) {
			return receiptDenied(state, 'invalid_receipt', 'receiptId must be canonical when supplied', {
				fence,
			});
		}
	}
	const rawTransferId = input.transferId;
	let transferId: string | null = null;
	if (rawTransferId !== undefined && rawTransferId !== null) {
		transferId = canonicalStableId(rawTransferId as string | number | null | undefined);
		if (transferId === null) {
			return receiptDenied(
				state,
				'invalid_transfer_id',
				'transferId must be a canonical stable identifier when supplied',
				{ fence },
			);
		}
	}
	const rawCursor = input.cursor;
	let cursor: string | null = null;
	if (rawCursor !== undefined && rawCursor !== null) {
		if (!isValidCursor(rawCursor)) {
			return receiptDenied(
				state,
				'invalid_cursor',
				'cursor must be a non-empty trimmed opaque token without control characters',
				{ fence, transferId },
			);
		}
		cursor = rawCursor;
	}
	const rawSha = input.contentSha256;
	if (rawSha !== undefined && rawSha !== null) {
		if (typeof rawSha !== 'string' || !SHA256_HEX_PATTERN.test(rawSha)) {
			return receiptDenied(
				state,
				'invalid_content_sha256',
				'contentSha256 must be a 64-character hexadecimal digest when supplied',
				{ fence, transferId },
			);
		}
	}
	const scopeKey = sessionFenceKey(fence);
	const existing =
		transferId === null
			? undefined
			: state.transfers.find(
					(transfer) =>
						isRecord(transfer) &&
						transfer.scopeKey === scopeKey &&
						transfer.transferId === transferId,
				);
	const operation: SyncAccessOperation =
		existing?.direction === 'upload' ? 'write' : existing?.direction === 'download' ? 'transfer' : 'read';
	const access = authorizeAccess(state, {
		fence,
		operation,
		nowMs: input.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return receiptDenied(
			state,
			access.code ?? 'no_active_session',
			access.detail ?? 'receipt is not authorized',
			{ fence, transferId, accessCode: access.code },
		);
	}
	if (transferId !== null) {
		if (existing === undefined) {
			return receiptDenied(state, 'unknown_transfer', 'receipt names an unknown transfer for this session scope', {
				fence,
				transferId,
			});
		}
		if (existing.status === 'halted') {
			return receiptDenied(state, 'transfer_halted', 'receipt targets a halted transfer', {
				fence,
				transferId,
			});
		}
		if (existing.status === 'completed') {
			return receiptDenied(state, 'transfer_already_completed', 'receipt targets an already completed transfer', {
				fence,
				transferId,
			});
		}
	}
	let nextTransfers = state.transfers;
	let completedTransfer = false;
	if (transferId !== null && existing !== undefined) {
		completedTransfer = true;
		nextTransfers = state.transfers.map((transfer) =>
			isRecord(transfer) &&
			transfer.scopeKey === scopeKey &&
			transfer.transferId === transferId
				? { ...transfer, status: 'completed' as const, haltedReason: null }
				: transfer,
		);
	}
	let nextCursors = state.cursors;
	let appliedCursor = false;
	if (cursor !== null) {
		appliedCursor = true;
		const filtered = state.cursors.filter(
			(item) => !(isRecord(item) && item.scopeKey === scopeKey),
		);
		filtered.push({ fence, scopeKey, cursor });
		nextCursors = sortCursors(filtered);
	}
	const nextState: RevocationState = {
		...state,
		transfers: completedTransfer ? sortTransfers(nextTransfers) : state.transfers,
		cursors: appliedCursor ? nextCursors : state.cursors,
	};
	return {
		state: nextState,
		decision: {
			accepted: true,
			code: null,
			detail: null,
			fence,
			transferId,
			completedTransfer,
			appliedCursor,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

// ── isolated cursor / cached-copy / queue access ───────────────────────────

export interface WriteCursorInput {
	fence?: SessionFenceInput | null;
	cursor?: string | null;
	nowMs?: number | null;
}

export type CursorDenyCode = AccessDenyCode | 'invalid_cursor';

export interface WriteCursorDecision {
	ok: boolean;
	code: CursorDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	scopeKey: string | null;
	cursor: string | null;
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

export interface WriteCursorResult {
	state: RevocationState;
	decision: WriteCursorDecision;
}

/** Persist a cursor strictly under the exact active authorized fence. */
export function writeCursor(stateInput: RevocationState, input: unknown): WriteCursorResult {
	const state = readState(stateInput);
	if (state === null) {
		return {
			state: stateInput,
			decision: {
				ok: false,
				code: 'invalid_state',
				detail: 'revocation state is invalid',
				fence: null,
				scopeKey: null,
				cursor: null,
				accessCode: null,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}
	const request = isRecord(input) ? input : {};
	const fenceResult = canonicalizeSessionFence(request.fence);
	if (!fenceResult.ok) {
		return {
			state,
			decision: {
				ok: false,
				code: fenceResult.code,
				detail: fenceResult.detail,
				fence: null,
				scopeKey: null,
				cursor: null,
				accessCode: null,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}
	const fence = fenceResult.fence;
	const rawCursor = request.cursor;
	if (!isValidCursor(rawCursor)) {
		return {
			state,
			decision: {
				ok: false,
				code: 'invalid_cursor',
				detail: 'cursor must be a non-empty trimmed opaque token without control characters',
				fence,
				scopeKey: sessionFenceKey(fence),
				cursor: null,
				accessCode: null,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}
	const access = authorizeAccess(state, {
		fence,
		operation: 'read',
		nowMs: request.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return {
			state,
			decision: {
				ok: false,
				code: access.code ?? 'no_active_session',
				detail: access.detail ?? 'cursor write is not authorized',
				fence,
				scopeKey: sessionFenceKey(fence),
				cursor: null,
				accessCode: access.code,
				grantsDownloadPermission: false,
				widensAccess: false,
			},
		};
	}
	const scopeKey = sessionFenceKey(fence);
	const nextList = state.cursors.filter(
		(item) => !(isRecord(item) && item.scopeKey === scopeKey),
	);
	nextList.push({ fence, scopeKey, cursor: rawCursor });
	return {
		state: { ...state, cursors: sortCursors(nextList) },
		decision: {
			ok: true,
			code: null,
			detail: null,
			fence,
			scopeKey,
			cursor: rawCursor,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		},
	};
}

export interface ReadScopedInput {
	fence?: SessionFenceInput | null;
	nowMs?: number | null;
}

export interface ReadCursorDecision {
	allowed: boolean;
	code: CursorDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	scopeKey: string | null;
	cursor: string | null;
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

/** Read only the cursor belonging to the exact active authorized fence.
 *  Fails closed (and returns no cursor) after account switch or revocation. */
export function readCursor(stateInput: RevocationState, input: unknown): ReadCursorDecision {
	const state = readState(stateInput);
	if (state === null) {
		return {
			allowed: false,
			code: 'invalid_state',
			detail: 'revocation state is invalid',
			fence: null,
			scopeKey: null,
			cursor: null,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		};
	}
	const request = isRecord(input) ? input : {};
	const fenceResult = canonicalizeSessionFence(request.fence);
	if (!fenceResult.ok) {
		return {
			allowed: false,
			code: fenceResult.code,
			detail: fenceResult.detail,
			fence: null,
			scopeKey: null,
			cursor: null,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		};
	}
	const fence = fenceResult.fence;
	const access = authorizeAccess(state, {
		fence,
		operation: 'read',
		nowMs: request.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return {
			allowed: false,
			code: access.code ?? 'no_active_session',
			detail: access.detail ?? 'cursor read is not authorized',
			fence,
			scopeKey: sessionFenceKey(fence),
			cursor: null,
			accessCode: access.code,
			grantsDownloadPermission: false,
			widensAccess: false,
		};
	}
	const scopeKey = sessionFenceKey(fence);
	const record = state.cursors.find(
		(item) => isRecord(item) && item.scopeKey === scopeKey,
	);
	return {
		allowed: true,
		code: null,
		detail: null,
		fence,
		scopeKey,
		cursor: record?.cursor ?? null,
		accessCode: null,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}

export interface ScopedReadDecision {
	allowed: boolean;
	code: AccessDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	scopeKey: string | null;
	controlledCache: readonly ControlledCacheRecord[];
	exportedCopies: readonly ExportedCopyRecord[];
	transfers: readonly PendingTransfer[];
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
}

function scopedReadDenied(
	code: AccessDenyCode,
	detail: string,
	fence: CanonicalSessionFence | null = null,
): ScopedReadDecision {
	return {
		allowed: false,
		code,
		detail,
		fence,
		scopeKey: fence === null ? null : sessionFenceKey(fence),
		controlledCache: [],
		exportedCopies: [],
		transfers: [],
		accessCode: code,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}

function readScopedStateInternal(
	stateInput: RevocationState,
	input: unknown,
): ScopedReadDecision {
	const state = readState(stateInput);
	if (state === null) return scopedReadDenied('invalid_state', 'revocation state is invalid');
	const request = isRecord(input) ? input : {};
	const fenceResult = canonicalizeSessionFence(request.fence);
	if (!fenceResult.ok) return scopedReadDenied(fenceResult.code, fenceResult.detail);
	const fence = fenceResult.fence;
	const access = authorizeAccess(state, {
		fence,
		operation: 'read',
		nowMs: request.nowMs as number | null | undefined,
	});
	if (!access.allowed) {
		return scopedReadDenied(access.code ?? 'no_active_session', access.detail ?? 'scoped read is not authorized', fence);
	}
	const scopeKey = sessionFenceKey(fence);
	return {
		allowed: true,
		code: null,
		detail: null,
		fence,
		scopeKey,
		controlledCache: state.controlledCache.filter(
			(item) => isRecord(item) && item.scopeKey === scopeKey,
		),
		exportedCopies: state.exportedCopies.filter(
			(item) => isRecord(item) && item.scopeKey === scopeKey,
		),
		transfers: state.transfers.filter(
			(item) => isRecord(item) && item.scopeKey === scopeKey,
		),
		accessCode: null,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}

/** Read cached copies and the pending queue for the exact active authorized
 *  fence only. A different account/epoch (including the same local directory
 *  path) sees its own isolated partition, and a revoked/superseded fence sees
 *  nothing. */
export function readScopedState(stateInput: RevocationState, input: unknown): ScopedReadDecision {
	return readScopedStateInternal(stateInput, input);
}

/** Read only cached copies for the exact active authorized fence. */
export function readScopedCopies(
	stateInput: RevocationState,
	input: unknown,
): {
	allowed: boolean;
	code: AccessDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	scopeKey: string | null;
	controlledCache: readonly ControlledCacheRecord[];
	exportedCopies: readonly ExportedCopyRecord[];
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
} {
	const scoped = readScopedStateInternal(stateInput, input);
	return {
		allowed: scoped.allowed,
		code: scoped.code,
		detail: scoped.detail,
		fence: scoped.fence,
		scopeKey: scoped.scopeKey,
		controlledCache: scoped.controlledCache,
		exportedCopies: scoped.exportedCopies,
		accessCode: scoped.accessCode,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}

/** Read only the pending queue for the exact active authorized fence. */
export function readScopedTransfers(
	stateInput: RevocationState,
	input: unknown,
): {
	allowed: boolean;
	code: AccessDenyCode | null;
	detail: string | null;
	fence: CanonicalSessionFence | null;
	scopeKey: string | null;
	transfers: readonly PendingTransfer[];
	accessCode: AccessDenyCode | null;
	grantsDownloadPermission: false;
	widensAccess: false;
} {
	const scoped = readScopedStateInternal(stateInput, input);
	return {
		allowed: scoped.allowed,
		code: scoped.code,
		detail: scoped.detail,
		fence: scoped.fence,
		scopeKey: scoped.scopeKey,
		transfers: scoped.transfers,
		accessCode: scoped.accessCode,
		grantsDownloadPermission: false,
		widensAccess: false,
	};
}
