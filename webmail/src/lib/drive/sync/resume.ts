// resume.ts — pure, deterministic, fail-closed Drive sync retry, throttling,
// lost-receipt reconciliation and expired-cursor recovery state machine
// (#1040, candidate module: not wired to the Electron service yet).
//
// This file deliberately contains NO filesystem, Electron, Node, Svelte,
// timer or network imports and never reads a wall clock. Every transition
// receives an injected `nowMs`, so replaying the same event sequence on the
// same clock produces byte-for-byte identical state. The machine only models
// policy/decisions; callers own persistence, transport and server reads.
//
// Status taxonomy (the ONLY six statuses):
//   synced               — explicit server confirmation only (dispatch receipt
//                          or a confirmed_present reconciliation read).
//   pending_verification — response lost / timeout / 5xx after dispatch (or an
//                          unrecognized outcome) where the write may have
//                          landed. MUST be reconciled by a server read before
//                          any retry; never dispatched again while pending.
//   auth_required        — 401/403; waits for an explicit auth-restored action.
//   retryable            — offline / 429 with Retry-After / transient
//                          pre-dispatch failure; retried with the SAME
//                          idempotencyKey after deterministic backoff.
//   conflict             — version / ETag mismatch; waits for explicit
//                          resolution with a new base version/ETag.
//   blocked              — disk full / fatal / retry budget exhausted.
//
// Fail-closed rules: an auth failure, timeout, throttle, conflict, malformed
// observation or any unknown outcome is NEVER reported as `synced`; a 2xx
// response is not enough without `serverConfirmed === true`; a pending
// verification outcome only leaves `pending_verification` via an explicit
// server-read result (`confirmed_present`, `confirmed_absent`, `unknown`).
// Invalid/expired cursors trigger a deterministic rescan plan while every
// operation (queued, retrying, ambiguous, blocked) is preserved and surfaced
// as an in-place resume entry — a cursor reset never drops work.
//
// Operations are scoped by (source, accountId, spaceId, objectId): two
// accounts/spaces/objects with the same display name never share a cursor or
// a queue entry. The idempotencyKey is generated once at enqueue time and is
// preserved unchanged across every retry, reconciliation and cursor reset.

export const RESUME_STATE_SCHEMA = 'setjoin.drive.sync.resume/1';

export const OPERATION_STATUSES = [
	'synced',
	'pending_verification',
	'auth_required',
	'retryable',
	'conflict',
	'blocked',
] as const;

export type OperationStatus = (typeof OPERATION_STATUSES)[number];

/** Every status except `synced`; resume entries only ever surface these. */
export type UnconfirmedStatus = Exclude<OperationStatus, 'synced'>;

export type BlockedReason = 'disk_full' | 'fatal' | 'retry_exhausted' | 'malformed_observation';

export type FailureReason =
	| 'server_confirmed'
	| 'unconfirmed_success'
	| 'lost_receipt'
	| 'ambiguous_timeout'
	| 'server_error_after_dispatch'
	| 'offline'
	| 'throttled'
	| 'transient_pre_dispatch'
	| 'auth_required'
	| 'version_conflict'
	| 'etag_conflict'
	| 'disk_full'
	| 'fatal'
	| 'unknown_outcome'
	| 'retry_exhausted'
	| 'malformed_observation';

export type OperationKind =
	| 'create'
	| 'upsert'
	| 'update'
	| 'delete'
	| 'move'
	| 'rename'
	| 'trash'
	| 'restore'
	| 'destroy'
	| 'member'
	| 'space';

const OPERATION_KINDS: ReadonlySet<string> = new Set([
	'create',
	'upsert',
	'update',
	'delete',
	'move',
	'rename',
	'trash',
	'restore',
	'destroy',
	'member',
	'space',
]);

const OPERATION_STATUS_SET: ReadonlySet<string> = new Set(OPERATION_STATUSES);

export type ReceiptVerification = 'confirmed_present' | 'confirmed_absent' | 'unknown';

const RECEIPT_VERIFICATION_SET: ReadonlySet<string> = new Set(['confirmed_present', 'confirmed_absent', 'unknown']);

export type CursorResetReason = 'invalid' | 'expired' | 'unknown';

const CURSOR_RESET_REASON_SET: ReadonlySet<string> = new Set(['invalid', 'expired', 'unknown']);

/** Canonical four-part sync identity: source, account, space and object. */
export interface OperationScope {
	source: string;
	accountId: string;
	spaceId: string;
	objectId: string;
}

export interface RetryPolicy {
	/** Maximum dispatch attempts in one retry budget. Must be >= 1. */
	maxAttempts: number;
	/** Delay after the first failed dispatch attempt. */
	baseDelayMs: number;
	/** Upper bound for deterministic exponential backoff. */
	maxDelayMs: number;
}

export const DEFAULT_RETRY_POLICY: Readonly<RetryPolicy> = Object.freeze({
	maxAttempts: 5,
	baseDelayMs: 1_000,
	maxDelayMs: 60_000,
});

const MAX_ATTEMPTS_LIMIT = 1_000;

export interface ResumeOperationInput {
	id: string;
	scope: OperationScope;
	kind: OperationKind;
	idempotencyKey: string;
	baseVersionId?: number | null;
	baseEtag?: string | null;
}

export interface ReceiptReconciliationRecord {
	outcome: ReceiptVerification;
	atMs: number;
	cursor: string | null;
	previousStatus: OperationStatus;
	/** Dispatch attempt sequence this verification result was bound to. */
	attemptSeq: number;
}

export interface ResumeOperationRecord {
	/** Stable 1-based enqueue order; deterministic action selection uses it. */
	sequence: number;
	id: string;
	scope: OperationScope;
	scopeKey: string;
	kind: OperationKind;
	idempotencyKey: string;
	baseVersionId: number | null;
	baseEtag: string | null;
	status: OperationStatus;
	/** Dispatch attempts inside the current retry budget. */
	attempts: number;
	/** Lifetime dispatch attempts (never reset by manual recovery). */
	totalAttempts: number;
	/** Server-read reconciliation attempts while pending verification. */
	verificationAttempts: number;
	/** Monotonically increasing dispatch attempt sequence (never reset by
	 *  manual recovery); identifies the active attempt while pending. */
	attemptSeq: number;
	enqueuedAtMs: number;
	updatedAtMs: number;
	/** Earliest eligible retry time for `retryable`; null otherwise. */
	nextAttemptAtMs: number | null;
	serverConfirmed: boolean;
	confirmedBy: 'dispatch' | 'receipt_verification' | null;
	receiptState: 'none' | 'confirmed' | 'pending_verification' | 'confirmed_absent';
	lastReason: FailureReason | null;
	lastHttpStatus: number | null;
	lastDispatched: boolean;
	retryAfterMs: number | null;
	reconciliation: ReceiptReconciliationRecord | null;
	blockedReason: BlockedReason | null;
	conflictKind: 'version' | 'etag' | null;
}

export type CursorValidity = 'valid' | CursorResetReason;

export interface SyncCursorState {
	scopeKey: string;
	scope: OperationScope;
	cursor: string | null;
	validity: CursorValidity;
	rescanRequired: boolean;
	resetReason: CursorResetReason | null;
	resetAtMs: number | null;
	rescanGeneration: number;
	updatedAtMs: number;
}

export interface ResumeState {
	schema: typeof RESUME_STATE_SCHEMA;
	policy: RetryPolicy;
	operations: readonly ResumeOperationRecord[];
	cursors: Readonly<Record<string, SyncCursorState>>;
	nextSequence: number;
}

export interface InitialCursorSeed {
	scope: OperationScope;
	cursor: string | null;
}

export interface CreateResumeStateOptions {
	policy?: Partial<RetryPolicy> | null;
	cursors?: readonly InitialCursorSeed[] | null;
}

export type TransportErrorKind = 'offline' | 'pre_dispatch' | 'timeout' | 'lost_receipt' | 'unknown';

export interface DispatchObservation {
	/** Whether the request may have reached the server. Missing/invalid means
	 *  "possibly dispatched" (fail closed). */
	dispatched?: boolean;
	/** HTTP status code when a response arrived. */
	status?: number | null;
	/** Transport-level error classification when no usable HTTP response arrived. */
	transportError?: TransportErrorKind | null;
	/** Raw Retry-After header value (delay-seconds or HTTP-date) for 429 responses. */
	retryAfter?: string | number | null;
	/** Explicit server confirmation of the write; required for `synced`. */
	serverConfirmed?: boolean;
	/** Explicit 409/412 conflict classification. */
	conflict?: 'version' | 'etag' | null;
	etagMismatch?: boolean;
	versionMismatch?: boolean;
	diskFull?: boolean;
	fatal?: boolean;
	/** Cursor returned by the server on confirmed success. */
	cursor?: string | null;
}

export interface DispatchClassification {
	status: OperationStatus;
	reason: FailureReason;
	dispatched: boolean;
	serverConfirmed: boolean;
	retryAfterMs: number | null;
	blockedReason: BlockedReason | null;
	conflictKind: 'version' | 'etag' | null;
	httpStatus: number | null;
	cursor: string | null;
}

export interface ResumeMutation {
	ok: boolean;
	error: string | null;
	state: ResumeState;
	affectedOperationIds: readonly string[];
	operationId: string | null;
	previousStatus: OperationStatus | null;
	status: OperationStatus | null;
	serverConfirmed: boolean;
	cursorAdvanced: boolean;
	classification: DispatchClassification | null;
}

export interface DispatchOutcomeRequest {
	operationId: string;
	observation: DispatchObservation | unknown;
}

export interface ReceiptVerificationRequest {
	operationId: string;
	outcome: ReceiptVerification | unknown;
	/** Dispatch attempt sequence of the pending attempt being verified.
	 *  Required for `pending_verification` operations; missing or stale
	 *  bindings fail closed. */
	attemptSeq?: number;
	cursor?: string | null;
}

export interface CursorInvalidationRequest {
	scope: OperationScope | unknown;
	reason: CursorResetReason | unknown;
}

export interface CursorRescanCompletionRequest {
	scope: OperationScope | unknown;
	cursor: string | unknown;
	/** Rescan generation from the invalidation/rescan plan; stale or
	 *  unrequested completions are rejected fail-closed. */
	generation: number;
}

export interface RescanPlan {
	scope: OperationScope;
	scopeKey: string;
	reason: CursorResetReason;
	previousCursor: string | null;
	generation: number;
	rescanRequired: true;
}

export interface CompletedRescan {
	scope: OperationScope;
	scopeKey: string;
	cursor: string;
	generation: number;
}

export interface CursorRecoveryResult {
	ok: boolean;
	error: string | null;
	state: ResumeState;
	rescan: RescanPlan | null;
	completedRescan: CompletedRescan | null;
	resumeEntries: readonly ResumeEntry[];
	preservedOperationIds: readonly string[];
	droppedOperationIds: readonly string[];
	affectedCursorKey: string | null;
}

export interface ResumeEntry {
	operationId: string;
	scope: OperationScope;
	scopeKey: string;
	objectId: string;
	kind: OperationKind;
	idempotencyKey: string;
	sequence: number;
	status: UnconfirmedStatus;
	attempts: number;
	attemptsRemaining: number;
	totalAttempts: number;
	attemptSeq: number;
	nextAttemptAtMs: number | null;
	waitMs: number | null;
	dispatchable: boolean;
	requiresVerification: boolean;
	requiresAuth: boolean;
	hasConflict: boolean;
	blocked: boolean;
	blockedReason: BlockedReason | null;
	reason: FailureReason | null;
	lastHttpStatus: number | null;
	lastDispatched: boolean;
	serverConfirmed: false;
	awaitingCursorRescan: boolean;
	enqueuedAtMs: number;
	updatedAtMs: number;
	reconciliation: ReceiptReconciliationRecord | null;
}

export interface DispatchResumeAction {
	kind: 'dispatch';
	operationId: string;
	idempotencyKey: string;
	scope: OperationScope;
	scopeKey: string;
	sequence: number;
	attempt: number;
}

export interface VerifyReceiptResumeAction {
	kind: 'verify_receipt';
	operationId: string;
	idempotencyKey: string;
	scope: OperationScope;
	scopeKey: string;
	sequence: number;
	attemptSeq: number;
}

export interface RescanCursorResumeAction {
	kind: 'rescan_cursor';
	scope: OperationScope;
	scopeKey: string;
	generation: number;
	reason: CursorResetReason;
}

export type NoResumeActionReason =
	| 'empty'
	| 'waiting_for_retry'
	| 'waiting_for_user'
	| 'invalid_state'
	| 'invalid_clock';

export interface NoResumeAction {
	kind: 'none';
	reason: NoResumeActionReason;
}

export type ResumeAction =
	| DispatchResumeAction
	| VerifyReceiptResumeAction
	| RescanCursorResumeAction
	| NoResumeAction;

export interface AuthRestoreRequest {
	operationId?: string | null;
	scope?: OperationScope | null;
}

export interface ConflictResolutionRequest {
	operationId: string;
	baseVersionId?: number | null;
	baseEtag?: string | null;
}

export interface BlockedRetryRequest {
	operationId: string;
}

// ── validation helpers ──────────────────────────────────────────────────────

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

/** Canonical opaque token: non-empty, trimmed, whitespace-free, bounded. */
function isCanonicalToken(value: unknown, maxLength = 512): value is string {
	if (typeof value !== 'string') return false;
	if (value.length === 0 || value.length > maxLength) return false;
	if (value !== value.trim()) return false;
	if (/\s/.test(value)) return false;
	if (hasControlCharacter(value)) return false;
	return true;
}

/** Canonical opaque cursor: same token rules with a larger bound. */
function isCanonicalCursor(value: unknown): value is string {
	return isCanonicalToken(value, 2048);
}

function canonicalScopeId(value: unknown): string | null {
	if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0 ? String(value) : null;
	if (isCanonicalToken(value)) return value;
	return null;
}

/** Validate + canonicalize a four-part scope identity. */
export function canonicalScope(value: unknown): OperationScope | null {
	if (!isRecord(value)) return null;
	const source = canonicalScopeId(value.source);
	const accountId = canonicalScopeId(value.accountId);
	const spaceId = canonicalScopeId(value.spaceId);
	const objectId = canonicalScopeId(value.objectId);
	if (source === null || accountId === null || spaceId === null || objectId === null) return null;
	return { source, accountId, spaceId, objectId };
}

/** Deterministic unambiguous key for a scope. Display names never enter it. */
export function operationScopeKey(scope: OperationScope | unknown): string | null {
	const canonical = canonicalScope(scope);
	if (canonical === null) return null;
	return JSON.stringify([
		'setjoin.drive.sync.scope/1',
		canonical.source,
		canonical.accountId,
		canonical.spaceId,
		canonical.objectId,
	]);
}

function isValidClock(nowMs: unknown): nowMs is number {
	return typeof nowMs === 'number' && Number.isSafeInteger(nowMs) && nowMs >= 0;
}

function isPositiveSafeInt(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function isOperationStatus(value: unknown): value is OperationStatus {
	return typeof value === 'string' && OPERATION_STATUS_SET.has(value);
}

function isCursorValidity(value: unknown): value is CursorValidity {
	return value === 'valid' || value === 'invalid' || value === 'expired' || value === 'unknown';
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function copyScope(scope: OperationScope): OperationScope {
	return {
		source: scope.source,
		accountId: scope.accountId,
		spaceId: scope.spaceId,
		objectId: scope.objectId,
	};
}

function copyReconciliation(
	reconciliation: ReceiptReconciliationRecord | null,
): ReceiptReconciliationRecord | null {
	return reconciliation === null ? null : { ...reconciliation };
}

function readBooleanField(
	record: Record<string, unknown>,
	key: string,
): { ok: true; value: boolean } | { ok: false } {
	const value = record[key];
	if (value === undefined) return { ok: true, value: false };
	if (typeof value !== 'boolean') return { ok: false };
	return { ok: true, value };
}

// ── policy, backoff and Retry-After ─────────────────────────────────────────

/** Validate a (possibly partial) retry policy; invalid input returns null. */
export function normalizeRetryPolicy(policy?: Partial<RetryPolicy> | null): RetryPolicy | null {
	if (policy === undefined || policy === null) return { ...DEFAULT_RETRY_POLICY };
	if (!isRecord(policy)) return null;
	const rawMaxAttempts = policy.maxAttempts;
	const rawBaseDelayMs = policy.baseDelayMs;
	const rawMaxDelayMs = policy.maxDelayMs;
	const maxAttempts =
		rawMaxAttempts === undefined
			? DEFAULT_RETRY_POLICY.maxAttempts
			: typeof rawMaxAttempts === 'number' && Number.isSafeInteger(rawMaxAttempts)
				? rawMaxAttempts
				: null;
	const baseDelayMs =
		rawBaseDelayMs === undefined
			? DEFAULT_RETRY_POLICY.baseDelayMs
			: typeof rawBaseDelayMs === 'number' && Number.isSafeInteger(rawBaseDelayMs)
				? rawBaseDelayMs
				: null;
	const maxDelayMs =
		rawMaxDelayMs === undefined
			? DEFAULT_RETRY_POLICY.maxDelayMs
			: typeof rawMaxDelayMs === 'number' && Number.isSafeInteger(rawMaxDelayMs)
				? rawMaxDelayMs
				: null;
	if (maxAttempts === null || maxAttempts < 1 || maxAttempts > MAX_ATTEMPTS_LIMIT) return null;
	if (baseDelayMs === null || baseDelayMs < 1) return null;
	if (maxDelayMs === null || maxDelayMs < baseDelayMs) return null;
	return { maxAttempts, baseDelayMs, maxDelayMs };
}

/**
 * Deterministic exponential backoff: `min(maxDelayMs, baseDelayMs * 2^(attempt-1))`.
 * `attempt` is the 1-based count of failed dispatch attempts (first retry = 1).
 */
export function computeBackoffDelayMs(attempt: number, policy?: Partial<RetryPolicy> | null): number | null {
	const normalized = normalizeRetryPolicy(policy);
	if (normalized === null) return null;
	if (typeof attempt !== 'number' || !Number.isSafeInteger(attempt) || attempt < 1) return null;
	let delay = normalized.baseDelayMs;
	for (let i = 1; i < attempt && delay < normalized.maxDelayMs; i++) {
		if (delay > Math.floor(normalized.maxDelayMs / 2)) return normalized.maxDelayMs;
		delay *= 2;
	}
	return Math.min(delay, normalized.maxDelayMs);
}

/**
 * Retry delay for a failed attempt: the larger of deterministic exponential
 * backoff and a valid server Retry-After delay (never retry before the server
 * asked). Invalid/negative Retry-After values are ignored in favor of backoff.
 */
export function resolveRetryDelayMs(
	attempt: number,
	policy?: Partial<RetryPolicy> | null,
	retryAfterMs?: number | null,
): number | null {
	const backoff = computeBackoffDelayMs(attempt, policy);
	if (backoff === null) return null;
	if (typeof retryAfterMs === 'number' && Number.isSafeInteger(retryAfterMs) && retryAfterMs >= 0) {
		return Math.max(backoff, retryAfterMs);
	}
	return backoff;
}

const HTTP_DATE_MONTHS: Readonly<Record<string, number>> = Object.freeze({
	Jan: 0,
	Feb: 1,
	Mar: 2,
	Apr: 3,
	May: 4,
	Jun: 5,
	Jul: 6,
	Aug: 7,
	Sep: 8,
	Oct: 9,
	Nov: 10,
	Dec: 11,
});

const HTTP_DATE_WEEKDAYS: Readonly<Record<string, number>> = Object.freeze({
	Sun: 0,
	Mon: 1,
	Tue: 2,
	Wed: 3,
	Thu: 4,
	Fri: 5,
	Sat: 6,
});

const HTTP_DATE_PATTERN =
	/^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const DELAY_SECONDS_PATTERN = /^\d+$/;

/** Parse an HTTP Retry-After value into a delay in milliseconds, relative to
 *  the injected `nowMs`. Accepts delay-seconds (non-negative integer) or an
 *  IMF-fixdate HTTP-date. Returns null for malformed/unsafe input; a valid
 *  past HTTP-date yields 0 (retry immediately). */
export function parseRetryAfterMs(raw: unknown, nowMs: number): number | null {
	if (!isValidClock(nowMs)) return null;
	if (typeof raw === 'number') {
		if (!Number.isSafeInteger(raw) || raw < 0) return null;
		if (raw > Math.floor(Number.MAX_SAFE_INTEGER / 1000)) return null;
		return raw * 1000;
	}
	if (typeof raw !== 'string') return null;
	const text = raw.replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
	if (text.length === 0) return null;
	if (DELAY_SECONDS_PATTERN.test(text)) {
		const seconds = Number(text);
		if (!Number.isSafeInteger(seconds) || seconds < 0) return null;
		if (seconds > Math.floor(Number.MAX_SAFE_INTEGER / 1000)) return null;
		return seconds * 1000;
	}
	const match = HTTP_DATE_PATTERN.exec(text);
	if (match === null) return null;
	const weekdayName = match[1];
	const dayText = match[2];
	const monthName = match[3];
	const yearText = match[4];
	const hourText = match[5];
	const minuteText = match[6];
	const secondText = match[7];
	if (
		weekdayName === undefined ||
		dayText === undefined ||
		monthName === undefined ||
		yearText === undefined ||
		hourText === undefined ||
		minuteText === undefined ||
		secondText === undefined
	) {
		return null;
	}
	const weekday = HTTP_DATE_WEEKDAYS[weekdayName];
	const month = HTTP_DATE_MONTHS[monthName];
	if (weekday === undefined || month === undefined) return null;
	const day = Number(dayText);
	const year = Number(yearText);
	const hour = Number(hourText);
	const minute = Number(minuteText);
	const second = Number(secondText);
	if (
		!Number.isSafeInteger(day) ||
		!Number.isSafeInteger(year) ||
		!Number.isSafeInteger(hour) ||
		!Number.isSafeInteger(minute) ||
		!Number.isSafeInteger(second)
	) {
		return null;
	}
	// Date.UTC maps years 0-99 to 1900-1999; keep the parser to the modern
	// 4-digit range (also rejects pre-epoch ambiguity fail-closed).
	if (year < 1970 || year > 9999) return null;
	if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) return null;
	const ms = Date.UTC(year, month, day, hour, minute, second);
	const date = new Date(ms);
	if (
		date.getUTCFullYear() !== year ||
		date.getUTCMonth() !== month ||
		date.getUTCDate() !== day ||
		date.getUTCHours() !== hour ||
		date.getUTCMinutes() !== minute ||
		date.getUTCSeconds() !== second
	) {
		return null;
	}
	if (date.getUTCDay() !== weekday) return null;
	const delta = ms - nowMs;
	if (!Number.isSafeInteger(delta)) return null;
	return delta <= 0 ? 0 : delta;
}

// ── dispatch outcome classification ─────────────────────────────────────────

function makeClassification(fields: DispatchClassification): DispatchClassification {
	return fields;
}

function malformedClassification(dispatched: boolean): DispatchClassification {
	if (dispatched) {
		return makeClassification({
			status: 'pending_verification',
			reason: 'unknown_outcome',
			dispatched: true,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: null,
			cursor: null,
		});
	}
	return makeClassification({
		status: 'blocked',
		reason: 'malformed_observation',
		dispatched: false,
		serverConfirmed: false,
		retryAfterMs: null,
		blockedReason: 'malformed_observation',
		conflictKind: null,
		httpStatus: null,
		cursor: null,
	});
}

/**
 * Turn one raw dispatch observation into the six-status taxonomy. Total and
 * fail-closed: malformed input never yields `synced`, missing `dispatched` is
 * treated as "possibly dispatched", explicit `dispatched: false` is always
 * honored even when an HTTP status is reported (contradictory success flags
 * and HTTP 408/5xx responses fail closed to `pending_verification` rather than
 * retrying), a 2xx without explicit `serverConfirmed` stays
 * `pending_verification`, and auth/conflict/disk-full/fatal signals on a
 * response take precedence over any contradictory success flag. Without a
 * usable HTTP status, a lost receipt or a failure signal on a possibly
 * dispatched request stays `pending_verification` for server-read
 * reconciliation instead of becoming retryable/conflict/blocked; only a
 * pre-dispatch observation with no HTTP status can be `transient_pre_dispatch`.
 * A local `diskFull` signal only blocks as `disk_full` before dispatch
 * (`status === null && dispatched === false`) or alongside an explicit server
 * `507`; any dispatched or non-507 HTTP observation is classified by its
 * authoritative status/fatal/reconciliation branch first, and a `diskFull`
 * signal never promotes a response to confirmed success.
 */
export function classifyDispatchObservation(raw: unknown, nowMs: number): DispatchClassification {
	if (!isRecord(raw)) return malformedClassification(true);

	const dispatchedRaw = raw.dispatched;
	if (dispatchedRaw !== undefined && typeof dispatchedRaw !== 'boolean') {
		return malformedClassification(true);
	}
	// Only an explicit boolean false proves the request never reached the
	// server; missing or malformed values are treated conservatively. Explicit
	// `dispatched: false` is always honored, even when an HTTP status is also
	// reported, so contradictory success observations fail closed instead of
	// being promoted to a confirmed post-dispatch outcome.
	const preDispatch = dispatchedRaw === false;

	const statusRaw = raw.status;
	let status: number | null = null;
	if (statusRaw !== undefined && statusRaw !== null) {
		if (typeof statusRaw !== 'number' || !Number.isSafeInteger(statusRaw) || statusRaw < 100 || statusRaw > 599) {
			return malformedClassification(!preDispatch);
		}
		status = statusRaw;
	}
	const dispatched = !preDispatch;

	const transportRaw = raw.transportError;
	let transportError: TransportErrorKind | null = null;
	if (transportRaw !== undefined && transportRaw !== null) {
		if (
			transportRaw !== 'offline' &&
			transportRaw !== 'pre_dispatch' &&
			transportRaw !== 'timeout' &&
			transportRaw !== 'lost_receipt' &&
			transportRaw !== 'unknown'
		) {
			return malformedClassification(dispatched);
		}
		transportError = transportRaw;
	}

	const serverConfirmedField = readBooleanField(raw, 'serverConfirmed');
	if (!serverConfirmedField.ok) return malformedClassification(dispatched);
	const etagMismatchField = readBooleanField(raw, 'etagMismatch');
	if (!etagMismatchField.ok) return malformedClassification(dispatched);
	const versionMismatchField = readBooleanField(raw, 'versionMismatch');
	if (!versionMismatchField.ok) return malformedClassification(dispatched);
	const diskFullField = readBooleanField(raw, 'diskFull');
	if (!diskFullField.ok) return malformedClassification(dispatched);
	const fatalField = readBooleanField(raw, 'fatal');
	if (!fatalField.ok) return malformedClassification(dispatched);

	const conflictRaw = raw.conflict;
	let explicitConflict: 'version' | 'etag' | null = null;
	if (conflictRaw !== undefined && conflictRaw !== null) {
		if (conflictRaw !== 'version' && conflictRaw !== 'etag') return malformedClassification(dispatched);
		explicitConflict = conflictRaw;
	}

	const retryAfterRaw = raw.retryAfter;
	if (
		retryAfterRaw !== undefined &&
		retryAfterRaw !== null &&
		typeof retryAfterRaw !== 'string' &&
		typeof retryAfterRaw !== 'number'
	) {
		return malformedClassification(dispatched);
	}
	const retryAfterValue: string | number | null =
		typeof retryAfterRaw === 'string' || typeof retryAfterRaw === 'number' ? retryAfterRaw : null;

	const cursorRaw = raw.cursor;
	let cursor: string | null = null;
	if (cursorRaw !== undefined && cursorRaw !== null) {
		if (!isCanonicalCursor(cursorRaw)) return malformedClassification(dispatched);
		cursor = cursorRaw;
	}

	// Contradictory signals (both a final HTTP status and a transport error)
	// are never trusted as success.
	if (status !== null && transportError !== null) {
		return malformedClassification(dispatched);
	}

	const conflictSignal =
		explicitConflict !== null ||
		etagMismatchField.value ||
		versionMismatchField.value ||
		status === 409 ||
		status === 412;

	// A lost receipt or any failure signal on a possibly dispatched request
	// without a usable HTTP status is ambiguous: the write may already have
	// landed. Fail closed to pending_verification so the operation must be
	// reconciled by a server read before any retry (never blocked/disk_full,
	// conflict or retryable, which would allow a resend without confirmation).
	if (
		status === null &&
		(transportError === 'lost_receipt' || (dispatched && (diskFullField.value || fatalField.value || conflictSignal)))
	) {
		const reason: FailureReason =
			transportError === 'lost_receipt'
				? 'lost_receipt'
				: transportError === 'timeout'
					? 'ambiguous_timeout'
					: 'unknown_outcome';
		return makeClassification({
			status: 'pending_verification',
			reason,
			dispatched: true,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: null,
			cursor: null,
		});
	}

	// Ambiguous HTTP outcomes take precedence over local fault signals
	// (including `diskFull`): a possibly dispatched 408/5xx may already have
	// landed on the server, so it must be reconciled by a server read before
	// any local pause reason can turn the operation into a manually retryable
	// `blocked` entry (which would risk a duplicate write). 507 is an explicit
	// insufficient-storage verdict and stays the disk-full block below.
	if (status === 408) {
		return makeClassification({
			status: 'pending_verification',
			reason: 'ambiguous_timeout',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}
	if (status !== null && status >= 500 && status <= 599 && status !== 507) {
		return makeClassification({
			status: 'pending_verification',
			reason: 'server_error_after_dispatch',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}

	// 507 is an explicit server insufficient-storage verdict and is always
	// blocked as `disk_full`.
	if (status === 507) {
		return makeClassification({
			status: 'blocked',
			reason: 'disk_full',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: 'disk_full',
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}
	if (fatalField.value) {
		return makeClassification({
			status: 'blocked',
			reason: 'fatal',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: 'fatal',
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}
	if (status === 401 || status === 403) {
		return makeClassification({
			status: 'auth_required',
			reason: 'auth_required',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}
	if (conflictSignal) {
		const conflictKind: 'version' | 'etag' =
			explicitConflict ??
			(etagMismatchField.value
				? 'etag'
				: versionMismatchField.value
					? 'version'
					: status === 412
						? 'etag'
						: 'version');
		return makeClassification({
			status: 'conflict',
			reason: conflictKind === 'etag' ? 'etag_conflict' : 'version_conflict',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind,
			httpStatus: status,
			cursor: null,
		});
	}
	if (status === 429) {
		return makeClassification({
			status: 'retryable',
			reason: 'throttled',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: parseRetryAfterMs(retryAfterValue, nowMs),
			blockedReason: null,
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}

	// A local `diskFull` signal is only authoritative as a manually retryable
	// block when the request provably never reached the server. A dispatched
	// observation (or any non-507 HTTP status, handled by its authoritative
	// branch above/below) must be reconciled instead of turning a possibly
	// landed write into a `disk_full` manual retry.
	if (diskFullField.value && status === null && !dispatched) {
		return makeClassification({
			status: 'blocked',
			reason: 'disk_full',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: 'disk_full',
			conflictKind: null,
			httpStatus: null,
			cursor: null,
		});
	}

	if (transportError !== null) {
		switch (transportError) {
			case 'lost_receipt':
				return makeClassification({
					status: 'pending_verification',
					reason: 'lost_receipt',
					dispatched: true,
					serverConfirmed: false,
					retryAfterMs: null,
					blockedReason: null,
					conflictKind: null,
					httpStatus: null,
					cursor: null,
				});
			case 'timeout':
				if (dispatched) {
					return makeClassification({
						status: 'pending_verification',
						reason: 'ambiguous_timeout',
						dispatched: true,
						serverConfirmed: false,
						retryAfterMs: null,
						blockedReason: null,
						conflictKind: null,
						httpStatus: null,
						cursor: null,
					});
				}
				return makeClassification({
					status: 'retryable',
					reason: 'transient_pre_dispatch',
					dispatched: false,
					serverConfirmed: false,
					retryAfterMs: null,
					blockedReason: null,
					conflictKind: null,
					httpStatus: null,
					cursor: null,
				});
			case 'offline':
				if (dispatched) {
					return makeClassification({
						status: 'pending_verification',
						reason: 'unknown_outcome',
						dispatched: true,
						serverConfirmed: false,
						retryAfterMs: null,
						blockedReason: null,
						conflictKind: null,
						httpStatus: null,
						cursor: null,
					});
				}
				return makeClassification({
					status: 'retryable',
					reason: 'offline',
					dispatched: false,
					serverConfirmed: false,
					retryAfterMs: null,
					blockedReason: null,
					conflictKind: null,
					httpStatus: null,
					cursor: null,
				});
			case 'pre_dispatch':
				if (dispatched) {
					return makeClassification({
						status: 'pending_verification',
						reason: 'unknown_outcome',
						dispatched: true,
						serverConfirmed: false,
						retryAfterMs: null,
						blockedReason: null,
						conflictKind: null,
						httpStatus: null,
						cursor: null,
					});
				}
				return makeClassification({
					status: 'retryable',
					reason: 'transient_pre_dispatch',
					dispatched: false,
					serverConfirmed: false,
					retryAfterMs: null,
					blockedReason: null,
					conflictKind: null,
					httpStatus: null,
					cursor: null,
				});
			case 'unknown':
				return makeClassification({
					status: 'pending_verification',
					reason: 'unknown_outcome',
					dispatched: true,
					serverConfirmed: false,
					retryAfterMs: null,
					blockedReason: null,
					conflictKind: null,
					httpStatus: null,
					cursor: null,
				});
		}
	}

	if (status !== null) {
		if (status >= 200 && status <= 299) {
			// A local disk-full fault (e.g. ENOSPC persisting the receipt after a
			// server 2xx) must not be treated as confirmed success; require
			// server-read reconciliation instead.
			if (serverConfirmedField.value && dispatched && !diskFullField.value) {
				return makeClassification({
					status: 'synced',
					reason: 'server_confirmed',
					dispatched: true,
					serverConfirmed: true,
					retryAfterMs: null,
					blockedReason: null,
					conflictKind: null,
					httpStatus: status,
					cursor,
				});
			}
			return makeClassification({
				status: 'pending_verification',
				reason: 'unconfirmed_success',
				dispatched,
				serverConfirmed: false,
				retryAfterMs: null,
				blockedReason: null,
				conflictKind: null,
				httpStatus: status,
				cursor: null,
			});
		}
		// Remaining 4xx (client mistakes, locked, forbidden shapes) and any
		// unexpected 1xx/3xx final status are fatal for this operation.
		return makeClassification({
			status: 'blocked',
			reason: 'fatal',
			dispatched,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: 'fatal',
			conflictKind: null,
			httpStatus: status,
			cursor: null,
		});
	}

	if (serverConfirmedField.value) {
		if (dispatched) {
			return makeClassification({
				status: 'synced',
				reason: 'server_confirmed',
				dispatched: true,
				serverConfirmed: true,
				retryAfterMs: null,
				blockedReason: null,
				conflictKind: null,
				httpStatus: null,
				cursor,
			});
		}
		return makeClassification({
			status: 'pending_verification',
			reason: 'unconfirmed_success',
			dispatched: false,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: null,
			cursor: null,
		});
	}
	if (dispatched) {
		return makeClassification({
			status: 'pending_verification',
			reason: 'unknown_outcome',
			dispatched: true,
			serverConfirmed: false,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: null,
			cursor: null,
		});
	}
	return malformedClassification(false);
}

// ── state helpers ───────────────────────────────────────────────────────────

function isResumeState(value: unknown): value is ResumeState {
	if (!isRecord(value)) return false;
	if (value.schema !== RESUME_STATE_SCHEMA) return false;
	if (!isRecord(value.policy) || normalizeRetryPolicy(value.policy as Partial<RetryPolicy>) === null) return false;
	if (!Array.isArray(value.operations) || !isRecord(value.cursors)) return false;
	if (
		typeof value.nextSequence !== 'number' ||
		!Number.isSafeInteger(value.nextSequence) ||
		value.nextSequence < 1
	) {
		return false;
	}
	for (const operation of value.operations) {
		if (!isRecord(operation)) return false;
		if (!isCanonicalToken(operation.id)) return false;
		if (!isCanonicalToken(operation.idempotencyKey)) return false;
		if (!isOperationStatus(operation.status)) return false;
		if (typeof operation.scopeKey !== 'string' || !isRecord(operation.scope)) return false;
		if (typeof operation.sequence !== 'number' || !Number.isSafeInteger(operation.sequence)) return false;
		if (
			typeof operation.attemptSeq !== 'number' ||
			!Number.isSafeInteger(operation.attemptSeq) ||
			operation.attemptSeq < 0
		) {
			return false;
		}
	}
	for (const cursor of Object.values(value.cursors)) {
		if (!isRecord(cursor)) return false;
		if (!isRecord(cursor.scope) || typeof cursor.scopeKey !== 'string') return false;
		if (!isCursorValidity(cursor.validity)) return false;
		if (typeof cursor.rescanRequired !== 'boolean') return false;
		if (typeof cursor.rescanGeneration !== 'number' || !Number.isSafeInteger(cursor.rescanGeneration)) return false;
		if (cursor.cursor !== null && typeof cursor.cursor !== 'string') return false;
	}
	return true;
}

/** Create an empty resume state with a validated policy and optional cursors. */
export function createResumeState(options?: CreateResumeStateOptions | null): ResumeState | null {
	if (options !== undefined && options !== null && !isRecord(options)) return null;
	const record: Record<string, unknown> | undefined = isRecord(options) ? options : undefined;
	const policy = normalizeRetryPolicy(record?.policy as Partial<RetryPolicy> | null | undefined);
	if (policy === null) return null;
	const cursors: Record<string, SyncCursorState> = {};
	const rawCursors = record?.cursors;
	if (rawCursors !== undefined && rawCursors !== null) {
		if (!Array.isArray(rawCursors)) return null;
		for (const seed of rawCursors) {
			if (!isRecord(seed)) return null;
			const scope = canonicalScope(seed.scope);
			if (scope === null) return null;
			const cursorRaw = seed.cursor;
			if (cursorRaw !== null && !isCanonicalCursor(cursorRaw)) return null;
			const scopeKey = operationScopeKey(scope);
			if (scopeKey === null || Object.hasOwn(cursors, scopeKey)) return null;
			cursors[scopeKey] = {
				scopeKey,
				scope,
				cursor: cursorRaw,
				validity: 'valid',
				rescanRequired: false,
				resetReason: null,
				resetAtMs: null,
				rescanGeneration: 0,
				updatedAtMs: 0,
			};
		}
	}
	return {
		schema: RESUME_STATE_SCHEMA,
		policy,
		operations: [],
		cursors,
		nextSequence: 1,
	};
}

function baseMutation(state: ResumeState): ResumeMutation {
	return {
		ok: false,
		error: null,
		state,
		affectedOperationIds: [],
		operationId: null,
		previousStatus: null,
		status: null,
		serverConfirmed: false,
		cursorAdvanced: false,
		classification: null,
	};
}

function failMutation(state: ResumeState, error: string): ResumeMutation {
	return { ...baseMutation(state), error };
}

function orderedOperations(state: ResumeState): ResumeOperationRecord[] {
	return [...state.operations].sort((a, b) => {
		if (a.sequence !== b.sequence) return a.sequence - b.sequence;
		return compareText(a.id, b.id);
	});
}

function replaceOperation(
	operations: readonly ResumeOperationRecord[],
	next: ResumeOperationRecord,
): ResumeOperationRecord[] {
	return operations.map((operation) => (operation.id === next.id ? next : operation));
}

function advanceScopeCursor(
	cursors: Readonly<Record<string, SyncCursorState>>,
	scope: OperationScope,
	scopeKey: string,
	cursor: string,
	nowMs: number,
	unsettledOnly = false,
): { cursors: Readonly<Record<string, SyncCursorState>>; advanced: boolean } {
	const existing = cursors[scopeKey];
	if (existing !== undefined) {
		if (existing.validity !== 'valid' || existing.rescanRequired) {
			return { cursors, advanced: false };
		}
		if (existing.cursor === cursor) return { cursors, advanced: false };
		if (unsettledOnly && existing.cursor !== null) return { cursors, advanced: false };
		return {
			cursors: {
				...cursors,
				[scopeKey]: { ...existing, cursor, updatedAtMs: nowMs },
			},
			advanced: true,
		};
	}
	const created: SyncCursorState = {
		scopeKey,
		scope: copyScope(scope),
		cursor,
		validity: 'valid',
		rescanRequired: false,
		resetReason: null,
		resetAtMs: null,
		rescanGeneration: 0,
		updatedAtMs: nowMs,
	};
	return {
		cursors: { ...cursors, [scopeKey]: created },
		advanced: true,
	};
}

function findOperation(state: ResumeState, operationId: string): ResumeOperationRecord | undefined {
	return state.operations.find((operation) => operation.id === operationId);
}

// ── enqueue ─────────────────────────────────────────────────────────────────

/**
 * Add one outbound operation. It starts `retryable` and immediately eligible
 * (attempts 0), with a stable idempotencyKey that is never regenerated.
 */
export function enqueueResumeOperation(
	state: ResumeState,
	operation: ResumeOperationInput | unknown,
	nowMs: number,
): ResumeMutation {
	if (!isResumeState(state)) return failMutation(state, 'invalid_state');
	if (!isValidClock(nowMs)) return failMutation(state, 'invalid_clock');
	if (!isRecord(operation)) return failMutation(state, 'invalid_operation');

	if (!isCanonicalToken(operation.id)) return failMutation(state, 'invalid_operation_id');
	const scope = canonicalScope(operation.scope);
	if (scope === null) return failMutation(state, 'invalid_scope');
	if (typeof operation.kind !== 'string' || !OPERATION_KINDS.has(operation.kind)) {
		return failMutation(state, 'invalid_operation_kind');
	}
	if (!isCanonicalToken(operation.idempotencyKey)) {
		return failMutation(state, 'invalid_idempotency_key');
	}
	const baseVersionRaw = operation.baseVersionId;
	let baseVersionId: number | null = null;
	if (baseVersionRaw !== undefined && baseVersionRaw !== null) {
		if (!isPositiveSafeInt(baseVersionRaw)) return failMutation(state, 'invalid_base_version');
		baseVersionId = baseVersionRaw;
	}
	const baseEtagRaw = operation.baseEtag;
	let baseEtag: string | null = null;
	if (baseEtagRaw !== undefined && baseEtagRaw !== null) {
		if (!isCanonicalToken(baseEtagRaw)) return failMutation(state, 'invalid_base_etag');
		baseEtag = baseEtagRaw;
	}
	if (state.operations.some((existing) => existing.id === operation.id)) {
		return failMutation(state, 'duplicate_operation_id');
	}
	if (state.operations.some((existing) => existing.idempotencyKey === operation.idempotencyKey)) {
		return failMutation(state, 'duplicate_idempotency_key');
	}
	const scopeKey = operationScopeKey(scope);
	if (scopeKey === null) return failMutation(state, 'invalid_scope');

	const record: ResumeOperationRecord = {
		sequence: state.nextSequence,
		id: operation.id,
		scope,
		scopeKey,
		kind: operation.kind as OperationKind,
		idempotencyKey: operation.idempotencyKey,
		baseVersionId,
		baseEtag,
		status: 'retryable',
		attempts: 0,
		totalAttempts: 0,
		verificationAttempts: 0,
		attemptSeq: 0,
		enqueuedAtMs: nowMs,
		updatedAtMs: nowMs,
		nextAttemptAtMs: nowMs,
		serverConfirmed: false,
		confirmedBy: null,
		receiptState: 'none',
		lastReason: null,
		lastHttpStatus: null,
		lastDispatched: false,
		retryAfterMs: null,
		reconciliation: null,
		blockedReason: null,
		conflictKind: null,
	};
	const nextState: ResumeState = {
		...state,
		operations: [...state.operations, record],
		nextSequence: state.nextSequence + 1,
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		affectedOperationIds: [record.id],
		operationId: record.id,
		previousStatus: null,
		status: 'retryable',
		serverConfirmed: false,
		cursorAdvanced: false,
		classification: null,
	};
}

// ── dispatch outcome ────────────────────────────────────────────────────────

/**
 * Apply a transport/HTTP observation for one currently `retryable`
 * operation. Any other status is rejected unchanged: in particular a
 * `pending_verification` operation can never receive another dispatch outcome
 * until an explicit reconciliation read resolves it.
 */
export function applyDispatchOutcome(
	state: ResumeState,
	request: DispatchOutcomeRequest | unknown,
	nowMs: number,
): ResumeMutation {
	if (!isResumeState(state)) return failMutation(state, 'invalid_state');
	if (!isValidClock(nowMs)) return failMutation(state, 'invalid_clock');
	if (!isRecord(request)) return failMutation(state, 'invalid_request');
	if (!isCanonicalToken(request.operationId)) return failMutation(state, 'invalid_operation_id');
	const operation = findOperation(state, request.operationId);
	if (operation === undefined) return failMutation(state, 'unknown_operation');

	if (operation.status === 'synced') return failMutation(state, 'operation_already_synced');
	if (operation.status === 'pending_verification') {
		return failMutation(state, 'operation_pending_verification');
	}
	if (operation.status === 'auth_required') return failMutation(state, 'operation_auth_required');
	if (operation.status === 'conflict') return failMutation(state, 'operation_conflict');
	if (operation.status === 'blocked') return failMutation(state, 'operation_blocked');
	if (operation.attempts >= state.policy.maxAttempts) {
		return failMutation(state, 'operation_retry_exhausted');
	}
	if (operation.nextAttemptAtMs === null || nowMs < operation.nextAttemptAtMs) {
		return failMutation(state, 'operation_not_due');
	}

	const classification = classifyDispatchObservation(request.observation, nowMs);
	const attempts = operation.attempts + 1;
	const attemptSeq = operation.attemptSeq + 1;
	const baseRecord: ResumeOperationRecord = {
		...operation,
		attempts,
		totalAttempts: operation.totalAttempts + 1,
		attemptSeq,
		updatedAtMs: nowMs,
		nextAttemptAtMs: null,
		serverConfirmed: false,
		confirmedBy: null,
		receiptState: 'none',
		lastReason: classification.reason,
		lastHttpStatus: classification.httpStatus,
		lastDispatched: classification.dispatched,
		retryAfterMs: classification.retryAfterMs,
		reconciliation: null,
		blockedReason: null,
		conflictKind: null,
	};

	let nextRecord: ResumeOperationRecord;
	let nextCursors = state.cursors;
	let cursorAdvanced = false;

	switch (classification.status) {
		case 'synced': {
			nextRecord = {
				...baseRecord,
				status: 'synced',
				serverConfirmed: true,
				confirmedBy: 'dispatch',
				receiptState: 'confirmed',
				lastReason: 'server_confirmed',
				retryAfterMs: null,
			};
			if (classification.cursor !== null) {
				const advanced = advanceScopeCursor(
					state.cursors,
					operation.scope,
					operation.scopeKey,
					classification.cursor,
					nowMs,
				);
				nextCursors = advanced.cursors;
				cursorAdvanced = advanced.advanced;
			}
			break;
		}
		case 'pending_verification': {
			nextRecord = {
				...baseRecord,
				status: 'pending_verification',
				receiptState: 'pending_verification',
			};
			break;
		}
		case 'retryable': {
			if (attempts >= state.policy.maxAttempts) {
				nextRecord = {
					...baseRecord,
					status: 'blocked',
					blockedReason: 'retry_exhausted',
				};
				break;
			}
			const delay = resolveRetryDelayMs(attempts, state.policy, classification.retryAfterMs);
			const nextAttemptAtMs = delay === null ? null : nowMs + delay;
			if (delay === null || nextAttemptAtMs === null || !Number.isSafeInteger(nextAttemptAtMs)) {
				nextRecord = {
					...baseRecord,
					status: 'blocked',
					blockedReason: 'fatal',
					lastReason: 'fatal',
				};
				break;
			}
			nextRecord = {
				...baseRecord,
				status: 'retryable',
				nextAttemptAtMs,
				retryAfterMs: classification.retryAfterMs,
			};
			break;
		}
		case 'auth_required': {
			nextRecord = {
				...baseRecord,
				status: 'auth_required',
				lastReason: 'auth_required',
				retryAfterMs: null,
			};
			break;
		}
		case 'conflict': {
			nextRecord = {
				...baseRecord,
				status: 'conflict',
				retryAfterMs: null,
				conflictKind: classification.conflictKind ?? 'version',
			};
			break;
		}
		case 'blocked': {
			nextRecord = {
				...baseRecord,
				status: 'blocked',
				blockedReason: classification.blockedReason ?? 'fatal',
			};
			break;
		}
	}

	const nextState: ResumeState = {
		...state,
		operations: replaceOperation(state.operations, nextRecord),
		cursors: nextCursors,
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		affectedOperationIds: [nextRecord.id],
		operationId: nextRecord.id,
		previousStatus: operation.status,
		status: nextRecord.status,
		serverConfirmed: nextRecord.serverConfirmed,
		cursorAdvanced,
		classification,
	};
}

// ── lost-receipt reconciliation ──────────────────────────────────────────────

/**
 * Apply a server-read verification outcome for a `pending_verification`
 * operation (before any retry dispatch):
 *   confirmed_present — server has the write: mark synced + advance cursor,
 *                       never re-send.
 *   confirmed_absent  — server lacks the write: eligible to retry with the
 *                       SAME idempotencyKey (respecting the max-attempts cap).
 *   unknown           — stay pending_verification, no duplicate dispatch.
 */
export function applyReceiptVerification(
	state: ResumeState,
	request: ReceiptVerificationRequest | unknown,
	nowMs: number,
): ResumeMutation {
	if (!isResumeState(state)) return failMutation(state, 'invalid_state');
	if (!isValidClock(nowMs)) return failMutation(state, 'invalid_clock');
	if (!isRecord(request)) return failMutation(state, 'invalid_request');
	if (!isCanonicalToken(request.operationId)) return failMutation(state, 'invalid_operation_id');
	if (typeof request.outcome !== 'string' || !RECEIPT_VERIFICATION_SET.has(request.outcome)) {
		return failMutation(state, 'invalid_verification_outcome');
	}
	const outcome = request.outcome as ReceiptVerification;
	const cursorRaw = request.cursor;
	let cursor: string | null = null;
	if (cursorRaw !== undefined && cursorRaw !== null) {
		if (!isCanonicalCursor(cursorRaw)) return failMutation(state, 'invalid_cursor');
		cursor = cursorRaw;
	}
	const operation = findOperation(state, request.operationId);
	if (operation === undefined) return failMutation(state, 'unknown_operation');

	if (operation.status === 'synced') {
		if (outcome !== 'confirmed_present') return failMutation(state, 'operation_already_synced');
		// Idempotent repeat confirmation: optionally fill a still-unsettled
		// valid cursor, but never overwrite a settled cursor, re-send, or
		// alter confirmation provenance.
		let nextCursors = state.cursors;
		let cursorAdvanced = false;
		if (cursor !== null) {
			const advanced = advanceScopeCursor(
				state.cursors,
				operation.scope,
				operation.scopeKey,
				cursor,
				nowMs,
				true,
			);
			nextCursors = advanced.cursors;
			cursorAdvanced = advanced.advanced;
		}
		const nextState: ResumeState =
			nextCursors === state.cursors ? state : { ...state, cursors: nextCursors };
		return {
			ok: true,
			error: null,
			state: nextState,
			affectedOperationIds: [operation.id],
			operationId: operation.id,
			previousStatus: 'synced',
			status: 'synced',
			serverConfirmed: true,
			cursorAdvanced,
			classification: null,
		};
	}
	if (operation.status !== 'pending_verification') {
		return failMutation(state, 'operation_not_pending_verification');
	}

	// Bind the verification result to the active pending attempt. A delayed
	// response from an earlier attempt must never resolve (or authorize a
	// resend for) a later attempt that has not been verified.
	const rawAttemptSeq = request.attemptSeq;
	if (rawAttemptSeq === undefined || rawAttemptSeq === null) {
		return failMutation(state, 'missing_attempt_binding');
	}
	if (!isPositiveSafeInt(rawAttemptSeq)) {
		return failMutation(state, 'invalid_attempt_binding');
	}
	if (rawAttemptSeq !== operation.attemptSeq) {
		return failMutation(state, 'attempt_binding_mismatch');
	}

	const reconciliation: ReceiptReconciliationRecord = {
		outcome,
		atMs: nowMs,
		cursor,
		previousStatus: 'pending_verification',
		attemptSeq: operation.attemptSeq,
	};
	const baseRecord: ResumeOperationRecord = {
		...operation,
		verificationAttempts: operation.verificationAttempts + 1,
		updatedAtMs: nowMs,
		reconciliation,
	};

	let nextRecord: ResumeOperationRecord;
	let nextCursors = state.cursors;
	let cursorAdvanced = false;

	if (outcome === 'confirmed_present') {
		nextRecord = {
			...baseRecord,
			status: 'synced',
			serverConfirmed: true,
			confirmedBy: 'receipt_verification',
			receiptState: 'confirmed',
			lastReason: 'server_confirmed',
			nextAttemptAtMs: null,
			blockedReason: null,
			conflictKind: null,
			retryAfterMs: null,
		};
		if (cursor !== null) {
			const advanced = advanceScopeCursor(state.cursors, operation.scope, operation.scopeKey, cursor, nowMs);
			nextCursors = advanced.cursors;
			cursorAdvanced = advanced.advanced;
		}
	} else if (outcome === 'confirmed_absent') {
		if (operation.attempts >= state.policy.maxAttempts) {
			nextRecord = {
				...baseRecord,
				status: 'blocked',
				blockedReason: 'retry_exhausted',
				lastReason: operation.lastReason ?? 'retry_exhausted',
				nextAttemptAtMs: null,
				receiptState: 'confirmed_absent',
				serverConfirmed: false,
				confirmedBy: null,
				retryAfterMs: null,
			};
		} else {
			nextRecord = {
				...baseRecord,
				status: 'retryable',
				// Immediately eligible to re-dispatch with the SAME key; the
				// next failure schedules exponential backoff again.
				nextAttemptAtMs: nowMs,
				receiptState: 'confirmed_absent',
				serverConfirmed: false,
				confirmedBy: null,
				blockedReason: null,
				conflictKind: null,
				retryAfterMs: null,
			};
		}
	} else {
		nextRecord = {
			...baseRecord,
			status: 'pending_verification',
			receiptState: 'pending_verification',
			lastReason: operation.lastReason ?? 'unknown_outcome',
			nextAttemptAtMs: null,
			serverConfirmed: false,
			confirmedBy: null,
			blockedReason: null,
			conflictKind: null,
			retryAfterMs: null,
		};
	}

	const nextState: ResumeState = {
		...state,
		operations: replaceOperation(state.operations, nextRecord),
		cursors: nextCursors,
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		affectedOperationIds: [nextRecord.id],
		operationId: nextRecord.id,
		previousStatus: operation.status,
		status: nextRecord.status,
		serverConfirmed: nextRecord.serverConfirmed,
		cursorAdvanced,
		classification: null,
	};
}

// ── invalid/expired cursor recovery ─────────────────────────────────────────

function failedCursorResult(state: ResumeState, nowMs: number, error: string): CursorRecoveryResult {
	const usable = isResumeState(state);
	const validClock = isValidClock(nowMs);
	return {
		ok: false,
		error,
		state,
		rescan: null,
		completedRescan: null,
		resumeEntries: usable && validClock ? listResumeEntries(state, nowMs) : [],
		preservedOperationIds: usable ? state.operations.map((operation) => operation.id) : [],
		droppedOperationIds: [],
		affectedCursorKey: null,
	};
}

/**
 * Record an invalid/expired cursor for one scope. Every operation in every
 * status is preserved byte-for-byte (nothing is dropped or rewritten); a
 * deterministic rescan plan is returned plus in-place resume entries for all
 * unconfirmed operations so the member can see and resume them after the
 * rescan completes.
 */
export function invalidateSyncCursor(
	state: ResumeState,
	request: CursorInvalidationRequest | unknown,
	nowMs: number,
): CursorRecoveryResult {
	if (!isResumeState(state)) return failedCursorResult(state, nowMs, 'invalid_state');
	if (!isValidClock(nowMs)) return failedCursorResult(state, nowMs, 'invalid_clock');
	if (!isRecord(request)) return failedCursorResult(state, nowMs, 'invalid_request');
	const scope = canonicalScope(request.scope);
	if (scope === null) return failedCursorResult(state, nowMs, 'invalid_scope');
	if (typeof request.reason !== 'string' || !CURSOR_RESET_REASON_SET.has(request.reason)) {
		return failedCursorResult(state, nowMs, 'invalid_cursor_reset_reason');
	}
	const reason = request.reason as CursorResetReason;
	const scopeKey = operationScopeKey(scope);
	if (scopeKey === null) return failedCursorResult(state, nowMs, 'invalid_scope');

	const existing = state.cursors[scopeKey];
	const previousCursor = existing?.cursor ?? null;
	const generation = (existing?.rescanGeneration ?? 0) + 1;
	const nextCursorState: SyncCursorState = {
		scopeKey,
		scope,
		cursor: previousCursor,
		validity: reason,
		rescanRequired: true,
		resetReason: reason,
		resetAtMs: nowMs,
		rescanGeneration: generation,
		updatedAtMs: nowMs,
	};
	const nextState: ResumeState = {
		...state,
		// Operations are intentionally the exact same array/records: a cursor
		// reset can never drop or rewrite queued/unconfirmed work.
		operations: state.operations,
		cursors: { ...state.cursors, [scopeKey]: nextCursorState },
	};
	const rescan: RescanPlan = {
		scope: copyScope(scope),
		scopeKey,
		reason,
		previousCursor,
		generation,
		rescanRequired: true,
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		rescan,
		completedRescan: null,
		resumeEntries: listResumeEntries(nextState, nowMs),
		preservedOperationIds: nextState.operations.map((operation) => operation.id),
		droppedOperationIds: [],
		affectedCursorKey: scopeKey,
	};
}

/**
 * Finish a rescan for a scope with the fresh snapshot cursor. Operations are
 * preserved untouched. The scope must currently be awaiting a rescan and the
 * request must carry that exact `rescanGeneration`; a missing/empty/malformed
 * cursor, an unrequested completion, or a stale generation is rejected without
 * mutating the cursor (fail closed, so a late rescan can never overwrite a
 * newer cursor reset).
 */
export function completeCursorRescan(
	state: ResumeState,
	request: CursorRescanCompletionRequest | unknown,
	nowMs: number,
): CursorRecoveryResult {
	if (!isResumeState(state)) return failedCursorResult(state, nowMs, 'invalid_state');
	if (!isValidClock(nowMs)) return failedCursorResult(state, nowMs, 'invalid_clock');
	if (!isRecord(request)) return failedCursorResult(state, nowMs, 'invalid_request');
	const scope = canonicalScope(request.scope);
	if (scope === null) return failedCursorResult(state, nowMs, 'invalid_scope');
	if (!isCanonicalCursor(request.cursor)) return failedCursorResult(state, nowMs, 'invalid_cursor');
	const cursor = request.cursor;
	const generation = request.generation;
	if (!isPositiveSafeInt(generation)) {
		return failedCursorResult(state, nowMs, 'invalid_rescan_generation');
	}
	const scopeKey = operationScopeKey(scope);
	if (scopeKey === null) return failedCursorResult(state, nowMs, 'invalid_scope');

	const existing = state.cursors[scopeKey];
	if (existing === undefined || existing.rescanRequired !== true) {
		return failedCursorResult(state, nowMs, 'rescan_not_required');
	}
	if (generation !== existing.rescanGeneration) {
		return failedCursorResult(state, nowMs, 'rescan_generation_mismatch');
	}
	const nextCursorState: SyncCursorState = {
		scopeKey,
		scope,
		cursor,
		validity: 'valid',
		rescanRequired: false,
		resetReason: existing.resetReason,
		resetAtMs: existing.resetAtMs,
		rescanGeneration: existing.rescanGeneration,
		updatedAtMs: nowMs,
	};
	const nextState: ResumeState = {
		...state,
		operations: state.operations,
		cursors: { ...state.cursors, [scopeKey]: nextCursorState },
	};
	const completedRescan: CompletedRescan = {
		scope: copyScope(scope),
		scopeKey,
		cursor,
		generation,
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		rescan: null,
		completedRescan,
		resumeEntries: listResumeEntries(nextState, nowMs),
		preservedOperationIds: nextState.operations.map((operation) => operation.id),
		droppedOperationIds: [],
		affectedCursorKey: scopeKey,
	};
}

/** Read the cursor state for a scope (defensive copy), or null. */
export function getSyncCursor(state: ResumeState, scope: OperationScope | unknown): SyncCursorState | null {
	if (!isResumeState(state)) return null;
	const canonical = canonicalScope(scope);
	if (canonical === null) return null;
	const scopeKey = operationScopeKey(canonical);
	if (scopeKey === null) return null;
	const cursor = state.cursors[scopeKey];
	if (cursor === undefined) return null;
	return { ...cursor, scope: copyScope(cursor.scope) };
}

// ── resume entries and deterministic action planning ────────────────────────

/**
 * Surface in-place resume entries for every unconfirmed operation, in
 * deterministic enqueue order. Synced operations are omitted from this view
 * but remain in the state ledger.
 */
export function listResumeEntries(state: ResumeState, nowMs: number): ResumeEntry[] {
	if (!isResumeState(state)) return [];
	const clockValid = isValidClock(nowMs);
	const entries: ResumeEntry[] = [];
	for (const operation of orderedOperations(state)) {
		if (operation.status === 'synced') continue;
		const status: UnconfirmedStatus = operation.status;
		const cursorState = state.cursors[operation.scopeKey];
		const awaitingCursorRescan = cursorState?.rescanRequired === true;
		const waitMs =
			clockValid && operation.nextAttemptAtMs !== null ? Math.max(0, operation.nextAttemptAtMs - nowMs) : null;
		const due = clockValid && operation.nextAttemptAtMs !== null && nowMs >= operation.nextAttemptAtMs;
		const attemptsRemaining = Math.max(0, state.policy.maxAttempts - operation.attempts);
		const dispatchable =
			status === 'retryable' && attemptsRemaining > 0 && due && !awaitingCursorRescan;
		entries.push({
			operationId: operation.id,
			scope: copyScope(operation.scope),
			scopeKey: operation.scopeKey,
			objectId: operation.scope.objectId,
			kind: operation.kind,
			idempotencyKey: operation.idempotencyKey,
			sequence: operation.sequence,
			status,
			attempts: operation.attempts,
			attemptsRemaining,
			totalAttempts: operation.totalAttempts,
			attemptSeq: operation.attemptSeq,
			nextAttemptAtMs: operation.nextAttemptAtMs,
			waitMs,
			dispatchable,
			requiresVerification: status === 'pending_verification',
			requiresAuth: status === 'auth_required',
			hasConflict: status === 'conflict',
			blocked: status === 'blocked',
			blockedReason: operation.blockedReason,
			reason: operation.lastReason,
			lastHttpStatus: operation.lastHttpStatus,
			lastDispatched: operation.lastDispatched,
			serverConfirmed: false,
			awaitingCursorRescan,
			enqueuedAtMs: operation.enqueuedAtMs,
			updatedAtMs: operation.updatedAtMs,
			reconciliation: copyReconciliation(operation.reconciliation),
		});
	}
	return entries;
}

/**
 * Plan the next deterministic action:
 *   1. reconcile any `pending_verification` operation (server read, never a
 *      re-send),
 *   2. rescan any scope whose cursor was invalidated/expired,
 *   3. dispatch the earliest due `retryable` operation with the SAME
 *      idempotencyKey it was enqueued with.
 */
export function planNextResumeAction(state: ResumeState, nowMs: number): ResumeAction {
	if (!isResumeState(state)) return { kind: 'none', reason: 'invalid_state' };
	if (!isValidClock(nowMs)) return { kind: 'none', reason: 'invalid_clock' };
	const operations = orderedOperations(state);
	for (const operation of operations) {
		if (operation.status === 'pending_verification') {
			return {
				kind: 'verify_receipt',
				operationId: operation.id,
				idempotencyKey: operation.idempotencyKey,
				scope: copyScope(operation.scope),
				scopeKey: operation.scopeKey,
				sequence: operation.sequence,
				attemptSeq: operation.attemptSeq,
			};
		}
	}
	const rescanCursors = Object.values(state.cursors)
		.filter((cursor) => cursor.rescanRequired)
		.sort((a, b) => compareText(a.scopeKey, b.scopeKey));
	const rescan = rescanCursors[0];
	if (rescan !== undefined) {
		return {
			kind: 'rescan_cursor',
			scope: copyScope(rescan.scope),
			scopeKey: rescan.scopeKey,
			generation: rescan.rescanGeneration,
			reason: rescan.resetReason ?? 'unknown',
		};
	}
	for (const operation of operations) {
		if (operation.status !== 'retryable') continue;
		if (operation.attempts >= state.policy.maxAttempts) continue;
		if (operation.nextAttemptAtMs === null || nowMs < operation.nextAttemptAtMs) continue;
		return {
			kind: 'dispatch',
			operationId: operation.id,
			idempotencyKey: operation.idempotencyKey,
			scope: copyScope(operation.scope),
			scopeKey: operation.scopeKey,
			sequence: operation.sequence,
			attempt: operation.attempts + 1,
		};
	}
	if (operations.length === 0) return { kind: 'none', reason: 'empty' };
	if (operations.some((operation) => operation.status === 'retryable')) {
		return { kind: 'none', reason: 'waiting_for_retry' };
	}
	if (operations.some((operation) => operation.status !== 'synced')) {
		return { kind: 'none', reason: 'waiting_for_user' };
	}
	return { kind: 'none', reason: 'empty' };
}

// ── explicit user-driven recovery controls ──────────────────────────────────

/** Re-authentication completed: matching `auth_required` operations become
 *  retryable again with the SAME idempotencyKey and a fresh retry budget. */
export function markAuthRestored(
	state: ResumeState,
	request: AuthRestoreRequest | null | undefined,
	nowMs: number,
): ResumeMutation {
	if (!isResumeState(state)) return failMutation(state, 'invalid_state');
	if (!isValidClock(nowMs)) return failMutation(state, 'invalid_clock');
	let operationId: string | null = null;
	let scopeKey: string | null = null;
	if (request !== undefined && request !== null) {
		if (!isRecord(request)) return failMutation(state, 'invalid_request');
		const rawOperationId = request.operationId;
		if (rawOperationId !== undefined && rawOperationId !== null) {
			if (!isCanonicalToken(rawOperationId)) return failMutation(state, 'invalid_operation_id');
			operationId = rawOperationId;
		}
		const rawScope = request.scope;
		if (rawScope !== undefined && rawScope !== null) {
			const scope = canonicalScope(rawScope);
			if (scope === null) return failMutation(state, 'invalid_scope');
			scopeKey = operationScopeKey(scope);
			if (scopeKey === null) return failMutation(state, 'invalid_scope');
		}
	}
	let targets: ResumeOperationRecord[];
	if (operationId !== null) {
		const target = findOperation(state, operationId);
		if (target === undefined) return failMutation(state, 'unknown_operation');
		if (scopeKey !== null && target.scopeKey !== scopeKey) {
			return failMutation(state, 'operation_scope_mismatch');
		}
		if (target.status !== 'auth_required') return failMutation(state, 'operation_not_auth_required');
		targets = [target];
	} else {
		targets = orderedOperations(state).filter(
			(operation) =>
				operation.status === 'auth_required' && (scopeKey === null || operation.scopeKey === scopeKey),
		);
		if (targets.length === 0) return failMutation(state, 'no_matching_auth_required_operation');
	}
	const affectedIds = targets.map((target) => target.id);
	const targetSet = new Set(affectedIds);
	const operations = state.operations.map((operation) => {
		if (!targetSet.has(operation.id)) return operation;
		return {
			...operation,
			status: 'retryable' as const,
			attempts: 0,
			nextAttemptAtMs: nowMs,
			lastReason: null,
			blockedReason: null,
			conflictKind: null,
			serverConfirmed: false,
			confirmedBy: null,
			receiptState: 'none' as const,
			retryAfterMs: null,
			updatedAtMs: nowMs,
		};
	});
	const nextState: ResumeState = { ...state, operations };
	const single = affectedIds.length === 1;
	return {
		ok: true,
		error: null,
		state: nextState,
		affectedOperationIds: affectedIds,
		operationId: single ? (affectedIds[0] ?? null) : null,
		previousStatus: single ? 'auth_required' : null,
		status: single ? 'retryable' : null,
		serverConfirmed: false,
		cursorAdvanced: false,
		classification: null,
	};
}

/** Explicit conflict resolution: rebase onto a new base version/ETag (when
 *  supplied) and make the operation retryable with the SAME idempotencyKey. */
export function resolveConflict(
	state: ResumeState,
	request: ConflictResolutionRequest | unknown,
	nowMs: number,
): ResumeMutation {
	if (!isResumeState(state)) return failMutation(state, 'invalid_state');
	if (!isValidClock(nowMs)) return failMutation(state, 'invalid_clock');
	if (!isRecord(request)) return failMutation(state, 'invalid_request');
	if (!isCanonicalToken(request.operationId)) return failMutation(state, 'invalid_operation_id');
	const operation = findOperation(state, request.operationId);
	if (operation === undefined) return failMutation(state, 'unknown_operation');
	if (operation.status !== 'conflict') return failMutation(state, 'operation_not_in_conflict');

	let baseVersionId = operation.baseVersionId;
	const rawBaseVersion = request.baseVersionId;
	if (rawBaseVersion !== undefined) {
		if (rawBaseVersion === null) baseVersionId = null;
		else if (isPositiveSafeInt(rawBaseVersion)) baseVersionId = rawBaseVersion;
		else return failMutation(state, 'invalid_base_version');
	}
	let baseEtag = operation.baseEtag;
	const rawBaseEtag = request.baseEtag;
	if (rawBaseEtag !== undefined) {
		if (rawBaseEtag === null) baseEtag = null;
		else if (isCanonicalToken(rawBaseEtag)) baseEtag = rawBaseEtag;
		else return failMutation(state, 'invalid_base_etag');
	}

	const nextRecord: ResumeOperationRecord = {
		...operation,
		baseVersionId,
		baseEtag,
		status: 'retryable',
		attempts: 0,
		nextAttemptAtMs: nowMs,
		lastReason: null,
		blockedReason: null,
		conflictKind: null,
		serverConfirmed: false,
		confirmedBy: null,
		receiptState: 'none',
		retryAfterMs: null,
		updatedAtMs: nowMs,
	};
	const nextState: ResumeState = {
		...state,
		operations: replaceOperation(state.operations, nextRecord),
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		affectedOperationIds: [nextRecord.id],
		operationId: nextRecord.id,
		previousStatus: 'conflict',
		status: 'retryable',
		serverConfirmed: false,
		cursorAdvanced: false,
		classification: null,
	};
}

/** Manual retry for a retry-exhausted or disk-full blocked operation (for
 *  example after freeing storage). Fatal/malformed blocks stay refused. */
export function retryBlockedOperation(
	state: ResumeState,
	request: BlockedRetryRequest | unknown,
	nowMs: number,
): ResumeMutation {
	if (!isResumeState(state)) return failMutation(state, 'invalid_state');
	if (!isValidClock(nowMs)) return failMutation(state, 'invalid_clock');
	if (!isRecord(request)) return failMutation(state, 'invalid_request');
	if (!isCanonicalToken(request.operationId)) return failMutation(state, 'invalid_operation_id');
	const operation = findOperation(state, request.operationId);
	if (operation === undefined) return failMutation(state, 'unknown_operation');
	if (operation.status !== 'blocked') return failMutation(state, 'operation_not_blocked');
	if (operation.blockedReason !== 'retry_exhausted' && operation.blockedReason !== 'disk_full') {
		return failMutation(state, 'operation_not_manually_retryable');
	}
	const nextRecord: ResumeOperationRecord = {
		...operation,
		status: 'retryable',
		attempts: 0,
		nextAttemptAtMs: nowMs,
		lastReason: null,
		blockedReason: null,
		conflictKind: null,
		serverConfirmed: false,
		confirmedBy: null,
		receiptState: 'none',
		retryAfterMs: null,
		updatedAtMs: nowMs,
	};
	const nextState: ResumeState = {
		...state,
		operations: replaceOperation(state.operations, nextRecord),
	};
	return {
		ok: true,
		error: null,
		state: nextState,
		affectedOperationIds: [nextRecord.id],
		operationId: nextRecord.id,
		previousStatus: 'blocked',
		status: 'retryable',
		serverConfirmed: false,
		cursorAdvanced: false,
		classification: null,
	};
}
