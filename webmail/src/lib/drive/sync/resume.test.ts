// @vitest-environment node
// Synthetic unit + deterministic property-style tests for the offline
// retry/throttle/lost-receipt reconciliation and cursor-recovery state machine
// (#1040). Every clock value is injected; no timers, network, filesystem or
// production state are touched.
import { describe, expect, it } from 'vitest';
import {
	DEFAULT_RETRY_POLICY,
	OPERATION_STATUSES,
	RESUME_STATE_SCHEMA,
	applyDispatchOutcome,
	applyReceiptVerification,
	canonicalScope,
	classifyDispatchObservation,
	completeCursorRescan,
	computeBackoffDelayMs,
	createResumeState,
	enqueueResumeOperation,
	getSyncCursor,
	invalidateSyncCursor,
	listResumeEntries,
	markAuthRestored,
	normalizeRetryPolicy,
	operationScopeKey,
	parseRetryAfterMs,
	planNextResumeAction,
	resolveConflict,
	resolveRetryDelayMs,
	retryBlockedOperation,
	type AuthRestoreRequest,
	type CreateResumeStateOptions,
	type DispatchClassification,
	type DispatchObservation,
	type OperationScope,
	type ReceiptVerification,
	type ResumeMutation,
	type ResumeOperationInput,
	type ResumeOperationRecord,
	type ResumeState,
	type RetryPolicy,
	type SyncCursorState,
} from './resume.js';

const T0 = 1_700_000_000_000;
const SCOPE_A: OperationScope = {
	source: 'https://drive.example.test',
	accountId: '41',
	spaceId: '7',
	objectId: '9001',
};
const SCOPE_B: OperationScope = {
	source: 'https://drive.example.test',
	accountId: '41',
	spaceId: '7',
	objectId: '9002',
};
const SCOPE_OTHER_ACCOUNT: OperationScope = {
	source: 'https://drive.example.test',
	accountId: '42',
	spaceId: '7',
	objectId: '9001',
};
const SCOPE_OTHER_SPACE: OperationScope = {
	source: 'https://drive.example.test',
	accountId: '41',
	spaceId: '8',
	objectId: '9001',
};
const SCOPE_OTHER_SOURCE: OperationScope = {
	source: 'https://drive-2.example.test',
	accountId: '41',
	spaceId: '7',
	objectId: '9001',
};

function makeState(
	options: CreateResumeStateOptions | null | undefined = undefined,
): ResumeState {
	const state = createResumeState(options);
	if (state === null) throw new Error('test helper: createResumeState returned null');
	return state;
}

function makeOp(index: number, overrides: Partial<ResumeOperationInput> = {}): ResumeOperationInput {
	return {
		id: `op-${index}`,
		scope: SCOPE_A,
		kind: 'upsert',
		idempotencyKey: `key-${index}`,
		...overrides,
	};
}

function addOp(
	state: ResumeState,
	index: number,
	overrides: Partial<ResumeOperationInput> = {},
	nowMs = T0,
): { state: ResumeState; mutation: ResumeMutation } {
	const mutation = enqueueResumeOperation(state, makeOp(index, overrides), nowMs);
	expect(mutation.ok).toBe(true);
	expect(mutation.error).toBeNull();
	return { state: mutation.state, mutation };
}

function okMutation(result: ResumeMutation): ResumeMutation {
	expect(result.ok).toBe(true);
	expect(result.error).toBeNull();
	return result;
}

function failedMutation(result: ResumeMutation): ResumeMutation {
	expect(result.ok).toBe(false);
	expect(result.error).not.toBeNull();
	return result;
}

function recordOf(state: ResumeState, id: string): ResumeOperationRecord {
	const record = state.operations.find((operation) => operation.id === id);
	if (record === undefined) throw new Error(`test helper: missing operation ${id}`);
	return record;
}

function cursorOf(state: ResumeState, scope: OperationScope = SCOPE_A): SyncCursorState | null {
	return getSyncCursor(state, scope);
}

function dispatch(
	state: ResumeState,
	operationId: string,
	observation: DispatchObservation | unknown,
	nowMs = T0,
): { state: ResumeState; mutation: ResumeMutation } {
	const mutation = applyDispatchOutcome(state, { operationId, observation }, nowMs);
	expect(mutation.ok).toBe(true);
	expect(mutation.error).toBeNull();
	return { state: mutation.state, mutation };
}

function verify(
	state: ResumeState,
	operationId: string,
	outcome: ReceiptVerification,
	cursor: string | null = null,
	nowMs = T0,
): { state: ResumeState; mutation: ResumeMutation } {
	const record = recordOf(state, operationId);
	const mutation = applyReceiptVerification(
		state,
		{ operationId, outcome, cursor, attemptSeq: record.attemptSeq },
		nowMs,
	);
	expect(mutation.ok).toBe(true);
	expect(mutation.error).toBeNull();
	return { state: mutation.state, mutation };
}

// ── deterministic PRNG for property sweep ───────────────────────────────────

function makeRng(seed: number): () => number {
	let state = seed >>> 0;
	return () => {
		state = (state + 0x6d2b79f5) >>> 0;
		let t = state;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

function pick<T>(rng: () => number, values: readonly T[]): T {
	if (values.length === 0) throw new Error('test helper: pick from empty list');
	const index = Math.floor(rng() * values.length);
	const value = values[index];
	if (value === undefined && !values.includes(undefined as T)) {
		throw new Error('test helper: pick returned undefined from non-undefined list');
	}
	return value as T;
}

// ── taxonomy & state construction ───────────────────────────────────────────

describe('resume taxonomy and state construction', () => {
	it('pins the exact six-status taxonomy', () => {
		expect(OPERATION_STATUSES).toEqual([
			'synced',
			'pending_verification',
			'auth_required',
			'retryable',
			'conflict',
			'blocked',
		]);
		expect(RESUME_STATE_SCHEMA).toBe('setjoin.drive.sync.resume/1');
		expect(DEFAULT_RETRY_POLICY).toEqual({ maxAttempts: 5, baseDelayMs: 1_000, maxDelayMs: 60_000 });
	});

	it('creates state with defaults, optional cursors, and rejects invalid policy/options', () => {
		const empty = makeState();
		expect(empty.schema).toBe(RESUME_STATE_SCHEMA);
		expect(empty.policy).toEqual(DEFAULT_RETRY_POLICY);
		expect(empty.operations).toEqual([]);
		expect(empty.cursors).toEqual({});
		expect(empty.nextSequence).toBe(1);

		const withCursor = makeState({
			policy: { maxAttempts: 2, baseDelayMs: 50, maxDelayMs: 200 },
			cursors: [{ scope: SCOPE_A, cursor: 'cursor-1' }],
		});
		expect(withCursor.policy).toEqual({ maxAttempts: 2, baseDelayMs: 50, maxDelayMs: 200 });
		const cursor = cursorOf(withCursor);
		expect(cursor).toEqual({
			scopeKey: operationScopeKey(SCOPE_A),
			scope: SCOPE_A,
			cursor: 'cursor-1',
			validity: 'valid',
			rescanRequired: false,
			resetReason: null,
			resetAtMs: null,
			rescanGeneration: 0,
			updatedAtMs: 0,
		});
		// Defensive copy: mutating the returned cursor cannot mutate state.
		if (cursor === null) throw new Error('expected cursor');
		cursor.cursor = 'mutated';
		expect(cursorOf(withCursor)?.cursor).toBe('cursor-1');

		expect(createResumeState(null)).not.toBeNull();
		expect(createResumeState(undefined)).not.toBeNull();
		expect(createResumeState('nope' as unknown as CreateResumeStateOptions)).toBeNull();
		expect(createResumeState([] as unknown as CreateResumeStateOptions)).toBeNull();
		expect(createResumeState({ policy: { maxAttempts: 0 } })).toBeNull();
		expect(createResumeState({ policy: { maxAttempts: -1 } })).toBeNull();
		expect(createResumeState({ policy: { maxAttempts: 1.5 } })).toBeNull();
		expect(createResumeState({ policy: { maxAttempts: 1001 } })).toBeNull();
		expect(createResumeState({ policy: { maxAttempts: '2' as unknown as number } })).toBeNull();
		expect(createResumeState({ policy: { baseDelayMs: 0 } })).toBeNull();
		expect(createResumeState({ policy: { baseDelayMs: 1.5 } })).toBeNull();
		expect(createResumeState({ policy: { baseDelayMs: 500, maxDelayMs: 499 } })).toBeNull();
		expect(createResumeState({ policy: 'bad' as unknown as RetryPolicy })).toBeNull();
		expect(createResumeState({ cursors: 'bad' as unknown as CreateResumeStateOptions['cursors'] })).toBeNull();
		expect(
			createResumeState({
				cursors: [{ scope: { ...SCOPE_A, objectId: '' }, cursor: 'c' }],
			}),
		).toBeNull();
		expect(
			createResumeState({
				cursors: [
					{ scope: SCOPE_A, cursor: 'c1' },
					{ scope: SCOPE_A, cursor: 'c2' },
				],
			}),
		).toBeNull();
		expect(createResumeState({ cursors: [{ scope: SCOPE_A, cursor: '' }] })).toBeNull();
		expect(
			createResumeState({ cursors: [{ scope: SCOPE_A, cursor: 7 as unknown as string }] }),
		).toBeNull();
	});

	it('canonicalizes scopes by source, account, space and object; every component is distinct', () => {
		expect(canonicalScope(SCOPE_A)).toEqual(SCOPE_A);
		expect(
			canonicalScope({ source: SCOPE_A.source, accountId: 41, spaceId: 7, objectId: 9001 }),
		).toEqual(SCOPE_A);
		expect(canonicalScope(null)).toBeNull();
		expect(canonicalScope([])).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, source: '' })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, source: ' has space' })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, accountId: 0 })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, accountId: -4 })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, accountId: 1.5 })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, spaceId: ' ' })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, spaceId: 'a\u0000b' })).toBeNull();
		expect(canonicalScope({ ...SCOPE_A, objectId: null })).toBeNull();
		expect(canonicalScope({ source: SCOPE_A.source, accountId: '41', spaceId: '7' })).toBeNull();

		const keys = [
			SCOPE_A,
			SCOPE_B,
			SCOPE_OTHER_ACCOUNT,
			SCOPE_OTHER_SPACE,
			SCOPE_OTHER_SOURCE,
		].map((scope) => operationScopeKey(scope));
		expect(keys.every((key) => typeof key === 'string')).toBe(true);
		expect(new Set(keys).size).toBe(keys.length);
		expect(operationScopeKey(SCOPE_A)).toBe(operationScopeKey({ ...SCOPE_A }));
		expect(operationScopeKey({ ...SCOPE_A, objectId: '' })).toBeNull();
		expect(operationScopeKey(null)).toBeNull();
		expect(getSyncCursor(makeState(), SCOPE_A)).toBeNull();
		expect(getSyncCursor(makeState(), null)).toBeNull();
	});
});

// ── policy, backoff, Retry-After ────────────────────────────────────────────

describe('retry policy, deterministic backoff and Retry-After parsing', () => {
	it('normalizes partial policies and rejects invalid values fail-closed', () => {
		expect(normalizeRetryPolicy()).toEqual(DEFAULT_RETRY_POLICY);
		expect(normalizeRetryPolicy(null)).toEqual(DEFAULT_RETRY_POLICY);
		expect(normalizeRetryPolicy({ maxAttempts: 3 })).toEqual({
			maxAttempts: 3,
			baseDelayMs: 1_000,
			maxDelayMs: 60_000,
		});
		expect(normalizeRetryPolicy({ baseDelayMs: 10, maxDelayMs: 10 })).toEqual({
			maxAttempts: 5,
			baseDelayMs: 10,
			maxDelayMs: 10,
		});
		expect(normalizeRetryPolicy({ maxAttempts: 0 })).toBeNull();
		expect(normalizeRetryPolicy({ maxAttempts: -1 })).toBeNull();
		expect(normalizeRetryPolicy({ maxAttempts: 2.5 })).toBeNull();
		expect(normalizeRetryPolicy({ maxAttempts: 1001 })).toBeNull();
		expect(normalizeRetryPolicy({ baseDelayMs: 0 })).toBeNull();
		expect(normalizeRetryPolicy({ baseDelayMs: -5 })).toBeNull();
		expect(normalizeRetryPolicy({ maxDelayMs: 999 })).toBeNull();
		expect(normalizeRetryPolicy({ maxDelayMs: Number.MAX_SAFE_INTEGER + 1 })).toBeNull();
		expect(normalizeRetryPolicy('x' as unknown as Partial<RetryPolicy>)).toBeNull();
	});

	it('computes deterministic capped exponential backoff', () => {
		const policy: RetryPolicy = { maxAttempts: 5, baseDelayMs: 250, maxDelayMs: 1_000 };
		expect(computeBackoffDelayMs(1, policy)).toBe(250);
		expect(computeBackoffDelayMs(2, policy)).toBe(500);
		expect(computeBackoffDelayMs(3, policy)).toBe(1_000);
		expect(computeBackoffDelayMs(4, policy)).toBe(1_000);
		expect(computeBackoffDelayMs(100, policy)).toBe(1_000);
		expect(computeBackoffDelayMs(0, policy)).toBeNull();
		expect(computeBackoffDelayMs(-1, policy)).toBeNull();
		expect(computeBackoffDelayMs(1.5, policy)).toBeNull();
		expect(computeBackoffDelayMs(Number.NaN, policy)).toBeNull();
		expect(computeBackoffDelayMs(1, { baseDelayMs: 10, maxDelayMs: 5 })).toBeNull();
		// Deterministic across repeated calls; large attempt caps without overflow.
		expect(computeBackoffDelayMs(2, policy)).toBe(computeBackoffDelayMs(2, policy));
		expect(
			computeBackoffDelayMs(60, { maxAttempts: 100, baseDelayMs: 1, maxDelayMs: 1_000_000_000 }),
		).toBe(1_000_000_000);
	});

	it('resolves retry delay as max(backoff, valid Retry-After) and ignores invalid values', () => {
		const policy: RetryPolicy = { maxAttempts: 5, baseDelayMs: 100, maxDelayMs: 1_000 };
		expect(resolveRetryDelayMs(1, policy, null)).toBe(100);
		expect(resolveRetryDelayMs(2, policy, null)).toBe(200);
		expect(resolveRetryDelayMs(1, policy, 5_000)).toBe(5_000);
		expect(resolveRetryDelayMs(2, policy, 150)).toBe(200);
		expect(resolveRetryDelayMs(1, policy, 0)).toBe(100);
		expect(resolveRetryDelayMs(1, policy, -1)).toBe(100);
		expect(resolveRetryDelayMs(1, policy, 1.5)).toBe(100);
		expect(resolveRetryDelayMs(1, policy, Number.POSITIVE_INFINITY)).toBe(100);
		expect(resolveRetryDelayMs(0, policy, 5_000)).toBeNull();
		expect(resolveRetryDelayMs(1, { baseDelayMs: 10, maxDelayMs: 5 }, 0)).toBeNull();
	});

	it('parses delay-seconds and IMF-fixdate Retry-After values deterministically', () => {
		expect(parseRetryAfterMs(0, T0)).toBe(0);
		expect(parseRetryAfterMs(5, T0)).toBe(5_000);
		expect(parseRetryAfterMs('0', T0)).toBe(0);
		expect(parseRetryAfterMs('5', T0)).toBe(5_000);
		expect(parseRetryAfterMs('0005', T0)).toBe(5_000);
		expect(parseRetryAfterMs(' \t 7 \t ', T0)).toBe(7_000);

		const now = Date.UTC(2015, 9, 21, 7, 27, 0);
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 GMT', now)).toBe(60_000);
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:26:00 GMT', now)).toBe(0); // in the past
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:27:00 GMT', now)).toBe(0);
		expect(parseRetryAfterMs('Sat, 29 Feb 2020 00:00:00 GMT', Date.UTC(2020, 1, 28, 23, 59, 0))).toBe(
			60_000,
		);
		// Independent of the host timezone / locale: the same UTC instant is used.
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 GMT', now)).toBe(
			Date.UTC(2015, 9, 21, 7, 28, 0) - now,
		);

		// Malformed / unsafe values fail closed.
		expect(parseRetryAfterMs(-1, T0)).toBeNull();
		expect(parseRetryAfterMs(1.5, T0)).toBeNull();
		expect(parseRetryAfterMs(Number.NaN, T0)).toBeNull();
		expect(parseRetryAfterMs(Number.POSITIVE_INFINITY, T0)).toBeNull();
		expect(parseRetryAfterMs(Number.MAX_SAFE_INTEGER, T0)).toBeNull();
		expect(parseRetryAfterMs('', T0)).toBeNull();
		expect(parseRetryAfterMs('   ', T0)).toBeNull();
		expect(parseRetryAfterMs('-5', T0)).toBeNull();
		expect(parseRetryAfterMs('+5', T0)).toBeNull();
		expect(parseRetryAfterMs('5.5', T0)).toBeNull();
		expect(parseRetryAfterMs('1e3', T0)).toBeNull();
		expect(parseRetryAfterMs('9999999999999999999999', T0)).toBeNull();
		expect(parseRetryAfterMs('Thu, 21 Oct 2015 07:28:00 GMT', now)).toBeNull(); // wrong weekday
		expect(parseRetryAfterMs('Wed, 30 Feb 2015 07:28:00 GMT', now)).toBeNull(); // invalid date
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 24:00:00 GMT', now)).toBeNull(); // invalid hour
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:60:00 GMT', now)).toBeNull(); // invalid minute
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:60 GMT', now)).toBeNull(); // invalid second
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 UTC', now)).toBeNull();
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 +0000', now)).toBeNull();
		expect(parseRetryAfterMs('Wednesday, 21-Oct-15 07:28:00 GMT', now)).toBeNull();
		expect(parseRetryAfterMs('Wed, 21 Oct 1969 07:28:00 GMT', now)).toBeNull();
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 GMT', -1)).toBeNull();
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 GMT', 1.5)).toBeNull();
		expect(parseRetryAfterMs('Wed, 21 Oct 2015 07:28:00 GMT', Number.NaN)).toBeNull();
		expect(parseRetryAfterMs(null, T0)).toBeNull();
		expect(parseRetryAfterMs(undefined, T0)).toBeNull();
		expect(parseRetryAfterMs({}, T0)).toBeNull();
		expect(parseRetryAfterMs([], T0)).toBeNull();
		expect(parseRetryAfterMs(true, T0)).toBeNull();
	});
});

// ── dispatch observation classification ─────────────────────────────────────

describe('dispatch classification is exhaustive and fail-closed', () => {
	it('never reports synced without explicit server confirmation and dispatch on a 2xx response', () => {
		for (let status = 100; status <= 599; status++) {
			for (const dispatchedRaw of [false, true]) {
				for (const serverConfirmed of [false, true]) {
					const result = classifyDispatchObservation(
						{ status, dispatched: dispatchedRaw, serverConfirmed, cursor: 'c-1' },
						T0,
					);
					expect(OPERATION_STATUSES).toContain(result.status);
					// Explicit pre-dispatch is honored even when a status is present.
					expect(result.dispatched).toBe(dispatchedRaw);
					const isConfirmed2xx =
						status >= 200 && status <= 299 && serverConfirmed && dispatchedRaw;
					if (isConfirmed2xx) {
						expect(result.status).toBe('synced');
						expect(result.reason).toBe('server_confirmed');
						expect(result.serverConfirmed).toBe(true);
						expect(result.cursor).toBe('c-1');
					} else {
						expect(result.status).not.toBe('synced');
						expect(result.serverConfirmed).toBe(false);
					}

					if (status === 401 || status === 403) {
						expect(result.status).toBe('auth_required');
						expect(result.reason).toBe('auth_required');
					} else if (status === 409) {
						expect(result.status).toBe('conflict');
						expect(result.conflictKind).toBe('version');
					} else if (status === 412) {
						expect(result.status).toBe('conflict');
						expect(result.conflictKind).toBe('etag');
					} else if (status === 429) {
						expect(result.status).toBe('retryable');
						expect(result.reason).toBe('throttled');
					} else if (status === 507) {
						expect(result.status).toBe('blocked');
						expect(result.blockedReason).toBe('disk_full');
					} else if (status >= 200 && status <= 299) {
						if (!isConfirmed2xx) {
							expect(result.status).toBe('pending_verification');
							expect(result.reason).toBe('unconfirmed_success');
						}
					} else if (status === 408) {
						expect(result.status).toBe('pending_verification');
						expect(result.reason).toBe('ambiguous_timeout');
					} else if (status >= 500 && status <= 599) {
						expect(result.status).toBe('pending_verification');
						expect(result.reason).toBe('server_error_after_dispatch');
					} else {
						expect(result.status).toBe('blocked');
						expect(result.reason).toBe('fatal');
						expect(result.blockedReason).toBe('fatal');
					}
				}
			}
		}
	});

	it('classifies explicit confirmed success, cursors, and contradictory success flags', () => {
		const confirmed = classifyDispatchObservation(
			{ status: 201, dispatched: true, serverConfirmed: true, cursor: 'cursor-z' },
			T0,
		);
		expect(confirmed).toMatchObject({
			status: 'synced',
			reason: 'server_confirmed',
			dispatched: true,
			serverConfirmed: true,
			retryAfterMs: null,
			blockedReason: null,
			conflictKind: null,
			httpStatus: 201,
			cursor: 'cursor-z',
		});
		const noStatusConfirmed = classifyDispatchObservation(
			{ dispatched: true, serverConfirmed: true },
			T0,
		);
		expect(noStatusConfirmed.status).toBe('synced');
		expect(noStatusConfirmed.httpStatus).toBeNull();

		// Missing `dispatched` is treated as possibly dispatched (fail closed).
		expect(classifyDispatchObservation({ status: 200, serverConfirmed: true }, T0).status).toBe(
			'synced',
		);
		// Explicit `dispatched: false` is honored even with a 2xx response and
		// contradictory `serverConfirmed: true`, failing closed for verification.
		for (const status of [200, 201, 204, 299]) {
			expect(
				classifyDispatchObservation(
					{ status, dispatched: false, serverConfirmed: true, cursor: 'cursor-z' },
					T0,
				),
			).toMatchObject({
				status: 'pending_verification',
				reason: 'unconfirmed_success',
				dispatched: false,
				serverConfirmed: false,
				httpStatus: status,
				cursor: null,
			});
		}
		expect(
			classifyDispatchObservation({ status: 200, dispatched: false }, T0),
		).toMatchObject({
			status: 'pending_verification',
			reason: 'unconfirmed_success',
			dispatched: false,
			serverConfirmed: false,
			httpStatus: 200,
		});
		// Without any usable status, explicit pre-dispatch stays unconfirmed.
		expect(
			classifyDispatchObservation({ dispatched: false, serverConfirmed: true }, T0).status,
		).toBe('pending_verification');
		// 2xx with missing/false confirmation awaits verification.
		expect(
			classifyDispatchObservation({ status: 204, dispatched: true }, T0),
		).toMatchObject({ status: 'pending_verification', reason: 'unconfirmed_success' });
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: false },
				T0,
			).reason,
		).toBe('unconfirmed_success');
	});

	it('classifies auth, conflict, throttle and fatal signals over contradictory success', () => {
		for (const status of [401, 403]) {
			const result = classifyDispatchObservation(
				{ status, dispatched: true, serverConfirmed: true, cursor: 'c' },
				T0,
			);
			expect(result).toMatchObject({
				status: 'auth_required',
				reason: 'auth_required',
				serverConfirmed: false,
				cursor: null,
			});
		}
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: true, conflict: 'version' },
				T0,
			),
		).toMatchObject({ status: 'conflict', reason: 'version_conflict', conflictKind: 'version' });
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: true, etagMismatch: true },
				T0,
			),
		).toMatchObject({ status: 'conflict', reason: 'etag_conflict', conflictKind: 'etag' });
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: true, versionMismatch: true },
				T0,
			),
		).toMatchObject({ status: 'conflict', reason: 'version_conflict', conflictKind: 'version' });
		// Conflict flags without a usable HTTP status and with a possibly
		// dispatched request are ambiguous, never an authoritative conflict.
		expect(
			classifyDispatchObservation(
				{ conflict: 'etag', versionMismatch: true },
				T0,
			),
		).toMatchObject({
			status: 'pending_verification',
			dispatched: true,
			conflictKind: null,
			blockedReason: null,
		});
		expect(
			classifyDispatchObservation(
				{ conflict: 'version', etagMismatch: true },
				T0,
			),
		).toMatchObject({
			status: 'pending_verification',
			dispatched: true,
			conflictKind: null,
			blockedReason: null,
		});
		// Explicit pre-dispatch conflict remains an authoritative conflict.
		expect(
			classifyDispatchObservation(
				{ conflict: 'etag', versionMismatch: true, dispatched: false },
				T0,
			),
		).toMatchObject({
			status: 'conflict',
			reason: 'etag_conflict',
			dispatched: false,
			conflictKind: 'etag',
		});
		expect(
			classifyDispatchObservation(
				{ status: 400, dispatched: true, serverConfirmed: true },
				T0,
			),
		).toMatchObject({ status: 'blocked', reason: 'fatal', blockedReason: 'fatal' });
		expect(
			classifyDispatchObservation(
				{ status: 404, dispatched: true, serverConfirmed: true },
				T0,
			).status,
		).toBe('blocked');
		expect(
			classifyDispatchObservation(
				{ status: 422, dispatched: true, serverConfirmed: true },
				T0,
			).status,
		).toBe('blocked');
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: true, diskFull: true },
				T0,
			),
		).toMatchObject({
			status: 'pending_verification',
			reason: 'unconfirmed_success',
			serverConfirmed: false,
			blockedReason: null,
			httpStatus: 200,
		});
		expect(
			classifyDispatchObservation(
				{ status: 507, dispatched: true, serverConfirmed: true },
				T0,
			),
		).toMatchObject({ status: 'blocked', blockedReason: 'disk_full' });
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: true, fatal: true },
				T0,
			),
		).toMatchObject({ status: 'blocked', blockedReason: 'fatal' });
	});

	it('classifies 429 Retry-After values on throttle responses', () => {
		expect(
			classifyDispatchObservation({ status: 429, dispatched: true, retryAfter: '7' }, T0),
		).toMatchObject({
			status: 'retryable',
			reason: 'throttled',
			retryAfterMs: 7_000,
			serverConfirmed: false,
		});
		expect(
			classifyDispatchObservation(
				{ status: 429, dispatched: true, retryAfter: 'Wed, 21 Oct 2015 07:28:00 GMT' },
				Date.UTC(2015, 9, 21, 7, 27, 0),
			).retryAfterMs,
		).toBe(60_000);
		expect(
			classifyDispatchObservation({ status: 429, dispatched: true, retryAfter: 12 }, T0),
		).toMatchObject({ retryAfterMs: 12_000 });
		expect(
			classifyDispatchObservation({ status: 429, dispatched: true, retryAfter: 'bogus' }, T0),
		).toMatchObject({ status: 'retryable', reason: 'throttled', retryAfterMs: null });
		expect(
			classifyDispatchObservation({ status: 429, dispatched: false }, T0),
		).toMatchObject({ status: 'retryable', reason: 'throttled', dispatched: false });
	});

	it('classifies transport failures by dispatch certainty and fails closed on ambiguity', () => {
		expect(
			classifyDispatchObservation({ transportError: 'lost_receipt', dispatched: false }, T0),
		).toMatchObject({
			status: 'pending_verification',
			reason: 'lost_receipt',
			dispatched: true,
			serverConfirmed: false,
		});
		expect(
			classifyDispatchObservation({ transportError: 'timeout', dispatched: true }, T0),
		).toMatchObject({ status: 'pending_verification', reason: 'ambiguous_timeout' });
		expect(
			classifyDispatchObservation({ transportError: 'timeout' }, T0),
		).toMatchObject({ status: 'pending_verification', reason: 'ambiguous_timeout' });
		expect(
			classifyDispatchObservation({ transportError: 'timeout', dispatched: false }, T0),
		).toMatchObject({ status: 'retryable', reason: 'transient_pre_dispatch', dispatched: false });
		expect(
			classifyDispatchObservation({ transportError: 'offline', dispatched: false }, T0),
		).toMatchObject({ status: 'retryable', reason: 'offline', dispatched: false });
		expect(
			classifyDispatchObservation({ transportError: 'offline', dispatched: true }, T0),
		).toMatchObject({ status: 'pending_verification', reason: 'unknown_outcome' });
		expect(
			classifyDispatchObservation({ transportError: 'pre_dispatch', dispatched: false }, T0),
		).toMatchObject({ status: 'retryable', reason: 'transient_pre_dispatch' });
		expect(
			classifyDispatchObservation({ transportError: 'pre_dispatch', dispatched: true }, T0),
		).toMatchObject({ status: 'pending_verification', reason: 'unknown_outcome' });
		expect(
			classifyDispatchObservation({ transportError: 'unknown' }, T0),
		).toMatchObject({ status: 'pending_verification', reason: 'unknown_outcome' });
	});

	it('keeps lost receipts and fault signals without a usable status pending verification', () => {
		const pendingCases: Array<[string, DispatchObservation]> = [
			['lost receipt + disk full', { transportError: 'lost_receipt', diskFull: true }],
			['timeout + disk full', { transportError: 'timeout', diskFull: true }],
			['lost receipt + conflict', { transportError: 'lost_receipt', conflict: 'version' }],
			['timeout + conflict', { transportError: 'timeout', conflict: 'etag' }],
			['explicit dispatch disk full', { dispatched: true, diskFull: true }],
			['implicit dispatch disk full', { diskFull: true }],
			['implicit dispatch fatal', { fatal: true }],
			['implicit dispatch conflict', { conflict: 'version' }],
			[
				'lost receipt + fatal + etag mismatch',
				{ transportError: 'lost_receipt', fatal: true, etagMismatch: true },
			],
			[
				'lost receipt + serverConfirmed contradiction',
				{ transportError: 'lost_receipt', serverConfirmed: true },
			],
		];
		for (const [label, observation] of pendingCases) {
			const result = classifyDispatchObservation(observation, T0);
			expect(result.status, label).toBe('pending_verification');
			expect(result.dispatched, label).toBe(true);
			expect(result.serverConfirmed, label).toBe(false);
			expect(result.blockedReason, label).toBeNull();
			expect(result.conflictKind, label).toBeNull();
			expect(result.httpStatus, label).toBeNull();
		}
		// Explicit pre-dispatch paired with a 408/5xx HTTP status still fails
		// closed to pending_verification (never retryable), with and without a
		// contradictory serverConfirmed flag.
		for (const status of [408, 500, 502, 503, 504]) {
			for (const serverConfirmed of [false, true]) {
				expect(
					classifyDispatchObservation({ status, dispatched: false, serverConfirmed }, T0),
				).toMatchObject({
					status: 'pending_verification',
					reason: status === 408 ? 'ambiguous_timeout' : 'server_error_after_dispatch',
					dispatched: false,
					serverConfirmed: false,
					httpStatus: status,
				});
			}
		}
		expect(classifyDispatchObservation({ status: 502 }, T0)).toMatchObject({
			status: 'pending_verification',
			reason: 'server_error_after_dispatch',
			dispatched: true,
			httpStatus: 502,
		});
		expect(classifyDispatchObservation({ status: 408 }, T0)).toMatchObject({
			status: 'pending_verification',
			reason: 'ambiguous_timeout',
			dispatched: true,
		});
	});

	it('keeps dispatched 408/5xx with diskFull pending verification instead of disk-full blocked', () => {
		for (const [status, reason] of [
			[408, 'ambiguous_timeout'],
			[500, 'server_error_after_dispatch'],
			[502, 'server_error_after_dispatch'],
			[503, 'server_error_after_dispatch'],
			[504, 'server_error_after_dispatch'],
		] as const) {
			for (const dispatchedRaw of [undefined, false, true]) {
				const observation: DispatchObservation = { status, diskFull: true };
				if (dispatchedRaw !== undefined) observation.dispatched = dispatchedRaw;
				const result = classifyDispatchObservation(observation, T0);
				expect(result, `${status}/${String(dispatchedRaw)}`).toMatchObject({
					status: 'pending_verification',
					reason,
					dispatched: dispatchedRaw !== false,
					serverConfirmed: false,
					blockedReason: null,
					conflictKind: null,
					httpStatus: status,
					retryAfterMs: null,
					cursor: null,
				});
			}
		}
		// Explicit pre-dispatch diskFull stays disk-full blocked (manually
		// retryable only when the request never reached the server), and the
		// explicit server 507 verdict remains the disk-full block.
		expect(classifyDispatchObservation({ diskFull: true, dispatched: false }, T0)).toMatchObject({
			status: 'blocked',
			reason: 'disk_full',
			blockedReason: 'disk_full',
			dispatched: false,
		});
		expect(
			classifyDispatchObservation({ status: 507, dispatched: true, diskFull: true }, T0),
		).toMatchObject({
			status: 'blocked',
			reason: 'disk_full',
			blockedReason: 'disk_full',
			httpStatus: 507,
		});
	});

	it('restricts local diskFull blocks to proven pre-dispatch and preserves authoritative status/fatal precedence', () => {
		// Any 2xx response with a local disk-full signal requires reconciliation
		// (even contradictory confirmed success), never a manually retryable
		// disk_full block.
		for (const dispatched of [true, false]) {
			for (const serverConfirmed of [false, true]) {
				expect(
					classifyDispatchObservation(
						{ status: 200, dispatched, serverConfirmed, diskFull: true },
						T0,
					),
					`200/${String(dispatched)}/${String(serverConfirmed)}`,
				).toMatchObject({
					status: 'pending_verification',
					reason: 'unconfirmed_success',
					dispatched,
					serverConfirmed: false,
					blockedReason: null,
					conflictKind: null,
					httpStatus: 200,
					cursor: null,
				});
			}
		}
		// Fatal, auth, conflict and throttle verdicts stay authoritative over a
		// local disk-full signal instead of downgrading to manually retryable
		// disk_full.
		expect(
			classifyDispatchObservation({ fatal: true, diskFull: true, dispatched: false }, T0),
		).toMatchObject({
			status: 'blocked',
			reason: 'fatal',
			blockedReason: 'fatal',
			dispatched: false,
		});
		expect(
			classifyDispatchObservation(
				{ status: 200, dispatched: true, serverConfirmed: true, fatal: true, diskFull: true },
				T0,
			),
		).toMatchObject({
			status: 'blocked',
			reason: 'fatal',
			blockedReason: 'fatal',
			serverConfirmed: false,
		});
		expect(
			classifyDispatchObservation({ status: 403, diskFull: true }, T0),
		).toMatchObject({
			status: 'auth_required',
			reason: 'auth_required',
			blockedReason: null,
			httpStatus: 403,
		});
		expect(
			classifyDispatchObservation({ status: 409, diskFull: true }, T0),
		).toMatchObject({
			status: 'conflict',
			reason: 'version_conflict',
			conflictKind: 'version',
			blockedReason: null,
		});
		expect(
			classifyDispatchObservation({ status: 412, diskFull: true }, T0),
		).toMatchObject({
			status: 'conflict',
			reason: 'etag_conflict',
			conflictKind: 'etag',
			blockedReason: null,
		});
		expect(
			classifyDispatchObservation({ status: 429, diskFull: true }, T0),
		).toMatchObject({
			status: 'retryable',
			reason: 'throttled',
			blockedReason: null,
		});
		expect(
			classifyDispatchObservation({ status: 422, diskFull: true }, T0),
		).toMatchObject({
			status: 'blocked',
			reason: 'fatal',
			blockedReason: 'fatal',
		});
		// Without a usable status, an implicit/possible dispatch with fatal +
		// diskFull still fails closed to pending_verification, never disk_full.
		expect(
			classifyDispatchObservation({ fatal: true, diskFull: true }, T0),
		).toMatchObject({
			status: 'pending_verification',
			reason: 'unknown_outcome',
			blockedReason: null,
		});
		// Proven pre-dispatch local diskFull and explicit server 507 remain the
		// disk-full block.
		expect(
			classifyDispatchObservation({ dispatched: false, status: null, diskFull: true }, T0),
		).toMatchObject({
			status: 'blocked',
			reason: 'disk_full',
			blockedReason: 'disk_full',
			dispatched: false,
			httpStatus: null,
		});
		expect(classifyDispatchObservation({ status: 507 }, T0)).toMatchObject({
			status: 'blocked',
			reason: 'disk_full',
			blockedReason: 'disk_full',
			httpStatus: 507,
		});
	});

	it('fails closed on malformed or contradictory observations', () => {
		const malformedDispatched: unknown[] = [
			null,
			undefined,
			'x',
			42,
			[],
			{},
			{ dispatched: 'false', status: 200, serverConfirmed: true },
			{ dispatched: null, status: 200, serverConfirmed: true },
			{ status: '200', dispatched: true, serverConfirmed: true },
			{ status: 99, dispatched: true, serverConfirmed: true },
			{ status: 600, dispatched: true, serverConfirmed: true },
			{ status: 200.5, dispatched: true, serverConfirmed: true },
			{ status: 200, dispatched: true, serverConfirmed: true, transportError: 'timeout' },
			{ status: 200, dispatched: true, serverConfirmed: 'yes' },
			{ status: 200, dispatched: true, serverConfirmed: true, etagMismatch: 'true' },
			{ status: 200, dispatched: true, serverConfirmed: true, versionMismatch: 1 },
			{ status: 200, dispatched: true, serverConfirmed: true, diskFull: null },
			{ status: 200, dispatched: true, serverConfirmed: true, fatal: 'no' },
			{ status: 200, dispatched: true, serverConfirmed: true, conflict: 'other' },
			{ status: 200, dispatched: true, serverConfirmed: true, transportError: 'weird' },
			{ status: 200, dispatched: true, serverConfirmed: true, retryAfter: {} },
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: '' },
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: 42 },
		];
		for (const observation of malformedDispatched) {
			const result = classifyDispatchObservation(observation, T0);
			expect(OPERATION_STATUSES).toContain(result.status);
			expect(result.status).not.toBe('synced');
			expect(result.serverConfirmed).toBe(false);
			expect(result.status).toBe('pending_verification');
			expect(result.reason).toBe('unknown_outcome');
		}
		for (const observation of [
			{ dispatched: false },
			{ dispatched: false, status: '200' },
			{ dispatched: false, transportError: 'weird' },
			{ dispatched: false, serverConfirmed: 'yes' },
		]) {
			const result = classifyDispatchObservation(observation, T0);
			expect(result.status).toBe('blocked');
			expect(result.reason).toBe('malformed_observation');
			expect(result.blockedReason).toBe('malformed_observation');
			expect(result.serverConfirmed).toBe(false);
		}
		// Non-object observations cannot even establish pre-dispatch certainty, so
		// they are conservatively pending verification.
		for (const observation of [null, undefined, 'x', 42, []]) {
			const result = classifyDispatchObservation(observation, T0);
			expect(result.status).toBe('pending_verification');
			expect(result.reason).toBe('unknown_outcome');
			expect(result.serverConfirmed).toBe(false);
		}
		const empty: DispatchClassification = classifyDispatchObservation({}, T0);
		expect(empty).toMatchObject({
			status: 'pending_verification',
			reason: 'unknown_outcome',
			dispatched: true,
			serverConfirmed: false,
		});
	});
});

// ── enqueue, action planning and queue semantics ─────────────────────────────

describe('enqueue and deterministic action planning', () => {
	it('enqueues retryable operations with a stable idempotency key and canonical scope', () => {
		const base = makeState();
		const { state, mutation } = addOp(base, 1, {
			baseVersionId: 12,
			baseEtag: 'etag-1',
			scope: SCOPE_B,
			kind: 'delete',
		});
		expect(mutation.status).toBe('retryable');
		expect(mutation.previousStatus).toBeNull();
		expect(mutation.affectedOperationIds).toEqual(['op-1']);
		const record = recordOf(state, 'op-1');
		expect(record).toMatchObject({
			sequence: 1,
			id: 'op-1',
			scope: SCOPE_B,
			scopeKey: operationScopeKey(SCOPE_B),
			kind: 'delete',
			idempotencyKey: 'key-1',
			baseVersionId: 12,
			baseEtag: 'etag-1',
			status: 'retryable',
			attempts: 0,
			totalAttempts: 0,
			verificationAttempts: 0,
			enqueuedAtMs: T0,
			updatedAtMs: T0,
			nextAttemptAtMs: T0,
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
		});
		expect(state.nextSequence).toBe(2);
		expect(base.operations).toEqual([]); // immutable transition

		const plan = planNextResumeAction(state, T0);
		expect(plan).toEqual({
			kind: 'dispatch',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			scope: SCOPE_B,
			scopeKey: operationScopeKey(SCOPE_B),
			sequence: 1,
			attempt: 1,
		});
	});

	it('rejects malformed or duplicate operations without mutating state', () => {
		const state = addOp(makeState(), 1).state;
		const failures: Array<[unknown, string]> = [
			[null, 'invalid_operation'],
			['op' as unknown, 'invalid_operation'],
			[{ ...makeOp(2), id: '' }, 'invalid_operation_id'],
			[{ ...makeOp(2), id: 'has space' }, 'invalid_operation_id'],
			[{ ...makeOp(2), scope: { ...SCOPE_A, objectId: '' } }, 'invalid_scope'],
			[{ ...makeOp(2), kind: 'bogus' }, 'invalid_operation_kind'],
			[{ ...makeOp(2), idempotencyKey: '' }, 'invalid_idempotency_key'],
			[{ ...makeOp(2), idempotencyKey: 'bad key' }, 'invalid_idempotency_key'],
			[{ ...makeOp(2), baseVersionId: 0 }, 'invalid_base_version'],
			[{ ...makeOp(2), baseVersionId: -1 }, 'invalid_base_version'],
			[{ ...makeOp(2), baseVersionId: 1.5 }, 'invalid_base_version'],
			[{ ...makeOp(2), baseEtag: ' bad ' }, 'invalid_base_etag'],
			[makeOp(1), 'duplicate_operation_id'],
			[{ ...makeOp(2), idempotencyKey: 'key-1' }, 'duplicate_idempotency_key'],
		];
		for (const [operation, error] of failures) {
			const result = failedMutation(enqueueResumeOperation(state, operation, T0));
			expect(result.error).toBe(error);
			expect(result.state).toBe(state);
		}
		expect(failedMutation(enqueueResumeOperation(state, makeOp(2), -1)).error).toBe(
			'invalid_clock',
		);
		expect(failedMutation(enqueueResumeOperation(state, makeOp(2), 1.5)).error).toBe(
			'invalid_clock',
		);
		expect(
			failedMutation(enqueueResumeOperation(null as unknown as ResumeState, makeOp(2), T0)).error,
		).toBe('invalid_state');
	});

	it('selects actions deterministically in sequence order with verification then rescan priority', () => {
		let state = makeState();
		expect(planNextResumeAction(state, T0)).toEqual({ kind: 'none', reason: 'empty' });
		expect(planNextResumeAction(state, -1)).toEqual({ kind: 'none', reason: 'invalid_clock' });
		expect(planNextResumeAction(null as unknown as ResumeState, T0)).toEqual({
			kind: 'none',
			reason: 'invalid_state',
		});

		state = addOp(state, 1).state;
		state = addOp(state, 2).state;
		const first = planNextResumeAction(state, T0);
		expect(first.kind).toBe('dispatch');
		if (first.kind !== 'dispatch') throw new Error('expected dispatch');
		expect(first.operationId).toBe('op-1');
		expect(first.sequence).toBe(1);

		// Make op-1 pending verification while op-2 is retryable and due:
		// reconciliation must win over fresh/retry dispatch.
		state = dispatch(state, 'op-1', { dispatched: true, transportError: 'lost_receipt' }).state;
		const verifyAction = planNextResumeAction(state, T0 + 10_000);
		expect(verifyAction).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
		});
		state = verify(state, 'op-1', 'confirmed_present', null, T0 + 10_000).state;
		const second = planNextResumeAction(state, T0 + 10_000);
		expect(second.kind).toBe('dispatch');
		if (second.kind !== 'dispatch') throw new Error('expected dispatch');
		expect(second.operationId).toBe('op-2');
		expect(second.idempotencyKey).toBe('key-2');

		// A scoped cursor rescan takes priority over retry dispatch but after
		// pending verification.
		const invalidated = invalidateSyncCursor(state, { scope: SCOPE_A, reason: 'expired' }, T0 + 10_000);
		expect(invalidated.ok).toBe(true);
		const rescanAction = planNextResumeAction(invalidated.state, T0 + 10_000);
		expect(rescanAction).toMatchObject({
			kind: 'rescan_cursor',
			scopeKey: operationScopeKey(SCOPE_A),
			reason: 'expired',
			generation: 1,
		});
		const completed = completeCursorRescan(
			invalidated.state,
			{ scope: SCOPE_A, cursor: 'snap-9', generation: 1 },
			T0 + 10_000,
		);
		expect(completed.ok).toBe(true);
		const afterRescan = planNextResumeAction(completed.state, T0 + 10_000);
		expect(afterRescan).toMatchObject({ kind: 'dispatch', operationId: 'op-2' });

		// When only non-dispatchable statuses remain, report waiting_for_retry /
		// waiting_for_user deterministically.
		let waitingState = addOp(makeState(), 1).state;
		waitingState = dispatch(waitingState, 'op-1', {
			dispatched: false,
			transportError: 'offline',
		}).state;
		expect(planNextResumeAction(waitingState, T0)).toEqual({
			kind: 'none',
			reason: 'waiting_for_retry',
		});
		let userState = addOp(makeState(), 1).state;
		userState = dispatch(userState, 'op-1', { status: 401, dispatched: true }).state;
		expect(planNextResumeAction(userState, T0)).toEqual({
			kind: 'none',
			reason: 'waiting_for_user',
		});
		let syncedState = addOp(makeState(), 1).state;
		syncedState = dispatch(syncedState, 'op-1', {
			status: 200,
			dispatched: true,
			serverConfirmed: true,
		}).state;
		expect(planNextResumeAction(syncedState, T0)).toEqual({ kind: 'none', reason: 'empty' });
	});
});

// ── retryable failures, backoff, throttle and retry cap ──────────────────────

describe('retryable failures, exponential backoff, Retry-After and max-retry cap', () => {
	const policy: RetryPolicy = { maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 1_000 };

	it('backs off deterministically and enforces the max-retry cap', () => {
		let state = addOp(makeState({ policy }), 1).state;
		let result = dispatch(state, 'op-1', { dispatched: false, transportError: 'offline' }, T0);
		state = result.state;
		expect(result.mutation).toMatchObject({
			status: 'retryable',
			previousStatus: 'retryable',
			serverConfirmed: false,
			cursorAdvanced: false,
		});
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'retryable',
			attempts: 1,
			totalAttempts: 1,
			nextAttemptAtMs: T0 + 100,
			lastReason: 'offline',
			lastDispatched: false,
			blockedReason: null,
			receiptState: 'none',
		});

		// Not due yet: rejected without consuming an attempt or changing state.
		const early = failedMutation(
			applyDispatchOutcome(
				state,
				{ operationId: 'op-1', observation: { dispatched: false, transportError: 'offline' } },
				T0 + 99,
			),
		);
		expect(early.error).toBe('operation_not_due');
		expect(early.state).toBe(state);
		expect(recordOf(state, 'op-1').attempts).toBe(1);
		expect(planNextResumeAction(state, T0 + 99)).toEqual({
			kind: 'none',
			reason: 'waiting_for_retry',
		});
		const due = planNextResumeAction(state, T0 + 100);
		expect(due).toMatchObject({
			kind: 'dispatch',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			attempt: 2,
		});

		result = dispatch(
			state,
			'op-1',
			{ dispatched: false, transportError: 'pre_dispatch' },
			T0 + 100,
		);
		state = result.state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'retryable',
			attempts: 2,
			nextAttemptAtMs: T0 + 100 + 200,
			lastReason: 'transient_pre_dispatch',
		});
		const dueAgain = planNextResumeAction(state, T0 + 300);
		expect(dueAgain).toMatchObject({ kind: 'dispatch', attempt: 3 });
		result = dispatch(
			state,
			'op-1',
			{ dispatched: false, transportError: 'pre_dispatch' },
			T0 + 300,
		);
		state = result.state;
		expect(result.mutation.status).toBe('blocked');
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'blocked',
			attempts: 3,
			totalAttempts: 3,
			nextAttemptAtMs: null,
			blockedReason: 'retry_exhausted',
			serverConfirmed: false,
		});
		expect(planNextResumeAction(state, T0 + 100_000)).toEqual({
			kind: 'none',
			reason: 'waiting_for_user',
		});
		// Further dispatch outcomes are rejected while blocked.
		const blockedAttempt = failedMutation(
			applyDispatchOutcome(
				state,
				{ operationId: 'op-1', observation: { dispatched: false, transportError: 'offline' } },
				T0 + 100_000,
			),
		);
		expect(blockedAttempt.error).toBe('operation_blocked');
		expect(blockedAttempt.state).toBe(state);

		// Manual retry after exhaustion keeps the SAME idempotency key and
		// starts a fresh retry budget.
		const retried = okMutation(retryBlockedOperation(state, { operationId: 'op-1' }, T0 + 100_000));
		state = retried.state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'retryable',
			attempts: 0,
			totalAttempts: 3,
			nextAttemptAtMs: T0 + 100_000,
			idempotencyKey: 'key-1',
			blockedReason: null,
		});
		expect(planNextResumeAction(state, T0 + 100_000)).toMatchObject({
			kind: 'dispatch',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			attempt: 1,
		});
	});

	it('caps attempts at maxAttempts=1 without any automatic retry', () => {
		let state = addOp(makeState({ policy: { maxAttempts: 1, baseDelayMs: 10, maxDelayMs: 10 } }), 1)
			.state;
		state = dispatch(state, 'op-1', { dispatched: false, transportError: 'offline' }, T0).state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'blocked',
			attempts: 1,
			blockedReason: 'retry_exhausted',
		});
		expect(planNextResumeAction(state, T0 + 1_000_000)).toEqual({
			kind: 'none',
			reason: 'waiting_for_user',
		});
	});

	it('honors Retry-After on 429 and never retries before max(backoff, Retry-After)', () => {
		let state = addOp(makeState({ policy: { maxAttempts: 5, baseDelayMs: 1_000, maxDelayMs: 30_000 } }), 1)
			.state;
		state = dispatch(state, 'op-1', { status: 429, dispatched: true, retryAfter: '7' }, T0).state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'retryable',
			attempts: 1,
			nextAttemptAtMs: T0 + 7_000,
			retryAfterMs: 7_000,
			lastReason: 'throttled',
			lastHttpStatus: 429,
			receiptState: 'none',
			serverConfirmed: false,
		});
		expect(planNextResumeAction(state, T0 + 6_999)).toEqual({
			kind: 'none',
			reason: 'waiting_for_retry',
		});
		expect(planNextResumeAction(state, T0 + 7_000)).toMatchObject({
			kind: 'dispatch',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			attempt: 2,
		});

		// Retry-After=0 still respects exponential backoff.
		let zero = addOp(makeState({ policy: { maxAttempts: 5, baseDelayMs: 1_000, maxDelayMs: 30_000 } }), 1)
			.state;
		zero = dispatch(zero, 'op-1', { status: 429, dispatched: true, retryAfter: '0' }, T0).state;
		expect(recordOf(zero, 'op-1').nextAttemptAtMs).toBe(T0 + 1_000);

		// Retry-After smaller than backoff waits for the longer backoff.
		let smaller = addOp(
			makeState({ policy: { maxAttempts: 5, baseDelayMs: 5_000, maxDelayMs: 30_000 } }),
			1,
		).state;
		smaller = dispatch(
			smaller,
			'op-1',
			{ status: 429, dispatched: true, retryAfter: '1' },
			T0,
		).state;
		expect(recordOf(smaller, 'op-1').nextAttemptAtMs).toBe(T0 + 5_000);

		// HTTP-date Retry-After is parsed relative to the injected clock.
		const now = Date.UTC(2015, 9, 21, 7, 27, 0);
		let dateState = addOp(
			makeState({ policy: { maxAttempts: 5, baseDelayMs: 100, maxDelayMs: 30_000 } }),
			1,
			{},
			now,
		).state;
		dateState = dispatch(
			dateState,
			'op-1',
			{ status: 429, dispatched: true, retryAfter: 'Wed, 21 Oct 2015 07:28:00 GMT' },
			now,
		).state;
		expect(recordOf(dateState, 'op-1')).toMatchObject({
			nextAttemptAtMs: now + 60_000,
			retryAfterMs: 60_000,
		});

		// Invalid Retry-After falls back to exponential backoff.
		let invalid = addOp(
			makeState({ policy: { maxAttempts: 5, baseDelayMs: 1_000, maxDelayMs: 30_000 } }),
			1,
		).state;
		invalid = dispatch(
			invalid,
			'op-1',
			{ status: 429, dispatched: true, retryAfter: 'not-a-date' },
			T0,
		).state;
		expect(recordOf(invalid, 'op-1')).toMatchObject({
			nextAttemptAtMs: T0 + 1_000,
			retryAfterMs: null,
		});
	});
});

// ── lost-receipt reconciliation ─────────────────────────────────────────────

describe('lost-receipt reconciliation happens before retry', () => {
	const policy: RetryPolicy = { maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 1_000 };

	function pendingState(cursor: string | null = 'obs-1'): ResumeState {
		let state = makeState({
			policy,
			cursors: [{ scope: SCOPE_A, cursor }],
		});
		state = addOp(state, 1).state;
		state = dispatch(state, 'op-1', { dispatched: true, transportError: 'lost_receipt' }, T0).state;
		return state;
	}

	it('marks pending_verification for 5xx/timeout after dispatch and never dispatches while pending', () => {
		for (const observation of [
			{ dispatched: true, status: 500 },
			{ dispatched: true, status: 503 },
			{ dispatched: true, transportError: 'timeout' },
			{ dispatched: true, transportError: 'lost_receipt' },
			{ dispatched: true },
		] as DispatchObservation[]) {
			let state = addOp(makeState({ policy }), 1).state;
			state = dispatch(state, 'op-1', observation, T0).state;
			const record = recordOf(state, 'op-1');
			expect(record.status).toBe('pending_verification');
			expect(record.serverConfirmed).toBe(false);
			expect(record.confirmedBy).toBeNull();
			expect(record.nextAttemptAtMs).toBeNull();
			expect(record.receiptState).toBe('pending_verification');
			expect(record.attempts).toBe(1);
			expect(planNextResumeAction(state, T0 + 10_000)).toMatchObject({
				kind: 'verify_receipt',
				operationId: 'op-1',
				idempotencyKey: 'key-1',
			});
			// Even after a long clock advance, no duplicate dispatch is allowed.
			const rejected = failedMutation(
				applyDispatchOutcome(
					state,
					{
						operationId: 'op-1',
						observation: { status: 200, dispatched: true, serverConfirmed: true },
					},
					T0 + 10_000,
				),
			);
			expect(rejected.error).toBe('operation_pending_verification');
			expect(rejected.state).toBe(state);
		}
	});

	it('ambiguous lost-receipt/fault observations require verification before any resend', () => {
		const observations: Array<[DispatchObservation, boolean]> = [
			[{ transportError: 'lost_receipt', diskFull: true }, true],
			[{ transportError: 'timeout', diskFull: true }, true],
			[{ transportError: 'lost_receipt', conflict: 'version' }, true],
			[{ transportError: 'timeout', conflict: 'etag' }, true],
			[{ dispatched: true, diskFull: true }, true],
			[{ dispatched: true, conflict: 'version' }, true],
			[{ dispatched: true, fatal: true }, true],
			[{ status: 502, dispatched: false }, false],
		];
		for (const [observation, expectedLastDispatched] of observations) {
			let state = addOp(makeState({ policy }), 1).state;
			state = dispatch(state, 'op-1', observation, T0).state;
			expect(recordOf(state, 'op-1')).toMatchObject({
				status: 'pending_verification',
				lastDispatched: expectedLastDispatched,
				serverConfirmed: false,
				receiptState: 'pending_verification',
				blockedReason: null,
				conflictKind: null,
			});
			expect(planNextResumeAction(state, T0 + 10_000)).toMatchObject({
				kind: 'verify_receipt',
				operationId: 'op-1',
				idempotencyKey: 'key-1',
			});
			// Neither manual blocked-retry nor conflict resolution may resend an
			// unverified write that might already have landed.
			const retried = failedMutation(
				retryBlockedOperation(state, { operationId: 'op-1' }, T0 + 10_000),
			);
			expect(retried.error).toBe('operation_not_blocked');
			expect(retried.state).toBe(state);
			const resolved = failedMutation(
				resolveConflict(state, { operationId: 'op-1', baseEtag: 'etag-2' }, T0 + 10_000),
			);
			expect(resolved.error).toBe('operation_not_in_conflict');
			expect(resolved.state).toBe(state);
		}
	});

	it('keeps contradictory 2xx with dispatched:false pending until verification', () => {
		let state = makeState({
			policy,
			cursors: [{ scope: SCOPE_A, cursor: 'cursor-a' }],
		});
		state = addOp(state, 1).state;
		const pending = dispatch(
			state,
			'op-1',
			{ status: 200, dispatched: false, serverConfirmed: true, cursor: 'cursor-z' },
			T0,
		);
		expect(pending.mutation).toMatchObject({
			status: 'pending_verification',
			previousStatus: 'retryable',
			serverConfirmed: false,
			cursorAdvanced: false,
			classification: {
				status: 'pending_verification',
				reason: 'unconfirmed_success',
				dispatched: false,
				serverConfirmed: false,
				httpStatus: 200,
				cursor: null,
			},
		});
		expect(recordOf(pending.state, 'op-1')).toMatchObject({
			status: 'pending_verification',
			attempts: 1,
			totalAttempts: 1,
			serverConfirmed: false,
			confirmedBy: null,
			nextAttemptAtMs: null,
			receiptState: 'pending_verification',
			lastReason: 'unconfirmed_success',
			lastHttpStatus: 200,
			lastDispatched: false,
		});
		// The reported cursor is never applied from an unverified dispatch outcome.
		expect(cursorOf(pending.state)).toMatchObject({ cursor: 'cursor-a', validity: 'valid' });
		expect(planNextResumeAction(pending.state, T0 + 10_000)).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
		});
		// Blind retry is rejected while verification is pending.
		const rejected = failedMutation(
			applyDispatchOutcome(
				pending.state,
				{
					operationId: 'op-1',
					observation: {
						status: 200,
						dispatched: true,
						serverConfirmed: true,
						cursor: 'cursor-z',
					},
				},
				T0 + 10_000,
			),
		);
		expect(rejected.error).toBe('operation_pending_verification');
		expect(rejected.state).toBe(pending.state);
		// Receipt verification settles the operation and only then advances the cursor.
		const settled = verify(pending.state, 'op-1', 'confirmed_present', 'cursor-z', T0 + 500);
		expect(settled.mutation).toMatchObject({
			status: 'synced',
			previousStatus: 'pending_verification',
			serverConfirmed: true,
			cursorAdvanced: true,
		});
		expect(recordOf(settled.state, 'op-1')).toMatchObject({
			status: 'synced',
			serverConfirmed: true,
			confirmedBy: 'receipt_verification',
			receiptState: 'confirmed',
			verificationAttempts: 1,
			nextAttemptAtMs: null,
		});
		expect(cursorOf(settled.state)).toMatchObject({
			cursor: 'cursor-z',
			validity: 'valid',
			rescanRequired: false,
		});
		expect(planNextResumeAction(settled.state, T0 + 500)).toEqual({ kind: 'none', reason: 'empty' });
	});

	it('confirmed_present marks synced, advances the cursor and never re-sends', () => {
		const state = pendingState('obs-1');
		const result = verify(state, 'op-1', 'confirmed_present', 'obs-2', T0 + 500);
		const record = recordOf(result.state, 'op-1');
		expect(result.mutation).toMatchObject({
			status: 'synced',
			previousStatus: 'pending_verification',
			serverConfirmed: true,
			cursorAdvanced: true,
		});
		expect(record).toMatchObject({
			status: 'synced',
			attempts: 1,
			totalAttempts: 1,
			verificationAttempts: 1,
			serverConfirmed: true,
			confirmedBy: 'receipt_verification',
			receiptState: 'confirmed',
			nextAttemptAtMs: null,
			lastReason: 'server_confirmed',
			reconciliation: {
				outcome: 'confirmed_present',
				atMs: T0 + 500,
				cursor: 'obs-2',
				previousStatus: 'pending_verification',
			},
		});
		expect(cursorOf(result.state)).toMatchObject({
			cursor: 'obs-2',
			validity: 'valid',
			rescanRequired: false,
		});
		expect(planNextResumeAction(result.state, T0 + 500)).toEqual({ kind: 'none', reason: 'empty' });
		// No dispatch action is ever offered for the confirmed operation.
		for (const t of [T0, T0 + 500, T0 + 1_000_000]) {
			expect(planNextResumeAction(result.state, t).kind).not.toBe('dispatch');
		}
		// Late dispatch outcome cannot alter or re-confirm the synced record.
		const late = failedMutation(
			applyDispatchOutcome(
				result.state,
				{ operationId: 'op-1', observation: { dispatched: true, transportError: 'timeout' } },
				T0 + 600,
			),
		);
		expect(late.error).toBe('operation_already_synced');
		expect(late.state).toBe(result.state);
	});

	it('confirmed_absent makes the SAME idempotencyKey retryable immediately', () => {
		const state = pendingState('obs-1');
		const result = verify(state, 'op-1', 'confirmed_absent', 'ignored-cursor', T0 + 400);
		const record = recordOf(result.state, 'op-1');
		expect(result.mutation).toMatchObject({
			status: 'retryable',
			previousStatus: 'pending_verification',
			serverConfirmed: false,
			cursorAdvanced: false,
		});
		expect(record).toMatchObject({
			status: 'retryable',
			idempotencyKey: 'key-1',
			attempts: 1,
			totalAttempts: 1,
			verificationAttempts: 1,
			nextAttemptAtMs: T0 + 400,
			receiptState: 'confirmed_absent',
			reconciliation: {
				outcome: 'confirmed_absent',
				atMs: T0 + 400,
				cursor: 'ignored-cursor',
				previousStatus: 'pending_verification',
			},
		});
		// Cursor never advances on an absent read.
		expect(cursorOf(result.state)?.cursor).toBe('obs-1');
		expect(planNextResumeAction(result.state, T0 + 400)).toMatchObject({
			kind: 'dispatch',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			attempt: 2,
		});
		// Re-dispatching with the SAME key and confirming marks synced.
		const confirmed = dispatch(
			result.state,
			'op-1',
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: 'obs-3' },
			T0 + 400,
		);
		expect(recordOf(confirmed.state, 'op-1')).toMatchObject({
			status: 'synced',
			idempotencyKey: 'key-1',
			attempts: 2,
			totalAttempts: 2,
			serverConfirmed: true,
			confirmedBy: 'dispatch',
		});
		expect(confirmed.mutation.cursorAdvanced).toBe(true);
		expect(cursorOf(confirmed.state)?.cursor).toBe('obs-3');
	});

	it('unknown verification stays pending_verification and never dispatches', () => {
		const state = pendingState('obs-1');
		let current = verify(state, 'op-1', 'unknown', 'obs-9', T0 + 400).state;
		let record = recordOf(current, 'op-1');
		expect(record).toMatchObject({
			status: 'pending_verification',
			serverConfirmed: false,
			confirmedBy: null,
			nextAttemptAtMs: null,
			verificationAttempts: 1,
			receiptState: 'pending_verification',
			lastReason: 'lost_receipt',
			reconciliation: {
				outcome: 'unknown',
				atMs: T0 + 400,
				cursor: 'obs-9',
				previousStatus: 'pending_verification',
			},
		});
		expect(cursorOf(current)?.cursor).toBe('obs-1');
		expect(planNextResumeAction(current, T0 + 400)).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
		});
		// Clock advancement and repeated unknown reads never trigger dispatch.
		for (const t of [T0 + 5_000, T0 + 500_000, T0 + 5_000_000]) {
			expect(planNextResumeAction(current, t).kind).toBe('verify_receipt');
		}
		current = verify(current, 'op-1', 'unknown', null, T0 + 5_000).state;
		record = recordOf(current, 'op-1');
		expect(record.status).toBe('pending_verification');
		expect(record.verificationAttempts).toBe(2);
		expect(record.attempts).toBe(1);
		expect(record.totalAttempts).toBe(1);
		expect(cursorOf(current)?.cursor).toBe('obs-1');
		// A subsequent absent read unlocks the retry with the same key.
		const absent = verify(current, 'op-1', 'confirmed_absent', null, T0 + 6_000).state;
		expect(recordOf(absent, 'op-1')).toMatchObject({
			status: 'retryable',
			idempotencyKey: 'key-1',
			nextAttemptAtMs: T0 + 6_000,
		});
	});

	it('binds verification to the active attempt and rejects delayed duplicate confirmed_absent', () => {
		let state = pendingState('obs-1');
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'pending_verification',
			attempts: 1,
			attemptSeq: 1,
		});
		expect(planNextResumeAction(state, T0 + 100)).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			attemptSeq: 1,
		});

		// Attempt 1's absent read is bound to attemptSeq 1 and unlocks retry.
		const absent1 = verify(state, 'op-1', 'confirmed_absent', null, T0 + 200);
		expect(absent1.mutation.status).toBe('retryable');
		expect(recordOf(absent1.state, 'op-1')).toMatchObject({
			status: 'retryable',
			attemptSeq: 1,
			reconciliation: { outcome: 'confirmed_absent', attemptSeq: 1, atMs: T0 + 200 },
		});
		state = absent1.state;

		// Attempt 2 is dispatched and loses its receipt: pending on attemptSeq 2.
		state = dispatch(
			state,
			'op-1',
			{ dispatched: true, transportError: 'lost_receipt' },
			T0 + 300,
		).state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'pending_verification',
			attempts: 2,
			attemptSeq: 2,
		});
		expect(planNextResumeAction(state, T0 + 400)).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-1',
			attemptSeq: 2,
		});

		// A delayed duplicate confirmed_absent from attempt 1 must fail closed
		// and must not authorize a resend for the unverified attempt 2.
		const stale = failedMutation(
			applyReceiptVerification(
				state,
				{ operationId: 'op-1', outcome: 'confirmed_absent', attemptSeq: 1 },
				T0 + 500,
			),
		);
		expect(stale.error).toBe('attempt_binding_mismatch');
		expect(stale.state).toBe(state);
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'pending_verification',
			attempts: 2,
			attemptSeq: 2,
			receiptState: 'pending_verification',
		});
		expect(planNextResumeAction(state, T0 + 500)).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-1',
			attemptSeq: 2,
		});
		// Stale/missing bindings also fail closed for confirmed_present/unknown.
		expect(
			failedMutation(
				applyReceiptVerification(
					state,
					{ operationId: 'op-1', outcome: 'confirmed_present', attemptSeq: 1 },
					T0 + 500,
				),
			).error,
		).toBe('attempt_binding_mismatch');
		expect(
			failedMutation(
				applyReceiptVerification(
					state,
					{ operationId: 'op-1', outcome: 'confirmed_present' },
					T0 + 500,
				),
			).error,
		).toBe('missing_attempt_binding');
		for (const invalidAttemptSeq of [null, 0, -1, 1.5, '2']) {
			const rejected = failedMutation(
				applyReceiptVerification(
					state,
					{ operationId: 'op-1', outcome: 'confirmed_absent', attemptSeq: invalidAttemptSeq },
					T0 + 600,
				),
			);
			expect(rejected.error).toBe(
				invalidAttemptSeq === null ? 'missing_attempt_binding' : 'invalid_attempt_binding',
			);
			expect(rejected.state).toBe(state);
		}

		// A matching attempt-2 confirmed_absent still safely authorizes retry.
		const absent2 = verify(state, 'op-1', 'confirmed_absent', null, T0 + 700);
		expect(absent2.mutation).toMatchObject({
			status: 'retryable',
			previousStatus: 'pending_verification',
			serverConfirmed: false,
			cursorAdvanced: false,
		});
		expect(recordOf(absent2.state, 'op-1')).toMatchObject({
			status: 'retryable',
			idempotencyKey: 'key-1',
			attempts: 2,
			attemptSeq: 2,
			receiptState: 'confirmed_absent',
			reconciliation: {
				outcome: 'confirmed_absent',
				attemptSeq: 2,
				atMs: T0 + 700,
				previousStatus: 'pending_verification',
			},
		});
		expect(planNextResumeAction(absent2.state, T0 + 700)).toMatchObject({
			kind: 'dispatch',
			operationId: 'op-1',
			idempotencyKey: 'key-1',
			attempt: 3,
		});
	});

	it('requires reconciliation for dispatched 408/5xx with diskFull instead of manual retry', () => {
		for (const status of [408, 503]) {
			let state = addOp(makeState({ policy }), 1).state;
			const result = dispatch(state, 'op-1', { status, dispatched: true, diskFull: true }, T0);
			state = result.state;
			expect(result.mutation).toMatchObject({
				status: 'pending_verification',
				previousStatus: 'retryable',
				serverConfirmed: false,
				cursorAdvanced: false,
			});
			expect(recordOf(state, 'op-1')).toMatchObject({
				status: 'pending_verification',
				blockedReason: null,
				receiptState: 'pending_verification',
				lastHttpStatus: status,
				lastDispatched: true,
				serverConfirmed: false,
				attemptSeq: 1,
			});
			// Never directly manually retryable without reconciliation.
			const manual = failedMutation(
				retryBlockedOperation(state, { operationId: 'op-1' }, T0 + 100),
			);
			expect(manual.error).toBe('operation_not_blocked');
			expect(manual.state).toBe(state);
			const resend = failedMutation(
				applyDispatchOutcome(
					state,
					{
						operationId: 'op-1',
						observation: { status: 200, dispatched: true, serverConfirmed: true },
					},
					T0 + 100,
				),
			);
			expect(resend.error).toBe('operation_pending_verification');
			expect(resend.state).toBe(state);
			expect(planNextResumeAction(state, T0 + 100)).toMatchObject({
				kind: 'verify_receipt',
				operationId: 'op-1',
				attemptSeq: 1,
			});
			// Verification bound to the pending attempt is the only way out.
			const verified = verify(state, 'op-1', 'confirmed_absent', null, T0 + 200);
			expect(verified.mutation.status).toBe('retryable');
			expect(recordOf(verified.state, 'op-1')).toMatchObject({
				status: 'retryable',
				attempts: 1,
				attemptSeq: 1,
			});
		}
	});

	it('requires reconciliation for 2xx with local diskFull instead of manual disk-full retry', () => {
		for (const dispatched of [true, false]) {
			let state = addOp(makeState({ policy }), 1).state;
			const result = dispatch(
				state,
				'op-1',
				{ status: 200, dispatched, serverConfirmed: true, diskFull: true },
				T0,
			);
			state = result.state;
			expect(result.mutation, `dispatched=${String(dispatched)}`).toMatchObject({
				status: 'pending_verification',
				previousStatus: 'retryable',
				serverConfirmed: false,
				cursorAdvanced: false,
			});
			expect(recordOf(state, 'op-1')).toMatchObject({
				status: 'pending_verification',
				blockedReason: null,
				receiptState: 'pending_verification',
				lastHttpStatus: 200,
				lastDispatched: dispatched,
				serverConfirmed: false,
				attemptSeq: 1,
			});
			// Never manually retryable as disk_full or resendable before
			// reconciliation.
			const manual = failedMutation(
				retryBlockedOperation(state, { operationId: 'op-1' }, T0 + 100),
			);
			expect(manual.error).toBe('operation_not_blocked');
			expect(manual.state).toBe(state);
			const resend = failedMutation(
				applyDispatchOutcome(
					state,
					{
						operationId: 'op-1',
						observation: { status: 200, dispatched: true, serverConfirmed: true },
					},
					T0 + 100,
				),
			);
			expect(resend.error).toBe('operation_pending_verification');
			expect(resend.state).toBe(state);
			expect(planNextResumeAction(state, T0 + 100)).toMatchObject({
				kind: 'verify_receipt',
				operationId: 'op-1',
				attemptSeq: 1,
			});
			// Verification bound to the pending attempt is the only way out.
			const verified = verify(state, 'op-1', 'confirmed_absent', null, T0 + 200);
			expect(verified.mutation.status).toBe('retryable');
			expect(recordOf(verified.state, 'op-1')).toMatchObject({
				status: 'retryable',
				blockedReason: null,
				idempotencyKey: 'key-1',
			});
		}
	});

	it('caps retries after confirmed_absent when attempts are exhausted', () => {
		let state = makeState({ policy: { maxAttempts: 2, baseDelayMs: 100, maxDelayMs: 1_000 } });
		state = addOp(state, 1).state;
		state = dispatch(state, 'op-1', { dispatched: true, transportError: 'lost_receipt' }, T0).state;
		state = verify(state, 'op-1', 'confirmed_absent', null, T0 + 500).state;
		expect(recordOf(state, 'op-1')).toMatchObject({ status: 'retryable', attempts: 1 });
		state = dispatch(
			state,
			'op-1',
			{ dispatched: true, transportError: 'lost_receipt' },
			T0 + 500,
		).state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'pending_verification',
			attempts: 2,
		});
		state = verify(state, 'op-1', 'confirmed_absent', null, T0 + 1_000).state;
		const record = recordOf(state, 'op-1');
		expect(record).toMatchObject({
			status: 'blocked',
			attempts: 2,
			blockedReason: 'retry_exhausted',
			receiptState: 'confirmed_absent',
			serverConfirmed: false,
			nextAttemptAtMs: null,
		});
		expect(planNextResumeAction(state, T0 + 1_000_000)).toEqual({
			kind: 'none',
			reason: 'waiting_for_user',
		});
	});

	it('does not advance a cursor while a rescan is required, but still confirms presence', () => {
		let state = pendingState('obs-1');
		const invalidated = invalidateSyncCursor(state, { scope: SCOPE_A, reason: 'expired' }, T0 + 100);
		state = invalidated.state;
		const result = verify(state, 'op-1', 'confirmed_present', 'obs-2', T0 + 200);
		expect(recordOf(result.state, 'op-1')).toMatchObject({
			status: 'synced',
			serverConfirmed: true,
			confirmedBy: 'receipt_verification',
		});
		expect(result.mutation.cursorAdvanced).toBe(false);
		expect(cursorOf(result.state)).toMatchObject({
			cursor: 'obs-1',
			validity: 'expired',
			rescanRequired: true,
		});
	});

	it('rejects verification for wrong statuses/outcomes/cursors fail-closed', () => {
		const state = pendingState('obs-1');
		const retryState = addOp(makeState({ policy }), 1).state;
		expect(
			failedMutation(
				applyReceiptVerification(retryState, { operationId: 'op-1', outcome: 'confirmed_present' }, T0),
			).error,
		).toBe('operation_not_pending_verification');
		expect(
			failedMutation(
				applyReceiptVerification(state, { operationId: 'op-1', outcome: 'bogus' }, T0),
			).error,
		).toBe('invalid_verification_outcome');
		expect(
			failedMutation(
				applyReceiptVerification(state, { operationId: 'op-1', outcome: 'confirmed_present', cursor: '' }, T0),
			).error,
		).toBe('invalid_cursor');
		expect(
			failedMutation(
				applyReceiptVerification(state, { operationId: 'op-1', outcome: 'confirmed_present', cursor: 5 }, T0),
			).error,
		).toBe('invalid_cursor');
		expect(
			failedMutation(applyReceiptVerification(state, { operationId: 'missing', outcome: 'unknown' }, T0))
				.error,
		).toBe('unknown_operation');
		expect(
			failedMutation(applyReceiptVerification(state, null, T0)).error,
		).toBe('invalid_request');
		expect(
			failedMutation(applyReceiptVerification(state, { operationId: 'op-1', outcome: 'unknown' }, -1))
				.error,
		).toBe('invalid_clock');

		// Synced operations only accept an idempotent confirmed_present repeat.
		const synced = verify(state, 'op-1', 'confirmed_present', 'obs-2', T0 + 200).state;
		expect(
			failedMutation(
				applyReceiptVerification(synced, { operationId: 'op-1', outcome: 'confirmed_absent' }, T0 + 300),
			).error,
		).toBe('operation_already_synced');
		expect(
			failedMutation(
				applyReceiptVerification(synced, { operationId: 'op-1', outcome: 'unknown' }, T0 + 300),
			).error,
		).toBe('operation_already_synced');
		const repeat = okMutation(
			applyReceiptVerification(
				synced,
				{ operationId: 'op-1', outcome: 'confirmed_present', cursor: 'obs-1' },
				T0 + 300,
			),
		);
		// A late/duplicate confirmed_present must never overwrite a settled
		// cursor; it reports no advance and leaves state untouched.
		expect(repeat.state).toBe(synced);
		expect(recordOf(repeat.state, 'op-1')).toMatchObject({
			status: 'synced',
			confirmedBy: 'receipt_verification',
			totalAttempts: 1,
		});
		expect(cursorOf(repeat.state)?.cursor).toBe('obs-2');
		expect(repeat.cursorAdvanced).toBe(false);
		// Repeat with no cursor is a true no-op (same state reference).
		const noop = okMutation(
			applyReceiptVerification(synced, { operationId: 'op-1', outcome: 'confirmed_present' }, T0 + 300),
		);
		expect(noop.state).toBe(synced);
	});

	it('late/duplicate confirmed_present preserves a settled cursor but fills an unsettled one', () => {
		// Settled cursor: a newer settled cursor is never regressed by a late
		// confirmation for an already-synced operation.
		let settled = pendingState('obs-1');
		settled = verify(settled, 'op-1', 'confirmed_present', 'obs-2', T0 + 200).state;
		const preserved = okMutation(
			applyReceiptVerification(
				settled,
				{ operationId: 'op-1', outcome: 'confirmed_present', cursor: 'obs-old' },
				T0 + 300,
			),
		);
		expect(preserved.state).toBe(settled);
		expect(preserved.previousStatus).toBe('synced');
		expect(preserved.status).toBe('synced');
		expect(preserved.serverConfirmed).toBe(true);
		expect(preserved.cursorAdvanced).toBe(false);
		expect(cursorOf(preserved.state)?.cursor).toBe('obs-2');

		// An existing but unsettled (null) cursor can still be filled.
		let unsettled = pendingState(null);
		expect(cursorOf(unsettled)?.cursor).toBeNull();
		unsettled = verify(unsettled, 'op-1', 'confirmed_present', null, T0 + 200).state;
		const filled = okMutation(
			applyReceiptVerification(
				unsettled,
				{ operationId: 'op-1', outcome: 'confirmed_present', cursor: 'obs-fill' },
				T0 + 300,
			),
		);
		expect(filled.state).not.toBe(unsettled);
		expect(filled.cursorAdvanced).toBe(true);
		expect(cursorOf(filled.state)).toMatchObject({
			cursor: 'obs-fill',
			validity: 'valid',
			rescanRequired: false,
		});

		// A missing scope cursor record is also unsettled and gets populated.
		let missing = addOp(makeState({ policy }), 1).state;
		expect(cursorOf(missing)).toBeNull();
		missing = dispatch(
			missing,
			'op-1',
			{ status: 200, dispatched: true, serverConfirmed: true },
			T0,
		).state;
		const created = okMutation(
			applyReceiptVerification(
				missing,
				{ operationId: 'op-1', outcome: 'confirmed_present', cursor: 'obs-created' },
				T0 + 300,
			),
		);
		expect(created.cursorAdvanced).toBe(true);
		expect(cursorOf(created.state)?.cursor).toBe('obs-created');
	});

	it('late confirmed_present with a lexicographically higher cursor never overwrites a settled cursor', () => {
		let settled = pendingState('obs-1');
		settled = verify(settled, 'op-1', 'confirmed_present', 'obs-2', T0 + 200).state;
		const preserved = okMutation(
			applyReceiptVerification(
				settled,
				{ operationId: 'op-1', outcome: 'confirmed_present', cursor: 'obs-3' },
				T0 + 300,
			),
		);
		expect(preserved.state).toBe(settled);
		expect(preserved.previousStatus).toBe('synced');
		expect(preserved.status).toBe('synced');
		expect(preserved.serverConfirmed).toBe(true);
		expect(preserved.cursorAdvanced).toBe(false);
		expect(cursorOf(preserved.state)).toMatchObject({
			cursor: 'obs-2',
			validity: 'valid',
			rescanRequired: false,
		});
	});
});

// ── auth, conflict, blocked controls ────────────────────────────────────────

describe('auth-required, conflict and blocked recovery controls', () => {
	it('parks 401/403 as auth_required and resumes with the same key after auth restoration', () => {
		for (const status of [401, 403]) {
			let state = addOp(makeState(), 1).state;
			const result = dispatch(state, 'op-1', { status, dispatched: true }, T0);
			state = result.state;
			expect(recordOf(state, 'op-1')).toMatchObject({
				status: 'auth_required',
				serverConfirmed: false,
				confirmedBy: null,
				nextAttemptAtMs: null,
				lastReason: 'auth_required',
				lastHttpStatus: status,
				attempts: 1,
			});
			expect(planNextResumeAction(state, T0 + 1_000_000)).toEqual({
				kind: 'none',
				reason: 'waiting_for_user',
			});
			expect(
				failedMutation(
					applyDispatchOutcome(
						state,
						{ operationId: 'op-1', observation: { status: 200, dispatched: true, serverConfirmed: true } },
						T0 + 1_000,
					),
				).error,
			).toBe('operation_auth_required');

			const restored = okMutation(markAuthRestored(state, null, T0 + 1_000));
			state = restored.state;
			expect(recordOf(state, 'op-1')).toMatchObject({
				status: 'retryable',
				attempts: 0,
				totalAttempts: 1,
				nextAttemptAtMs: T0 + 1_000,
				idempotencyKey: 'key-1',
				lastReason: null,
				serverConfirmed: false,
			});
			expect(planNextResumeAction(state, T0 + 1_000)).toMatchObject({
				kind: 'dispatch',
				operationId: 'op-1',
				idempotencyKey: 'key-1',
				attempt: 1,
			});
		}
	});

	it('scopes auth restoration by operation or scope and rejects mismatches', () => {
		let state = makeState();
		state = addOp(state, 1, { scope: SCOPE_A }).state;
		state = addOp(state, 2, { scope: SCOPE_B }).state;
		state = dispatch(state, 'op-1', { status: 401, dispatched: true }, T0).state;
		state = dispatch(state, 'op-2', { status: 403, dispatched: true }, T0).state;

		const restoredScope = okMutation(markAuthRestored(state, { scope: SCOPE_A }, T0 + 100));
		expect(restoredScope.affectedOperationIds).toEqual(['op-1']);
		expect(recordOf(restoredScope.state, 'op-1').status).toBe('retryable');
		expect(recordOf(restoredScope.state, 'op-2').status).toBe('auth_required');
		const restoredOp = okMutation(
			markAuthRestored(restoredScope.state, { operationId: 'op-2' }, T0 + 200),
		);
		expect(restoredOp.affectedOperationIds).toEqual(['op-2']);
		expect(recordOf(restoredOp.state, 'op-2').status).toBe('retryable');
		expect(recordOf(restoredOp.state, 'op-1')).toMatchObject({
			status: 'retryable',
			nextAttemptAtMs: T0 + 100,
		});
		// No auth-required work left -> fail closed, state unchanged.
		const none = failedMutation(markAuthRestored(restoredOp.state, {}, T0 + 300));
		expect(none.error).toBe('no_matching_auth_required_operation');
		expect(none.state).toBe(restoredOp.state);
		expect(
			failedMutation(markAuthRestored(state, { operationId: 'op-1', scope: SCOPE_B }, T0)).error,
		).toBe('operation_scope_mismatch');
		expect(
			failedMutation(markAuthRestored(state, { operationId: 'missing' }, T0)).error,
		).toBe('unknown_operation');
		expect(
			failedMutation(markAuthRestored(state, { operationId: 'op-1', scope: { ...SCOPE_A, source: '' } }, T0))
				.error,
		).toBe('invalid_scope');
		expect(
			failedMutation(markAuthRestored(state, 'bad' as unknown as AuthRestoreRequest, T0)).error,
		).toBe(
			'invalid_request',
		);
		expect(failedMutation(markAuthRestored(state, { operationId: 'op-1' }, -1)).error).toBe(
			'invalid_clock',
		);
	});

	it('parks version/ETag conflicts and requires explicit rebase resolution', () => {
		const observations: Array<[DispatchObservation, 'version' | 'etag']> = [
			[{ status: 409, dispatched: true }, 'version'],
			[{ status: 412, dispatched: true }, 'etag'],
			[{ status: 409, versionMismatch: true, dispatched: true }, 'version'],
			[{ status: 412, etagMismatch: true, dispatched: true }, 'etag'],
		];
		for (const [observation, conflictKind] of observations) {
			let state = addOp(makeState(), 1).state;
			const result = dispatch(state, 'op-1', observation, T0);
			state = result.state;
			expect(recordOf(state, 'op-1')).toMatchObject({
				status: 'conflict',
				conflictKind,
				serverConfirmed: false,
				confirmedBy: null,
				nextAttemptAtMs: null,
				lastReason: conflictKind === 'etag' ? 'etag_conflict' : 'version_conflict',
			});
			expect(planNextResumeAction(state, T0 + 1_000_000)).toEqual({
				kind: 'none',
				reason: 'waiting_for_user',
			});
			expect(
				failedMutation(
					applyDispatchOutcome(
						state,
						{ operationId: 'op-1', observation: { status: 200, dispatched: true, serverConfirmed: true } },
						T0 + 100,
					),
				).error,
			).toBe('operation_conflict');

			const resolved = okMutation(
				resolveConflict(
					state,
					{ operationId: 'op-1', baseVersionId: 99, baseEtag: 'etag-new' },
					T0 + 500,
				),
			);
			expect(recordOf(resolved.state, 'op-1')).toMatchObject({
				status: 'retryable',
				attempts: 0,
				totalAttempts: 1,
				nextAttemptAtMs: T0 + 500,
				idempotencyKey: 'key-1',
				baseVersionId: 99,
				baseEtag: 'etag-new',
				conflictKind: null,
				lastReason: null,
			});
			expect(planNextResumeAction(resolved.state, T0 + 500)).toMatchObject({
				kind: 'dispatch',
				operationId: 'op-1',
				idempotencyKey: 'key-1',
				attempt: 1,
			});
		}

		const conflictState = dispatch(addOp(makeState(), 1).state, 'op-1', { status: 409, dispatched: true }, T0)
			.state;
		const cleared = okMutation(
			resolveConflict(conflictState, { operationId: 'op-1', baseVersionId: null, baseEtag: null }, T0 + 1),
		);
		expect(recordOf(cleared.state, 'op-1')).toMatchObject({ baseVersionId: null, baseEtag: null });
		expect(
			failedMutation(resolveConflict(conflictState, { operationId: 'op-1', baseVersionId: 0 }, T0))
				.error,
		).toBe('invalid_base_version');
		expect(
			failedMutation(resolveConflict(conflictState, { operationId: 'op-1', baseEtag: ' bad ' }, T0))
				.error,
		).toBe('invalid_base_etag');
		expect(
			failedMutation(resolveConflict(conflictState, { operationId: 'missing' }, T0)).error,
		).toBe('unknown_operation');
		const retryable = addOp(makeState(), 1).state;
		expect(
			failedMutation(resolveConflict(retryable, { operationId: 'op-1' }, T0)).error,
		).toBe('operation_not_in_conflict');
	});

	it('blocks disk-full/fatal operations and only allows manual retry for disk-full/exhausted', () => {
		let state = addOp(makeState(), 1).state;
		state = dispatch(state, 'op-1', { diskFull: true, dispatched: false }, T0).state;
		expect(recordOf(state, 'op-1')).toMatchObject({
			status: 'blocked',
			blockedReason: 'disk_full',
			serverConfirmed: false,
			nextAttemptAtMs: null,
		});
		expect(planNextResumeAction(state, T0)).toEqual({ kind: 'none', reason: 'waiting_for_user' });
		const retried = okMutation(retryBlockedOperation(state, { operationId: 'op-1' }, T0 + 100));
		expect(recordOf(retried.state, 'op-1')).toMatchObject({
			status: 'retryable',
			attempts: 0,
			nextAttemptAtMs: T0 + 100,
			idempotencyKey: 'key-1',
			blockedReason: null,
		});

		let fatalState = addOp(makeState(), 1).state;
		fatalState = dispatch(fatalState, 'op-1', { status: 422, dispatched: true }, T0).state;
		expect(recordOf(fatalState, 'op-1')).toMatchObject({
			status: 'blocked',
			blockedReason: 'fatal',
		});
		const refusedFatal = failedMutation(
			retryBlockedOperation(fatalState, { operationId: 'op-1' }, T0 + 100),
		);
		expect(refusedFatal.error).toBe('operation_not_manually_retryable');
		expect(refusedFatal.state).toBe(fatalState);

		let malformedState = addOp(makeState(), 1).state;
		malformedState = dispatch(malformedState, 'op-1', { dispatched: false }, T0).state;
		expect(recordOf(malformedState, 'op-1')).toMatchObject({
			status: 'blocked',
			blockedReason: 'malformed_observation',
		});
		expect(
			failedMutation(retryBlockedOperation(malformedState, { operationId: 'op-1' }, T0)).error,
		).toBe('operation_not_manually_retryable');
		expect(
			failedMutation(retryBlockedOperation(retried.state, { operationId: 'op-1' }, T0)).error,
		).toBe('operation_not_blocked');
		expect(
			failedMutation(retryBlockedOperation(fatalState, { operationId: 'missing' }, T0)).error,
		).toBe('unknown_operation');
	});
});

// ── cursor invalidation and rescan ──────────────────────────────────────────

describe('invalid/expired cursor recovery preserves unconfirmed operations', () => {
	function richState(): ResumeState {
		let state = makeState({ cursors: [{ scope: SCOPE_A, cursor: 'obs-1' }] });
		state = addOp(state, 1).state;
		// op-1: synced (advances cursor) so resume entries exclude it.
		state = dispatch(
			state,
			'op-1',
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: 'obs-2' },
			T0,
		).state;
		state = addOp(state, 2).state;
		state = dispatch(state, 'op-2', { dispatched: true, transportError: 'lost_receipt' }, T0).state;
		state = addOp(state, 3).state;
		state = dispatch(state, 'op-3', { status: 429, dispatched: true, retryAfter: '30' }, T0).state;
		state = addOp(state, 4).state;
		state = dispatch(state, 'op-4', { status: 401, dispatched: true }, T0).state;
		state = addOp(state, 5).state;
		state = dispatch(state, 'op-5', { status: 409, dispatched: true }, T0).state;
		state = addOp(state, 6).state;
		state = dispatch(state, 'op-6', { diskFull: true, dispatched: false }, T0).state;
		return state;
	}

	it('returns a deterministic rescan plan and surfaces every unconfirmed op in place', () => {
		const before = richState();
		expect(cursorOf(before)?.cursor).toBe('obs-2');
		const beforeOps = before.operations;
		const beforeEntries = listResumeEntries(before, T0 + 10_000);
		expect(beforeEntries).toHaveLength(5); // op-1 synced is not a resume entry
		expect(beforeEntries.map((entry) => entry.operationId)).toEqual([
			'op-2',
			'op-3',
			'op-4',
			'op-5',
			'op-6',
		]);

		const result = invalidateSyncCursor(before, { scope: SCOPE_A, reason: 'expired' }, T0 + 10_000);
		expect(result.ok).toBe(true);
		expect(result.error).toBeNull();
		expect(result.droppedOperationIds).toEqual([]);
		expect(result.preservedOperationIds).toEqual(['op-1', 'op-2', 'op-3', 'op-4', 'op-5', 'op-6']);
		// Exact same operation array/records: nothing dropped or rewritten.
		expect(result.state.operations).toBe(beforeOps);
		expect(result.rescan).toEqual({
			scope: SCOPE_A,
			scopeKey: operationScopeKey(SCOPE_A),
			reason: 'expired',
			previousCursor: 'obs-2',
			generation: 1,
			rescanRequired: true,
		});
		expect(result.affectedCursorKey).toBe(operationScopeKey(SCOPE_A));
		expect(cursorOf(result.state)).toMatchObject({
			scopeKey: operationScopeKey(SCOPE_A),
			scope: SCOPE_A,
			cursor: 'obs-2',
			validity: 'expired',
			rescanRequired: true,
			resetReason: 'expired',
			resetAtMs: T0 + 10_000,
			rescanGeneration: 1,
		});
		expect(result.resumeEntries).toHaveLength(5);
		expect(result.resumeEntries.map((entry) => entry.operationId)).toEqual([
			'op-2',
			'op-3',
			'op-4',
			'op-5',
			'op-6',
		]);
		for (const entry of result.resumeEntries) {
			expect(entry.awaitingCursorRescan).toBe(true);
			expect(entry.serverConfirmed).toBe(false);
			expect(entry.dispatchable).toBe(false);
		}
		const statuses = result.resumeEntries.map((entry) => entry.status);
		expect(statuses).toEqual([
			'pending_verification',
			'retryable',
			'auth_required',
			'conflict',
			'blocked',
		]);
		// Idempotency keys and statuses survive the reset unchanged.
		for (const oldOp of beforeOps) {
			const nowOp = recordOf(result.state, oldOp.id);
			expect(nowOp.idempotencyKey).toBe(oldOp.idempotencyKey);
			expect(nowOp.status).toBe(oldOp.status);
			expect(nowOp.attempts).toBe(oldOp.attempts);
			expect(nowOp.sequence).toBe(oldOp.sequence);
		}

		// Pending verification still outranks the rescan; after it resolves the
		// rescan action appears, then dispatch resumes.
		expect(planNextResumeAction(result.state, T0 + 10_000)).toMatchObject({
			kind: 'verify_receipt',
			operationId: 'op-2',
		});
		const afterVerify = verify(result.state, 'op-2', 'confirmed_present', null, T0 + 11_000).state;
		expect(planNextResumeAction(afterVerify, T0 + 11_000)).toMatchObject({
			kind: 'rescan_cursor',
			scopeKey: operationScopeKey(SCOPE_A),
			generation: 1,
			reason: 'expired',
		});

		// Completing the rescan with an invalid cursor fails closed.
		for (const badCursor of ['', '  ', 42, null, undefined]) {
			const failed = completeCursorRescan(
				afterVerify,
				{ scope: SCOPE_A, cursor: badCursor, generation: 1 },
				T0 + 12_000,
			);
			expect(failed.ok).toBe(false);
			expect(failed.error).toBe('invalid_cursor');
			expect(failed.rescan).toBeNull();
			expect(failed.state).toBe(afterVerify);
			expect(cursorOf(failed.state)?.rescanRequired).toBe(true);
		}
		const completed = completeCursorRescan(
			afterVerify,
			{ scope: SCOPE_A, cursor: 'snap-1', generation: 1 },
			T0 + 12_000,
		);
		expect(completed.ok).toBe(true);
		expect(completed.error).toBeNull();
		expect(completed.rescan).toBeNull();
		expect(completed.completedRescan).toEqual({
			scope: SCOPE_A,
			scopeKey: operationScopeKey(SCOPE_A),
			cursor: 'snap-1',
			generation: 1,
		});
		expect(completed.preservedOperationIds).toEqual([
			'op-1',
			'op-2',
			'op-3',
			'op-4',
			'op-5',
			'op-6',
		]);
		expect(completed.droppedOperationIds).toEqual([]);
		expect(completed.state.operations).toBe(afterVerify.operations);
		expect(cursorOf(completed.state)).toMatchObject({
			cursor: 'snap-1',
			validity: 'valid',
			rescanRequired: false,
			resetReason: 'expired',
			resetAtMs: T0 + 10_000,
			rescanGeneration: 1,
		});
		const entriesAfter = listResumeEntries(completed.state, T0 + 12_000);
		expect(entriesAfter.map((entry) => entry.operationId)).toEqual(['op-3', 'op-4', 'op-5', 'op-6']);
		for (const entry of entriesAfter) expect(entry.awaitingCursorRescan).toBe(false);
		// op-3 was throttled until T0+30_000; it is still preserved and becomes
		// dispatchable once due.
		expect(planNextResumeAction(completed.state, T0 + 12_000)).toEqual({
			kind: 'none',
			reason: 'waiting_for_retry',
		});
		expect(planNextResumeAction(completed.state, T0 + 30_000)).toMatchObject({
			kind: 'dispatch',
			operationId: 'op-3',
			idempotencyKey: 'key-3',
		});
	});

	it('increments rescan generation across repeated resets and handles untracked scopes', () => {
		const state = addOp(makeState({ cursors: [{ scope: SCOPE_A, cursor: 'c0' }] }), 1).state;
		const first = invalidateSyncCursor(state, { scope: SCOPE_A, reason: 'invalid' }, T0 + 1);
		expect(first.ok).toBe(true);
		expect(cursorOf(first.state)).toMatchObject({
			cursor: 'c0',
			validity: 'invalid',
			rescanRequired: true,
			resetReason: 'invalid',
			rescanGeneration: 1,
		});
		const second = invalidateSyncCursor(first.state, { scope: SCOPE_A, reason: 'unknown' }, T0 + 2);
		expect(second.ok).toBe(true);
		expect(cursorOf(second.state)).toMatchObject({
			cursor: 'c0',
			validity: 'unknown',
			rescanRequired: true,
			resetReason: 'unknown',
			resetAtMs: T0 + 2,
			rescanGeneration: 2,
		});
		expect(second.state.operations).toBe(first.state.operations);
		expect(second.rescan).toMatchObject({ generation: 2, reason: 'unknown' });

		// Resetting a scope that was never tracked creates an audited invalid
		// cursor entry without touching operations.
		const untracked = invalidateSyncCursor(second.state, { scope: SCOPE_B, reason: 'expired' }, T0 + 3);
		expect(untracked.ok).toBe(true);
		expect(untracked.rescan).toMatchObject({
			scope: SCOPE_B,
			previousCursor: null,
			generation: 1,
		});
		expect(cursorOf(untracked.state, SCOPE_B)).toMatchObject({
			cursor: null,
			validity: 'expired',
			rescanRequired: true,
			rescanGeneration: 1,
		});
		expect(untracked.state.operations).toBe(second.state.operations);

		// Completing a rescan on a never-tracked scope is rejected fail-closed
		// and never creates a cursor.
		const fresh = completeCursorRescan(
			makeState(),
			{ scope: SCOPE_B, cursor: 'fresh', generation: 1 },
			T0,
		);
		expect(fresh.ok).toBe(false);
		expect(fresh.error).toBe('rescan_not_required');
		expect(fresh.state.cursors).toEqual({});
	});

	it('rejects stale or unrequested rescan completions without mutating the cursor', () => {
		let state = makeState({ cursors: [{ scope: SCOPE_A, cursor: 'c0' }] });
		state = addOp(state, 1).state;
		const reset1 = invalidateSyncCursor(state, { scope: SCOPE_A, reason: 'invalid' }, T0 + 1);
		expect(reset1.ok).toBe(true);
		const reset2 = invalidateSyncCursor(reset1.state, { scope: SCOPE_A, reason: 'expired' }, T0 + 2);
		expect(reset2.ok).toBe(true);
		expect(cursorOf(reset2.state)).toMatchObject({
			rescanRequired: true,
			rescanGeneration: 2,
			resetReason: 'expired',
			resetAtMs: T0 + 2,
		});

		// A late completion for rescan #1 must not overwrite the newer reset #2.
		const stale = completeCursorRescan(
			reset2.state,
			{ scope: SCOPE_A, cursor: 'stale-snap', generation: 1 },
			T0 + 3,
		);
		expect(stale.ok).toBe(false);
		expect(stale.error).toBe('rescan_generation_mismatch');
		expect(stale.state).toBe(reset2.state);
		expect(stale.rescan).toBeNull();
		expect(stale.completedRescan).toBeNull();
		expect(stale.affectedCursorKey).toBeNull();
		expect(stale.state.operations).toBe(reset2.state.operations);
		expect(cursorOf(stale.state)).toMatchObject({
			cursor: 'c0',
			validity: 'expired',
			rescanRequired: true,
			rescanGeneration: 2,
			resetReason: 'expired',
			resetAtMs: T0 + 2,
		});

		// An unknown/future generation is rejected the same way.
		const future = completeCursorRescan(
			reset2.state,
			{ scope: SCOPE_A, cursor: 'future-snap', generation: 3 },
			T0 + 3,
		);
		expect(future.ok).toBe(false);
		expect(future.error).toBe('rescan_generation_mismatch');
		expect(future.state).toBe(reset2.state);

		// Missing or malformed generations fail closed before touching state.
		for (const badGeneration of [
			undefined,
			null,
			0,
			-1,
			1.5,
			'2',
			Number.NaN,
			Number.POSITIVE_INFINITY,
		]) {
			const failed = completeCursorRescan(
				reset2.state,
				{ scope: SCOPE_A, cursor: 'bad-gen', generation: badGeneration },
				T0 + 3,
			);
			expect(failed.ok).toBe(false);
			expect(failed.error).toBe('invalid_rescan_generation');
			expect(failed.state).toBe(reset2.state);
			expect(cursorOf(failed.state)).toMatchObject({
				cursor: 'c0',
				rescanRequired: true,
				rescanGeneration: 2,
			});
		}

		// The matching generation completes once; replaying it afterwards is an
		// unrequested completion and cannot overwrite the fresh snapshot cursor.
		const completed = completeCursorRescan(
			reset2.state,
			{ scope: SCOPE_A, cursor: 'snap-2', generation: 2 },
			T0 + 4,
		);
		expect(completed.ok).toBe(true);
		expect(completed.completedRescan).toEqual({
			scope: SCOPE_A,
			scopeKey: operationScopeKey(SCOPE_A),
			cursor: 'snap-2',
			generation: 2,
		});
		expect(cursorOf(completed.state)).toMatchObject({
			cursor: 'snap-2',
			validity: 'valid',
			rescanRequired: false,
			resetReason: 'expired',
			resetAtMs: T0 + 2,
			rescanGeneration: 2,
		});
		const replay = completeCursorRescan(
			completed.state,
			{ scope: SCOPE_A, cursor: 'old-snap', generation: 2 },
			T0 + 5,
		);
		expect(replay.ok).toBe(false);
		expect(replay.error).toBe('rescan_not_required');
		expect(replay.state).toBe(completed.state);
		expect(cursorOf(replay.state)?.cursor).toBe('snap-2');

		// A healthy cursor can never be overwritten by an unrequested completion.
		const healthyState = addOp(
			makeState({ cursors: [{ scope: SCOPE_A, cursor: 'healthy' }] }),
			1,
		).state;
		const unrequested = completeCursorRescan(
			healthyState,
			{ scope: SCOPE_A, cursor: 'overwrite', generation: 1 },
			T0 + 6,
		);
		expect(unrequested.ok).toBe(false);
		expect(unrequested.error).toBe('rescan_not_required');
		expect(unrequested.state).toBe(healthyState);
		expect(cursorOf(unrequested.state)?.cursor).toBe('healthy');
	});

	it('rejects malformed invalidation requests without dropping operations', () => {
		const state = addOp(makeState(), 1).state;
		const cases: Array<[unknown, string]> = [
			[null, 'invalid_request'],
			['bad', 'invalid_request'],
			[{ scope: { ...SCOPE_A, objectId: '' }, reason: 'invalid' }, 'invalid_scope'],
			[{ scope: SCOPE_A, reason: 'bogus' }, 'invalid_cursor_reset_reason'],
			[{ scope: SCOPE_A }, 'invalid_cursor_reset_reason'],
		];
		for (const [request, error] of cases) {
			const result = invalidateSyncCursor(state, request, T0);
			expect(result.ok).toBe(false);
			expect(result.error).toBe(error);
			expect(result.rescan).toBeNull();
			expect(result.state).toBe(state);
			expect(result.droppedOperationIds).toEqual([]);
			expect(result.preservedOperationIds).toEqual(['op-1']);
		}
		const badClock = invalidateSyncCursor(state, { scope: SCOPE_A, reason: 'invalid' }, -5);
		expect(badClock.ok).toBe(false);
		expect(badClock.error).toBe('invalid_clock');
		expect(badClock.state).toBe(state);
		expect(
			completeCursorRescan(
				state,
				{ scope: { ...SCOPE_A, objectId: '' }, cursor: 'c', generation: 1 },
				T0,
			).error,
		).toBe('invalid_scope');
		expect(completeCursorRescan(state, null, T0).error).toBe('invalid_request');
		expect(
			completeCursorRescan(state, { scope: SCOPE_A, cursor: 'c', generation: 1 }, Number.NaN).error,
		).toBe('invalid_clock');
	});

	it('keeps cursors and operations isolated per scope identity', () => {
		let state = makeState({
			cursors: [
				{ scope: SCOPE_A, cursor: 'a-0' },
				{ scope: SCOPE_B, cursor: 'b-0' },
				{ scope: SCOPE_OTHER_ACCOUNT, cursor: 'acct-0' },
			],
		});
		state = addOp(state, 1, { scope: SCOPE_A }).state;
		state = addOp(state, 2, { scope: SCOPE_B }).state;
		state = addOp(state, 3, { scope: SCOPE_OTHER_ACCOUNT }).state;
		const reset = invalidateSyncCursor(state, { scope: SCOPE_A, reason: 'expired' }, T0 + 10);
		expect(reset.ok).toBe(true);
		expect(cursorOf(reset.state, SCOPE_A)).toMatchObject({
			validity: 'expired',
			rescanRequired: true,
		});
		expect(cursorOf(reset.state, SCOPE_B)).toMatchObject({
			cursor: 'b-0',
			validity: 'valid',
			rescanRequired: false,
		});
		expect(cursorOf(reset.state, SCOPE_OTHER_ACCOUNT)).toMatchObject({
			cursor: 'acct-0',
			validity: 'valid',
			rescanRequired: false,
		});
		const entries = listResumeEntries(reset.state, T0 + 10);
		expect(entries.map((entry) => [entry.operationId, entry.awaitingCursorRescan])).toEqual([
			['op-1', true],
			['op-2', false],
			['op-3', false],
		]);
		expect(entries[1]?.dispatchable).toBe(true);
		expect(entries[2]?.dispatchable).toBe(true);
		expect(entries[0]?.dispatchable).toBe(false);
		// Rescan scope A only; scope B/account ops still independent.
		const completed = completeCursorRescan(
			reset.state,
			{ scope: SCOPE_A, cursor: 'a-1', generation: 1 },
			T0 + 20,
		);
		expect(completed.ok).toBe(true);
		expect(cursorOf(completed.state, SCOPE_B)?.cursor).toBe('b-0');
		expect(cursorOf(completed.state, SCOPE_OTHER_ACCOUNT)?.cursor).toBe('acct-0');
		// Dispatching one scope's operation must not advance another scope's cursor.
		const result = dispatch(
			completed.state,
			'op-2',
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: 'b-1' },
			T0 + 20,
		);
		expect(cursorOf(result.state, SCOPE_A)?.cursor).toBe('a-1');
		expect(cursorOf(result.state, SCOPE_B)?.cursor).toBe('b-1');
		expect(cursorOf(result.state, SCOPE_OTHER_ACCOUNT)?.cursor).toBe('acct-0');
	});
});

// ── resume entries ──────────────────────────────────────────────────────────

describe('in-place resume entries', () => {
	it('surface every unconfirmed status with deterministic flags and wait times', () => {
		const policy: RetryPolicy = { maxAttempts: 5, baseDelayMs: 100, maxDelayMs: 1_000 };
		let state = makeState({ policy });
		state = addOp(state, 1).state; // retryable after offline
		state = dispatch(state, 'op-1', { dispatched: false, transportError: 'offline' }, T0).state;
		state = addOp(state, 2).state;
		state = dispatch(state, 'op-2', { dispatched: true, transportError: 'lost_receipt' }, T0).state;
		state = addOp(state, 3).state;
		state = dispatch(state, 'op-3', { status: 401, dispatched: true }, T0).state;
		state = addOp(state, 4).state;
		state = dispatch(state, 'op-4', { status: 409, dispatched: true }, T0).state;
		state = addOp(state, 5).state;
		state = dispatch(state, 'op-5', { diskFull: true, dispatched: false }, T0).state;
		state = addOp(state, 6).state;
		state = dispatch(
			state,
			'op-6',
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: 'cur-6' },
			T0,
		).state;

		const entries = listResumeEntries(state, T0 + 40);
		expect(entries.map((entry) => entry.operationId)).toEqual(['op-1', 'op-2', 'op-3', 'op-4', 'op-5']);
		expect(entries[0]).toMatchObject({
			status: 'retryable',
			attempts: 1,
			attemptsRemaining: 4,
			totalAttempts: 1,
			nextAttemptAtMs: T0 + 100,
			waitMs: 60,
			dispatchable: false,
			requiresVerification: false,
			requiresAuth: false,
			hasConflict: false,
			blocked: false,
			blockedReason: null,
			reason: 'offline',
			lastDispatched: false,
			serverConfirmed: false,
			awaitingCursorRescan: false,
			idempotencyKey: 'key-1',
			objectId: SCOPE_A.objectId,
			scopeKey: operationScopeKey(SCOPE_A),
			kind: 'upsert',
			sequence: 1,
		});
		expect(entries[1]).toMatchObject({
			status: 'pending_verification',
			requiresVerification: true,
			dispatchable: false,
			waitMs: null,
			nextAttemptAtMs: null,
			reason: 'lost_receipt',
		});
		expect(entries[2]).toMatchObject({
			status: 'auth_required',
			requiresAuth: true,
			dispatchable: false,
			waitMs: null,
			reason: 'auth_required',
		});
		expect(entries[3]).toMatchObject({
			status: 'conflict',
			hasConflict: true,
			dispatchable: false,
			waitMs: null,
		});
		expect(entries[4]).toMatchObject({
			status: 'blocked',
			blocked: true,
			blockedReason: 'disk_full',
			dispatchable: false,
			waitMs: null,
		});

		// Once due, the retryable entry becomes dispatchable at waitMs=0.
		const due = listResumeEntries(state, T0 + 100);
		expect(due[0]).toMatchObject({ dispatchable: true, waitMs: 0 });
		// Invalid clock yields conservative non-dispatchable entries.
		const invalidClock = listResumeEntries(state, -1);
		expect(invalidClock.every((entry) => entry.dispatchable === false && entry.waitMs === null)).toBe(
			true,
		);
		expect(listResumeEntries(null as unknown as ResumeState, T0)).toEqual([]);
		expect(listResumeEntries(state, T0)[0]?.scope).not.toBe(SCOPE_A);
	});
});

// ── deterministic property-style sweep ──────────────────────────────────────

function randomObservation(rng: () => number, _nowMs: number): unknown {
	const category = Math.floor(rng() * 24);
	switch (category) {
		case 0:
			return {
				status: 200 + Math.floor(rng() * 4),
				dispatched: true,
				serverConfirmed: true,
				cursor: `cur-${Math.floor(rng() * 8)}`,
			};
		case 1:
			return { status: 200, dispatched: true, serverConfirmed: false };
		case 2:
			return { status: 401, dispatched: true };
		case 3:
			return { status: 403, dispatched: true };
		case 4: {
			const retryAfter = pick(rng, [
				'0',
				'1',
				'5',
				'12',
				String(30 + Math.floor(rng() * 60)),
				'invalid',
				'Wed, 21 Oct 2015 07:28:00 GMT',
			]);
			return { status: 429, dispatched: true, retryAfter };
		}
		case 5:
			return { status: 429, dispatched: true, retryAfter: Math.floor(rng() * 20) };
		case 6:
			return { status: 409, dispatched: true };
		case 7:
			return { status: 412, dispatched: true };
		case 8:
			return {
				status: 200,
				dispatched: true,
				serverConfirmed: true,
				etagMismatch: rng() < 0.5,
				versionMismatch: rng() < 0.5,
			};
		case 9:
			return { status: 500 + Math.floor(rng() * 100), dispatched: true };
		case 10:
			return { status: 500 + Math.floor(rng() * 100), dispatched: false };
		case 11:
			return { transportError: 'timeout', dispatched: true };
		case 12:
			return { transportError: 'timeout', dispatched: false };
		case 13:
			return { transportError: 'lost_receipt', dispatched: true };
		case 14:
			return { transportError: 'offline', dispatched: false };
		case 15:
			return { transportError: 'offline', dispatched: true };
		case 16:
			return { transportError: 'pre_dispatch', dispatched: false };
		case 17:
			return { transportError: 'pre_dispatch', dispatched: true };
		case 18:
			return { transportError: 'unknown' };
		case 19:
			return { diskFull: true, dispatched: true };
		case 20:
			return { status: 200, dispatched: true, serverConfirmed: true, fatal: true };
		case 21:
			return { status: 404, dispatched: rng() < 0.5 };
		case 22:
			// Malformed / contradictory shapes must fail closed.
			return pick(rng, [
				null,
				'bad',
				{ status: '200', dispatched: true, serverConfirmed: true },
				{ status: 200, dispatched: true, serverConfirmed: true, transportError: 'timeout' },
				{ serverConfirmed: true, dispatched: false },
				{ status: 200, dispatched: true, serverConfirmed: true, cursor: '' },
			]);
		default:
			// Explicit pre-dispatch 408/5xx or 429 without Retry-After.
			return pick(rng, [
				{ status: 408, dispatched: false },
				{ status: 503, dispatched: false },
				{ status: 429, dispatched: true },
				{ status: 201, dispatched: true, serverConfirmed: true },
				{ status: 200, dispatched: undefined, serverConfirmed: true },
			]);
	}
}

function assertStateInvariants(state: ResumeState, expectedKeys: ReadonlyMap<string, string>): void {
	expect(state.schema).toBe(RESUME_STATE_SCHEMA);
	expect(state.operations.length).toBe(expectedKeys.size);
	const ids = new Set<string>();
	const keys = new Set<string>();
	for (const operation of state.operations) {
		expect(OPERATION_STATUSES).toContain(operation.status);
		expect(ids.has(operation.id)).toBe(false);
		ids.add(operation.id);
		expect(keys.has(operation.idempotencyKey)).toBe(false);
		keys.add(operation.idempotencyKey);
		expect(expectedKeys.get(operation.id)).toBe(operation.idempotencyKey);
		expect(operation.attempts).toBeGreaterThanOrEqual(0);
		expect(operation.attempts).toBeLessThanOrEqual(state.policy.maxAttempts);
		expect(operation.attemptSeq).toBeGreaterThanOrEqual(0);
		expect(Number.isSafeInteger(operation.attemptSeq)).toBe(true);
		if (operation.status === 'synced') {
			expect(operation.serverConfirmed).toBe(true);
			expect(operation.nextAttemptAtMs).toBeNull();
			expect(['dispatch', 'receipt_verification']).toContain(operation.confirmedBy);
		} else {
			expect(operation.serverConfirmed).toBe(false);
			expect(operation.confirmedBy).toBeNull();
		}
		if (operation.confirmedBy === 'receipt_verification') {
			expect(operation.status).toBe('synced');
			expect(operation.serverConfirmed).toBe(true);
		}
		if (operation.status === 'pending_verification') {
			expect(operation.confirmedBy).toBeNull();
			expect(operation.nextAttemptAtMs).toBeNull();
			expect(operation.attemptSeq).toBeGreaterThan(0);
		}
		if (operation.status === 'auth_required' || operation.status === 'conflict' || operation.status === 'blocked') {
			expect(operation.nextAttemptAtMs).toBeNull();
		}
		if (operation.status === 'retryable') {
			expect(operation.attempts).toBeLessThan(state.policy.maxAttempts);
			expect(operation.nextAttemptAtMs).not.toBeNull();
		}
		if (operation.reconciliation !== null) {
			expect(OPERATION_STATUSES).toContain(operation.reconciliation.previousStatus);
		}
	}
	for (const cursor of Object.values(state.cursors)) {
		expect(cursor.scopeKey).toBe(operationScopeKey(cursor.scope));
		if (cursor.rescanRequired) {
			expect(cursor.validity).not.toBe('valid');
		} else {
			expect(cursor.validity).toBe('valid');
		}
	}
}

function assertActionInvariants(state: ResumeState, nowMs: number): void {
	const action = planNextResumeAction(state, nowMs);
	if (action.kind === 'dispatch') {
		const record = recordOf(state, action.operationId);
		expect(record.status).toBe('retryable');
		expect(action.idempotencyKey).toBe(record.idempotencyKey);
		expect(action.attempt).toBe(record.attempts + 1);
		expect(record.attempts).toBeLessThan(state.policy.maxAttempts);
		expect(record.nextAttemptAtMs).not.toBeNull();
		expect(nowMs).toBeGreaterThanOrEqual(record.nextAttemptAtMs ?? Number.POSITIVE_INFINITY);
		expect(state.operations.some((operation) => operation.status === 'pending_verification')).toBe(false);
		expect(Object.values(state.cursors).some((cursor) => cursor.rescanRequired)).toBe(false);
	} else if (action.kind === 'verify_receipt') {
		const record = recordOf(state, action.operationId);
		expect(record.status).toBe('pending_verification');
		expect(action.idempotencyKey).toBe(record.idempotencyKey);
		expect(action.attemptSeq).toBe(record.attemptSeq);
	} else if (action.kind === 'rescan_cursor') {
		const cursor = state.cursors[action.scopeKey];
		expect(cursor?.rescanRequired).toBe(true);
		expect(cursor?.rescanGeneration).toBe(action.generation);
		expect(state.operations.some((operation) => operation.status === 'pending_verification')).toBe(false);
	} else {
		expect(['empty', 'waiting_for_retry', 'waiting_for_user', 'invalid_state', 'invalid_clock']).toContain(
			action.reason,
		);
		if (action.reason === 'waiting_for_retry') {
			expect(state.operations.some((operation) => operation.status === 'retryable')).toBe(true);
		}
		if (action.reason === 'waiting_for_user') {
			expect(
				state.operations.some(
					(operation) =>
						operation.status === 'auth_required' ||
						operation.status === 'conflict' ||
						operation.status === 'blocked',
				),
			).toBe(true);
		}
	}
}

function runPropertySweep(seed: number, steps = 40): ResumeState {
	const rng = makeRng(seed);
	const policy: RetryPolicy = { maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 800 };
	let current = makeState({ policy });
	const expectedKeys = new Map<string, string>();
	let nextOp = 1;
	let nowMs = T0;
	const scopes: readonly OperationScope[] = [SCOPE_A, SCOPE_B, SCOPE_OTHER_ACCOUNT];

	for (let step = 0; step < steps; step++) {
		const choice = step === 0 ? 0 : Math.floor(rng() * 11);
		const before = current;
		const beforeJson = JSON.stringify(before);
		const beforeStatuses = new Map(before.operations.map((operation) => [operation.id, operation.status]));
		const newlySyncedEvidence = new Set<string>();
		let expectCursorsUnchanged = false;

		if (choice === 0) {
			if (nextOp <= 12) {
				const duplicateAttempt = nextOp > 1 && rng() < 0.15;
				const operation = duplicateAttempt
					? makeOp(nextOp, { id: 'op-1', idempotencyKey: `key-${nextOp}` })
					: makeOp(nextOp, {
							scope: pick(rng, scopes),
							kind: pick(rng, ['upsert', 'delete', 'move', 'rename'] as const),
							baseVersionId: rng() < 0.5 ? null : 1 + Math.floor(rng() * 10),
							baseEtag: rng() < 0.5 ? null : `etag-${Math.floor(rng() * 4)}`,
						});
				const mutation = enqueueResumeOperation(current, operation, nowMs);
				if (duplicateAttempt) {
					expect(mutation.ok).toBe(false);
					expect(mutation.state).toBe(before);
				} else {
					expect(mutation.ok).toBe(true);
					expectedKeys.set(operation.id, operation.idempotencyKey);
					current = mutation.state;
					nextOp++;
				}
			}
		} else if (choice === 1 || choice === 2 || choice === 3) {
			const plan = planNextResumeAction(current, nowMs);
			let operationId: string | null = null;
			if (plan.kind === 'dispatch') {
				operationId = plan.operationId;
			} else if (current.operations.length > 0) {
				operationId = pick(rng, current.operations).id;
			}
			if (operationId !== null) {
				const observation = randomObservation(rng, nowMs);
				const classification = classifyDispatchObservation(observation, nowMs);
				const target = recordOf(current, operationId);
				const mutation = applyDispatchOutcome(
					current,
					{ operationId, observation },
					nowMs,
				);
				if (mutation.ok) {
					expect(mutation.classification).toEqual(classification);
					if (classification.status === 'synced') {
						newlySyncedEvidence.add(operationId);
					} else {
						expectCursorsUnchanged = true;
					}
					current = mutation.state;
				} else {
					expect(mutation.state).toBe(before);
					expect(JSON.stringify(mutation.state)).toBe(beforeJson);
					// Only retryable due operations may accept a dispatch outcome.
					expect(
						target.status !== 'retryable' ||
							target.attempts >= policy.maxAttempts ||
							target.nextAttemptAtMs === null ||
							nowMs < target.nextAttemptAtMs,
					).toBe(true);
				}
			}
		} else if (choice === 4) {
			const pending = current.operations.filter(
				(operation) => operation.status === 'pending_verification',
			);
			const candidate =
				pending.length > 0
					? pick(rng, pending)
					: current.operations.length > 0
						? pick(rng, current.operations)
						: null;
			if (candidate !== null) {
				const outcome = pick(rng, [
					'confirmed_present',
					'confirmed_absent',
					'unknown',
					'bogus',
				] as const);
				const cursor = pick(rng, [null, `cur-${Math.floor(rng() * 8)}`, '', 42]);
				const attemptSeq = pick(rng, [
					candidate.attemptSeq,
					candidate.attemptSeq,
					candidate.attemptSeq,
					candidate.attemptSeq - 1,
					candidate.attemptSeq + 1,
					undefined,
					null,
				]);
				const mutation = applyReceiptVerification(
					current,
					{ operationId: candidate.id, outcome, cursor, attemptSeq },
					nowMs,
				);
				if (mutation.ok) {
					if (outcome === 'confirmed_present') newlySyncedEvidence.add(candidate.id);
					else expectCursorsUnchanged = true;
					current = mutation.state;
				} else {
					expect(mutation.state).toBe(before);
					expect(JSON.stringify(mutation.state)).toBe(beforeJson);
				}
			}
		} else if (choice === 5) {
			nowMs += Math.floor(rng() * 1_600);
		} else if (choice === 6) {
			const reason = pick(rng, ['invalid', 'expired', 'unknown', 'bogus'] as const);
			const result = invalidateSyncCursor(
				current,
				{ scope: pick(rng, scopes), reason },
				nowMs,
			);
			if (result.ok) {
				expect(result.state.operations).toBe(before.operations);
				expect(result.droppedOperationIds).toEqual([]);
				expect(result.preservedOperationIds).toEqual(
					before.operations.map((operation) => operation.id),
				);
				expect(result.resumeEntries.length).toBe(listResumeEntries(before, nowMs).length);
				current = result.state;
			} else {
				expect(result.state).toBe(before);
				expect(result.droppedOperationIds).toEqual([]);
			}
		} else if (choice === 7) {
			const scope = pick(rng, scopes);
			const cursorRaw = pick(rng, [`snap-${step}`, '', 9]);
			const scopeKey = operationScopeKey(scope);
			const existing = scopeKey === null ? undefined : current.cursors[scopeKey];
			const generation = pick(rng, [
				0,
				1,
				2,
				existing?.rescanGeneration ?? 0,
				(existing?.rescanGeneration ?? 0) + 1,
			]);
			const result = completeCursorRescan(
				current,
				{ scope, cursor: cursorRaw, generation },
				nowMs,
			);
			if (result.ok) {
				expect(result.state.operations).toBe(before.operations);
				expect(result.droppedOperationIds).toEqual([]);
				expect(result.completedRescan?.cursor).toBe(cursorRaw);
				expect(result.completedRescan?.generation).toBe(existing?.rescanGeneration);
				current = result.state;
			} else {
				expect(result.state).toBe(before);
			}
		} else if (choice === 8) {
			const request = pick(rng, [
				null,
				{},
				{ scope: pick(rng, scopes) },
				...(current.operations.length > 0
					? [{ operationId: pick(rng, current.operations).id }]
					: []),
			] as const);
			const mutation = markAuthRestored(current, request, nowMs);
			if (mutation.ok) {
				for (const id of mutation.affectedOperationIds) {
					expect(recordOf(mutation.state, id).status).toBe('retryable');
					expect(recordOf(mutation.state, id).idempotencyKey).toBe(expectedKeys.get(id));
				}
				current = mutation.state;
			} else {
				expect(mutation.state).toBe(before);
			}
		} else if (choice === 9) {
			if (current.operations.length > 0) {
				const operation = pick(rng, current.operations);
				const mutation = resolveConflict(
					current,
					{
						operationId: operation.id,
						baseVersionId: rng() < 0.3 ? null : 1 + Math.floor(rng() * 20),
						baseEtag: rng() < 0.3 ? null : `etag-${Math.floor(rng() * 6)}`,
					},
					nowMs,
				);
				if (mutation.ok) {
					expect(recordOf(mutation.state, operation.id).status).toBe('retryable');
					expect(recordOf(mutation.state, operation.id).idempotencyKey).toBe(
						expectedKeys.get(operation.id),
					);
					current = mutation.state;
				} else {
					expect(mutation.state).toBe(before);
				}
			}
		} else {
			if (current.operations.length > 0) {
				const operation = pick(rng, current.operations);
				const mutation = retryBlockedOperation(current, { operationId: operation.id }, nowMs);
				if (mutation.ok) {
					expect(recordOf(mutation.state, operation.id).status).toBe('retryable');
					expect(recordOf(mutation.state, operation.id).idempotencyKey).toBe(
						expectedKeys.get(operation.id),
					);
					current = mutation.state;
				} else {
					expect(mutation.state).toBe(before);
				}
			}
		}

		// Every failure path returns the exact previous state object.
		if (current === before) {
			expect(JSON.stringify(current)).toBe(beforeJson);
		}

		// Confirmation provenance: a status may become synced only via an
		// explicit dispatch confirmation or confirmed_present verification.
		for (const operation of current.operations) {
			const priorStatus = beforeStatuses.get(operation.id);
			if (operation.status === 'synced' && priorStatus !== undefined && priorStatus !== 'synced') {
				expect(newlySyncedEvidence.has(operation.id)).toBe(true);
			}
			if (priorStatus === 'synced') {
				expect(operation.status).toBe('synced');
			}
		}

		if (expectCursorsUnchanged) {
			expect(JSON.stringify(current.cursors)).toBe(JSON.stringify(before.cursors));
		}
		// Failed transitions must not advance/reset cursors either; cursor
		// changes only come from explicit cursor events or confirmed receipts.
		if (choice === 1 || choice === 2 || choice === 3 || choice === 4) {
			if (current === before) {
				expect(JSON.stringify(current.cursors)).toBe(JSON.stringify(before.cursors));
			}
		}

		assertStateInvariants(current, expectedKeys);
		assertActionInvariants(current, nowMs);
	}
	return current;
}

describe('deterministic property-style sweep over network/failure/receipt sequences', () => {
	it('holds fail-closed invariants and replays identically across many seeds', () => {
		for (let seed = 1; seed <= 40; seed++) {
			const first = runPropertySweep(seed, 36);
			const second = runPropertySweep(seed, 36);
			expect(JSON.stringify(second)).toBe(JSON.stringify(first));
		}
	});

	it('never throws and never reports synced for malformed inputs', () => {
		const rng = makeRng(1337);
		const garbage: unknown[] = [
			null,
			undefined,
			0,
			1,
			-1,
			1.5,
			Number.NaN,
			Number.POSITIVE_INFINITY,
			'',
			'ok',
			'200',
			[],
			[1, 2],
			{},
			true,
			false,
			{ dispatched: 'false' },
			{ dispatched: null },
			{ status: '200' },
			{ status: 200, transportError: 'timeout' },
			{ serverConfirmed: true, dispatched: false },
			{ serverConfirmed: 'yes', status: 200 },
			{ status: 200, dispatched: true, serverConfirmed: true, cursor: '' },
			{ status: 200, dispatched: true, serverConfirmed: true, conflict: 'bad' },
			{ diskFull: true, status: 200, serverConfirmed: true, dispatched: true },
		];
		for (let i = 0; i < 200; i++) {
			const state = addOp(makeState(), 1).state;
			const value = rng() < 0.5 ? pick(rng, garbage) : { nested: [pick(rng, garbage)] };
			const classified = classifyDispatchObservation(value, T0);
			expect(OPERATION_STATUSES).toContain(classified.status);
			expect(classified.status).not.toBe('synced');
			expect(classified.serverConfirmed).toBe(false);
			expect(() => parseRetryAfterMs(value, T0)).not.toThrow();
			expect(() => computeBackoffDelayMs(pick(rng, [-1, 0, 1, 2, 10, Number.NaN]), value as RetryPolicy))
				.not.toThrow();
			const mutation = applyDispatchOutcome(
				state,
				pick(rng, [
					null,
					value,
					{ operationId: 'op-1', observation: value },
					{ operationId: 42, observation: value },
				]),
				T0,
			);
			expect(OPERATION_STATUSES).toContain(
				mutation.ok && mutation.status !== null ? mutation.status : state.operations[0]?.status,
			);
			if (mutation.ok) {
				expect(mutation.status).not.toBe('synced'); // garbage never confirms
			} else {
				expect(mutation.state).toBe(state);
			}
		}
	});
});
