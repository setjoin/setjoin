// @vitest-environment node
// Synthetic unit/property tests for Drive sync revocation, session-epoch
// fencing and account-switch isolation (F05 / #1041). No filesystem, network
// or production state is touched: every observation is explicitly constructed.
import { describe, expect, it } from 'vitest';
import {
	ATTACH_REQUIRED_CAPABILITIES,
	EXPORTED_COPY_NOTICE,
	EXPORTED_COPY_REVOCATION_DETAIL,
	REQUIRED_GRANT_CAPABILITIES,
	REVOCATION_REPORT_SCHEMA,
	REVOCATION_SCHEMA,
	acknowledgePurge,
	applyReceipt,
	attachSession,
	authorizeAccess,
	beginTransfer,
	canonicalizeSessionFence,
	classifyCopy,
	createRevocationState,
	enqueueTransfer,
	readCursor,
	readScopedCopies,
	readScopedState,
	readScopedTransfers,
	registerCopy,
	revokeGrant,
	sessionFenceKey,
	sessionIdentityKey,
	validateLiveGrant,
	writeCursor,
	type CanonicalSessionFence,
	type LiveGrantObservation,
	type RevocationState,
	type SessionFenceInput,
} from './revocation.js';

const ORIGIN = 'https://drive.example.test';
const ORIGIN_B = 'https://other.example.test';
const ACCOUNT_A = '41';
const ACCOUNT_B = '42';
const SPACE = '7';
const SPACE_OTHER = '8';
const LOCAL_PATH = 'C:\\Users\\shared\\SetjoinSync\\Space7';
const T0 = 1_700_000_000_000;
const CAPS_ALL = ['read_metadata', 'download', 'modify_content'] as const;
const CAPS_READ = ['read_metadata'] as const;
const CAPS_READ_DOWNLOAD = ['read_metadata', 'download'] as const;
const CAPS_READ_WRITE = ['read_metadata', 'modify_content'] as const;

function makeFence(overrides: Partial<SessionFenceInput> = {}): CanonicalSessionFence {
	const result = canonicalizeSessionFence({
		sourceOrigin: ORIGIN,
		accountId: ACCOUNT_A,
		spaceId: SPACE,
		sessionEpoch: 1,
		...overrides,
	});
	if (!result.ok) throw new Error(`test helper: invalid fence (${result.code}: ${result.detail})`);
	return result.fence;
}

function makeGrant(
	fence: CanonicalSessionFence,
	overrides: Partial<LiveGrantObservation> = {},
): LiveGrantObservation {
	return {
		sourceOrigin: fence.sourceOrigin,
		accountId: fence.accountId,
		spaceId: fence.spaceId,
		sessionEpoch: fence.sessionEpoch,
		grantEpoch: 1,
		state: 'active',
		capabilities: [...CAPS_ALL],
		expiresAtMs: null,
		...overrides,
	};
}

interface AttachHelperOptions {
	fence?: Partial<SessionFenceInput>;
	grant?: Partial<LiveGrantObservation>;
	auto?: boolean;
	input?: Record<string, unknown>;
}

function attachActive(
	state: RevocationState,
	options: AttachHelperOptions = {},
): { result: ReturnType<typeof attachSession>; fence: CanonicalSessionFence } {
	const fence = makeFence({
		sessionEpoch: state.lastEpoch + 1,
		...options.fence,
	});
	const grant = makeGrant(fence, options.grant);
	const input: Record<string, unknown> = {
		sourceOrigin: fence.sourceOrigin,
		accountId: fence.accountId,
		spaceId: fence.spaceId,
		grant,
		nowMs: T0,
		localPath: LOCAL_PATH,
		...(options.auto ? {} : { sessionEpoch: fence.sessionEpoch }),
		...(options.input ?? {}),
	};
	const result = attachSession(state, input);
	return { result, fence };
}

function mustAttach(
	state: RevocationState,
	options: AttachHelperOptions = {},
): { state: RevocationState; fence: CanonicalSessionFence; result: ReturnType<typeof attachSession> } {
	const { result, fence } = attachActive(state, options);
	expect(result.decision.ok, result.decision.detail ?? 'attach expected to succeed').toBe(true);
	expect(result.decision.fence).toEqual(fence);
	return { state: result.state, fence, result };
}

function clone<T>(value: T): T {
	return JSON.parse(JSON.stringify(value)) as T;
}

function deepFreeze<T>(value: T): T {
	if (value !== null && typeof value === 'object') {
		for (const child of Object.values(value as unknown as Record<string, unknown>)) deepFreeze(child);
		Object.freeze(value);
	}
	return value;
}

function frozen(state: RevocationState): RevocationState {
	return deepFreeze(clone(state));
}

function expectExportRecord(item: unknown): void {
	const record = item as { classification?: unknown; remotelyRevocable?: unknown };
	expect(record.classification).toBe('exported_local_copy');
	expect(record.remotelyRevocable).toBe(false);
}

// ── session fence identity ─────────────────────────────────────────────────

describe('session fence canonicalization and keys', () => {
	it('canonicalizes origins and preserves opaque stable ids', () => {
		const parsed = canonicalizeSessionFence({
			sourceOrigin: 'HTTPS://Drive.Example.Test:443/',
			accountId: 41,
			spaceId: 'space-7',
			sessionEpoch: 3,
		});
		expect(parsed).toEqual({
			ok: true,
			fence: {
				schema: REVOCATION_SCHEMA,
				sourceOrigin: ORIGIN,
				accountId: '41',
				spaceId: 'space-7',
				sessionEpoch: 3,
			},
		});
		const canonical = canonicalizeSessionFence({
			schema: REVOCATION_SCHEMA,
			sourceOrigin: ORIGIN,
			accountId: '41',
			spaceId: 'space-7',
			sessionEpoch: 3,
			extraIgnoredField: 'ignored',
		});
		expect(canonical).toEqual(parsed);
	});

	it('rejects non-object, wrong-schema and ambiguous identity fences', () => {
		const invalidFenceValues: unknown[] = [
			null,
			undefined,
			'fence',
			42,
			[],
			{ schema: 'other.schema/1', sourceOrigin: ORIGIN, accountId: '41', spaceId: '7', sessionEpoch: 1 },
			{ schema: REVOCATION_SCHEMA, sourceOrigin: ORIGIN, accountId: '41', spaceId: '7', sessionEpoch: 1.5 },
		];
		for (const value of invalidFenceValues) {
			const result = canonicalizeSessionFence(value);
			expect(result.ok, JSON.stringify(value)).toBe(false);
			if (!result.ok) expect(['invalid_fence', 'invalid_identity', 'invalid_session_epoch']).toContain(result.code);
		}
		const badOrigin = canonicalizeSessionFence({
			sourceOrigin: 'https://user:pass@drive.example.test',
			accountId: '41',
			spaceId: '7',
			sessionEpoch: 1,
		});
		expect(badOrigin.ok).toBe(false);
		if (!badOrigin.ok) expect(badOrigin.code).toBe('invalid_identity');
		for (const badId of ['', ' 41', '041', 'a b', null, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			const result = canonicalizeSessionFence({
				sourceOrigin: ORIGIN,
				accountId: badId,
				spaceId: '7',
				sessionEpoch: 1,
			});
			expect(result.ok).toBe(false);
			if (!result.ok) expect(result.code).toBe('invalid_identity');
		}
	});

	it('rejects every non-positive-safe-integer session epoch', () => {
		const badEpochs: unknown[] = [
			0,
			-1,
			1.5,
			Number.NaN,
			Number.POSITIVE_INFINITY,
			Number.NEGATIVE_INFINITY,
			Number.MAX_SAFE_INTEGER + 1,
			'1',
			null,
			undefined,
			{},
		];
		for (const sessionEpoch of badEpochs) {
			const result = canonicalizeSessionFence({
				sourceOrigin: ORIGIN,
				accountId: '41',
				spaceId: '7',
				sessionEpoch,
			});
			expect(result.ok, `epoch ${String(sessionEpoch)}`).toBe(false);
			if (!result.ok) expect(result.code).toBe('invalid_session_epoch');
		}
	});

	it('builds unambiguous scope keys that include epoch but not local path', () => {
		const a1 = makeFence({ accountId: ACCOUNT_A, sessionEpoch: 1 });
		const a2 = makeFence({ accountId: ACCOUNT_A, sessionEpoch: 2 });
		const b1 = makeFence({ accountId: ACCOUNT_B, sessionEpoch: 1 });
		const otherSpace = makeFence({ accountId: ACCOUNT_A, spaceId: SPACE_OTHER, sessionEpoch: 1 });
		const otherOrigin = makeFence({ accountId: ACCOUNT_A, sourceOrigin: ORIGIN_B, sessionEpoch: 1 });
		const keys = [a1, a2, b1, otherSpace, otherOrigin].map(sessionFenceKey);
		expect(new Set(keys).size).toBe(5);
		expect(sessionFenceKey(a1)).not.toBe(sessionFenceKey(a2));
		expect(sessionFenceKey(a1)).not.toBe(sessionFenceKey(b1));
		expect(sessionFenceKey(a1)).not.toBe(sessionFenceKey(otherSpace));
		expect(sessionFenceKey(a1)).not.toBe(sessionFenceKey(otherOrigin));
		expect(sessionIdentityKey(a1)).toBe(sessionIdentityKey(a2));
		expect(sessionIdentityKey(a1)).not.toBe(sessionIdentityKey(b1));
		expect(sessionIdentityKey(a1)).not.toBe(sessionIdentityKey(otherSpace));
		// Keys are JSON array tuples, so separator-looking ids cannot collide.
		const trickyA = makeFence({ accountId: 'a:b', spaceId: 'c', sessionEpoch: 1 });
		const trickyB = makeFence({ accountId: 'a', spaceId: 'b:c', sessionEpoch: 1 });
		expect(sessionFenceKey(trickyA)).not.toBe(sessionFenceKey(trickyB));
		expect(sessionIdentityKey(trickyA)).not.toBe(sessionIdentityKey(trickyB));
	});
});

// ── live grant validation ──────────────────────────────────────────────────

describe('live server authorization grant validation', () => {
	it('accepts and canonicalizes an active matching grant', () => {
		const fence = makeFence({ sessionEpoch: 4 });
		const grant = validateLiveGrant(
			{
				...makeGrant(fence, {
					grantEpoch: 9,
					capabilities: ['modify_content', 'download', 'read_metadata', 'download', 'future_capability'],
					expiresAtMs: T0 + 5_000,
				}),
				sourceOrigin: 'HTTPS://Drive.Example.Test:443',
			},
			fence,
			{ nowMs: T0, requiredCapabilities: ATTACH_REQUIRED_CAPABILITIES },
		);
		expect(grant).toEqual({
			ok: true,
			grant: {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				sessionEpoch: 4,
				grantEpoch: 9,
				state: 'active',
				capabilities: ['download', 'future_capability', 'modify_content', 'read_metadata'],
				expiresAtMs: T0 + 5_000,
			},
		});
		// Sync never adds capabilities beyond what the server grant exposed.
		if (grant.ok) {
			expect(grant.grant.capabilities).toEqual([
				'download',
				'future_capability',
				'modify_content',
				'read_metadata',
			]);
		}
	});

	it('fails closed on missing, non-object and malformed grants', () => {
		const fence = makeFence();
		expect(validateLiveGrant(null, fence)).toMatchObject({ ok: false, code: 'grant_missing' });
		expect(validateLiveGrant(undefined, fence)).toMatchObject({ ok: false, code: 'grant_missing' });
		for (const bad of ['grant', 42, true, []]) {
			expect(validateLiveGrant(bad, fence)).toMatchObject({ ok: false, code: 'grant_invalid' });
		}
		const malformed: Partial<LiveGrantObservation>[] = [
			{ sourceOrigin: 'not-an-origin' },
			{ accountId: '041' },
			{ spaceId: '' },
			{ sessionEpoch: 0 },
			{ sessionEpoch: 1.5 },
			{ grantEpoch: 0 },
			{ grantEpoch: -3 },
			{ grantEpoch: '1' as unknown as number },
			{ capabilities: ['read_metadata', 7 as unknown as string] },
			{ capabilities: ['read_metadata', ''] },
			{ capabilities: ['read_metadata', 'bad\u0000cap'] },
			{ expiresAtMs: 0 },
			{ expiresAtMs: -1 },
			{ expiresAtMs: 1.5 },
			{ expiresAtMs: 'soon' as unknown as number },
		];
		for (const overrides of malformed) {
			const result = validateLiveGrant(makeGrant(fence, overrides), fence);
			expect(result.ok, JSON.stringify(overrides)).toBe(false);
			if (!result.ok) expect(result.code).toBe('grant_invalid');
		}
	});

	it('rejects invalid fences, identity mismatch and stale session epochs', () => {
		const fence = makeFence({ accountId: ACCOUNT_A, spaceId: SPACE, sessionEpoch: 2 });
		expect(validateLiveGrant(makeGrant(fence), { ...fence, sourceOrigin: 'ftp://x.test' })).toMatchObject({
			ok: false,
			code: 'fence_invalid',
		});
		for (const overrides of [
			{ sourceOrigin: ORIGIN_B },
			{ accountId: ACCOUNT_B },
			{ spaceId: SPACE_OTHER },
		]) {
			const result = validateLiveGrant(makeGrant(fence, overrides), fence);
			expect(result).toMatchObject({ ok: false, code: 'grant_identity_mismatch' });
		}
		const stale = validateLiveGrant(makeGrant(fence, { sessionEpoch: 1 }), fence);
		expect(stale).toMatchObject({ ok: false, code: 'grant_session_stale' });
	});

	it('rejects every non-active grant state explicitly', () => {
		const fence = makeFence();
		expect(validateLiveGrant(makeGrant(fence, { state: 'denied' }), fence)).toMatchObject({
			ok: false,
			code: 'grant_not_active',
		});
		expect(validateLiveGrant(makeGrant(fence, { state: 'missing' }), fence)).toMatchObject({
			ok: false,
			code: 'grant_not_active',
		});
		expect(validateLiveGrant(makeGrant(fence, { state: 'revoked' }), fence)).toMatchObject({
			ok: false,
			code: 'grant_revoked',
		});
		expect(validateLiveGrant(makeGrant(fence, { state: 'expired' }), fence)).toMatchObject({
			ok: false,
			code: 'grant_expired',
		});
		expect(validateLiveGrant(makeGrant(fence, { state: undefined }), fence)).toMatchObject({
			ok: false,
			code: 'grant_not_active',
		});
		expect(validateLiveGrant(makeGrant(fence, { state: 'weird' }), fence)).toMatchObject({
			ok: false,
			code: 'grant_not_active',
		});
		// Malformed non-primitive state is described without coercion hooks.
		const malformedState = validateLiveGrant(
			{ ...makeGrant(fence), state: { toString: 1 } as unknown as string },
			fence,
		);
		expect(malformedState).toMatchObject({ ok: false, code: 'grant_not_active' });
		if (!malformedState.ok) expect(malformedState.detail).toContain('<object>');
	});

	it('requires explicit capabilities and required-capability coverage', () => {
		const fence = makeFence();
		expect(validateLiveGrant(makeGrant(fence, { capabilities: null }), fence)).toMatchObject({
			ok: false,
			code: 'grant_capabilities_unconfirmed',
		});
		expect(validateLiveGrant(makeGrant(fence, { capabilities: undefined }), fence)).toMatchObject({
			ok: false,
			code: 'grant_capabilities_unconfirmed',
		});
		expect(
			validateLiveGrant(makeGrant(fence, { capabilities: ['download'] }), fence, {
				requiredCapabilities: ATTACH_REQUIRED_CAPABILITIES,
			}),
		).toMatchObject({ ok: false, code: 'grant_capabilities_unconfirmed' });
		expect(validateLiveGrant(makeGrant(fence, { capabilities: [] }), fence, { requiredCapabilities: [] })).toMatchObject({
			ok: true,
		});
		expect(
			validateLiveGrant(makeGrant(fence), fence, {
				requiredCapabilities: 'read_metadata' as unknown as readonly string[],
			}),
		).toMatchObject({ ok: false, code: 'grant_capabilities_unconfirmed' });
		expect(
			validateLiveGrant(makeGrant(fence), fence, {
				requiredCapabilities: [42 as unknown as string],
			}),
		).toMatchObject({ ok: false, code: 'grant_capabilities_unconfirmed' });
		expect(REQUIRED_GRANT_CAPABILITIES.read).toEqual(['read_metadata']);
		expect(REQUIRED_GRANT_CAPABILITIES.write).toEqual(['modify_content']);
		expect(REQUIRED_GRANT_CAPABILITIES.transfer).toEqual(['download']);
	});

	it('fails closed on unverifiable or past grant expiry', () => {
		const fence = makeFence();
		const grant = makeGrant(fence, { expiresAtMs: T0 + 1_000 });
		expect(validateLiveGrant(grant, fence)).toMatchObject({ ok: false, code: 'grant_clock_unconfirmed' });
		expect(validateLiveGrant(grant, fence, { nowMs: null })).toMatchObject({
			ok: false,
			code: 'grant_clock_unconfirmed',
		});
		expect(validateLiveGrant(grant, fence, { nowMs: -1 })).toMatchObject({
			ok: false,
			code: 'grant_clock_unconfirmed',
		});
		expect(validateLiveGrant(grant, fence, { nowMs: 1.5 })).toMatchObject({
			ok: false,
			code: 'grant_clock_unconfirmed',
		});
		expect(validateLiveGrant(grant, fence, { nowMs: T0 })).toMatchObject({ ok: true });
		expect(validateLiveGrant(grant, fence, { nowMs: T0 + 999 })).toMatchObject({ ok: true });
		expect(validateLiveGrant(grant, fence, { nowMs: T0 + 1_000 })).toMatchObject({
			ok: false,
			code: 'grant_expired',
		});
		expect(validateLiveGrant(grant, fence, { nowMs: T0 + 5_000 })).toMatchObject({
			ok: false,
			code: 'grant_expired',
		});
		// No expiry means no clock requirement.
		expect(validateLiveGrant(makeGrant(fence, { expiresAtMs: undefined }), fence)).toMatchObject({ ok: true });
	});
});

// ── attach / re-attach and monotonic epochs ────────────────────────────────

describe('attachSession and monotonic session epochs', () => {
	it('attaches the first session with auto epoch 1 and no widened access', () => {
		const initial = createRevocationState();
		expect(initial).toEqual({
			schema: REVOCATION_SCHEMA,
			lastEpoch: 0,
			active: null,
			revocations: [],
			observedGrantEpochs: [],
			transfers: [],
			cursors: [],
			controlledCache: [],
			exportedCopies: [],
		});
		const { result, fence } = attachActive(initial, { auto: true });
		expect(result.decision.ok).toBe(true);
		expect(result.decision.fence).toEqual(fence);
		expect(result.decision.previousFence).toBeNull();
		expect(result.decision.haltedTransferIds).toEqual([]);
		expect(result.decision.localPath).toBe(LOCAL_PATH);
		expect(result.decision.grantsDownloadPermission).toBe(false);
		expect(result.decision.widensAccess).toBe(false);
		expect(result.state.lastEpoch).toBe(1);
		expect(result.state.active).toEqual({
			fence,
			grant: {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				sessionEpoch: 1,
				grantEpoch: 1,
				state: 'active',
				capabilities: ['download', 'modify_content', 'read_metadata'],
				expiresAtMs: null,
			},
			localPath: LOCAL_PATH,
		});
	});

	it('accepts an explicit strictly newer epoch and then continues monotonically', () => {
		const initial = createRevocationState();
		const first = mustAttach(initial, {
			fence: { sessionEpoch: 10 },
			input: { sessionEpoch: 10 },
		});
		expect(first.state.lastEpoch).toBe(10);
		const second = mustAttach(first.state, { auto: true });
		expect(second.state.lastEpoch).toBe(11);
		expect(second.fence.sessionEpoch).toBe(11);
	});

	it('rejects stale or malformed explicit epochs without disturbing the active session', () => {
		const attached = mustAttach(createRevocationState());
		const before = clone(attached.state);
		for (const sessionEpoch of [1, 0, -1, 1.5, '2', Number.MAX_SAFE_INTEGER + 1]) {
			const result = attachSession(attached.state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_B,
				spaceId: SPACE,
				sessionEpoch,
				grant: makeGrant(makeFence({ accountId: ACCOUNT_B, sessionEpoch: 2 })),
				nowMs: T0,
			});
			expect(result.decision.ok).toBe(false);
			if (typeof sessionEpoch !== 'number' || !Number.isSafeInteger(sessionEpoch) || sessionEpoch <= 0) {
				expect(result.decision.code).toBe('invalid_session_epoch');
			} else {
				expect(result.decision.code).toBe('stale_session_epoch');
			}
			expect(result.state).toEqual(before);
		}
		// The active session survived every rejected attach attempt.
		expect(attached.state.active?.fence).toEqual(attached.fence);
	});

	it('fails closed on invalid identity attach input and clears the active session', () => {
		const attached = mustAttach(createRevocationState());
		const invalidInputs: unknown[] = [
			null,
			undefined,
			'string',
			{},
			{ sourceOrigin: 'ftp://x.test', accountId: ACCOUNT_A, spaceId: SPACE, sessionEpoch: 2 },
			{ sourceOrigin: ORIGIN, accountId: '041', spaceId: SPACE, sessionEpoch: 2 },
			{ sourceOrigin: ORIGIN, accountId: ACCOUNT_A, spaceId: '', sessionEpoch: 2 },
		];
		for (const input of invalidInputs) {
			const result = attachSession(attached.state, input);
			expect(result.decision.ok).toBe(false);
			expect(result.decision.code).toBe('invalid_identity');
			expect(result.decision.previousFence).toEqual(attached.fence);
			expect(result.state.active).toBeNull();
			expect(result.state.lastEpoch).toBe(attached.state.lastEpoch);
		}
		// With no active session an invalid identity leaves the state unchanged.
		const fresh = createRevocationState();
		const freshBefore = clone(fresh);
		const freshResult = attachSession(fresh, {});
		expect(freshResult.decision.code).toBe('invalid_identity');
		expect(freshResult.state).toEqual(freshBefore);
	});

	it('increments sessionEpoch for same-account log out and re-login (A → B → A)', () => {
		const firstA = mustAttach(createRevocationState(), { auto: true });
		expect(firstA.fence.sessionEpoch).toBe(1);
		const b = mustAttach(firstA.state, {
			auto: true,
			fence: { accountId: ACCOUNT_B },
		});
		expect(b.fence.sessionEpoch).toBe(2);
		expect(b.state.active?.fence.accountId).toBe(ACCOUNT_B);
		const secondA = mustAttach(b.state, { auto: true });
		expect(secondA.fence.accountId).toBe(ACCOUNT_A);
		expect(secondA.fence.sessionEpoch).toBe(3);
		expect(sessionFenceKey(secondA.fence)).not.toBe(sessionFenceKey(firstA.fence));
	});

	it('fails closed on every invalid live grant and leaves no active session', () => {
		const cases: Array<{
			name: string;
			options: AttachHelperOptions;
			code: string;
		}> = [
			{ name: 'missing', options: { input: { grant: null } }, code: 'grant_missing' },
			{ name: 'non-object', options: { input: { grant: 'yes' } }, code: 'grant_invalid' },
			{ name: 'denied', options: { grant: { state: 'denied' } }, code: 'grant_not_active' },
			{ name: 'revoked-state', options: { grant: { state: 'revoked' } }, code: 'grant_revoked' },
			{ name: 'expired-state', options: { grant: { state: 'expired' } }, code: 'grant_expired' },
			{ name: 'wrong-origin', options: { grant: { sourceOrigin: ORIGIN_B } }, code: 'grant_identity_mismatch' },
			{ name: 'wrong-account', options: { grant: { accountId: ACCOUNT_B } }, code: 'grant_identity_mismatch' },
			{ name: 'wrong-space', options: { grant: { spaceId: SPACE_OTHER } }, code: 'grant_identity_mismatch' },
			{ name: 'stale-session', options: { grant: { sessionEpoch: 2 } }, code: 'grant_session_stale' },
			{ name: 'bad-grant-epoch', options: { grant: { grantEpoch: 0 } }, code: 'grant_invalid' },
			{ name: 'no-capabilities', options: { grant: { capabilities: null } }, code: 'grant_capabilities_unconfirmed' },
			{
				name: 'no-read',
				options: { grant: { capabilities: ['download', 'modify_content'] } },
				code: 'grant_capabilities_unconfirmed',
			},
			{
				name: 'expired-clock-missing',
				options: { grant: { expiresAtMs: T0 + 100 }, input: { nowMs: undefined } },
				code: 'grant_clock_unconfirmed',
			},
			{
				name: 'expired',
				options: { grant: { expiresAtMs: T0 }, input: { nowMs: T0 } },
				code: 'grant_expired',
			},
		];
		for (const testCase of cases) {
			const initial = createRevocationState();
			const { result, fence } = attachActive(initial, testCase.options);
			expect(result.decision.ok, testCase.name).toBe(false);
			expect(result.decision.code, testCase.name).toBe(testCase.code);
			expect(result.state.active, testCase.name).toBeNull();
			// The valid strictly-increasing session attempt consumed its epoch.
			expect(result.state.lastEpoch, testCase.name).toBe(fence.sessionEpoch);
		}
	});

	it('requires at least the read_metadata capability at attach', () => {
		const { result } = attachActive(createRevocationState(), {
			grant: { capabilities: ['download', 'modify_content'] },
		});
		expect(result.decision.ok).toBe(false);
		expect(result.decision.code).toBe('grant_capabilities_unconfirmed');
		expect(result.state.active).toBeNull();
	});

	it('ends the previous session and halts its pending transfers when a new attach fails grant validation', () => {
		let state = mustAttach(createRevocationState()).state;
		const firstFence = state.active!.fence;
		const enqueued = enqueueTransfer(state, {
			fence: firstFence,
			transferId: 't1',
			direction: 'download',
			relPath: 'docs/a.txt',
			nowMs: T0,
		});
		expect(enqueued.decision.ok).toBe(true);
		state = enqueued.state;
		const started = beginTransfer(state, { fence: firstFence, transferId: 't1', nowMs: T0 });
		expect(started.decision.ok).toBe(true);
		state = started.state;
		const { result, fence } = attachActive(state, {
			grant: { state: 'denied' },
			auto: true,
		});
		expect(result.decision.ok).toBe(false);
		expect(result.decision.code).toBe('grant_not_active');
		expect(result.decision.previousFence).toEqual(firstFence);
		expect(result.decision.haltedTransferIds).toEqual(['t1']);
		expect(result.decision.fence).toBeNull();
		expect(result.state.active).toBeNull();
		expect(result.state.lastEpoch).toBe(fence.sessionEpoch);
		const halted = result.state.transfers.find((transfer) => transfer.transferId === 't1');
		expect(halted).toMatchObject({
			status: 'halted',
			haltedReason: 'session_superseded',
			scopeKey: sessionFenceKey(firstFence),
		});
	});

	it('halts previous-session transfers on re-attach and account switch with distinct reasons', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA1 = state.active!.fence;
		for (const transferId of ['a-queued', 'a-started', 'a-completed']) {
			const enqueued = enqueueTransfer(state, {
				fence: fenceA1,
				transferId,
				direction: 'upload',
				relPath: `${transferId}.txt`,
				nowMs: T0,
			});
			expect(enqueued.decision.ok).toBe(true);
			state = enqueued.state;
			if (transferId !== 'a-queued') {
				const started = beginTransfer(state, { fence: fenceA1, transferId, nowMs: T0 });
				expect(started.decision.ok).toBe(true);
				state = started.state;
			}
		}
		const completed = applyReceipt(state, {
			fence: fenceA1,
			transferId: 'a-completed',
			cursor: 'cursor-a1',
			nowMs: T0,
		});
		expect(completed.decision.accepted).toBe(true);
		state = completed.state;

		// Same-account re-login: queued/in_flight halted with session_superseded.
		const relogin = mustAttach(state, { auto: true });
		expect(relogin.result.decision.previousFence).toEqual(fenceA1);
		expect(relogin.result.decision.haltedTransferIds).toEqual(['a-queued', 'a-started']);
		const afterRelogin = relogin.state;
		expect(afterRelogin.transfers.find((t) => t.transferId === 'a-queued')).toMatchObject({
			status: 'halted',
			haltedReason: 'session_superseded',
		});
		expect(afterRelogin.transfers.find((t) => t.transferId === 'a-started')).toMatchObject({
			status: 'halted',
			haltedReason: 'session_superseded',
		});
		expect(afterRelogin.transfers.find((t) => t.transferId === 'a-completed')).toMatchObject({
			status: 'completed',
		});

		// Account switch: B gets its own epoch and A's transfers halt as account_switch.
		const reloginFence = relogin.fence;
		const bEnqueue = enqueueTransfer(afterRelogin, {
			fence: reloginFence,
			transferId: 'a2-queued',
			direction: 'download',
			relPath: 'a2.txt',
			nowMs: T0,
		});
		expect(bEnqueue.decision.ok).toBe(true);
		const bAttach = mustAttach(bEnqueue.state, {
			auto: true,
			fence: { accountId: ACCOUNT_B },
		});
		expect(bAttach.state.active?.fence.accountId).toBe(ACCOUNT_B);
		expect(bAttach.result.decision.haltedTransferIds).toEqual(['a2-queued']);
		expect(bAttach.state.transfers.find((t) => t.transferId === 'a2-queued')).toMatchObject({
			status: 'halted',
			haltedReason: 'account_switch',
			scopeKey: sessionFenceKey(reloginFence),
		});
		// B can use the same transfer id in its own isolated scope.
		const bTransfer = enqueueTransfer(bAttach.state, {
			fence: bAttach.fence,
			transferId: 'a2-queued',
			direction: 'download',
			relPath: 'a2.txt',
			nowMs: T0,
		});
		expect(bTransfer.decision.ok).toBe(true);
		expect(bTransfer.state.transfers.filter((t) => t.transferId === 'a2-queued')).toHaveLength(2);
	});

	it('isolates same local directory path across accounts by epoch+identity only', () => {
		const a = mustAttach(createRevocationState(), { fence: { accountId: ACCOUNT_A } });
		expect(a.result.decision.localPath).toBe(LOCAL_PATH);
		const b = mustAttach(a.state, {
			fence: { accountId: ACCOUNT_B },
			input: { localPath: LOCAL_PATH },
		});
		expect(b.result.decision.localPath).toBe(LOCAL_PATH);
		expect(sessionFenceKey(a.fence)).not.toBe(sessionFenceKey(b.fence));
		expect(b.state.active?.fence.accountId).toBe(ACCOUNT_B);
		expect(b.state.active?.fence.sessionEpoch).toBe(b.fence.sessionEpoch);
		// Identical local path does not make A's and B's scope keys equal.
		const stateWithCopies = registerCopy(b.state, {
			fence: b.fence,
			copyId: 'shared-name',
			classification: 'controlled_cache',
			localPath: 'docs/shared.txt',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		});
		expect(stateWithCopies.decision.ok).toBe(true);
		const scopedB = readScopedCopies(stateWithCopies.state, { fence: b.fence, nowMs: T0 });
		expect(scopedB.controlledCache).toHaveLength(1);
		expect(scopedB.controlledCache[0]?.scopeKey).toBe(sessionFenceKey(b.fence));
		expect(scopedB.controlledCache[0]?.localPath).toBe('docs/shared.txt');
		const scopedA = readScopedCopies(stateWithCopies.state, { fence: a.fence, nowMs: T0 });
		expect(scopedA.allowed).toBe(false);
		expect(scopedA.controlledCache).toEqual([]);
	});

	it('refuses attach after revocation with a stale grant generation and allows only a fresh re-grant', () => {
		const attached = mustAttach(createRevocationState(), {
			auto: true,
			grant: { grantEpoch: 5 },
		});
		const revoked = revokeGrant(attached.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.revoked?.grantEpoch).toBe(5);
		expect(revoked.state.active).toBeNull();

		const staleAttempt = attachActive(revoked.state, {
			auto: true,
			grant: { grantEpoch: 5 },
		});
		expect(staleAttempt.result.decision.ok).toBe(false);
		expect(staleAttempt.result.decision.code).toBe('grant_revoked');
		expect(staleAttempt.result.state.active).toBeNull();

		const lowerAttempt = attachActive(staleAttempt.result.state, {
			auto: true,
			grant: { grantEpoch: 4 },
		});
		expect(lowerAttempt.result.decision.ok).toBe(false);
		expect(lowerAttempt.result.decision.code).toBe('grant_revoked');

		const fresh = attachActive(lowerAttempt.result.state, {
			auto: true,
			grant: { grantEpoch: 6 },
		});
		expect(fresh.result.decision.ok).toBe(true);
		expect(fresh.result.state.active?.grant.grantEpoch).toBe(6);
		expect(fresh.fence.sessionEpoch).toBeGreaterThan(attached.fence.sessionEpoch);
		// The old fence never becomes active again.
		const oldAccess = authorizeAccess(fresh.result.state, {
			fence: attached.fence,
			operation: 'read',
			nowMs: T0,
		});
		expect(oldAccess.allowed).toBe(false);
		expect(oldAccess.code).toBe('stale_session');
	});

	it('refuses to reuse an exhausted epoch and keeps state unchanged', () => {
		const base = createRevocationState();
		const attached = mustAttach(base, {
			fence: { sessionEpoch: Number.MAX_SAFE_INTEGER },
			input: { sessionEpoch: Number.MAX_SAFE_INTEGER },
		});
		expect(attached.state.lastEpoch).toBe(Number.MAX_SAFE_INTEGER);
		const before = clone(attached.state);
		const autoAttempt = attachSession(attached.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grant: makeGrant(attached.fence),
			nowMs: T0,
		});
		expect(autoAttempt.decision.ok).toBe(false);
		expect(autoAttempt.decision.code).toBe('epoch_exhausted');
		expect(autoAttempt.state).toEqual(before);
		expect(autoAttempt.state.active?.fence.sessionEpoch).toBe(Number.MAX_SAFE_INTEGER);
	});
});

// ── access authorization ───────────────────────────────────────────────────

describe('authorizeAccess reads, writes and transfers', () => {
	it('allows read/write/transfer only when the matching capability is granted', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		for (const operation of ['read', 'write', 'transfer'] as const) {
			const decision = authorizeAccess(attached, { fence, operation, nowMs: T0 });
			expect(decision.allowed, operation).toBe(true);
			expect(decision.code).toBeNull();
			expect(decision.fence).toEqual(fence);
			expect(decision.activeFence).toEqual(fence);
			expect(decision.operation).toBe(operation);
			expect(decision.grantsDownloadPermission).toBe(false);
			expect(decision.widensAccess).toBe(false);
		}
	});

	it('refuses missing capabilities per operation without inferring permission', () => {
		const readOnly = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ] },
		}).state;
		const fence = readOnly.active!.fence;
		expect(authorizeAccess(readOnly, { fence, operation: 'read', nowMs: T0 }).allowed).toBe(true);
		for (const operation of ['write', 'transfer'] as const) {
			const decision = authorizeAccess(readOnly, { fence, operation, nowMs: T0 });
			expect(decision.allowed).toBe(false);
			expect(decision.code).toBe('missing_capability');
			expect(decision.detail).toContain(REQUIRED_GRANT_CAPABILITIES[operation][0]);
		}

		const readDownload = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ_DOWNLOAD] },
		}).state;
		const rdFence = readDownload.active!.fence;
		expect(authorizeAccess(readDownload, { fence: rdFence, operation: 'transfer', nowMs: T0 }).allowed).toBe(true);
		expect(authorizeAccess(readDownload, { fence: rdFence, operation: 'write', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'missing_capability',
		});

		const readWrite = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ_WRITE] },
		}).state;
		const rwFence = readWrite.active!.fence;
		expect(authorizeAccess(readWrite, { fence: rwFence, operation: 'write', nowMs: T0 }).allowed).toBe(true);
		expect(authorizeAccess(readWrite, { fence: rwFence, operation: 'transfer', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'missing_capability',
		});
	});

	it('fails closed without an active session, with unsupported operations or invalid fences', () => {
		const empty = createRevocationState();
		const fence = makeFence();
		expect(authorizeAccess(empty, { fence, operation: 'read', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'no_active_session',
		});
		const attached = mustAttach(empty).state;
		expect(authorizeAccess(attached, { fence, operation: 'delete', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'unsupported_operation',
		});
		expect(authorizeAccess(attached, { fence, operation: undefined, nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'unsupported_operation',
		});
		const malformedOperation = authorizeAccess(attached, {
			fence,
			operation: { nope: true } as unknown as string,
			nowMs: T0,
		});
		expect(malformedOperation).toMatchObject({ allowed: false, code: 'unsupported_operation' });
		expect(malformedOperation.detail).toContain('<object>');
		const numericOperation = authorizeAccess(attached, {
			fence,
			operation: 42 as unknown as string,
			nowMs: T0,
		});
		expect(numericOperation).toMatchObject({ allowed: false, code: 'unsupported_operation' });
		expect(numericOperation.detail).toContain('42');
		expect(authorizeAccess(attached, { fence: null, operation: 'read', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'invalid_fence',
		});
		expect(
			authorizeAccess(attached, {
				fence: { ...fence, sourceOrigin: 'ftp://bad.test' },
				operation: 'read',
				nowMs: T0,
			}),
		).toMatchObject({ allowed: false, code: 'invalid_identity' });
		expect(authorizeAccess(null as unknown as RevocationState, { fence, operation: 'read' })).toMatchObject({
			allowed: false,
			code: 'invalid_state',
		});
	});

	it('rejects stale-session and cross-identity fences explicitly', () => {
		const first = mustAttach(createRevocationState(), { auto: true });
		const oldFence = first.fence;
		const second = mustAttach(first.state, { auto: true });
		const newFence = second.fence;
		const stale = authorizeAccess(second.state, { fence: oldFence, operation: 'read', nowMs: T0 });
		expect(stale.allowed).toBe(false);
		expect(stale.code).toBe('stale_session');
		expect(stale.activeFence).toEqual(newFence);

		const crossAccount = makeFence({ accountId: ACCOUNT_B, sessionEpoch: newFence.sessionEpoch });
		expect(authorizeAccess(second.state, { fence: crossAccount, operation: 'read', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'cross_identity',
		});
		const crossSpace = makeFence({ spaceId: SPACE_OTHER, sessionEpoch: newFence.sessionEpoch });
		expect(authorizeAccess(second.state, { fence: crossSpace, operation: 'read', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'cross_identity',
		});
		const crossOrigin = makeFence({ sourceOrigin: ORIGIN_B, sessionEpoch: newFence.sessionEpoch });
		expect(authorizeAccess(second.state, { fence: crossOrigin, operation: 'read', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'cross_identity',
		});
	});

	it('re-checks grant expiry with the caller-supplied observation time', () => {
		const attached = mustAttach(createRevocationState(), {
			grant: { expiresAtMs: T0 + 1_000 },
			input: { nowMs: T0 },
		}).state;
		const fence = attached.active!.fence;
		expect(authorizeAccess(attached, { fence, operation: 'read', nowMs: T0 }).allowed).toBe(true);
		expect(authorizeAccess(attached, { fence, operation: 'read', nowMs: T0 + 999 }).allowed).toBe(true);
		expect(authorizeAccess(attached, { fence, operation: 'read', nowMs: T0 + 1_000 })).toMatchObject({
			allowed: false,
			code: 'grant_expired',
		});
		expect(authorizeAccess(attached, { fence, operation: 'read' })).toMatchObject({
			allowed: false,
			code: 'grant_clock_unconfirmed',
		});
		expect(authorizeAccess(attached, { fence, operation: 'read', nowMs: -5 })).toMatchObject({
			allowed: false,
			code: 'grant_clock_unconfirmed',
		});
	});

	it('defense-in-depth: refuses an active grant that is at or below the revocation floor', () => {
		const attached = mustAttach(createRevocationState(), {
			auto: true,
			grant: { grantEpoch: 5 },
		});
		const fence = attached.fence;
		const revoked = revokeGrant(attached.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 5,
		});
		expect(revoked.state.active).toBeNull();
		const tampered: RevocationState = {
			...revoked.state,
			active: {
				fence,
				grant: {
					sourceOrigin: ORIGIN,
					accountId: ACCOUNT_A,
					spaceId: SPACE,
					sessionEpoch: fence.sessionEpoch,
					grantEpoch: 5,
					state: 'active',
					capabilities: ['download', 'modify_content', 'read_metadata'],
					expiresAtMs: null,
				},
				localPath: LOCAL_PATH,
			},
		};
		expect(authorizeAccess(tampered, { fence, operation: 'read', nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'grant_revoked',
		});
	});

	it('refuses every read/write/transfer under the revoked grant', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const revoked = revokeGrant(attached, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		for (const operation of ['read', 'write', 'transfer'] as const) {
			const decision = authorizeAccess(revoked.state, { fence, operation, nowMs: T0 });
			expect(decision.allowed).toBe(false);
			expect(decision.code).toBe('no_active_session');
			expect(decision.grantsDownloadPermission).toBe(false);
		}
	});
});

// ── copy classification ────────────────────────────────────────────────────

describe('copy classification: controlled cache vs exported plaintext copy', () => {
	it('classifies an explicit controlled_cache declaration as revocable/purgeable', () => {
		const decision = classifyCopy({
			classification: 'controlled_cache',
			localPath: LOCAL_PATH,
			nodeId: 12,
			contentSha256: 'a'.repeat(64),
			sizeBytes: 123,
		});
		expect(decision.classification).toBe('controlled_cache');
		expect(decision.remotelyRevocable).toBe(true);
		expect(decision.purgeableOnRevocation).toBe(true);
		expect(decision.downgraded).toBe(false);
		expect(decision.reason).toBe('controlled_cache_declared');
		expect(decision.userNotice).toBeNull();
		expect(decision.grantsDownloadPermission).toBe(false);
		expect(decision.widensAccess).toBe(false);
		expect(decision.localPath).toBe(LOCAL_PATH);
		expect(decision.nodeId).toBe(12);
		expect(decision.contentSha256).toBe('a'.repeat(64));
		expect(decision.sizeBytes).toBe(123);
		// Explicit true revocability is consistent with controlled cache.
		expect(classifyCopy({ classification: 'controlled_cache', remotelyRevocable: true })).toMatchObject({
			classification: 'controlled_cache',
			remotelyRevocable: true,
			purgeableOnRevocation: true,
			downgraded: false,
		});
	});

	it('classifies an explicit exported_local_copy as non-revocable and reports it', () => {
		const decision = classifyCopy({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			localPath: LOCAL_PATH,
		});
		expect(decision.classification).toBe('exported_local_copy');
		expect(decision.remotelyRevocable).toBe(false);
		expect(decision.purgeableOnRevocation).toBe(false);
		expect(decision.downgraded).toBe(false);
		expect(decision.reason).toBe('exported_copy_declared');
		expect(decision.userNotice).toBe(EXPORTED_COPY_NOTICE);
		expect(decision.grantsDownloadPermission).toBe(false);
		expect(decision.widensAccess).toBe(false);
		// Absent revocability claim is still exported/non-revocable.
		expect(classifyCopy({ classification: 'exported_local_copy' })).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: false,
		});
	});

	it('forces exported_local_copy for user exports even when cache was claimed', () => {
		const decision = classifyCopy({
			classification: 'controlled_cache',
			exportedByUser: true,
			remotelyRevocable: true,
		});
		expect(decision.classification).toBe('exported_local_copy');
		expect(decision.remotelyRevocable).toBe(false);
		expect(decision.purgeableOnRevocation).toBe(false);
		expect(decision.downgraded).toBe(true);
		expect(decision.reason).toBe('exported_by_user');
		expect(decision.userNotice).toBe(EXPORTED_COPY_NOTICE);
		const cleanExport = classifyCopy({ exportedByUser: true });
		expect(cleanExport).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: false,
			reason: 'exported_by_user',
		});
	});

	it('downgrades contradictory or malformed revocability claims fail-closed', () => {
		const controlledFalse = classifyCopy({
			classification: 'controlled_cache',
			remotelyRevocable: false,
		});
		expect(controlledFalse).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			reason: 'contradictory_revocability',
			userNotice: EXPORTED_COPY_NOTICE,
		});
		const controlledInvalid = classifyCopy({
			classification: 'controlled_cache',
			remotelyRevocable: 'yes' as unknown as boolean,
		});
		expect(controlledInvalid).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			reason: 'contradictory_revocability',
		});
		const exportTrue = classifyCopy({
			classification: 'exported_local_copy',
			remotelyRevocable: true,
		});
		expect(exportTrue).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			reason: 'contradictory_revocability',
		});
		const exportInvalid = classifyCopy({
			classification: 'exported_local_copy',
			remotelyRevocable: 1 as unknown as boolean,
		});
		expect(exportInvalid).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			reason: 'contradictory_revocability',
		});
		const invalidExportFlag = classifyCopy({
			classification: 'controlled_cache',
			exportedByUser: 'yes' as unknown as boolean,
		});
		expect(invalidExportFlag).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			reason: 'invalid_export_flag',
		});
	});

	it('fails closed to exported_local_copy for unknown or missing classifications', () => {
		const unknown = classifyCopy({ classification: 'plain_copy' });
		expect(unknown).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			reason: 'invalid_classification',
			userNotice: EXPORTED_COPY_NOTICE,
		});
		const nonString = classifyCopy({ classification: 7 as unknown as string });
		expect(nonString).toMatchObject({
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			downgraded: true,
			reason: 'invalid_classification',
		});
		for (const value of [undefined, null, 'not-object', 42, [], {}]) {
			const result = classifyCopy(value);
			expect(result.classification).toBe('exported_local_copy');
			expect(result.remotelyRevocable).toBe(false);
			expect(result.purgeableOnRevocation).toBe(false);
			expect(result.downgraded).toBe(true);
			expect(result.grantsDownloadPermission).toBe(false);
			expect(result.widensAccess).toBe(false);
		}
	});

	it('normalizes optional copy metadata without inventing values', () => {
		const decision = classifyCopy({
			classification: 'controlled_cache',
			localPath: '',
			nodeId: 0,
			contentSha256: 'not-a-sha',
			sizeBytes: -1,
		});
		expect(decision.localPath).toBeNull();
		expect(decision.nodeId).toBeNull();
		expect(decision.contentSha256).toBeNull();
		expect(decision.sizeBytes).toBeNull();
	});
});

// ── copy registration and isolation ────────────────────────────────────────

describe('registerCopy and scoped copy isolation', () => {
	it('stores controlled cache and exported copies in separate partitions', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const cache = registerCopy(attached, {
			fence,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			localPath: 'docs/cache-1.txt',
			nodeId: 5,
			contentSha256: 'b'.repeat(64),
			sizeBytes: 99,
			nowMs: T0,
		});
		expect(cache.decision).toMatchObject({
			ok: true,
			code: null,
			fence,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			remotelyRevocable: true,
			purgeableOnRevocation: true,
			downgraded: false,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		});
		expect(cache.state.controlledCache).toHaveLength(1);
		expect(cache.state.exportedCopies).toEqual([]);
		expect(cache.state.controlledCache[0]).toEqual({
			copyId: 'cache-1',
			classification: 'controlled_cache',
			remotelyRevocable: true,
			fence,
			scopeKey: sessionFenceKey(fence),
			localPath: 'docs/cache-1.txt',
			nodeId: 5,
			contentSha256: 'b'.repeat(64),
			sizeBytes: 99,
		});

		const exported = registerCopy(cache.state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/export-1.txt',
			nowMs: T0,
		});
		expect(exported.decision).toMatchObject({
			ok: true,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: false,
			userNotice: EXPORTED_COPY_NOTICE,
		});
		expect(exported.state.controlledCache).toHaveLength(1);
		expect(exported.state.exportedCopies).toHaveLength(1);
		expectExportRecord(exported.state.exportedCopies[0]);
		expect(exported.state.exportedCopies[0]?.userNotice).toBe(EXPORTED_COPY_NOTICE);
	});

	it('stores contradictory/unknown classification as exported, never as purgeable cache', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const result = registerCopy(attached, {
			fence,
			copyId: 'exported-claim',
			classification: 'controlled_cache',
			remotelyRevocable: false,
			nowMs: T0,
		});
		expect(result.decision).toMatchObject({
			ok: true,
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			purgeableOnRevocation: false,
			downgraded: true,
			classificationReason: 'contradictory_revocability',
			userNotice: EXPORTED_COPY_NOTICE,
		});
		expect(result.state.controlledCache).toEqual([]);
		expect(result.state.exportedCopies).toHaveLength(1);
		expectExportRecord(result.state.exportedCopies[0]);

		const unknown = registerCopy(result.state, {
			fence,
			copyId: 'unknown-claim',
			classification: 'plaintext-export',
			nowMs: T0,
		});
		expect(unknown.decision).toMatchObject({
			ok: true,
			classification: 'exported_local_copy',
			remotelyRevocable: false,
			downgraded: true,
			classificationReason: 'invalid_classification',
		});
		expect(unknown.state.controlledCache).toEqual([]);
		expect(unknown.state.exportedCopies).toHaveLength(2);
	});

	it('requires the exact active authorized fence and transfer capability', () => {
		const empty = createRevocationState();
		const fence = makeFence();
		expect(
			registerCopy(empty, {
				fence,
				copyId: 'c1',
				classification: 'controlled_cache',
				nowMs: T0,
			}),
		).toMatchObject({ decision: { ok: false, code: 'no_active_session', accessCode: 'no_active_session' } });

		const attached = mustAttach(empty).state;
		const activeFence = attached.active!.fence;
		const before = clone(attached);
		expect(
			registerCopy(attached, {
				fence: makeFence({ sessionEpoch: activeFence.sessionEpoch + 1 }),
				copyId: 'c1',
				classification: 'controlled_cache',
				nowMs: T0,
			}),
		).toMatchObject({ decision: { ok: false, code: 'stale_session', accessCode: 'stale_session' } });
		expect(attached).toEqual(before);

		const crossFence = makeFence({ accountId: ACCOUNT_B, sessionEpoch: activeFence.sessionEpoch });
		expect(
			registerCopy(attached, {
				fence: crossFence,
				copyId: 'c1',
				classification: 'controlled_cache',
				nowMs: T0,
			}),
		).toMatchObject({ decision: { ok: false, code: 'cross_identity', accessCode: 'cross_identity' } });

		const readOnly = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ] },
		}).state;
		const readFence = readOnly.active!.fence;
		expect(
			registerCopy(readOnly, {
				fence: readFence,
				copyId: 'c1',
				classification: 'controlled_cache',
				nowMs: T0,
			}),
		).toMatchObject({
			decision: { ok: false, code: 'missing_capability', accessCode: 'missing_capability' },
		});
	});

	it('rejects malformed copy ids, fences and metadata fail-closed', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		expect(
			registerCopy(attached, { fence, copyId: ' 1', classification: 'controlled_cache', nowMs: T0 }),
		).toMatchObject({ decision: { ok: false, code: 'invalid_copy_id' } });
		expect(registerCopy(attached, { fence, copyId: '', classification: 'controlled_cache' })).toMatchObject({
			decision: { ok: false, code: 'invalid_copy_id' },
		});
		expect(
			registerCopy(attached, { fence: null, copyId: 'c1', classification: 'controlled_cache' }),
		).toMatchObject({ decision: { ok: false, code: 'invalid_fence' } });
		const badMetadata: Record<string, unknown>[] = [
			{ localPath: '' },
			{ localPath: 7 },
			{ localPath: 'C:\\bad\u0000.txt' },
			{ localPath: 'x'.repeat(32768) },
			{ nodeId: 0 },
			{ nodeId: -1 },
			{ nodeId: 1.5 },
			{ nodeId: '3' },
			{ contentSha256: 'abc' },
			{ contentSha256: 'g'.repeat(64) },
			{ contentSha256: 5 },
			{ sizeBytes: -1 },
			{ sizeBytes: 1.5 },
			{ sizeBytes: '10' },
		];
		for (const metadata of badMetadata) {
			const result = registerCopy(attached, {
				fence,
				copyId: 'c1',
				classification: 'controlled_cache',
				nowMs: T0,
				...metadata,
			});
			expect(result.decision.ok, JSON.stringify(metadata)).toBe(false);
			expect(result.decision.code).toBe('invalid_copy_metadata');
			expect(result.state).toEqual(attached);
		}
	});

	it('isolates same copyId and same local directory path across accounts and epochs', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA1 = state.active!.fence;
		state = registerCopy(state, {
			fence: fenceA1,
			copyId: 'same-id',
			classification: 'controlled_cache',
			localPath: 'docs/a1.bin',
			contentSha256: '1'.repeat(64),
			nowMs: T0,
		}).state;
		// Switch to account B pointing at the identical local path.
		const bAttach = mustAttach(state, {
			fence: { accountId: ACCOUNT_B },
			input: { localPath: LOCAL_PATH },
		});
		state = bAttach.state;
		const fenceB = bAttach.fence;
		const bCopy = registerCopy(state, {
			fence: fenceB,
			copyId: 'same-id',
			classification: 'controlled_cache',
			localPath: 'docs/b.bin',
			contentSha256: '2'.repeat(64),
			nowMs: T0,
		});
		expect(bCopy.decision.ok).toBe(true);
		state = bCopy.state;
		// Same-account re-login creates yet another isolated epoch scope.
		const aRelogin = mustAttach(state, { auto: true });
		state = aRelogin.state;
		const fenceA2 = aRelogin.fence;
		const a2Copy = registerCopy(state, {
			fence: fenceA2,
			copyId: 'same-id',
			classification: 'controlled_cache',
			localPath: 'docs/a2.bin',
			contentSha256: '3'.repeat(64),
			nowMs: T0,
		});
		expect(a2Copy.decision.ok).toBe(true);
		state = a2Copy.state;

		expect(state.controlledCache).toHaveLength(3);
		expect(new Set(state.controlledCache.map((item) => item.scopeKey)).size).toBe(3);
		expect(state.controlledCache.map((item) => item.localPath).sort()).toEqual([
			'docs/a1.bin',
			'docs/a2.bin',
			'docs/b.bin',
		]);
		// Active scope only exposes its own copy.
		const scopedA2 = readScopedCopies(state, { fence: fenceA2, nowMs: T0 });
		expect(scopedA2.allowed).toBe(true);
		expect(scopedA2.controlledCache.map((item) => item.scopeKey)).toEqual([sessionFenceKey(fenceA2)]);
		expect(scopedA2.exportedCopies).toEqual([]);
		// Retired/other-account fences see nothing and are refused.
		for (const otherFence of [fenceA1, fenceB]) {
			const scoped = readScopedCopies(state, { fence: otherFence, nowMs: T0 });
			expect(scoped.allowed).toBe(false);
			expect(scoped.controlledCache).toEqual([]);
			expect(scoped.exportedCopies).toEqual([]);
		}
	});

	it('re-registers identical copies idempotently but refuses classification conflicts', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const first = registerCopy(attached, {
			fence,
			copyId: 'c1',
			classification: 'controlled_cache',
			contentSha256: 'd'.repeat(64),
			sizeBytes: 10,
			nowMs: T0,
		});
		expect(first.decision.ok).toBe(true);
		const second = registerCopy(first.state, {
			fence,
			copyId: 'c1',
			classification: 'controlled_cache',
			contentSha256: 'd'.repeat(64),
			sizeBytes: 20,
			nowMs: T0,
		});
		expect(second.decision.ok).toBe(true);
		expect(second.state.controlledCache).toHaveLength(1);
		expect(second.state.controlledCache[0]?.sizeBytes).toBe(20);

		// Controlled cache cannot become an exported copy under the same id.
		const conflict = registerCopy(second.state, {
			fence,
			copyId: 'c1',
			classification: 'exported_local_copy',
			nowMs: T0,
		});
		expect(conflict.decision.ok).toBe(false);
		expect(conflict.decision.code).toBe('classification_conflict');
		expect(conflict.state).toEqual(second.state);

		// Exported copy cannot become purgeable controlled cache under the same id.
		const exportRegister = registerCopy(second.state, {
			fence,
			copyId: 'e1',
			classification: 'exported_local_copy',
			nowMs: T0,
		});
		expect(exportRegister.decision.ok).toBe(true);
		const reverseConflict = registerCopy(exportRegister.state, {
			fence,
			copyId: 'e1',
			classification: 'controlled_cache',
			nowMs: T0,
		});
		expect(reverseConflict.decision.ok).toBe(false);
		expect(reverseConflict.decision.code).toBe('classification_conflict');
		expect(reverseConflict.state).toEqual(exportRegister.state);
	});

	it('scope reads return only the exact active partition and fail after revocation', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'cache',
			classification: 'controlled_cache',
			contentSha256: 'e'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence,
			copyId: 'export',
			classification: 'exported_local_copy',
			nowMs: T0,
		}).state;
		const scoped = readScopedCopies(state, { fence, nowMs: T0 });
		expect(scoped).toMatchObject({
			allowed: true,
			code: null,
			fence,
			scopeKey: sessionFenceKey(fence),
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		});
		expect(scoped.controlledCache.map((item) => item.copyId)).toEqual(['cache']);
		expect(scoped.exportedCopies.map((item) => item.copyId)).toEqual(['export']);
		expectExportRecord(scoped.exportedCopies[0]);

		const full = readScopedState(state, { fence, nowMs: T0 });
		expect(full.allowed).toBe(true);
		expect(full.controlledCache).toHaveLength(1);
		expect(full.exportedCopies).toHaveLength(1);
		expect(full.transfers).toEqual([]);

		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		const after = readScopedCopies(revoked.state, { fence, nowMs: T0 });
		expect(after.allowed).toBe(false);
		expect(after.code).toBe('no_active_session');
		expect(after.controlledCache).toEqual([]);
		expect(after.exportedCopies).toEqual([]);
	});
});

// ── copy path/hash hardening and purge-intent safety ───────────────────────

describe('copy path/hash hardening and purge-intent safety', () => {
	it('rejects absolute, traversal, reserved and malformed root-relative copy paths', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const badPaths: unknown[] = [
			'C:\\Users\\shared\\file.txt',
			'C:/Users/shared/file.txt',
			'C:relative.txt',
			'/rooted/file.txt',
			'\\rooted\\file.txt',
			'\\\\server\\share\\file.txt',
			'../escape.txt',
			'docs/../escape.txt',
			'./docs/file.txt',
			'docs//file.txt',
			'docs/',
			'docs\\file.txt',
			'a\u0000b',
			'a\u0001control.txt',
			'CON.txt',
			'NUL',
			'SETJOI~1.JSO',
			'.setjoin-sync-root.json',
			'docs/.dropbox/file.txt',
			'',
			7,
		];
		for (const localPath of badPaths) {
			const label = JSON.stringify(localPath) ?? String(localPath);
			const controlled = registerCopy(attached, {
				fence,
				copyId: 'cache-bad-path',
				classification: 'controlled_cache',
				localPath,
				contentSha256: 'a'.repeat(64),
				nowMs: T0,
			});
			expect(controlled.decision.ok, label).toBe(false);
			expect(controlled.decision.code, label).toBe('invalid_copy_metadata');
			expect(controlled.state, label).toEqual(attached);
			const exported = registerCopy(attached, {
				fence,
				copyId: 'export-bad-path',
				classification: 'exported_local_copy',
				localPath,
				nowMs: T0,
			});
			expect(exported.decision.ok, label).toBe(false);
			expect(exported.decision.code, label).toBe('invalid_copy_metadata');
			expect(exported.state, label).toEqual(attached);
		}
		const accepted = registerCopy(attached, {
			fence,
			copyId: 'cache-good-path',
			classification: 'controlled_cache',
			localPath: 'docs/Sub/Report.TXT',
			contentSha256: 'A'.repeat(64),
			nowMs: T0,
		});
		expect(accepted.decision.ok).toBe(true);
		expect(accepted.state.controlledCache[0]?.localPath).toBe('docs/Sub/Report.TXT');
	});

	it('requires a valid 64-hex contentSha256 for controlled_cache registration fail-closed', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const missingOrInvalid: unknown[] = [
			undefined,
			null,
			'',
			'abc',
			'a'.repeat(63),
			'a'.repeat(65),
			'g'.repeat(64),
			5,
		];
		for (const contentSha256 of missingOrInvalid) {
			const input: Record<string, unknown> = {
				fence,
				copyId: 'cache-no-sha',
				classification: 'controlled_cache',
				localPath: 'docs/cache.bin',
				nowMs: T0,
			};
			if (contentSha256 !== undefined) input.contentSha256 = contentSha256;
			const result = registerCopy(attached, input);
			expect(result.decision.ok, String(contentSha256)).toBe(false);
			expect(result.decision.code, String(contentSha256)).toBe('invalid_copy_metadata');
			expect(result.state, String(contentSha256)).toEqual(attached);
		}
		const valid = registerCopy(attached, {
			fence,
			copyId: 'cache-with-sha',
			classification: 'controlled_cache',
			localPath: 'docs/cache.bin',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		});
		expect(valid.decision.ok).toBe(true);
		// Exported copies still do not require a content digest.
		const exported = registerCopy(attached, {
			fence,
			copyId: 'export-no-sha',
			classification: 'exported_local_copy',
			localPath: 'docs/export.bin',
			nowMs: T0,
		});
		expect(exported.decision.ok).toBe(true);
	});

	it('rejects case-folded cross-account path collisions and blocks pre-existing cross-identity purge collisions', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA = state.active!.fence;
		state = registerCopy(state, {
			fence: fenceA,
			copyId: 'cache-a',
			classification: 'controlled_cache',
			localPath: 'Docs/Report.TXT',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		}).state;
		const bAttach = mustAttach(state, {
			fence: { accountId: ACCOUNT_B },
			input: { localPath: LOCAL_PATH },
		});
		state = bAttach.state;
		const fenceB = bAttach.fence;
		const collision = registerCopy(state, {
			fence: fenceB,
			copyId: 'cache-b',
			classification: 'controlled_cache',
			localPath: 'docs/report.txt',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		});
		expect(collision.decision.ok).toBe(false);
		expect(collision.decision.code).toBe('local_path_collision');
		expect(collision.state).toEqual(state);
		const exportCollision = registerCopy(state, {
			fence: fenceB,
			copyId: 'export-b',
			classification: 'exported_local_copy',
			localPath: 'DOCS/REPORT.TXT',
			nowMs: T0,
		});
		expect(exportCollision.decision.ok).toBe(false);
		expect(exportCollision.decision.code).toBe('local_path_collision');
		expect(exportCollision.state).toEqual(state);

		// Simulate pre-existing loaded state where account B already occupied
		// the same canonical path as account A's controlled cache.
		const loadedState = clone(state);
		const bRecord = {
			copyId: 'cache-b-loaded',
			classification: 'controlled_cache' as const,
			remotelyRevocable: true as const,
			fence: fenceB,
			scopeKey: sessionFenceKey(fenceB),
			localPath: 'DOCS/REPORT.TXT',
			nodeId: null,
			contentSha256: 'b'.repeat(64),
			sizeBytes: null,
		};
		const loaded = {
			...loadedState,
			controlledCache: [...loadedState.controlledCache, bRecord],
		};
		const aRecordBefore = clone(
			loaded.controlledCache.find((item) => item.copyId === 'cache-a'),
		);
		const revoked = revokeGrant(loaded, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents).toEqual([]);
		expect(revoked.decision.blockedPurges).toHaveLength(1);
		expect(revoked.decision.blockedPurges[0]).toMatchObject({
			kind: 'purge_blocked',
			action: 'manual_review',
			code: 'path_collision_other_identity',
			manualReviewRequired: true,
			pathPreserved: true,
			copyId: 'cache-a',
			classification: 'controlled_cache',
			remotelyRevocable: true,
			localPath: 'Docs/Report.TXT',
		});
		expect(revoked.decision.manualReviewRequired).toBe(true);
		expect(revoked.decision.userReport.controlledCachePurged).toBe(0);
		expect(revoked.decision.userReport.detail).toContain('blocked from purge');
		// Both the blocked A record/path and B's colliding record stay untouched.
		expect(revoked.state.controlledCache.find((item) => item.copyId === 'cache-a')).toEqual(
			aRecordBefore,
		);
		expect(revoked.state.controlledCache.find((item) => item.copyId === 'cache-b-loaded')).toEqual(
			bRecord,
		);
		expect(revoked.state.exportedCopies).toEqual([]);
		expect(revoked.state.active).toEqual(bAttach.state.active);
	});

	it('blocks purge of same-identity controlled_cache when an exported_local_copy occupies the same canonical path', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			localPath: 'Docs/Shared.TXT',
			contentSha256: 'c'.repeat(64),
			nowMs: T0,
		}).state;
		// Registering an exported plaintext copy over an active same-identity
		// controlled-cache path is a classification conflict.
		const exported = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/shared.txt',
			nowMs: T0,
		});
		expect(exported.decision.ok).toBe(false);
		expect(exported.decision.code).toBe('classification_conflict');
		expect(exported.state).toEqual(state);
		// Simulate a pre-existing loaded state where an exported copy shares the
		// controlled-cache path: revoking must block the purge for manual review.
		const exportedElsewhere = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/other-export.txt',
			nowMs: T0,
		});
		expect(exportedElsewhere.decision.ok).toBe(true);
		state = {
			...exportedElsewhere.state,
			exportedCopies: exportedElsewhere.state.exportedCopies.map((item) =>
				item.copyId === 'export-1' ? { ...item, localPath: 'docs/shared.txt' } : item,
			),
		};
		const before = clone(state);
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents).toEqual([]);
		expect(revoked.decision.blockedPurges).toHaveLength(1);
		expect(revoked.decision.blockedPurges[0]).toMatchObject({
			kind: 'purge_blocked',
			action: 'manual_review',
			code: 'path_collision_exported_copy',
			manualReviewRequired: true,
			pathPreserved: true,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			remotelyRevocable: true,
			localPath: 'Docs/Shared.TXT',
		});
		expect(revoked.decision.manualReviewRequired).toBe(true);
		expect(revoked.state.controlledCache).toEqual(before.controlledCache);
		expect(revoked.state.exportedCopies).toEqual(before.exportedCopies);
		expect(revoked.decision.nonRevocableExports.map((report) => report.copyId)).toEqual([
			'export-1',
		]);
		expect(revoked.decision.nonRevocableExports[0]?.remotelyRevocable).toBe(false);
		expect(revoked.decision.userReport).toMatchObject({
			controlledCachePurged: 0,
			exportedLocalCopiesRetained: 1,
			exportedLocalCopiesRemotelyRevocable: false,
		});
		// Registering a controlled cache onto an already-exported path is rejected.
		const attached = mustAttach(createRevocationState()).state;
		const fenceFresh = attached.active!.fence;
		const exportedFirst = registerCopy(attached, {
			fence: fenceFresh,
			copyId: 'export-first',
			classification: 'exported_local_copy',
			localPath: 'docs/export-first.txt',
			nowMs: T0,
		});
		expect(exportedFirst.decision.ok).toBe(true);
		const controlledCollision = registerCopy(exportedFirst.state, {
			fence: fenceFresh,
			copyId: 'cache-second',
			classification: 'controlled_cache',
			localPath: 'DOCS/EXPORT-FIRST.TXT',
			contentSha256: 'd'.repeat(64),
			nowMs: T0,
		});
		expect(controlledCollision.decision.ok).toBe(false);
		expect(controlledCollision.decision.code).toBe('local_path_collision');
		expect(controlledCollision.state).toEqual(exportedFirst.state);
	});

	it('blocks purge for pre-existing controlled cache records with missing/invalid hash or unsafe path', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const seeded = registerCopy(attached, {
			fence,
			copyId: 'cache-valid',
			classification: 'controlled_cache',
			localPath: 'docs/valid.txt',
			contentSha256: 'e'.repeat(64),
			nowMs: T0,
		}).state;
		const loaded = clone(seeded);
		const template = loaded.controlledCache[0]!;
		const loadedWithLegacy = {
			...loaded,
			controlledCache: [
				...loaded.controlledCache,
				{ ...template, copyId: 'legacy-missing', localPath: 'docs/missing.txt', contentSha256: null },
				{ ...template, copyId: 'legacy-invalid', localPath: 'docs/invalid.txt', contentSha256: 'not-a-sha' },
				{
					...template,
					copyId: 'legacy-unsafe-path',
					localPath: 'C:\\Users\\outside\\file.txt',
					contentSha256: 'f'.repeat(64),
				},
			],
		};
		const revoked = revokeGrant(loadedWithLegacy, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual([
			'cache-valid',
		]);
		expect(
			revoked.decision.blockedPurges
				.map((report) => [report.copyId, report.code])
				.sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
		).toEqual([
			['legacy-invalid', 'invalid_content_sha256'],
			['legacy-missing', 'missing_content_sha256'],
			['legacy-unsafe-path', 'invalid_local_path'],
		]);
		for (const report of revoked.decision.blockedPurges) {
			expect(report.kind).toBe('purge_blocked');
			expect(report.action).toBe('manual_review');
			expect(report.pathPreserved).toBe(true);
			const preserved = revoked.state.controlledCache.find(
				(item) => item.copyId === report.copyId,
			);
			expect(preserved?.localPath).toBe(report.localPath);
			expect(preserved).toBeDefined();
		}
		expect(revoked.decision.manualReviewRequired).toBe(true);
		expect(revoked.decision.userReport.controlledCachePurged).toBe(0);
		expect(revoked.decision.userReport.controlledCachePurgePending).toBe(1);
		expect(revoked.state.controlledCache.find((item) => item.copyId === 'cache-valid')?.purgeState).toBe(
			'purge_pending',
		);
		expect(revoked.state.controlledCache.map((item) => item.copyId).sort()).toEqual([
			'cache-valid',
			'legacy-invalid',
			'legacy-missing',
			'legacy-unsafe-path',
		]);
	});

	it('emits a mandatory expectedContentSha256 precondition on valid purge intents and leaves other identities untouched', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA = state.active!.fence;
		const shaA = 'a'.repeat(64);
		state = registerCopy(state, {
			fence: fenceA,
			copyId: 'cache-a',
			classification: 'controlled_cache',
			localPath: 'docs/cache-a.bin',
			contentSha256: shaA,
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceA,
			copyId: 'export-a',
			classification: 'exported_local_copy',
			localPath: 'docs/export-a.bin',
			nowMs: T0,
		}).state;
		const bAttach = mustAttach(state, {
			fence: { accountId: ACCOUNT_B },
			input: { localPath: LOCAL_PATH },
		});
		state = bAttach.state;
		const fenceB = bAttach.fence;
		state = registerCopy(state, {
			fence: fenceB,
			copyId: 'cache-b',
			classification: 'controlled_cache',
			localPath: 'docs/cache-b.bin',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		}).state;
		const before = clone(state);
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents).toHaveLength(1);
		const intent = revoked.decision.purgeIntents[0]!;
		expect(intent).toMatchObject({
			kind: 'purge_controlled_cache',
			copyId: 'cache-a',
			classification: 'controlled_cache',
			remotelyRevocable: true,
			contentSha256: shaA,
			expectedContentSha256: shaA,
			reason: 'grant_revoked',
			localPath: 'docs/cache-a.bin',
		});
		expect(intent.expectedContentSha256).toMatch(/^[0-9a-f]{64}$/);
		expect(revoked.decision.blockedPurges).toEqual([]);
		expect(revoked.decision.manualReviewRequired).toBe(false);
		expect(revoked.decision.nonRevocableExports.map((report) => report.copyId)).toEqual([
			'export-a',
		]);
		expect(revoked.decision.nonRevocableExports[0]?.remotelyRevocable).toBe(false);
		expect(revoked.state.exportedCopies).toEqual(before.exportedCopies);
		expect(
			revoked.state.controlledCache.filter(
				(item) => item.scopeKey === sessionFenceKey(fenceB),
			),
		).toEqual(
			before.controlledCache.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
		);
		expect(revoked.state.active).toEqual(before.active);
	});
});

// ── transfer queue ─────────────────────────────────────────────────────────

describe('pending transfer queue', () => {
	it('enqueues authorized transfers and validates identifiers/paths', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const download = enqueueTransfer(attached, {
			fence,
			transferId: 't-dl',
			direction: 'download',
			relPath: 'docs/report.txt',
			nodeId: 9,
			nowMs: T0,
		});
		expect(download.decision).toMatchObject({
			ok: true,
			code: null,
			fence,
			transferId: 't-dl',
			direction: 'download',
			status: 'queued',
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		});
		expect(download.state.transfers).toEqual([
			{
				transferId: 't-dl',
				fence,
				scopeKey: sessionFenceKey(fence),
				direction: 'download',
				relPath: 'docs/report.txt',
				nodeId: 9,
				status: 'queued',
				haltedReason: null,
			},
		]);
		const upload = enqueueTransfer(download.state, {
			fence,
			transferId: 't-ul',
			direction: 'upload',
			relPath: 'notes.txt',
			nowMs: T0,
		});
		expect(upload.decision.ok).toBe(true);
		expect(upload.state.transfers.map((t) => t.transferId)).toEqual(['t-dl', 't-ul']);
	});

	it('checks direction capabilities and active fence isolation', () => {
		const readOnly = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ] },
		});
		const readFence = readOnly.state.active!.fence;
		for (const direction of ['download', 'upload'] as const) {
			const decision = enqueueTransfer(readOnly.state, {
				fence: readFence,
				transferId: `t-${direction}`,
				direction,
				relPath: 'a.txt',
				nowMs: T0,
			});
			expect(decision.decision.ok).toBe(false);
			expect(decision.decision.code).toBe('missing_capability');
		}

		const readDownload = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ_DOWNLOAD] },
		});
		const rdFence = readDownload.state.active!.fence;
		expect(
			enqueueTransfer(readDownload.state, {
				fence: rdFence,
				transferId: 't-dl',
				direction: 'download',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision.ok,
		).toBe(true);
		expect(
			enqueueTransfer(readDownload.state, {
				fence: rdFence,
				transferId: 't-ul',
				direction: 'upload',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision,
		).toMatchObject({ ok: false, code: 'missing_capability' });

		const readWrite = mustAttach(createRevocationState(), {
			grant: { capabilities: [...CAPS_READ_WRITE] },
		});
		const rwFence = readWrite.state.active!.fence;
		const upload = enqueueTransfer(readWrite.state, {
			fence: rwFence,
			transferId: 't-ul',
			direction: 'upload',
			relPath: 'a.txt',
			nowMs: T0,
		});
		expect(upload.decision.ok).toBe(true);
		// Upload does not require the download capability to begin.
		expect(beginTransfer(upload.state, { fence: rwFence, transferId: 't-ul', nowMs: T0 }).decision.ok).toBe(true);
		expect(
			enqueueTransfer(readWrite.state, {
				fence: rwFence,
				transferId: 't-dl',
				direction: 'download',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision,
		).toMatchObject({ ok: false, code: 'missing_capability' });

		// No active / stale / cross / revoked fences are refused.
		const empty = createRevocationState();
		const fence = makeFence();
		expect(
			enqueueTransfer(empty, {
				fence,
				transferId: 't1',
				direction: 'download',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision,
		).toMatchObject({ ok: false, code: 'no_active_session' });

		const attached = mustAttach(empty, { auto: true });
		const oldFence = attached.fence;
		const relogin = mustAttach(attached.state, { auto: true });
		const before = clone(relogin.state);
		expect(
			enqueueTransfer(relogin.state, {
				fence: oldFence,
				transferId: 't1',
				direction: 'download',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision,
		).toMatchObject({ ok: false, code: 'stale_session' });
		expect(relogin.state).toEqual(before);
		const crossFence = makeFence({ accountId: ACCOUNT_B, sessionEpoch: relogin.fence.sessionEpoch });
		expect(
			enqueueTransfer(relogin.state, {
				fence: crossFence,
				transferId: 't1',
				direction: 'download',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision,
		).toMatchObject({ ok: false, code: 'cross_identity' });
		const revoked = revokeGrant(relogin.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(
			enqueueTransfer(revoked.state, {
				fence: relogin.fence,
				transferId: 't1',
				direction: 'download',
				relPath: 'a.txt',
				nowMs: T0,
			}).decision,
		).toMatchObject({ ok: false, code: 'no_active_session' });
	});

	it('validates transfer ids, directions, node ids and relative paths fail-closed', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const base = {
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		};
		for (const transferId of ['', ' 1', '01', null, undefined, 0]) {
			expect(enqueueTransfer(attached, { ...base, transferId }).decision.code).toBe('invalid_transfer_id');
		}
		for (const direction of ['', 'move', 'DELETE', null, undefined]) {
			expect(enqueueTransfer(attached, { ...base, direction }).decision.code).toBe('invalid_direction');
		}
		for (const nodeId of [0, -1, 1.5, '4', Number.MAX_SAFE_INTEGER + 1]) {
			expect(enqueueTransfer(attached, { ...base, nodeId }).decision.code).toBe('invalid_node_id');
		}
		const badPaths: unknown[] = [
			'',
			'/a.txt',
			'a.txt/',
			'a//b.txt',
			'../escape.txt',
			'a/../b.txt',
			'./a.txt',
			'a\\b.txt',
			'.setjoin-sync-root.json',
			'docs/.dropbox/x.txt',
			'CON.txt',
			'SETJOI~1.JSO',
			'a\u0000b',
			'x'.repeat(32768),
			null,
			undefined,
		];
		for (const relPath of badPaths) {
			const result = enqueueTransfer(attached, { ...base, relPath });
			expect(result.decision.ok, String(relPath)).toBe(false);
			expect(result.decision.code).toBe('invalid_rel_path');
			expect(result.state).toEqual(attached);
		}
		expect(enqueueTransfer(attached, { ...base, relPath: 'deep/nested/file.txt' }).decision.ok).toBe(true);
	});

	it('rejects duplicate transfer ids within one fence but allows them in isolated scopes', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA = state.active!.fence;
		const first = enqueueTransfer(state, {
			fence: fenceA,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		});
		expect(first.decision.ok).toBe(true);
		const duplicate = enqueueTransfer(first.state, {
			fence: fenceA,
			transferId: 't1',
			direction: 'download',
			relPath: 'b.txt',
			nowMs: T0,
		});
		expect(duplicate.decision).toMatchObject({ ok: false, code: 'duplicate_transfer' });
		expect(duplicate.state).toEqual(first.state);
		const bAttach = mustAttach(first.state, {
			fence: { accountId: ACCOUNT_B },
		});
		state = bAttach.state;
		const bFirst = enqueueTransfer(state, {
			fence: bAttach.fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		});
		expect(bFirst.decision.ok).toBe(true);
		expect(bFirst.state.transfers).toHaveLength(2);
		expect(new Set(bFirst.state.transfers.map((t) => t.scopeKey)).size).toBe(2);
	});

	it('transitions queued → in_flight and refuses invalid transitions', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		const enqueued = enqueueTransfer(state, {
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		});
		state = enqueued.state;
		const before = clone(state);
		expect(beginTransfer(state, { fence, transferId: 'missing', nowMs: T0 }).decision).toMatchObject({
			ok: false,
			code: 'transfer_not_found',
		});
		expect(beginTransfer(state, { fence, transferId: 'missing', nowMs: T0 }).state).toEqual(before);

		const started = beginTransfer(state, { fence, transferId: 't1', nowMs: T0 });
		expect(started.decision).toMatchObject({
			ok: true,
			transferId: 't1',
			direction: 'download',
			status: 'in_flight',
			accessCode: null,
		});
		state = started.state;
		expect(state.transfers[0]?.status).toBe('in_flight');
		expect(beginTransfer(state, { fence, transferId: 't1', nowMs: T0 }).decision).toMatchObject({
			ok: false,
			code: 'transfer_already_in_flight',
		});

		const completed = applyReceipt(state, { fence, transferId: 't1', cursor: 'c1', nowMs: T0 });
		expect(completed.decision.accepted).toBe(true);
		state = completed.state;
		expect(beginTransfer(state, { fence, transferId: 't1', nowMs: T0 }).decision).toMatchObject({
			ok: false,
			code: 'transfer_completed',
		});

		// A halted transfer cannot begin.
		const haltedState: RevocationState = {
			...state,
			transfers: state.transfers.map((transfer) => ({
				...transfer,
				status: 'halted' as const,
				haltedReason: 'grant_revoked' as const,
			})),
		};
		expect(beginTransfer(haltedState, { fence, transferId: 't1', nowMs: T0 }).decision).toMatchObject({
			ok: false,
			code: 'transfer_halted',
		});
		// Invalid id / fence / state fail closed.
		expect(beginTransfer(state, { fence, transferId: ' 1', nowMs: T0 }).decision.code).toBe('invalid_transfer_id');
		expect(beginTransfer(state, { fence: null, transferId: 't1' }).decision.code).toBe('invalid_fence');
		expect(beginTransfer(null as unknown as RevocationState, { fence, transferId: 't1' }).decision.code).toBe(
			'invalid_state',
		);
	});

	it('isolates scoped queue reads by exact active fence', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA = state.active!.fence;
		state = enqueueTransfer(state, {
			fence: fenceA,
			transferId: 'a-t1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		}).state;
		const bAttach = mustAttach(state, { fence: { accountId: ACCOUNT_B } });
		state = enqueueTransfer(bAttach.state, {
			fence: bAttach.fence,
			transferId: 'b-t1',
			direction: 'upload',
			relPath: 'b.txt',
			nowMs: T0,
		}).state;
		const scopedB = readScopedTransfers(state, { fence: bAttach.fence, nowMs: T0 });
		expect(scopedB.allowed).toBe(true);
		expect(scopedB.transfers.map((t) => t.transferId)).toEqual(['b-t1']);
		expect(scopedB.transfers.every((t) => t.scopeKey === sessionFenceKey(bAttach.fence))).toBe(true);
		const scopedA = readScopedTransfers(state, { fence: fenceA, nowMs: T0 });
		expect(scopedA.allowed).toBe(false);
		expect(scopedA.transfers).toEqual([]);
	});
});

// ── cursors and late receipts ──────────────────────────────────────────────

describe('cursors and stale receipt rejection', () => {
	it('writes and reads cursors strictly under the active authorized fence', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		expect(readCursor(attached, { fence, nowMs: T0 })).toMatchObject({
			allowed: true,
			cursor: null,
			fence,
			scopeKey: sessionFenceKey(fence),
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		});
		const written = writeCursor(attached, { fence, cursor: 'cursor-1', nowMs: T0 });
		expect(written.decision).toMatchObject({
			ok: true,
			fence,
			scopeKey: sessionFenceKey(fence),
			cursor: 'cursor-1',
			accessCode: null,
		});
		expect(readCursor(written.state, { fence, nowMs: T0 }).cursor).toBe('cursor-1');
		const overwritten = writeCursor(written.state, { fence, cursor: 'cursor-2', nowMs: T0 });
		expect(overwritten.decision.ok).toBe(true);
		expect(overwritten.state.cursors).toHaveLength(1);
		expect(readCursor(overwritten.state, { fence, nowMs: T0 }).cursor).toBe('cursor-2');
	});

	it('rejects invalid cursor tokens and unauthorized/stale/cross fences', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const badCursors: unknown[] = ['', ' cursor', 'cursor ', 'a\nb', 'a\u0000b', 'x'.repeat(4097), null, undefined, 7];
		for (const cursor of badCursors) {
			const result = writeCursor(attached, { fence, cursor, nowMs: T0 });
			expect(result.decision.ok, String(cursor)).toBe(false);
			expect(result.decision.code).toBe('invalid_cursor');
			expect(result.state).toEqual(attached);
		}
		const empty = createRevocationState();
		expect(writeCursor(empty, { fence, cursor: 'c1', nowMs: T0 }).decision).toMatchObject({
			ok: false,
			code: 'no_active_session',
		});
		expect(readCursor(empty, { fence, nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'no_active_session',
			cursor: null,
		});

		const relogin = mustAttach(attached, { auto: true });
		const oldWrite = writeCursor(relogin.state, { fence, cursor: 'old-cursor', nowMs: T0 });
		expect(oldWrite.decision).toMatchObject({ ok: false, code: 'stale_session' });
		expect(oldWrite.state).toEqual(relogin.state);
		expect(readCursor(relogin.state, { fence, nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'stale_session',
			cursor: null,
		});
		const crossFence = makeFence({ accountId: ACCOUNT_B, sessionEpoch: relogin.fence.sessionEpoch });
		expect(writeCursor(relogin.state, { fence: crossFence, cursor: 'c1', nowMs: T0 }).decision).toMatchObject({
			ok: false,
			code: 'cross_identity',
		});
		expect(readCursor(relogin.state, { fence: crossFence, nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'cross_identity',
			cursor: null,
		});
	});

	it('keeps cursors isolated across accounts and same-account re-login epochs', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA1 = state.active!.fence;
		state = writeCursor(state, { fence: fenceA1, cursor: 'a1-cursor', nowMs: T0 }).state;
		const bAttach = mustAttach(state, { fence: { accountId: ACCOUNT_B } });
		state = bAttach.state;
		expect(readCursor(state, { fence: bAttach.fence, nowMs: T0 })).toMatchObject({
			allowed: true,
			cursor: null,
		});
		state = writeCursor(state, { fence: bAttach.fence, cursor: 'b-cursor', nowMs: T0 }).state;
		const aRelogin = mustAttach(state, { auto: true });
		state = aRelogin.state;
		// New A epoch cannot see the old A epoch cursor.
		expect(readCursor(state, { fence: aRelogin.fence, nowMs: T0 })).toMatchObject({
			allowed: true,
			cursor: null,
		});
		// Old A fence is stale and B fence is cross-identity; both are refused.
		expect(readCursor(state, { fence: fenceA1, nowMs: T0 }).allowed).toBe(false);
		expect(readCursor(state, { fence: bAttach.fence, nowMs: T0 }).allowed).toBe(false);
		// State still stores each epoch's cursor separately.
		expect(state.cursors.map((item) => [item.scopeKey, item.cursor])).toHaveLength(2);
	});

	it('applies accepted receipts and completes only transfers of the same fence', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = enqueueTransfer(state, {
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence, transferId: 't1', nowMs: T0 }).state;
		const receipt = applyReceipt(state, {
			receiptId: 'r1',
			fence,
			transferId: 't1',
			cursor: 'cursor-1',
			contentSha256: 'c'.repeat(64),
			nowMs: T0,
		});
		expect(receipt.decision).toMatchObject({
			accepted: true,
			code: null,
			fence,
			transferId: 't1',
			completedTransfer: true,
			appliedCursor: true,
			accessCode: null,
			grantsDownloadPermission: false,
			widensAccess: false,
		});
		expect(receipt.state.transfers[0]).toMatchObject({ status: 'completed', haltedReason: null });
		expect(readCursor(receipt.state, { fence, nowMs: T0 }).cursor).toBe('cursor-1');

		// Duplicate late receipt for the completed transfer is rejected with no state change.
		const duplicate = applyReceipt(receipt.state, {
			fence,
			transferId: 't1',
			cursor: 'cursor-late',
			nowMs: T0,
		});
		expect(duplicate.decision).toMatchObject({
			accepted: false,
			code: 'transfer_already_completed',
			completedTransfer: false,
			appliedCursor: false,
			accessCode: null,
		});
		expect(duplicate.state).toEqual(receipt.state);
		expect(readCursor(duplicate.state, { fence, nowMs: T0 }).cursor).toBe('cursor-1');

		// Receipt without a transfer id still advances the scoped cursor.
		const cursorOnly = applyReceipt(receipt.state, {
			fence,
			cursor: 'cursor-2',
			nowMs: T0,
		});
		expect(cursorOnly.decision).toMatchObject({
			accepted: true,
			completedTransfer: false,
			appliedCursor: true,
		});
		expect(readCursor(cursorOnly.state, { fence, nowMs: T0 }).cursor).toBe('cursor-2');
	});

	it('rejects receipts for unknown or halted transfers without applying payload', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = enqueueTransfer(state, {
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		}).state;
		const before = clone(state);
		const unknown = applyReceipt(state, {
			fence,
			transferId: 'missing',
			cursor: 'cursor-x',
			nowMs: T0,
		});
		expect(unknown.decision).toMatchObject({
			accepted: false,
			code: 'unknown_transfer',
			appliedCursor: false,
			completedTransfer: false,
		});
		expect(unknown.state).toEqual(before);

		const haltedState: RevocationState = {
			...state,
			transfers: state.transfers.map((transfer) => ({
				...transfer,
				status: 'halted' as const,
				haltedReason: 'grant_revoked' as const,
			})),
		};
		const haltedBefore = clone(haltedState);
		const haltedReceipt = applyReceipt(haltedState, {
			fence,
			transferId: 't1',
			cursor: 'cursor-y',
			nowMs: T0,
		});
		expect(haltedReceipt.decision).toMatchObject({
			accepted: false,
			code: 'transfer_halted',
			appliedCursor: false,
			completedTransfer: false,
		});
		expect(haltedReceipt.state).toEqual(haltedBefore);
	});

	it('rejects stale same-account receipts after re-login and cross-account receipts after switch', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA1 = state.active!.fence;
		state = enqueueTransfer(state, {
			fence: fenceA1,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence: fenceA1, transferId: 't1', nowMs: T0 }).state;
		// Re-login same account A: epoch increments, old in-flight transfer halts.
		const relogin = mustAttach(state, { auto: true });
		state = relogin.state;
		const fenceA2 = relogin.fence;
		expect(fenceA2.sessionEpoch).toBeGreaterThan(fenceA1.sessionEpoch);
		const beforeOldReceipt = clone(state);
		const oldReceipt = applyReceipt(state, {
			fence: fenceA1,
			transferId: 't1',
			cursor: 'stale-cursor',
			nowMs: T0,
		});
		expect(oldReceipt.decision).toMatchObject({
			accepted: false,
			code: 'stale_session',
			accessCode: 'stale_session',
			completedTransfer: false,
			appliedCursor: false,
		});
		expect(oldReceipt.state).toEqual(beforeOldReceipt);
		expect(readCursor(oldReceipt.state, { fence: fenceA2, nowMs: T0 }).cursor).toBeNull();

		// New session receipt naming the old transfer id is unknown in the new scope.
		const crossEpochTransfer = applyReceipt(state, {
			fence: fenceA2,
			transferId: 't1',
			cursor: 'new-cursor',
			nowMs: T0,
		});
		expect(crossEpochTransfer.decision).toMatchObject({
			accepted: false,
			code: 'unknown_transfer',
			appliedCursor: false,
		});
		expect(crossEpochTransfer.state).toEqual(state);

		// New session receipt works and writes only the new scope cursor.
		const fresh = applyReceipt(state, {
			fence: fenceA2,
			cursor: 'fresh-cursor',
			nowMs: T0,
		});
		expect(fresh.decision.accepted).toBe(true);
		state = fresh.state;
		expect(readCursor(state, { fence: fenceA2, nowMs: T0 }).cursor).toBe('fresh-cursor');

		// Switch to account B: A's fence is now cross-identity.
		const bAttach = mustAttach(state, { fence: { accountId: ACCOUNT_B } });
		state = bAttach.state;
		const beforeCrossReceipt = clone(state);
		const crossReceipt = applyReceipt(state, {
			fence: fenceA2,
			cursor: 'cross-cursor',
			nowMs: T0,
		});
		expect(crossReceipt.decision).toMatchObject({
			accepted: false,
			code: 'cross_identity',
			appliedCursor: false,
		});
		expect(crossReceipt.state).toEqual(beforeCrossReceipt);
	});

	it('rejects receipts after revocation and validates receipt shapes fail-closed', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = enqueueTransfer(state, {
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence, transferId: 't1', nowMs: T0 }).state;
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		const before = clone(revoked.state);
		const afterRevoke = applyReceipt(revoked.state, {
			fence,
			transferId: 't1',
			cursor: 'post-revocation-cursor',
			nowMs: T0,
		});
		expect(afterRevoke.decision).toMatchObject({
			accepted: false,
			code: 'no_active_session',
			accessCode: 'no_active_session',
			completedTransfer: false,
			appliedCursor: false,
		});
		expect(afterRevoke.state).toEqual(before);
		expect(revoked.state.cursors).toEqual([]);
		expect(revoked.state.transfers[0]).toMatchObject({
			status: 'halted',
			haltedReason: 'grant_revoked',
		});

		// Shape validation rejects before any acceptance.
		const active = mustAttach(createRevocationState()).state;
		const activeFence = active.active!.fence;
		const rejectedInputs: Array<{ input: unknown; code: string }> = [
			{ input: null, code: 'invalid_receipt' },
			{ input: 'receipt', code: 'invalid_receipt' },
			{ input: {}, code: 'invalid_fence' },
			{ input: { fence: activeFence, receiptId: ' bad' }, code: 'invalid_receipt' },
			{ input: { fence: activeFence, transferId: ' bad' }, code: 'invalid_transfer_id' },
			{ input: { fence: activeFence, cursor: '' }, code: 'invalid_cursor' },
			{ input: { fence: activeFence, cursor: ' c ' }, code: 'invalid_cursor' },
			{ input: { fence: activeFence, contentSha256: 'nope' }, code: 'invalid_content_sha256' },
		];
		for (const testCase of rejectedInputs) {
			const result = applyReceipt(active, testCase.input);
			expect(result.decision.accepted, JSON.stringify(testCase.input)).toBe(false);
			expect(result.decision.code, JSON.stringify(testCase.input)).toBe(testCase.code);
			expect(result.state).toEqual(active);
		}
	});

	it('re-checks grant expiry and revocation floor on receipt acceptance', () => {
		const attached = mustAttach(createRevocationState(), {
			grant: { expiresAtMs: T0 + 500, grantEpoch: 4 },
			input: { nowMs: T0 },
		}).state;
		const fence = attached.active!.fence;
		expect(
			applyReceipt(attached, { fence, cursor: 'c1', nowMs: T0 + 499 }).decision.accepted,
		).toBe(true);
		expect(applyReceipt(attached, { fence, cursor: 'c2', nowMs: T0 + 500 }).decision).toMatchObject({
			accepted: false,
			code: 'grant_expired',
		});
		expect(applyReceipt(attached, { fence, cursor: 'c3' }).decision).toMatchObject({
			accepted: false,
			code: 'grant_clock_unconfirmed',
		});
		// A stale floor on the active grant is rejected even if active remains.
		const tampered: RevocationState = {
			...attached,
			revocations: [
				{
					sourceOrigin: ORIGIN,
					accountId: ACCOUNT_A,
					spaceId: SPACE,
					identityKey: sessionIdentityKey(fence),
					grantEpoch: 4,
					revokedAtSessionEpoch: fence.sessionEpoch,
					reason: 'grant_revoked',
				},
			],
		};
		expect(applyReceipt(tampered, { fence, cursor: 'c4', nowMs: T0 }).decision).toMatchObject({
			accepted: false,
			code: 'grant_revoked',
			accessCode: 'grant_revoked',
		});
	});
});

// ── revocation stop transition ─────────────────────────────────────────────

describe('revocation stop transition', () => {
	it('halts transfers, purges only controlled cache, reports exports and refuses all later access', () => {
		let state = mustAttach(createRevocationState(), {
			auto: true,
			grant: { grantEpoch: 7 },
		}).state;
		const fenceA1 = state.active!.fence;
		// Old-epoch items for account A (space 7) that must also be covered.
		state = registerCopy(state, {
			fence: fenceA1,
			copyId: 'cache-a-old-epoch',
			classification: 'controlled_cache',
			localPath: 'docs/cache-a-old.txt',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceA1,
			copyId: 'export-a-old-epoch',
			classification: 'exported_local_copy',
			localPath: 'docs/export-a-old.txt',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceA1, cursor: 'cursor-a1', nowMs: T0 }).state;
		// Same-account re-login (new epoch) with fresh grant epoch 8.
		const relogin = mustAttach(state, {
			auto: true,
			grant: { grantEpoch: 8 },
			input: { localPath: LOCAL_PATH },
		});
		state = relogin.state;
		const fenceA2 = relogin.fence;
		expect(fenceA2.sessionEpoch).toBeGreaterThan(fenceA1.sessionEpoch);
		state = registerCopy(state, {
			fence: fenceA2,
			copyId: 'cache-a-active-epoch',
			classification: 'controlled_cache',
			localPath: 'docs/cache-a-active.txt',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceA2,
			copyId: 'export-a-active-epoch',
			classification: 'exported_local_copy',
			localPath: 'docs/export-a-active.txt',
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceA2,
			copyId: 'cache-a-exported-contradiction',
			classification: 'exported_local_copy',
			remotelyRevocable: true,
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceA2, cursor: 'cursor-a2', nowMs: T0 }).state;
		// Transfers: queued, in_flight and completed.
		// A different space of the same account must stay untouched.
		const otherSpace = mustAttach(state, {
			auto: true,
			fence: { spaceId: SPACE_OTHER },
			grant: { grantEpoch: 8 },
		});
		state = registerCopy(otherSpace.state, {
			fence: otherSpace.fence,
			copyId: 'cache-other-space',
			classification: 'controlled_cache',
			localPath: 'docs/cache-other-space.txt',
			contentSha256: 'c'.repeat(64),
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: otherSpace.fence, cursor: 'cursor-other-space', nowMs: T0 }).state;
		// Re-attach back to space 7 (new epoch) with an active transfer to revoke.
		const backToSpace = mustAttach(state, {
			auto: true,
			fence: { spaceId: SPACE },
			grant: { grantEpoch: 8 },
		});
		state = backToSpace.state;
		const fenceActive = backToSpace.fence;
		state = enqueueTransfer(state, {
			fence: fenceActive,
			transferId: 't-queued',
			direction: 'download',
			relPath: 'queued.txt',
			nowMs: T0,
		}).state;
		state = enqueueTransfer(state, {
			fence: fenceActive,
			transferId: 't-inflight',
			direction: 'upload',
			relPath: 'inflight.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence: fenceActive, transferId: 't-inflight', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence: fenceActive,
			transferId: 't-completed',
			direction: 'download',
			relPath: 'completed.txt',
			nowMs: T0,
		}).state;
		state = applyReceipt(state, {
			fence: fenceActive,
			transferId: 't-completed',
			cursor: 'cursor-a3',
			nowMs: T0,
		}).state;
		state = enqueueTransfer(state, {
			fence: fenceActive,
			transferId: 't-active',
			direction: 'download',
			relPath: 'active.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence: fenceActive, transferId: 't-active', nowMs: T0 }).state;

		const beforeRevoke = clone(state);
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			reason: '  access_removed  ',
		});
		const decision = revoked.decision;
		expect(decision.ok).toBe(true);
		expect(decision.code).toBeNull();
		expect(decision.detail).toBeNull();
		expect(decision.revoked).toMatchObject({
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			identityKey: sessionIdentityKey(fenceActive),
			grantEpoch: 8,
			revokedAtSessionEpoch: fenceActive.sessionEpoch,
			reason: 'access_removed',
		});
		expect(decision.previousActiveFence).toEqual(fenceActive);
		expect(decision.activeSessionEnded).toBe(true);
		expect(revoked.state.active).toBeNull();
		expect(decision.grantsDownloadPermission).toBe(false);
		expect(decision.widensAccess).toBe(false);

		// Transfers of revoked (A, SPACE) queued/in_flight halt; completed and
		// other-space transfers remain untouched.
		expect(decision.haltedTransferIds).toEqual(['t-active', 't-inflight', 't-queued']);
		expect(decision.haltedTransfers.map((t) => [t.transferId, t.haltedReason])).toEqual([
			['t-active', 'grant_revoked'],
			['t-inflight', 'grant_revoked'],
			['t-queued', 'grant_revoked'],
		]);
		expect(revoked.state.transfers.find((t) => t.transferId === 't-completed')).toMatchObject({
			status: 'completed',
		});
		expect(revoked.state.transfers.find((t) => t.transferId === 't-active')).toMatchObject({
			status: 'halted',
			haltedReason: 'grant_revoked',
		});
		expect(revoked.state.transfers.some((t) => t.scopeKey === sessionFenceKey(otherSpace.fence))).toBe(false);

		// Purge intents ONLY for controlled_cache of revoked (A, SPACE), all epochs.
		expect(decision.purgeIntents.map((intent) => intent.copyId)).toEqual([
			'cache-a-old-epoch',
			'cache-a-active-epoch',
		]);
		for (const intent of decision.purgeIntents) {
			expect(intent.kind).toBe('purge_controlled_cache');
			expect(intent.classification).toBe('controlled_cache');
			expect(intent.remotelyRevocable).toBe(true);
			expect(intent.reason).toBe('grant_revoked');
			expect(intent.expectedContentSha256).toMatch(/^[0-9a-f]{64}$/);
			expect(intent.contentSha256).toBe(intent.expectedContentSha256);
			expect(sessionIdentityKey(intent.fence)).toBe(sessionIdentityKey(fenceActive));
		}
		expect(decision.blockedPurges).toEqual([]);
		expect(decision.manualReviewRequired).toBe(false);
		expect(revoked.state.controlledCache.map((item) => item.copyId)).toEqual([
			'cache-a-old-epoch',
			'cache-a-active-epoch',
			'cache-other-space',
		]);
		expect(
			revoked.state.controlledCache
				.filter((item) => item.copyId !== 'cache-other-space')
				.map((item) => item.purgeState),
		).toEqual(['purge_pending', 'purge_pending']);

		// Exported copies are explicitly reported as non-revocable and retained.
		expect(decision.nonRevocableExports.map((report) => report.copyId)).toEqual([
			'export-a-old-epoch',
			'cache-a-exported-contradiction',
			'export-a-active-epoch',
		]);
		for (const report of decision.nonRevocableExports) {
			expect(report.classification).toBe('exported_local_copy');
			expect(report.remotelyRevocable).toBe(false);
			expect(report.action).toBe('retained_and_reported');
			expect(report.userNotice).toBe(EXPORTED_COPY_NOTICE);
			expect(report.detail).toBe(EXPORTED_COPY_REVOCATION_DETAIL);
		}
		expect(revoked.state.exportedCopies).toEqual(beforeRevoke.exportedCopies);
		for (const item of revoked.state.exportedCopies) {
			expectExportRecord(item);
		}

		// Cursors of the revoked identity/space are invalidated; other space kept.
		expect(decision.invalidatedCursors.map((item) => item.cursor)).toEqual(['cursor-a1', 'cursor-a2', 'cursor-a3']);
		expect(revoked.state.cursors.map((item) => item.cursor)).toEqual(['cursor-other-space']);

		// Explicit user report never claims remote wipe of exports.
		expect(decision.userReport).toEqual({
			schema: REVOCATION_REPORT_SCHEMA,
			controlledCachePurged: 0,
			controlledCachePurgePending: 2,
			exportedLocalCopiesRetained: 3,
			exportedLocalCopiesRemotelyRevocable: false,
			hasNonRevocableExports: true,
			code: 'revoked_with_non_revocable_exports',
			detail:
				'Grant revoked for space 7 account 41: 2 controlled cache item(s) scheduled for local purge; 3 exported local copy(ies) cannot be revoked remotely and remain on this device.',
		});
		expect(revoked.state.revocations).toHaveLength(1);
		expect(revoked.state.revocations[0]).toEqual({
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			identityKey: sessionIdentityKey(fenceActive),
			grantEpoch: 8,
			revokedAtSessionEpoch: fenceActive.sessionEpoch,
			reason: 'access_removed',
		});

		// Every subsequent read/write/transfer/receipt/queue/cursor/copy action
		// under any revoked-identity fence is refused with state untouched.
		const snapshot = clone(revoked.state);
		for (const oldFence of [fenceA1, fenceA2, fenceActive]) {
			for (const operation of ['read', 'write', 'transfer'] as const) {
				const access = authorizeAccess(revoked.state, { fence: oldFence, operation, nowMs: T0 });
				expect(access.allowed).toBe(false);
			}
			expect(
				applyReceipt(revoked.state, {
					fence: oldFence,
					cursor: 'post-revoke',
					nowMs: T0,
				}).decision.accepted,
			).toBe(false);
			expect(
				enqueueTransfer(revoked.state, {
					fence: oldFence,
					transferId: 'post-revoke',
					direction: 'download',
					relPath: 'post.txt',
					nowMs: T0,
				}).decision.ok,
			).toBe(false);
			expect(beginTransfer(revoked.state, { fence: oldFence, transferId: 't-active', nowMs: T0 }).decision.ok).toBe(
				false,
			);
			expect(writeCursor(revoked.state, { fence: oldFence, cursor: 'post', nowMs: T0 }).decision.ok).toBe(false);
			expect(readCursor(revoked.state, { fence: oldFence, nowMs: T0 }).allowed).toBe(false);
			expect(readScopedCopies(revoked.state, { fence: oldFence, nowMs: T0 }).allowed).toBe(false);
			expect(readScopedState(revoked.state, { fence: oldFence, nowMs: T0 }).allowed).toBe(false);
			expect(
				registerCopy(revoked.state, {
					fence: oldFence,
					copyId: 'post-copy',
					classification: 'controlled_cache',
					nowMs: T0,
				}).decision.ok,
			).toBe(false);
		}
		expect(revoked.state).toEqual(snapshot);
	});

	it('revoking one account never disturbs another account on the same local path', () => {
		let state = mustAttach(createRevocationState()).state;
		const fenceA = state.active!.fence;
		state = registerCopy(state, {
			fence: fenceA,
			copyId: 'cache-a',
			classification: 'controlled_cache',
			localPath: 'docs/a-cache.bin',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceA,
			copyId: 'export-a',
			classification: 'exported_local_copy',
			localPath: 'docs/a-export.bin',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceA, cursor: 'cursor-a', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence: fenceA,
			transferId: 'a-t',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		}).state;
		// Switch to B pointing at the identical local path.
		const bAttach = mustAttach(state, {
			fence: { accountId: ACCOUNT_B },
			input: { localPath: LOCAL_PATH },
		});
		state = bAttach.state;
		const fenceB = bAttach.fence;
		state = registerCopy(state, {
			fence: fenceB,
			copyId: 'cache-a',
			classification: 'controlled_cache',
			localPath: 'docs/b-cache.bin',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceB,
			copyId: 'export-a',
			classification: 'exported_local_copy',
			localPath: 'docs/b-export.bin',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceB, cursor: 'cursor-b', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence: fenceB,
			transferId: 'a-t',
			direction: 'download',
			relPath: 'b.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence: fenceB, transferId: 'a-t', nowMs: T0 }).state;

		// Revoke A while B is active.
		const beforeB = {
			active: state.active,
			bItems: state.controlledCache.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
			bExports: state.exportedCopies.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
			bCursors: state.cursors.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
			bTransfers: state.transfers.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
		};
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 1,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.activeSessionEnded).toBe(false);
		expect(revoked.decision.previousActiveFence).toEqual(fenceB);
		expect(revoked.state.active).toEqual(beforeB.active);
		// A's purge/report happened while B's identical ids/paths remain.
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual(['cache-a']);
		expect(revoked.decision.nonRevocableExports.map((report) => report.copyId)).toEqual(['export-a']);
		expect(
			revoked.state.controlledCache.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
		).toEqual(beforeB.bItems);
		expect(
			revoked.state.exportedCopies.filter((item) => item.scopeKey === sessionFenceKey(fenceB)),
		).toEqual(beforeB.bExports);
		expect(revoked.state.cursors.filter((item) => item.scopeKey === sessionFenceKey(fenceB))).toEqual(
			beforeB.bCursors,
		);
		expect(revoked.state.transfers.filter((item) => item.scopeKey === sessionFenceKey(fenceB))).toEqual(
			beforeB.bTransfers,
		);
		// B remains fully usable; A's fences remain refused.
		expect(authorizeAccess(revoked.state, { fence: fenceB, operation: 'transfer', nowMs: T0 }).allowed).toBe(true);
		expect(applyReceipt(revoked.state, { fence: fenceB, transferId: 'a-t', cursor: 'c', nowMs: T0 }).decision.accepted).toBe(
			true,
		);
		expect(authorizeAccess(revoked.state, { fence: fenceA, operation: 'read', nowMs: T0 }).allowed).toBe(false);
	});

	it('revocation matches the full origin+account+space identity and leaves other origins untouched', () => {
		let state = mustAttach(createRevocationState(), {
			fence: { sourceOrigin: ORIGIN, accountId: ACCOUNT_A, spaceId: SPACE },
		}).state;
		const fenceOrigin1 = state.active!.fence;
		state = registerCopy(state, {
			fence: fenceOrigin1,
			copyId: 'cache-origin-1',
			classification: 'controlled_cache',
			localPath: 'docs/origin1-cache.bin',
			contentSha256: '1'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceOrigin1,
			copyId: 'export-origin-1',
			classification: 'exported_local_copy',
			localPath: 'docs/origin1-export.bin',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceOrigin1, cursor: 'cursor-origin-1', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence: fenceOrigin1,
			transferId: 't-origin-1',
			direction: 'download',
			relPath: 'one.txt',
			nowMs: T0,
		}).state;

		const origin2 = mustAttach(state, {
			fence: { sourceOrigin: ORIGIN_B, accountId: ACCOUNT_A, spaceId: SPACE },
		});
		state = origin2.state;
		const fenceOrigin2 = origin2.fence;
		state = registerCopy(state, {
			fence: fenceOrigin2,
			copyId: 'cache-origin-2',
			classification: 'controlled_cache',
			localPath: 'docs/origin2-cache.bin',
			contentSha256: '2'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceOrigin2,
			copyId: 'export-origin-2',
			classification: 'exported_local_copy',
			localPath: 'docs/origin2-export.bin',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceOrigin2, cursor: 'cursor-origin-2', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence: fenceOrigin2,
			transferId: 't-origin-2',
			direction: 'download',
			relPath: 'two.txt',
			nowMs: T0,
		}).state;
		const beforeOrigin2 = {
			active: state.active,
			cache: state.controlledCache.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
			exports: state.exportedCopies.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
			cursors: state.cursors.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
			transfers: state.transfers.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
		};
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.activeSessionEnded).toBe(false);
		expect(revoked.state.active).toEqual(beforeOrigin2.active);
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual(['cache-origin-1']);
		expect(revoked.decision.nonRevocableExports.map((report) => report.copyId)).toEqual([
			'export-origin-1',
		]);
		expect(revoked.decision.invalidatedCursors.map((item) => item.cursor)).toEqual([
			'cursor-origin-1',
		]);
		expect(
			revoked.state.controlledCache.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
		).toEqual(beforeOrigin2.cache);
		expect(
			revoked.state.exportedCopies.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
		).toEqual(beforeOrigin2.exports);
		expect(
			revoked.state.cursors.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
		).toEqual(beforeOrigin2.cursors);
		expect(
			revoked.state.transfers.filter((item) => item.scopeKey === sessionFenceKey(fenceOrigin2)),
		).toEqual(beforeOrigin2.transfers);
		expect(
			authorizeAccess(revoked.state, { fence: fenceOrigin2, operation: 'read', nowMs: T0 }).allowed,
		).toBe(true);
	});

	it('revokes only the targeted space of an account and leaves sibling space items intact', () => {
		let state = mustAttach(createRevocationState(), { fence: { spaceId: SPACE_OTHER } }).state;
		const fenceOther = state.active!.fence;
		state = registerCopy(state, {
			fence: fenceOther,
			copyId: 'cache-sibling',
			classification: 'controlled_cache',
			contentSha256: '3'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceOther,
			copyId: 'export-sibling',
			classification: 'exported_local_copy',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence: fenceOther, cursor: 'cursor-sibling', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence: fenceOther,
			transferId: 't-sibling',
			direction: 'download',
			relPath: 'sibling.txt',
			nowMs: T0,
		}).state;
		const target = mustAttach(state, { fence: { spaceId: SPACE } });
		state = target.state;
		const fenceTarget = target.fence;
		state = registerCopy(state, {
			fence: fenceTarget,
			copyId: 'cache-target',
			classification: 'controlled_cache',
			contentSha256: '4'.repeat(64),
			nowMs: T0,
		}).state;
		state = enqueueTransfer(state, {
			fence: fenceTarget,
			transferId: 't-target',
			direction: 'download',
			relPath: 'target.txt',
			nowMs: T0,
		}).state;

		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.activeSessionEnded).toBe(true);
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual(['cache-target']);
		expect(revoked.decision.nonRevocableExports).toEqual([]);
		expect(revoked.decision.haltedTransferIds).toEqual(['t-target']);
		expect(revoked.decision.invalidatedCursors).toEqual([]);
		expect(revoked.state.controlledCache.map((item) => item.copyId)).toEqual([
			'cache-target',
			'cache-sibling',
		]);
		expect(revoked.state.controlledCache.find((item) => item.copyId === 'cache-target')?.purgeState).toBe(
			'purge_pending',
		);
		expect(
			revoked.state.controlledCache.find((item) => item.copyId === 'cache-sibling')?.purgeState,
		).toBeUndefined();
		expect(revoked.state.cursors.map((item) => item.cursor)).toEqual(['cursor-sibling']);
		expect(revoked.state.exportedCopies.map((item) => item.copyId)).toEqual(['export-sibling']);
		expect(revoked.state.transfers.find((t) => t.transferId === 't-sibling')).toMatchObject({
			status: 'halted',
			haltedReason: 'account_switch',
		});
		// Revoking a sibling space while space-7 is active leaves space-7 active.
		const activeSpace7 = mustAttach(revoked.state, {
			fence: { spaceId: SPACE },
			grant: { grantEpoch: 2 },
		});
		const siblingRevoke = revokeGrant(activeSpace7.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE_OTHER,
		});
		expect(siblingRevoke.decision.activeSessionEnded).toBe(false);
		expect(siblingRevoke.state.active).toEqual(activeSpace7.state.active);
	});

	it('reports no exports explicitly and keeps the non-revocable flag literal', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'cache-only',
			classification: 'controlled_cache',
			contentSha256: '5'.repeat(64),
			nowMs: T0,
		}).state;
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual(['cache-only']);
		expect(revoked.decision.nonRevocableExports).toEqual([]);
		expect(revoked.decision.userReport).toEqual({
			schema: REVOCATION_REPORT_SCHEMA,
			controlledCachePurged: 0,
			controlledCachePurgePending: 1,
			exportedLocalCopiesRetained: 0,
			exportedLocalCopiesRemotelyRevocable: false,
			hasNonRevocableExports: false,
			code: 'revoked_no_exports',
			detail:
				'Grant revoked for space 7 account 41: 1 controlled cache item(s) scheduled for local purge; no exported local copies reported.',
		});
		// Second revocation is idempotent: no duplicate purge/halt.
		const repeated = revokeGrant(revoked.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(repeated.decision.ok).toBe(true);
		expect(repeated.decision.purgeIntents).toEqual([]);
		expect(repeated.decision.haltedTransfers).toEqual([]);
		expect(repeated.decision.activeSessionEnded).toBe(false);
		expect(repeated.state.revocations).toHaveLength(1);
	});

	it('reports retained exports on repeated revocation and never purges them', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			nowMs: T0,
		}).state;
		const first = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(first.decision.purgeIntents).toEqual([]);
		expect(first.decision.nonRevocableExports.map((report) => report.copyId)).toEqual(['export-1']);
		expect(first.state.exportedCopies.map((item) => item.copyId)).toEqual(['export-1']);
		const second = revokeGrant(first.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(second.decision.purgeIntents).toEqual([]);
		expect(second.decision.nonRevocableExports.map((report) => report.copyId)).toEqual(['export-1']);
		expect(second.state.exportedCopies.map((item) => item.copyId)).toEqual(['export-1']);
		expect(second.decision.userReport.exportedLocalCopiesRemotelyRevocable).toBe(false);
	});

	it('derives and floors grant epochs monotonically from active session, explicit input and prior revocations', () => {
		const attached = mustAttach(createRevocationState(), {
			auto: true,
			grant: { grantEpoch: 5 },
		});
		const fence = attached.fence;
		// Explicit lower generation cannot lower the active floor (5).
		const derived = revokeGrant(attached.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 3,
		});
		expect(derived.decision.revoked?.grantEpoch).toBe(5);
		// Explicit higher generation raises the floor.
		const raised = revokeGrant(derived.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 9,
		});
		expect(raised.decision.revoked?.grantEpoch).toBe(9);
		expect(raised.state.revocations).toHaveLength(1);
		// A lower explicit generation afterwards does not lower the floor.
		const lowered = revokeGrant(raised.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 4,
		});
		expect(lowered.decision.revoked?.grantEpoch).toBe(9);
		expect(attached.fence).toEqual(fence);
	});

	it('normalizes revocation reasons deterministically', () => {
		const attached = mustAttach(createRevocationState()).state;
		const valid = revokeGrant(attached, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			reason: '  member_removed  ',
		});
		expect(valid.decision.revoked?.reason).toBe('member_removed');
		const defaults = [
			undefined,
			null,
			'',
			'   ',
			'bad\u0000reason',
			'x'.repeat(257),
			7,
		];
		for (const reason of defaults) {
			const revoked = revokeGrant(createRevocationState(), {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				grantEpoch: 1,
				reason,
			});
			expect(revoked.decision.ok).toBe(true);
			expect(revoked.decision.revoked?.reason).toBe('grant_revoked');
		}
	});

	it('fails closed on invalid revocation identity or grant epoch with no state change or purge', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'cache-keep',
			classification: 'controlled_cache',
			contentSha256: '6'.repeat(64),
			nowMs: T0,
		}).state;
		const before = clone(state);
		const badIdentities: unknown[] = [
			null,
			undefined,
			'string',
			{},
			{ sourceOrigin: 'ftp://bad.test', accountId: ACCOUNT_A, spaceId: SPACE },
			{ sourceOrigin: ORIGIN, accountId: '041', spaceId: SPACE },
			{ sourceOrigin: ORIGIN, accountId: ACCOUNT_A, spaceId: '' },
		];
		for (const input of badIdentities) {
			const result = revokeGrant(state, input);
			expect(result.decision.ok, JSON.stringify(input)).toBe(false);
			expect(result.decision.code).toBe('invalid_identity');
			expect(result.decision.purgeIntents).toEqual([]);
			expect(result.decision.userReport.controlledCachePurged).toBe(0);
			expect(result.state).toEqual(before);
		}
		for (const grantEpoch of [0, -1, 1.5, Number.NaN, '5', Number.MAX_SAFE_INTEGER + 1]) {
			const result = revokeGrant(state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				grantEpoch,
			});
			expect(result.decision.ok).toBe(false);
			expect(result.decision.code).toBe('invalid_grant_epoch');
			expect(result.decision.purgeIntents).toEqual([]);
			expect(result.state).toEqual(before);
		}
		expect(revokeGrant(null as unknown as RevocationState, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		}).decision).toMatchObject({ ok: false, code: 'invalid_state' });
	});

	it('sorts revocation records deterministically and keeps one record per identity', () => {
		let state = mustAttach(createRevocationState()).state;
		const revokeA = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 2,
		});
		state = mustAttach(revokeA.state, {
			fence: { accountId: ACCOUNT_B },
			grant: { grantEpoch: 1 },
		}).state;
		const revokeB = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_B,
			spaceId: SPACE,
		});
		expect(revokeB.state.revocations).toHaveLength(2);
		const keys = revokeB.state.revocations.map((record) => record.identityKey);
		expect(keys).toEqual([...keys].sort());
		const revokeA2 = revokeGrant(revokeB.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 3,
		});
		expect(revokeA2.state.revocations).toHaveLength(2);
		expect(
			revokeA2.state.revocations.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch,
		).toBe(3);
	});
});

// ── immutability, totality and determinism ─────────────────────────────────

describe('immutability, totality and determinism', () => {
	it('never mutates frozen state or request inputs and returns identical repeated results', () => {
		const attached = mustAttach(createRevocationState()).state;
		const state = frozen(attached);
		const fence = attached.active!.fence;
		const stateBefore = clone(attached);

		const attachInput = deepFreeze(clone({ sourceOrigin: ORIGIN, accountId: ACCOUNT_B, spaceId: SPACE }));
		const attachGrantFence = makeFence({
			accountId: ACCOUNT_B,
			sessionEpoch: attached.lastEpoch + 1,
		});
		const grant = deepFreeze(makeGrant(attachGrantFence));
		const attachRequest = deepFreeze({
			...attachInput,
			sessionEpoch: attachGrantFence.sessionEpoch,
			grant,
			nowMs: T0,
		});
		const attachFirst = attachSession(state, attachRequest);
		const attachSecond = attachSession(state, attachRequest);
		expect(attachSecond).toEqual(attachFirst);

		const enqueueRequest = deepFreeze({
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'a.txt',
			nowMs: T0,
		});
		const enqueueFirst = enqueueTransfer(state, enqueueRequest);
		const enqueueSecond = enqueueTransfer(state, enqueueRequest);
		expect(enqueueSecond).toEqual(enqueueFirst);
		const stateWithTransfer = enqueueFirst.state;

		const receiptRequest = deepFreeze({ fence, transferId: 't1', cursor: 'c1', nowMs: T0 });
		expect(applyReceipt(stateWithTransfer, receiptRequest)).toEqual(
			applyReceipt(stateWithTransfer, receiptRequest),
		);

		const classifyInput = deepFreeze({ classification: 'exported_local_copy', localPath: LOCAL_PATH });
		expect(classifyCopy(classifyInput)).toEqual(classifyCopy(classifyInput));

		const copyRequest = deepFreeze({
			fence,
			copyId: 'c1',
			classification: 'controlled_cache',
			contentSha256: '7'.repeat(64),
			nowMs: T0,
		});
		expect(registerCopy(state, copyRequest)).toEqual(registerCopy(state, copyRequest));

		const revokeRequest = deepFreeze({
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			reason: 'done',
		});
		const revokeFirst = revokeGrant(state, revokeRequest);
		const revokeSecond = revokeGrant(state, revokeRequest);
		expect(revokeSecond).toEqual(revokeFirst);

		const cursorRequest = deepFreeze({ fence, cursor: 'c1', nowMs: T0 });
		expect(writeCursor(state, cursorRequest)).toEqual(writeCursor(state, cursorRequest));
		expect(readCursor(state, deepFreeze({ fence, nowMs: T0 }))).toEqual(readCursor(state, { fence, nowMs: T0 }));
		expect(authorizeAccess(state, deepFreeze({ fence, operation: 'read', nowMs: T0 }))).toEqual(
			authorizeAccess(state, { fence, operation: 'read', nowMs: T0 }),
		);
		expect(readScopedState(state, deepFreeze({ fence, nowMs: T0 }))).toEqual(
			readScopedState(state, { fence, nowMs: T0 }),
		);
		expect(readScopedCopies(state, deepFreeze({ fence, nowMs: T0 }))).toEqual(
			readScopedCopies(state, { fence, nowMs: T0 }),
		);
		expect(readScopedTransfers(state, deepFreeze({ fence, nowMs: T0 }))).toEqual(
			readScopedTransfers(state, { fence, nowMs: T0 }),
		);
		expect(state).toEqual(stateBefore);
	});

	it('treats malformed states and malformed requests as fail-closed without throwing', () => {
		const fence = makeFence();
		const malformedStates: unknown[] = [
			null,
			undefined,
			'state',
			42,
			[],
			{},
			{ schema: 'other/1' },
			{ ...createRevocationState(), schema: 'other/1' },
			{ ...createRevocationState(), lastEpoch: -1 },
			{ ...createRevocationState(), lastEpoch: 1.5 },
			{ ...createRevocationState(), transfers: 'nope' },
			{ ...createRevocationState(), cursors: null },
			{ ...createRevocationState(), controlledCache: {} },
			{ ...createRevocationState(), exportedCopies: 7 },
			{ ...createRevocationState(), transfers: [42] },
			{ ...createRevocationState(), cursors: ['corrupt'] },
			{ ...createRevocationState(), controlledCache: [null] },
			{ ...createRevocationState(), exportedCopies: [{}, 7] },
			{ ...createRevocationState(), revocations: ['corrupt'] },
			{ ...createRevocationState(), active: { fence: {}, grant: {}, localPath: null } },
			{ ...createRevocationState(), active: { fence, grant: { state: 'denied' }, localPath: null } },
			{
				...createRevocationState(),
				active: {
					fence,
					grant: {
						sourceOrigin: ORIGIN,
						accountId: ACCOUNT_B,
						spaceId: SPACE,
						sessionEpoch: fence.sessionEpoch,
						grantEpoch: 1,
						state: 'active',
						capabilities: ['read_metadata'],
						expiresAtMs: null,
					},
					localPath: null,
				},
			},
			{
				...createRevocationState(),
				active: {
					fence,
					grant: {
						sourceOrigin: ORIGIN,
						accountId: ACCOUNT_A,
						spaceId: SPACE,
						sessionEpoch: fence.sessionEpoch,
						grantEpoch: 0,
						state: 'active',
						capabilities: ['read_metadata'],
						expiresAtMs: null,
					},
					localPath: null,
				},
			},
			{
				...createRevocationState(),
				active: {
					fence,
					grant: {
						sourceOrigin: ORIGIN,
						accountId: ACCOUNT_A,
						spaceId: SPACE,
						sessionEpoch: fence.sessionEpoch,
						grantEpoch: 1,
						state: 'active',
						capabilities: ['read_metadata', ''],
						expiresAtMs: null,
					},
					localPath: null,
				},
			},
			{
				...createRevocationState(),
				active: {
					fence,
					grant: {
						sourceOrigin: ORIGIN,
						accountId: ACCOUNT_A,
						spaceId: SPACE,
						sessionEpoch: fence.sessionEpoch,
						grantEpoch: 1,
						state: 'active',
						capabilities: null,
						expiresAtMs: null,
					},
					localPath: null,
				},
			},
			{
				...createRevocationState(),
				active: {
					fence,
					grant: {
						sourceOrigin: ORIGIN,
						accountId: ACCOUNT_A,
						spaceId: SPACE,
						sessionEpoch: fence.sessionEpoch,
						grantEpoch: 1,
						state: 'active',
						capabilities: ['read_metadata'],
						expiresAtMs: 0,
					},
					localPath: null,
				},
			},
			{
				...createRevocationState(),
				active: {
					fence,
					grant: {
						sourceOrigin: ORIGIN,
						accountId: ACCOUNT_A,
						spaceId: SPACE,
						sessionEpoch: fence.sessionEpoch,
						grantEpoch: 1,
						state: 'active',
						capabilities: ['read_metadata'],
						expiresAtMs: null,
					},
					localPath: 7,
				},
			},
			{ ...createRevocationState(), revocations: 'nope' },
		];
		const acceptedRequest = { fence, operation: 'read', nowMs: T0 };
		for (const badState of malformedStates) {
			const state = badState as RevocationState;
			const label = JSON.stringify(badState) ?? String(badState);
			const attach = attachSession(state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				grant: makeGrant(fence),
			});
			expect(attach.decision.ok, label).toBe(false);
			expect(attach.decision.code, label).toBe('invalid_state');
			expect(attach.state, label).toBe(state);
			expect(authorizeAccess(state, acceptedRequest).code, label).toBe('invalid_state');
			const revoke = revokeGrant(state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			});
			expect(revoke.decision.code, label).toBe('invalid_state');
			expect(revoke.state, label).toBe(state);
			const copy = registerCopy(state, { fence, copyId: 'c1', classification: 'controlled_cache' });
			expect(copy.decision.code, label).toBe('invalid_state');
			expect(copy.state, label).toBe(state);
			const enqueue = enqueueTransfer(state, {
				fence,
				transferId: 't1',
				direction: 'download',
				relPath: 'a.txt',
			});
			expect(enqueue.decision.code, label).toBe('invalid_state');
			expect(enqueue.state, label).toBe(state);
			const begin = beginTransfer(state, { fence, transferId: 't1' });
			expect(begin.decision.code, label).toBe('invalid_state');
			expect(begin.state, label).toBe(state);
			const receipt = applyReceipt(state, { fence, cursor: 'c1' });
			expect(receipt.decision.code, label).toBe('invalid_state');
			expect(receipt.state, label).toBe(state);
			const cursorWrite = writeCursor(state, { fence, cursor: 'c1' });
			expect(cursorWrite.decision.code, label).toBe('invalid_state');
			expect(cursorWrite.state, label).toBe(state);
			expect(readCursor(state, { fence }).code, label).toBe('invalid_state');
			expect(readScopedState(state, { fence }).code, label).toBe('invalid_state');
			expect(readScopedCopies(state, { fence }).code, label).toBe('invalid_state');
			expect(readScopedTransfers(state, { fence }).code, label).toBe('invalid_state');
		}

		const active = mustAttach(createRevocationState()).state;
		const malformedRequests: unknown[] = [null, undefined, 'x', 42, [], {}, { fence: {} }];
		for (const request of malformedRequests) {
			const label = JSON.stringify(request) ?? String(request);
			expect(attachSession(active, request).decision.ok, label).toBe(false);
			expect(authorizeAccess(active, request).allowed, label).toBe(false);
			expect(revokeGrant(active, request).decision.ok, label).toBe(false);
			expect(registerCopy(active, request).decision.ok, label).toBe(false);
			expect(enqueueTransfer(active, request).decision.ok, label).toBe(false);
			expect(beginTransfer(active, request).decision.ok, label).toBe(false);
			expect(applyReceipt(active, request).decision.accepted, label).toBe(false);
			expect(writeCursor(active, request).decision.ok, label).toBe(false);
			expect(readCursor(active, request).allowed, label).toBe(false);
			expect(readScopedState(active, request).allowed, label).toBe(false);
			expect(readScopedCopies(active, request).allowed, label).toBe(false);
			expect(readScopedTransfers(active, request).allowed, label).toBe(false);
		}
	});

	it('canonicalizes an undefined active session to null instead of throwing across state-taking functions', () => {
		const attached = mustAttach(createRevocationState());
		const base = attached.state;
		const fence = attached.fence;
		const undefinedActive = { ...base, active: undefined } as unknown as RevocationState;
		const nullActive = { ...base, active: null };

		// authorizeAccess must fail closed with no TypeError, matching active: null.
		const accessRequest = { fence, operation: 'read', nowMs: T0 };
		const access = authorizeAccess(undefinedActive, accessRequest);
		expect(access).toEqual(authorizeAccess(nullActive, accessRequest));
		expect(access).toMatchObject({ allowed: false, code: 'no_active_session', activeFence: null });

		// revokeGrant must not throw on active.fence and must match active: null.
		const revokeRequest = {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			reason: 'undefined-active',
		};
		const revoked = revokeGrant(undefinedActive, revokeRequest);
		expect(revoked).toEqual(revokeGrant(nullActive, revokeRequest));
		expect(revoked.decision).toMatchObject({
			ok: true,
			previousActiveFence: null,
			activeSessionEnded: false,
		});
		expect(revoked.state.active).toBeNull();

		// attachSession must treat it as no active session (no TypeError on active.fence).
		const nextFence = makeFence({ sessionEpoch: base.lastEpoch + 1 });
		const attachRequest = {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			sessionEpoch: nextFence.sessionEpoch,
			grant: makeGrant(nextFence),
			nowMs: T0,
		};
		const attachedFromUndefined = attachSession(undefinedActive, attachRequest);
		expect(attachedFromUndefined).toEqual(attachSession(nullActive, attachRequest));
		expect(attachedFromUndefined.decision.ok).toBe(true);
		expect(attachedFromUndefined.state.active?.fence).toEqual(nextFence);

		// A missing grant still fails closed rather than throwing.
		const deniedAttach = attachSession(undefinedActive, { ...attachRequest, grant: null });
		expect(deniedAttach.decision).toMatchObject({ ok: false, code: 'grant_missing', fence: null });
		expect(deniedAttach.state.active).toBeNull();
		expect(readCursor(undefinedActive, { fence, nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'no_active_session',
			cursor: null,
		});
		expect(readScopedState(undefinedActive, { fence, nowMs: T0 })).toMatchObject({
			allowed: false,
			code: 'no_active_session',
			controlledCache: [],
			exportedCopies: [],
			transfers: [],
		});
	});

	it('normalizes a non-canonical active fence through readState', () => {
		const attached = mustAttach(createRevocationState());
		const base = attached.state;
		const canonicalFence = attached.fence;
		const tampered = {
			...base,
			active: {
				...base.active!,
				fence: {
					...canonicalFence,
					sourceOrigin: 'HTTPS://Drive.Example.Test:443/',
					extraIgnoredField: 'ignored',
				},
				localPath: undefined,
			},
		} as unknown as RevocationState;

		const access = authorizeAccess(tampered, {
			fence: canonicalFence,
			operation: 'read',
			nowMs: T0,
		});
		expect(access.allowed).toBe(true);
		expect(access.activeFence).toEqual(canonicalFence);
		expect(access.activeFence?.sourceOrigin).toBe(ORIGIN);
		expect(access.grantEpoch).toBe(1);

		expect(readCursor(tampered, { fence: canonicalFence, nowMs: T0 })).toMatchObject({
			allowed: true,
			fence: canonicalFence,
		});
		expect(readScopedState(tampered, { fence: canonicalFence, nowMs: T0 })).toMatchObject({
			allowed: true,
			fence: canonicalFence,
		});

		const revoked = revokeGrant(tampered, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 1,
		});
		expect(revoked.decision.previousActiveFence).toEqual(canonicalFence);
		expect(revoked.decision.activeSessionEnded).toBe(true);
		expect(revoked.state.active).toBeNull();
	});

	it('rejected operations leave state deeply equal and never widen access flags', () => {
		const attached = mustAttach(createRevocationState()).state;
		const fence = attached.active!.fence;
		const before = clone(attached);
		const denials = [
			attachSession(attached, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				sessionEpoch: fence.sessionEpoch,
				grant: makeGrant(fence),
			}),
			registerCopy(attached, { fence, copyId: '', classification: 'controlled_cache', nowMs: T0 }),
			enqueueTransfer(attached, {
				fence,
				transferId: 'x',
				direction: 'download',
				relPath: '../bad',
				nowMs: T0,
			}),
			beginTransfer(attached, { fence, transferId: 'missing', nowMs: T0 }),
			applyReceipt(attached, { fence, transferId: 'missing', nowMs: T0 }),
			writeCursor(attached, { fence, cursor: '', nowMs: T0 }),
		];
		for (const result of denials) {
			expect(result.state).toEqual(before);
		}
		expect(attached).toEqual(before);
		// Access decisions carry literal false flags on every outcome.
		const allowed = authorizeAccess(attached, { fence, operation: 'read', nowMs: T0 });
		expect(allowed.grantsDownloadPermission).toBe(false);
		expect(allowed.widensAccess).toBe(false);
		const denied = authorizeAccess(attached, { fence, operation: 'write', nowMs: T0 });
		expect(denied.grantsDownloadPermission).toBe(false);
		expect(denied.widensAccess).toBe(false);
		expect(classifyCopy({ classification: 'controlled_cache' })).toMatchObject({
			grantsDownloadPermission: false,
			widensAccess: false,
		});
		expect(REVOCATION_SCHEMA).toBe('setjoin.drive-revocation/1');
	});
});

// ── deterministic property sweep ───────────────────────────────────────────

describe('deterministic property sweep over switch/re-login/revoke/late-receipt sequences', () => {
	it('never accepts cross-session or post-revocation data across generated sequences', () => {
		let seed = 0x1041;
		const nextRand = (): number => {
			seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
			return seed / 0x100000000;
		};
		const pick = <T,>(values: readonly T[]): T => values[Math.floor(nextRand() * values.length)] as T;
		const chance = (probability: number): boolean => nextRand() < probability;

		const identities = [
			{ sourceOrigin: ORIGIN, accountId: ACCOUNT_A, spaceId: SPACE },
			{ sourceOrigin: ORIGIN, accountId: ACCOUNT_B, spaceId: SPACE },
			{ sourceOrigin: ORIGIN, accountId: ACCOUNT_A, spaceId: SPACE_OTHER },
			{ sourceOrigin: ORIGIN_B, accountId: ACCOUNT_A, spaceId: SPACE },
		] as const;
		const transferIds = ['t1', 't2', 't3'] as const;
		const copyIds = ['c1', 'c2', 'c3'] as const;
		const copyPaths = ['docs/a.txt', 'docs/b.txt', 'Docs/A.TXT', 'photos/p.png'] as const;
		const copyShas = ['a'.repeat(64), 'b'.repeat(64), 'c'.repeat(64)] as const;
		const directions = ['download', 'upload'] as const;
		const classifications = [
			'controlled_cache',
			'exported_local_copy',
			'unknown_kind',
			undefined,
		] as const;
		const copyPathKey = (value: unknown): string | null =>
			typeof value === 'string' && value.length > 0
				? value.replace(/\\/g, '/').toLowerCase()
				: null;
		const isValidCopyPath = (value: unknown): boolean => {
			if (value === null || value === undefined) return true;
			if (typeof value !== 'string' || value.length === 0 || value.length > 32767) return false;
			if (value.includes('\u0000') || value.startsWith('/') || value.endsWith('/')) return false;
			for (const segment of value.split('/')) {
				if (segment.length === 0 || segment === '.' || segment === '..') return false;
				if (/[<>:"/\\|?*]/.test(segment)) return false;
				for (let index = 0; index < segment.length; index++) {
					const code = segment.charCodeAt(index);
					if (code < 0x20 || code === 0x7f) return false;
				}
				if (/[ .]$/.test(segment)) return false;
				if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(segment.split('.')[0].trimEnd())) return false;
			}
			return true;
		};

		for (let iteration = 0; iteration < 200; iteration++) {
			let state = createRevocationState();
			const knownFences: CanonicalSessionFence[] = [];
			const retiredFenceKeys = new Set<string>();
			let activeFenceKey: string | null = null;
			let previousLastEpoch = state.lastEpoch;

			const assertCommonInvariants = (): void => {
				expect(state.schema).toBe(REVOCATION_SCHEMA);
				expect(state.lastEpoch).toBeGreaterThanOrEqual(previousLastEpoch);
				previousLastEpoch = state.lastEpoch;
				if (state.active !== null) {
					expect(state.active.fence.sessionEpoch).toBe(state.lastEpoch);
					const key = sessionFenceKey(state.active.fence);
					expect(key).toBe(activeFenceKey);
					expect(retiredFenceKeys.has(key)).toBe(false);
				} else {
					expect(activeFenceKey).toBeNull();
				}
				for (const item of state.controlledCache) {
					expect(item.classification).toBe('controlled_cache');
					expect(item.remotelyRevocable).toBe(true);
					expect(item.scopeKey).toBe(sessionFenceKey(item.fence));
				}
				for (const item of state.exportedCopies) {
					expect(item.classification).toBe('exported_local_copy');
					expect(item.remotelyRevocable).toBe(false);
					expect(item.scopeKey).toBe(sessionFenceKey(item.fence));
					expect(item.userNotice).toBe(EXPORTED_COPY_NOTICE);
				}
				for (const transfer of state.transfers) {
					expect(transfer.scopeKey).toBe(sessionFenceKey(transfer.fence));
					if (transfer.status === 'halted') expect(transfer.haltedReason).not.toBeNull();
				}
				for (const cursor of state.cursors) {
					expect(cursor.scopeKey).toBe(sessionFenceKey(cursor.fence));
				}
			};

			const activeGrantRevokedFloor = (): number | null => {
				if (state.active === null) return null;
				const key = sessionIdentityKey(state.active.fence);
				let floor: number | null = null;
				for (const record of state.revocations) {
					if (sessionIdentityKey(record) !== key) continue;
					floor = floor === null ? record.grantEpoch : Math.max(floor, record.grantEpoch);
				}
				return floor;
			};

			const requireNotAccepted = (fence: CanonicalSessionFence): boolean => {
				const key = sessionFenceKey(fence);
				const floor = activeGrantRevokedFloor();
				return (
					state.active !== null &&
					key === activeFenceKey &&
					!retiredFenceKeys.has(key) &&
					!retiredFenceKeys.has(sessionFenceKey(fence)) &&
					(floor === null || state.active.grant.grantEpoch > floor)
				);
			};

			const randomFence = (): CanonicalSessionFence => {
				if (knownFences.length > 0 && chance(0.65)) return pick(knownFences);
				if (state.active !== null && chance(0.5)) return state.active.fence;
				const identity = pick(identities);
				return makeFence({
					sourceOrigin: identity.sourceOrigin,
					accountId: identity.accountId,
					spaceId: identity.spaceId,
					sessionEpoch: 1 + Math.floor(nextRand() * (state.lastEpoch + 4)),
				});
			};

			for (let step = 0; step < 42; step++) {
				const before = clone(state);
				const previousStateRef = state;
				const beforeJson = JSON.stringify(previousStateRef);
				const event = nextRand();

				if (event < 0.2) {
					// Attach / switch / re-login, including stale and denied attempts.
					const identity = pick(identities);
					const prevActiveFence = state.active?.fence ?? null;
					const prevLastEpoch = state.lastEpoch;
					const epochMode = nextRand();
					let sessionEpoch: number | null | undefined;
					if (epochMode < 0.55) {
						sessionEpoch = undefined; // auto allocate
					} else if (epochMode < 0.75) {
						sessionEpoch = prevLastEpoch + 1 + Math.floor(nextRand() * 3);
					} else if (epochMode < 0.9) {
						sessionEpoch = Math.max(1, prevLastEpoch - (chance(0.5) ? 0 : 1));
					} else {
						sessionEpoch = pick([0, -1, 1.5, '2' as unknown as number]);
					}
					const candidateEpoch =
						sessionEpoch === undefined || sessionEpoch === null
							? prevLastEpoch + 1
							: sessionEpoch;
					const grantMode = nextRand();
					let grant: LiveGrantObservation | null;
					if (grantMode < 0.08) {
						grant = null;
					} else if (grantMode < 0.18) {
						grant = {
							sourceOrigin: identity.sourceOrigin,
							accountId: identity.accountId,
							spaceId: identity.spaceId,
							sessionEpoch: candidateEpoch,
							grantEpoch: 1 + Math.floor(nextRand() * 4),
							state: pick(['denied', 'revoked', 'expired', 'unknown'] as const),
							capabilities: [...CAPS_ALL],
						};
					} else if (grantMode < 0.26) {
						const wrong = pick(identities);
						grant = {
							sourceOrigin: wrong.sourceOrigin,
							accountId: wrong.accountId,
							spaceId: wrong.spaceId,
							sessionEpoch: candidateEpoch,
							grantEpoch: 1,
							state: 'active',
							capabilities: [...CAPS_ALL],
						};
					} else if (grantMode < 0.34) {
						grant = {
							sourceOrigin: identity.sourceOrigin,
							accountId: identity.accountId,
							spaceId: identity.spaceId,
							sessionEpoch: Math.max(1, candidateEpoch - 1),
							grantEpoch: 1,
							state: 'active',
							capabilities: [...CAPS_ALL],
						};
					} else if (grantMode < 0.42) {
						grant = {
							sourceOrigin: identity.sourceOrigin,
							accountId: identity.accountId,
							spaceId: identity.spaceId,
							sessionEpoch: candidateEpoch,
							grantEpoch: 1,
							state: 'active',
							capabilities: [...CAPS_READ],
						};
					} else if (grantMode < 0.48) {
						grant = {
							sourceOrigin: identity.sourceOrigin,
							accountId: identity.accountId,
							spaceId: identity.spaceId,
							sessionEpoch: candidateEpoch,
							grantEpoch: 1,
							state: 'active',
							capabilities: [...CAPS_ALL],
							expiresAtMs: T0 - 1,
						};
					} else {
						grant = {
							sourceOrigin: identity.sourceOrigin,
							accountId: identity.accountId,
							spaceId: identity.spaceId,
							sessionEpoch: candidateEpoch,
							grantEpoch: 1 + Math.floor(nextRand() * 4),
							state: 'active',
							capabilities: [...CAPS_ALL],
						};
					}
					const result = attachSession(state, {
						...identity,
						sessionEpoch,
						grant,
						nowMs: T0,
						localPath: LOCAL_PATH,
					});
					const strictEpoch =
						sessionEpoch === undefined ||
						(typeof sessionEpoch === 'number' &&
							Number.isSafeInteger(sessionEpoch) &&
							sessionEpoch > prevLastEpoch);
					if (!strictEpoch) {
						// Stale/malformed epoch attach must not disturb state.
						expect(result.decision.ok).toBe(false);
						expect(result.state).toEqual(before);
					} else {
						if (prevActiveFence !== null) {
							retiredFenceKeys.add(sessionFenceKey(prevActiveFence));
						}
						expect(result.state.lastEpoch).toBe(candidateEpoch);
						if (result.decision.ok) {
							expect(result.decision.fence).not.toBeNull();
							const key = sessionFenceKey(result.decision.fence!);
							expect(retiredFenceKeys.has(key)).toBe(false);
							knownFences.push(result.decision.fence!);
							activeFenceKey = key;
						} else {
							expect(result.state.active).toBeNull();
							activeFenceKey = null;
							const candidateFence = makeFence({
								...identity,
								sessionEpoch: candidateEpoch,
							});
							retiredFenceKeys.add(sessionFenceKey(candidateFence));
							if (result.decision.code === 'grant_revoked') {
								// A fresh attach after revocation was rejected: state stays inactive.
								expect(result.state.active).toBeNull();
							}
						}
					}
					state = result.state;
				} else if (event < 0.32) {
					// Revocation of an identity/space, occasionally invalid.
					const identity = pick(identities);
					const invalidEpoch = chance(0.15) ? pick([0, -1, 1.5]) : undefined;
					const explicitEpoch = chance(0.5) ? 1 + Math.floor(nextRand() * 5) : undefined;
					const request: Record<string, unknown> = {
						...identity,
						reason: chance(0.5) ? 'prop_revoke' : undefined,
					};
					if (invalidEpoch !== undefined) request.grantEpoch = invalidEpoch;
					else if (explicitEpoch !== undefined) request.grantEpoch = explicitEpoch;
					const prevActive = state.active;
					const result = revokeGrant(state, request);
					if (invalidEpoch !== undefined) {
						expect(result.decision.ok).toBe(false);
						expect(result.decision.code).toBe('invalid_grant_epoch');
						expect(result.state).toEqual(before);
					} else if (
						explicitEpoch === undefined &&
						(state.active === null ||
							sessionIdentityKey(state.active.fence) !== sessionIdentityKey(identity)) &&
						!state.observedGrantEpochs.some(
							(record) => record.identityKey === sessionIdentityKey(identity),
						) &&
						!state.revocations.some(
							(record) => sessionIdentityKey(record) === sessionIdentityKey(identity),
						)
					) {
						// No positive revocation floor can be established: fail closed.
						expect(result.decision.ok).toBe(false);
						expect(result.decision.code).toBe('missing_grant_epoch');
						expect(result.decision.purgeIntents).toEqual([]);
						expect(result.state).toEqual(before);
					} else {
						expect(result.decision.ok).toBe(true);
						const identityKey = sessionIdentityKey(identity);
						const matchingIdentity = (fence: CanonicalSessionFence): boolean =>
							sessionIdentityKey(fence) === identityKey;
						// Exact purge/blocked partition (controlled cache only).
						const expectedPurge: string[] = [];
						const expectedBlocked: string[] = [];
						for (const item of before.controlledCache) {
							if (!matchingIdentity(item.fence)) continue;
							if (item.purgeState === 'purge_pending' || item.purgeState === 'quarantined') {
								continue;
							}
							const itemKey = copyPathKey(item.localPath);
							const shaValid =
								typeof item.contentSha256 === 'string' && /^[0-9a-f]{64}$/i.test(item.contentSha256);
							const pathValid = isValidCopyPath(item.localPath);
							const otherIdentityCollision =
								itemKey !== null &&
								before.controlledCache.some(
									(other) =>
										other !== item &&
										copyPathKey(other.localPath) === itemKey &&
										sessionIdentityKey(other.fence) !== identityKey,
								);
							const exportedCollision =
								itemKey !== null &&
								before.exportedCopies.some((other) => copyPathKey(other.localPath) === itemKey);
							const key = `${item.scopeKey}|${item.copyId}`;
							if (!shaValid || !pathValid || otherIdentityCollision || exportedCollision) {
								expectedBlocked.push(key);
							} else {
								expectedPurge.push(key);
							}
						}
						expectedPurge.sort();
						expectedBlocked.sort();
						const actualPurge = result.decision.purgeIntents
							.map((intent) => `${intent.scopeKey}|${intent.copyId}`)
							.sort();
						expect(actualPurge).toEqual(expectedPurge);
						const actualBlocked = result.decision.blockedPurges
							.map((report) => `${report.scopeKey}|${report.copyId}`)
							.sort();
						expect(actualBlocked).toEqual(expectedBlocked);
						expect(result.decision.manualReviewRequired).toBe(expectedBlocked.length > 0);
						for (const report of result.decision.blockedPurges) {
							expect(report.kind).toBe('purge_blocked');
							expect(report.action).toBe('manual_review');
							expect(report.manualReviewRequired).toBe(true);
							expect(report.pathPreserved).toBe(true);
							expect(report.classification).toBe('controlled_cache');
							expect(report.remotelyRevocable).toBe(true);
							expect(
								result.state.controlledCache.some(
									(item) =>
										item.scopeKey === report.scopeKey &&
										item.copyId === report.copyId &&
										item.localPath === report.localPath,
								),
							).toBe(true);
						}
						for (const intent of result.decision.purgeIntents) {
							expect(intent.classification).toBe('controlled_cache');
							expect(intent.remotelyRevocable).toBe(true);
							expect(intent.reason).toBe('grant_revoked');
							expect(intent.expectedContentSha256).toMatch(/^[0-9a-f]{64}$/i);
							expect(intent.contentSha256).toBe(intent.expectedContentSha256);
							const source = before.controlledCache.find(
								(item) => item.scopeKey === intent.scopeKey && item.copyId === intent.copyId,
							);
							expect(source?.contentSha256).toBe(intent.expectedContentSha256);
							const intentKey = copyPathKey(intent.localPath);
							if (intentKey !== null) {
								// A purge intent may never target a path occupied by an
								// exported copy or by another identity's record.
								expect(
									before.exportedCopies.some(
										(other) => copyPathKey(other.localPath) === intentKey,
									),
								).toBe(false);
								expect(
									before.controlledCache.some(
										(other) =>
											other.scopeKey === intent.scopeKey &&
											other.copyId === intent.copyId
												? false
												: copyPathKey(other.localPath) === intentKey &&
													sessionIdentityKey(other.fence) !== identityKey,
									),
								).toBe(false);
							}
						}
						// Exact exported-copy report; never purged or claimed remote-wiped.
						const expectedExports = before.exportedCopies
							.filter((item) => matchingIdentity(item.fence))
							.map((item) => `${item.scopeKey}|${item.copyId}`)
							.sort();
						const actualExports = result.decision.nonRevocableExports
							.map((report) => `${report.scopeKey}|${report.copyId}`)
							.sort();
						expect(actualExports).toEqual(expectedExports);
						for (const report of result.decision.nonRevocableExports) {
							expect(report.classification).toBe('exported_local_copy');
							expect(report.remotelyRevocable).toBe(false);
							expect(report.action).toBe('retained_and_reported');
						}
						expect(result.state.exportedCopies).toEqual(before.exportedCopies);
						// Exact halt partition.
						const expectedHalt = before.transfers
							.filter(
								(transfer) =>
									matchingIdentity(transfer.fence) &&
									(transfer.status === 'queued' || transfer.status === 'in_flight'),
							)
							.map((transfer) => `${transfer.scopeKey}|${transfer.transferId}`)
							.sort();
						const actualHalt = result.decision.haltedTransfers
							.map((transfer) => `${transfer.scopeKey}|${transfer.transferId}`)
							.sort();
						expect(actualHalt).toEqual(expectedHalt);
						for (const transfer of result.state.transfers) {
							if (matchingIdentity(transfer.fence) && transfer.status !== 'completed') {
								expect(transfer.status).toBe('halted');
							}
						}
						// Exact cursor invalidation.
						const expectedCursors = before.cursors
							.filter((cursor) => matchingIdentity(cursor.fence))
							.map((cursor) => cursor.scopeKey)
							.sort();
						const actualCursors = result.decision.invalidatedCursors
							.map((cursor) => cursor.scopeKey)
							.sort();
						expect(actualCursors).toEqual(expectedCursors);
						// Active session semantics.
						const activeMatched =
							prevActive !== null && sessionIdentityKey(prevActive.fence) === identityKey;
						expect(result.decision.activeSessionEnded).toBe(activeMatched);
						if (activeMatched) {
							expect(result.state.active).toBeNull();
							activeFenceKey = null;
							if (prevActive !== null) retiredFenceKeys.add(sessionFenceKey(prevActive.fence));
						} else {
							expect(result.state.active).toEqual(prevActive);
						}
						expect(result.decision.userReport.exportedLocalCopiesRemotelyRevocable).toBe(false);
						expect(result.decision.userReport.controlledCachePurged).toBe(0);
						expect(result.decision.userReport.controlledCachePurgePending).toBe(
							result.decision.purgeIntents.length,
						);
						expect(result.decision.userReport.exportedLocalCopiesRetained).toBe(
							result.decision.nonRevocableExports.length,
						);
						// Every previously known fence of the revoked identity is now unusable.
						for (const fence of knownFences) {
							if (matchingIdentity(fence)) {
								expect(authorizeAccess(result.state, { fence, operation: 'read', nowMs: T0 }).allowed).toBe(
									false,
								);
							}
						}
						state = result.state;
					}
				} else if (event < 0.44) {
					// Enqueue a transfer under a random/active fence.
					const fence = chance(0.75) && state.active !== null ? state.active.fence : randomFence();
					const request = {
						fence,
						transferId: pick(transferIds),
						direction: pick(directions),
						relPath: chance(0.85) ? `dir/${pick(['a.txt', 'b.txt', 'c.txt'])}` : '../escape.txt',
						nowMs: T0,
					};
					const result = enqueueTransfer(state, request);
					if (result.decision.ok) {
						expect(requireNotAccepted(fence)).toBe(true);
						expect(result.decision.fence).toEqual(fence);
						expect(result.state.active).toEqual(state.active);
						const record = result.state.transfers.find(
							(transfer) =>
								transfer.scopeKey === sessionFenceKey(fence) &&
								transfer.transferId === request.transferId,
						);
						expect(record?.status).toBe('queued');
						state = result.state;
					} else {
						expect(result.state).toEqual(before);
					}
				} else if (event < 0.54) {
					// Begin a transfer for a random known transfer under a random fence.
					const fence =
						state.transfers.length > 0 && chance(0.6)
							? pick(state.transfers).fence
							: randomFence();
					const transferId =
						state.transfers.length > 0 && chance(0.85)
							? pick(state.transfers).transferId
							: pick(transferIds);
					const result = beginTransfer(state, { fence, transferId, nowMs: T0 });
					if (result.decision.ok) {
						expect(requireNotAccepted(fence)).toBe(true);
						expect(result.decision.status).toBe('in_flight');
						state = result.state;
					} else {
						expect(result.state).toEqual(before);
					}
				} else if (event < 0.72) {
					// Receipt / late response under any fence (active, retired, forged).
					const fenceMode = nextRand();
					const fence: CanonicalSessionFence =
						fenceMode < 0.4 && state.active !== null
							? state.active.fence
							: fenceMode < 0.7 && knownFences.length > 0
								? pick(knownFences)
								: randomFence();
					const transferId = chance(0.6)
						? state.transfers.length > 0
							? pick(state.transfers).transferId
							: pick(transferIds)
						: undefined;
					const cursor = chance(0.15) ? ' bad cursor ' : `cursor-${iteration}-${step}`;
					const request = {
						fence,
						transferId,
						cursor,
						contentSha256: chance(0.2) ? 'd'.repeat(64) : undefined,
						nowMs: T0,
					};
					const result = applyReceipt(state, request);
					if (result.decision.accepted) {
						// Acceptance requires the exact current active, unretired fence.
						expect(state.active).not.toBeNull();
						expect(requireNotAccepted(fence)).toBe(true);
						expect(result.decision.fence).toEqual(fence);
						expect(result.state.active).toEqual(state.active);
						if (result.decision.appliedCursor) {
							expect(readCursor(result.state, { fence, nowMs: T0 }).cursor).toBe(cursor);
						}
						if (result.decision.completedTransfer) {
							const completed = result.state.transfers.find(
								(transfer) =>
									transfer.scopeKey === sessionFenceKey(fence) &&
									transfer.transferId === transferId,
							);
							expect(completed?.status).toBe('completed');
						}
						state = result.state;
					} else {
						// Rejected receipts must not mutate state or accept data.
						expect(result.state).toEqual(before);
						if (
							state.active === null ||
							sessionFenceKey(fence) !== activeFenceKey ||
							retiredFenceKeys.has(sessionFenceKey(fence))
						) {
							expect(result.decision.accepted).toBe(false);
						}
					}
				} else if (event < 0.82) {
					// Authorize/read/write/transfer under any fence.
					const fence = chance(0.55) && state.active !== null ? state.active.fence : randomFence();
					const operation = pick(['read', 'write', 'transfer'] as const);
					const decision = authorizeAccess(state, { fence, operation, nowMs: T0 });
					if (decision.allowed) {
						expect(requireNotAccepted(fence)).toBe(true);
						expect(decision.fence).toEqual(fence);
						expect(decision.activeFence).toEqual(state.active!.fence);
					} else {
						expect(state).toEqual(before);
					}
					// Scoped reads share the same acceptance boundary.
					const scoped = readScopedState(state, { fence, nowMs: T0 });
					if (scoped.allowed) {
						expect(requireNotAccepted(fence)).toBe(true);
						expect(scoped.scopeKey).toBe(sessionFenceKey(fence));
						expect(
							scoped.controlledCache.every((item) => item.scopeKey === scoped.scopeKey),
						).toBe(true);
						expect(
							scoped.exportedCopies.every((item) => item.scopeKey === scoped.scopeKey),
						).toBe(true);
						expect(scoped.transfers.every((item) => item.scopeKey === scoped.scopeKey)).toBe(true);
					} else {
						expect(scoped.controlledCache).toEqual([]);
						expect(scoped.exportedCopies).toEqual([]);
						expect(scoped.transfers).toEqual([]);
					}
				} else if (event < 0.9) {
					// Cursor write/read under any fence.
					const fence = chance(0.6) && state.active !== null ? state.active.fence : randomFence();
					const cursor = `cursor-${iteration}-${step}`;
					const written = writeCursor(state, { fence, cursor, nowMs: T0 });
					if (written.decision.ok) {
						expect(requireNotAccepted(fence)).toBe(true);
						expect(readCursor(written.state, { fence, nowMs: T0 }).cursor).toBe(cursor);
						state = written.state;
					} else {
						expect(written.state).toEqual(before);
					}
				} else {
					// Register a controlled/exported/unknown copy under any fence.
					const fence = chance(0.65) && state.active !== null ? state.active.fence : randomFence();
					const classification = pick(classifications);
					const localPathMode = nextRand();
					const localPath =
						localPathMode < 0.08
							? undefined
							: localPathMode < 0.14
								? pick(['/absolute.txt', '../escape.txt', 'C:\\drive.txt', 'docs/../x.txt'])
								: pick(copyPaths);
					const contentSha256 = chance(0.88) ? pick(copyShas) : undefined;
					const request = {
						fence,
						copyId: pick(copyIds),
						classification,
						exportedByUser: chance(0.2) ? true : undefined,
						remotelyRevocable: chance(0.3) ? chance(0.5) : undefined,
						localPath,
						contentSha256,
						nowMs: T0,
					};
					const result = registerCopy(state, request);
					if (result.decision.ok) {
						expect(requireNotAccepted(fence)).toBe(true);
						const scopeKey = sessionFenceKey(fence);
						const newKey = copyPathKey(request.localPath);
						if (newKey !== null) {
							const priorControlled = before.controlledCache.filter(
								(item) => !(item.scopeKey === scopeKey && item.copyId === request.copyId),
							);
							const priorExported = before.exportedCopies.filter(
								(item) => !(item.scopeKey === scopeKey && item.copyId === request.copyId),
							);
							expect(
								priorExported.some((item) => copyPathKey(item.localPath) === newKey),
							).toBe(false);
							expect(
								priorControlled.some(
									(item) =>
										copyPathKey(item.localPath) === newKey &&
										((item.classification as string) === 'exported_local_copy' ||
											sessionIdentityKey(item.fence) !== sessionIdentityKey(fence)),
								),
							).toBe(false);
						}
						if (result.decision.classification === 'controlled_cache') {
							expect(result.decision.remotelyRevocable).toBe(true);
							expect(result.decision.purgeableOnRevocation).toBe(true);
							expect(request.contentSha256).toMatch(/^[0-9a-f]{64}$/i);
							expect(
								result.state.controlledCache.some(
									(item) => item.scopeKey === scopeKey && item.copyId === request.copyId,
								),
							).toBe(true);
						} else {
							expect(result.decision.classification).toBe('exported_local_copy');
							expect(result.decision.remotelyRevocable).toBe(false);
							expect(result.decision.purgeableOnRevocation).toBe(false);
							expect(result.decision.userNotice).toBe(EXPORTED_COPY_NOTICE);
							const stored = result.state.exportedCopies.find(
								(item) => item.scopeKey === scopeKey && item.copyId === request.copyId,
							);
							expectExportRecord(stored);
						}
						state = result.state;
					} else {
						expect(result.state).toEqual(before);
					}
				}

				// State input must never be mutated by any operation.
				expect(JSON.stringify(previousStateRef)).toBe(beforeJson);
				assertCommonInvariants();

				// After every event, replay a batch of late receipts for retired
				// fences and assert zero acceptance and zero state mutation.
				if (retiredFenceKeys.size > 0 && chance(0.35)) {
					const retired = pick([...retiredFenceKeys]);
					const retiredFence = knownFences.find((fence) => sessionFenceKey(fence) === retired);
					if (retiredFence !== undefined) {
						const beforeLate = clone(state);
						const late = applyReceipt(state, {
							fence: retiredFence,
							transferId: chance(0.5) ? pick(transferIds) : undefined,
							cursor: `late-${step}`,
							nowMs: T0,
						});
						expect(late.decision.accepted).toBe(false);
						expect(late.state).toEqual(beforeLate);
						const oldAccess = authorizeAccess(state, {
							fence: retiredFence,
							operation: 'write',
							nowMs: T0,
						});
						expect(oldAccess.allowed).toBe(false);
					}
				}
			}
			// Final state invariants for the whole sequence.
			expect(state.lastEpoch).toBeGreaterThanOrEqual(0);
			for (const item of state.exportedCopies) expectExportRecord(item);
			for (const record of state.revocations) {
				expect(record.grantEpoch).toBeGreaterThanOrEqual(0);
			}
			// Deterministic replay of the same seed prefix yields identical state.
			expect(JSON.parse(JSON.stringify(state))).toEqual(state);
		}
	});

	it('post-revocation sequence accepts zero stale receipts or data and requires a fresh grant', () => {
		let state = mustAttach(createRevocationState(), {
			auto: true,
			grant: { grantEpoch: 3 },
		}).state;
		const fenceOld = state.active!.fence;
		state = enqueueTransfer(state, {
			fence: fenceOld,
			transferId: 't1',
			direction: 'download',
			relPath: 'secret.txt',
			nowMs: T0,
		}).state;
		state = beginTransfer(state, { fence: fenceOld, transferId: 't1', nowMs: T0 }).state;
		state = writeCursor(state, { fence: fenceOld, cursor: 'cursor-old', nowMs: T0 }).state;
		state = registerCopy(state, {
			fence: fenceOld,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			contentSha256: 'c'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence: fenceOld,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			nowMs: T0,
		}).state;
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual(['cache-1']);
		expect(revoked.decision.nonRevocableExports.map((report) => report.copyId)).toEqual(['export-1']);
		state = revoked.state;
		const settled = clone(state);
		// Every late receipt/read/write/cursor/copy/queue attempt leaves state intact.
		for (let attempt = 0; attempt < 25; attempt++) {
			const lateReceipt = applyReceipt(state, {
				fence: fenceOld,
				transferId: 't1',
				cursor: `late-${attempt}`,
				contentSha256: 'e'.repeat(64),
				nowMs: T0,
			});
			expect(lateReceipt.decision.accepted).toBe(false);
			expect(lateReceipt.state).toEqual(settled);
			const staleGrantFence = makeFence({ sessionEpoch: state.lastEpoch + 1 });
			const staleGrant = makeGrant(staleGrantFence, { grantEpoch: 3 });
			const reattach = attachSession(state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				grant: staleGrant,
				sessionEpoch: staleGrantFence.sessionEpoch,
				nowMs: T0,
			});
			// Candidate epoch was consumed; only the first attempt hits the revoked floor.
			if (attempt === 0) {
				expect(reattach.decision.ok).toBe(false);
				expect(reattach.decision.code).toBe('grant_revoked');
			}
		}
		// A genuinely fresh server re-grant can attach, but never resurrects old data.
		const freshFence = makeFence({ sessionEpoch: state.lastEpoch + 1 });
		const fresh = attachSession(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			sessionEpoch: freshFence.sessionEpoch,
			grant: makeGrant(freshFence, { grantEpoch: 4 }),
			nowMs: T0,
		});
		expect(fresh.decision.ok).toBe(true);
		state = fresh.state;
		expect(readCursor(state, { fence: freshFence, nowMs: T0 }).cursor).toBeNull();
		expect(readScopedCopies(state, { fence: freshFence, nowMs: T0 }).controlledCache).toEqual([]);
		expect(readScopedTransfers(state, { fence: freshFence, nowMs: T0 }).transfers).toEqual([]);
		expect(applyReceipt(state, { fence: fenceOld, cursor: 'still-stale', nowMs: T0 }).decision.accepted).toBe(false);
		expect(readScopedCopies(state, { fence: freshFence, nowMs: T0 }).exportedCopies).toEqual([]);
		expect(state.exportedCopies.map((item) => item.copyId)).toEqual(['export-1']);
		expectExportRecord(state.exportedCopies[0]);
	});
});

// ── stage-3 fail-closed regressions ────────────────────────────────────────

describe('stage-3 fail-closed revocation regressions', () => {
	it('revokes an inactive identity from its observed high-water grant epoch after an account switch', () => {
		const aAttach = mustAttach(createRevocationState(), {
			fence: { accountId: ACCOUNT_A, sessionEpoch: 3 },
			input: { sessionEpoch: 3 },
			grant: { grantEpoch: 3 },
		});
		const fenceA = aAttach.fence;
		expect(fenceA.sessionEpoch).toBe(3);
		// Simulate a hydrated state whose active session predates observed
		// high-water tracking: switching away must still retain A's epoch.
		const bAttach = mustAttach({ ...aAttach.state, observedGrantEpochs: [] }, {
			auto: true,
			fence: { accountId: ACCOUNT_B },
			grant: { grantEpoch: 1 },
		});
		expect(bAttach.state.active?.fence.accountId).toBe(ACCOUNT_B);

		const revoked = revokeGrant(bAttach.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.revoked?.grantEpoch).toBe(3);
		expect(revoked.decision.activeSessionEnded).toBe(false);
		expect(revoked.decision.purgeIntents).toEqual([]);
		expect(revoked.state.active).toEqual(bAttach.state.active);
		expect(revoked.state.revocations).toHaveLength(1);
		expect(revoked.state.revocations[0]?.grantEpoch).toBe(3);

		for (const grantEpoch of [3, 1]) {
			const attempt = attachActive(revoked.state, {
				auto: true,
				fence: { accountId: ACCOUNT_A },
				grant: { grantEpoch },
			});
			expect(attempt.result.decision.ok, `grant epoch ${grantEpoch}`).toBe(false);
			expect(attempt.result.decision.code, `grant epoch ${grantEpoch}`).toBe('grant_revoked');
			expect(attempt.result.state.active).toBeNull();
		}
		expect(authorizeAccess(revoked.state, { fence: fenceA, operation: 'read', nowMs: T0 }).allowed).toBe(false);
	});

	it('records high-water grant epochs from revoked/denied attach responses and never reduces them', () => {
		let state = mustAttach(createRevocationState(), {
			auto: true,
			fence: { accountId: ACCOUNT_A },
			grant: { grantEpoch: 3 },
		}).state;
		state = mustAttach(state, {
			auto: true,
			fence: { accountId: ACCOUNT_B },
			grant: { grantEpoch: 2 },
		}).state;

		const revokedOffer = attachActive(state, {
			auto: true,
			fence: { accountId: ACCOUNT_A },
			grant: { grantEpoch: 7, state: 'revoked' },
		});
		expect(revokedOffer.result.decision.ok).toBe(false);
		expect(revokedOffer.result.decision.code).toBe('grant_revoked');
		state = revokedOffer.result.state;
		expect(state.observedGrantEpochs.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch).toBe(7);

		const lowerOffer = attachActive(state, {
			auto: true,
			fence: { accountId: ACCOUNT_A },
			grant: { grantEpoch: 2, state: 'denied' },
		});
		expect(lowerOffer.result.decision.ok).toBe(false);
		state = lowerOffer.result.state;
		expect(state.observedGrantEpochs.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch).toBe(7);

		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.revoked?.grantEpoch).toBe(7);
		const stale = attachActive(revoked.state, {
			auto: true,
			fence: { accountId: ACCOUNT_A },
			grant: { grantEpoch: 7 },
		});
		expect(stale.result.decision.ok).toBe(false);
		expect(stale.result.decision.code).toBe('grant_revoked');
	});

	it('fails closed when revoking an inactive unknown identity without an explicit grantEpoch', () => {
		const state = createRevocationState();
		const before = clone(state);
		const denied = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(denied.decision.ok).toBe(false);
		expect(denied.decision.code).toBe('missing_grant_epoch');
		expect(denied.decision.revoked).toBeNull();
		expect(denied.decision.purgeIntents).toEqual([]);
		expect(denied.decision.userReport.controlledCachePurged).toBe(0);
		expect(denied.decision.userReport.controlledCachePurgePending).toBe(0);
		expect(denied.state).toEqual(before);
		expect(denied.state.revocations).toEqual([]);

		const explicit = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 1,
		});
		expect(explicit.decision.ok).toBe(true);
		expect(explicit.decision.revoked?.grantEpoch).toBe(1);
		const stale = attachActive(explicit.state, { auto: true, grant: { grantEpoch: 1 } });
		expect(stale.result.decision.ok).toBe(false);
		expect(stale.result.decision.code).toBe('grant_revoked');
	});

	it('retains purge-pending cache records until acknowledged and quarantines failed purges', () => {
		let state = mustAttach(createRevocationState(), { auto: true }).state;
		const fenceA = state.active!.fence;
		for (const [copyId, localPath, sha] of [
			['cache-failed', 'docs/failed.bin', 'a'.repeat(64)],
			['cache-mismatch', 'docs/mismatch.bin', 'b'.repeat(64)],
		] as const) {
			state = registerCopy(state, {
				fence: fenceA,
				copyId,
				classification: 'controlled_cache',
				localPath,
				contentSha256: sha,
				nowMs: T0,
			}).state;
		}
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual([
			'cache-failed',
			'cache-mismatch',
		]);
		expect(revoked.decision.userReport.controlledCachePurged).toBe(0);
		expect(revoked.decision.userReport.controlledCachePurgePending).toBe(2);
		expect(revoked.state.controlledCache).toHaveLength(2);
		for (const item of revoked.state.controlledCache) expect(item.purgeState).toBe('purge_pending');

		// Re-running revocation does not drop or re-emit pending purge records.
		const repeated = revokeGrant(revoked.state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(repeated.decision.ok).toBe(true);
		expect(repeated.decision.purgeIntents).toEqual([]);
		expect(repeated.state.controlledCache).toHaveLength(2);
		state = repeated.state;

		// Another identity cannot claim the still-local pending paths.
		const bAttach = mustAttach(state, {
			auto: true,
			fence: { accountId: ACCOUNT_B },
		});
		state = bAttach.state;
		const fenceB = bAttach.fence;
		for (const localPath of ['docs/failed.bin', 'Docs/Mismatch.BIN']) {
			const collision = registerCopy(state, {
				fence: fenceB,
				copyId: 'cache-b',
				classification: 'controlled_cache',
				localPath,
				contentSha256: 'c'.repeat(64),
				nowMs: T0,
			});
			expect(collision.decision.ok).toBe(false);
			expect(collision.decision.code).toBe('local_path_collision');
			expect(collision.state).toEqual(state);
		}

		// failed / digest_mismatch retain and quarantine the record for review.
		const failedAck = acknowledgePurge(state, {
			scopeKey: sessionFenceKey(fenceA),
			copyId: 'cache-failed',
			outcome: 'failed',
		});
		expect(failedAck.decision).toMatchObject({
			ok: true,
			outcome: 'failed',
			removed: false,
			manualReviewRequired: true,
			purgeState: 'quarantined',
			copyId: 'cache-failed',
			localPath: 'docs/failed.bin',
		});
		state = failedAck.state;
		expect(state.controlledCache.find((item) => item.copyId === 'cache-failed')?.purgeState).toBe(
			'quarantined',
		);

		const mismatchAck = acknowledgePurge(state, {
			scopeKey: sessionFenceKey(fenceA),
			localPath: 'Docs/Mismatch.BIN',
			outcome: 'digest_mismatch',
		});
		expect(mismatchAck.decision).toMatchObject({
			ok: true,
			outcome: 'digest_mismatch',
			removed: false,
			manualReviewRequired: true,
			purgeState: 'quarantined',
			copyId: 'cache-mismatch',
			localPath: 'docs/mismatch.bin',
		});
		state = mismatchAck.state;
		expect(state.controlledCache).toHaveLength(2);
		const stillBlocked = registerCopy(state, {
			fence: fenceB,
			copyId: 'cache-b2',
			classification: 'controlled_cache',
			localPath: 'docs/failed.bin',
			contentSha256: 'd'.repeat(64),
			nowMs: T0,
		});
		expect(stillBlocked.decision.code).toBe('local_path_collision');

		// Confirmed deleted/missing outcomes remove records and unblock paths.
		const deletedAck = acknowledgePurge(state, {
			scopeKey: sessionFenceKey(fenceA),
			copyId: 'cache-failed',
			outcome: 'deleted',
		});
		expect(deletedAck.decision).toMatchObject({
			ok: true,
			removed: true,
			manualReviewRequired: false,
			purgeState: null,
		});
		state = deletedAck.state;
		expect(state.controlledCache.map((item) => item.copyId)).toEqual(['cache-mismatch']);
		const missingAck = acknowledgePurge(state, {
			scopeKey: sessionFenceKey(fenceA),
			localPath: 'docs/mismatch.bin',
			outcome: 'missing',
		});
		expect(missingAck.decision).toMatchObject({
			ok: true,
			removed: true,
			manualReviewRequired: false,
		});
		expect(missingAck.state.controlledCache).toEqual([]);
		const registered = registerCopy(missingAck.state, {
			fence: fenceB,
			copyId: 'cache-b3',
			classification: 'controlled_cache',
			localPath: 'docs/failed.bin',
			contentSha256: 'e'.repeat(64),
			nowMs: T0,
		});
		expect(registered.decision.ok).toBe(true);

		// Invalid/unmatched acknowledgements fail closed without state change.
		const beforeInvalid = clone(missingAck.state);
		for (const input of [
			null,
			{},
			{ copyId: 'cache-failed' },
			{ copyId: 'cache-failed', outcome: 'unknown' },
			{ copyId: 'cache-failed', outcome: 'deleted' },
			{ localPath: 7, outcome: 'deleted' },
		]) {
			const denied = acknowledgePurge(missingAck.state, input);
			expect(denied.decision.ok, JSON.stringify(input) ?? String(input)).toBe(false);
			expect(denied.state).toEqual(beforeInvalid);
		}
		expect(
			acknowledgePurge(null as unknown as RevocationState, { copyId: 'x', outcome: 'deleted' }).decision
				.code,
		).toBe('invalid_state');
	});

	it('readState rejects monotonicity, partition and malformed-key violations fail-closed', () => {
		let state = mustAttach(createRevocationState(), { auto: true }).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			localPath: 'docs/cache.bin',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		}).state;
		state = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/export.bin',
			nowMs: T0,
		}).state;
		state = writeCursor(state, { fence, cursor: 'cursor-1', nowMs: T0 }).state;
		state = enqueueTransfer(state, {
			fence,
			transferId: 't1',
			direction: 'download',
			relPath: 'docs/t1.bin',
			nowMs: T0,
		}).state;
		const readRequest = { fence, operation: 'read', nowMs: T0 };
		const assertInvalid = (candidate: unknown, label: string): void => {
			expect(() => authorizeAccess(candidate as RevocationState, readRequest), label).not.toThrow();
			expect(authorizeAccess(candidate as RevocationState, readRequest).code, label).toBe('invalid_state');
			expect(
				revokeGrant(candidate as RevocationState, {
					sourceOrigin: ORIGIN,
					accountId: ACCOUNT_A,
					spaceId: SPACE,
					grantEpoch: 1,
				}).decision.code,
				label,
			).toBe('invalid_state');
			expect(readCursor(candidate as RevocationState, { fence, nowMs: T0 }).code, label).toBe(
				'invalid_state',
			);
			expect(readScopedState(candidate as RevocationState, { fence, nowMs: T0 }).code, label).toBe(
				'invalid_state',
			);
		};

		assertInvalid({ ...state, lastEpoch: 0 }, 'lastEpoch < active fence epoch');
		assertInvalid({ ...state, active: null, lastEpoch: 0 }, 'lastEpoch < record fence epoch');
		assertInvalid(
			{
				...state,
				controlledCache: state.controlledCache.map((item) => ({ ...item, scopeKey: 'wrong-scope' })),
			},
			'controlledCache scopeKey mismatch',
		);
		assertInvalid(
			{
				...state,
				exportedCopies: state.exportedCopies.map((item) => ({ ...item, scopeKey: 'wrong-scope' })),
			},
			'exportedCopies scopeKey mismatch',
		);
		assertInvalid(
			{ ...state, cursors: state.cursors.map((item) => ({ ...item, scopeKey: 'wrong-scope' })) },
			'cursors scopeKey mismatch',
		);
		assertInvalid(
			{ ...state, transfers: state.transfers.map((item) => ({ ...item, scopeKey: 'wrong-scope' })) },
			'transfers scopeKey mismatch',
		);

		const revokedState = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		}).state;
		const malformedStates: Array<{ label: string; value: unknown }> = [
			{
				label: 'controlledCache copyId',
				value: {
					...state,
					controlledCache: state.controlledCache.map((item) => ({ ...item, copyId: 42 })),
				},
			},
			{
				label: 'controlledCache scopeKey',
				value: {
					...state,
					controlledCache: state.controlledCache.map((item) => ({ ...item, scopeKey: 42 })),
				},
			},
			{
				label: 'exportedCopies copyId',
				value: {
					...state,
					exportedCopies: state.exportedCopies.map((item) => ({ ...item, copyId: 42 })),
				},
			},
			{
				label: 'cursors cursor',
				value: { ...state, cursors: state.cursors.map((item) => ({ ...item, cursor: 42 })) },
			},
			{
				label: 'transfers transferId',
				value: { ...state, transfers: state.transfers.map((item) => ({ ...item, transferId: 42 })) },
			},
			{
				label: 'revocations identityKey',
				value: {
					...revokedState,
					revocations: revokedState.revocations.map((record) => ({ ...record, identityKey: 42 })),
				},
			},
		];
		for (const malformedState of malformedStates) {
			assertInvalid(malformedState.value, malformedState.label);
		}

		// Non-canonical persisted record fences are canonicalized before use.
		const canonicalized = {
			...state,
			controlledCache: state.controlledCache.map((item) => ({
				...item,
				fence: {
					...item.fence,
					sourceOrigin: 'HTTPS://Drive.Example.Test:443/',
					extraIgnoredField: 'ignored',
				},
			})),
		};
		const scoped = readScopedState(canonicalized as RevocationState, { fence, nowMs: T0 });
		expect(scoped.allowed).toBe(true);
		expect(scoped.controlledCache[0]?.fence).toEqual(fence);
		const revokedCanonical = revokeGrant(canonicalized as RevocationState, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revokedCanonical.decision.ok).toBe(true);
		expect(revokedCanonical.decision.purgeIntents.map((intent) => intent.copyId)).toEqual(['cache-1']);
		expect(revokedCanonical.decision.purgeIntents[0]?.fence).toEqual(fence);
	});

	it('hardens adjacent grant-options and contentSha256 normalization edge cases', () => {
		const fence = makeFence({ sessionEpoch: 1 });
		expect(() => validateLiveGrant(makeGrant(fence), fence, null)).not.toThrow();
		expect(validateLiveGrant(makeGrant(fence), fence, null)).toMatchObject({ ok: true });
		const classified = classifyCopy({
			classification: 'controlled_cache',
			contentSha256: 'A'.repeat(64),
		});
		expect(classified.contentSha256).toBe('a'.repeat(64));
		const attached = mustAttach(createRevocationState(), { auto: true }).state;
		const fenceAttached = attached.active!.fence;
		const registered = registerCopy(attached, {
			fence: fenceAttached,
			copyId: 'cache-upper-sha',
			classification: 'controlled_cache',
			localPath: 'docs/upper.bin',
			contentSha256: 'B'.repeat(64),
			nowMs: T0,
		});
		expect(registered.decision.ok).toBe(true);
		expect(registered.state.controlledCache[0]?.contentSha256).toBe('b'.repeat(64));
	});

	it('blocks same-identity re-attach registrations on purge_pending and quarantined paths', () => {
		let state = mustAttach(createRevocationState(), { grant: { grantEpoch: 1 } }).state;
		const fenceA1 = state.active!.fence;
		for (const [copyId, localPath, sha] of [
			['cache-pending', 'docs/pending.bin', 'a'.repeat(64)],
			['cache-quarantine', 'docs/quarantine.bin', 'b'.repeat(64)],
		] as const) {
			state = registerCopy(state, {
				fence: fenceA1,
				copyId,
				classification: 'controlled_cache',
				localPath,
				contentSha256: sha,
				nowMs: T0,
			}).state;
		}
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents.map((intent) => intent.copyId)).toEqual([
			'cache-pending',
			'cache-quarantine',
		]);
		expect(revoked.state.controlledCache.map((item) => item.purgeState)).toEqual([
			'purge_pending',
			'purge_pending',
		]);
		const quarantined = acknowledgePurge(revoked.state, {
			fence: fenceA1,
			copyId: 'cache-quarantine',
			outcome: 'failed',
		});
		expect(quarantined.decision).toMatchObject({
			ok: true,
			removed: false,
			purgeState: 'quarantined',
		});
		state = quarantined.state;

		// Same identity re-attaches at a higher grant epoch; its retired epoch
		// still owns purge_pending/quarantined paths that block new copies.
		const relogin = mustAttach(state, { auto: true, grant: { grantEpoch: 2 } });
		state = relogin.state;
		const fenceA2 = relogin.fence;
		expect(fenceA2.sessionEpoch).toBeGreaterThan(fenceA1.sessionEpoch);
		for (const localPath of ['docs/pending.bin', 'DOCS/QUARANTINE.BIN']) {
			const controlled = registerCopy(state, {
				fence: fenceA2,
				copyId: 'cache-new',
				classification: 'controlled_cache',
				localPath,
				contentSha256: 'c'.repeat(64),
				nowMs: T0,
			});
			expect(controlled.decision.ok, localPath).toBe(false);
			expect(controlled.decision.code, localPath).toBe('local_path_collision');
			expect(controlled.state, localPath).toEqual(state);
			const exported = registerCopy(state, {
				fence: fenceA2,
				copyId: 'export-new',
				classification: 'exported_local_copy',
				localPath,
				nowMs: T0,
			});
			expect(exported.decision.ok, localPath).toBe(false);
			expect(exported.decision.code, localPath).toBe('local_path_collision');
			expect(exported.state, localPath).toEqual(state);
		}
		// A repeated revocation never emits a second destructive purge intent
		// for already pending/quarantined records.
		const repeated = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(repeated.decision.ok).toBe(true);
		expect(repeated.decision.purgeIntents).toEqual([]);
		expect(repeated.state.controlledCache).toHaveLength(2);
		expect(repeated.state.controlledCache.map((item) => item.purgeState).sort()).toEqual([
			'purge_pending',
			'quarantined',
		]);
	});

	it('rejects registering an exported_local_copy over an active same-identity controlled_cache path', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'cache-active',
			classification: 'controlled_cache',
			localPath: 'Docs/Active.BIN',
			contentSha256: 'd'.repeat(64),
			nowMs: T0,
		}).state;
		const conflict = registerCopy(state, {
			fence,
			copyId: 'export-over-cache',
			classification: 'exported_local_copy',
			localPath: 'docs/active.bin',
			nowMs: T0,
		});
		expect(conflict.decision.ok).toBe(false);
		expect(conflict.decision.code).toBe('classification_conflict');
		expect(conflict.state).toEqual(state);
		// Same identity in a newer epoch is still the same identity.
		const relogin = mustAttach(state, { auto: true });
		const conflictNewEpoch = registerCopy(relogin.state, {
			fence: relogin.fence,
			copyId: 'export-over-cache-2',
			classification: 'exported_local_copy',
			localPath: 'DOCS/ACTIVE.BIN',
			nowMs: T0,
		});
		expect(conflictNewEpoch.decision.ok).toBe(false);
		expect(conflictNewEpoch.decision.code).toBe('classification_conflict');
		expect(conflictNewEpoch.state).toEqual(relogin.state);
		// Re-registering the controlled cache itself remains allowed.
		const reRegistered = registerCopy(state, {
			fence,
			copyId: 'cache-active',
			classification: 'controlled_cache',
			localPath: 'docs/active.bin',
			contentSha256: 'e'.repeat(64),
			nowMs: T0,
		});
		expect(reRegistered.decision.ok).toBe(true);
	});

	it('resolves duplicate copy paths across epochs via scoped purge acknowledgements', () => {
		let state = mustAttach(createRevocationState(), { grant: { grantEpoch: 1 } }).state;
		const fenceA1 = state.active!.fence;
		state = registerCopy(state, {
			fence: fenceA1,
			copyId: 'dup-copy',
			classification: 'controlled_cache',
			localPath: 'docs/dup.bin',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		}).state;
		const relogin = mustAttach(state, { auto: true, grant: { grantEpoch: 2 } });
		state = relogin.state;
		const fenceA2 = relogin.fence;
		state = registerCopy(state, {
			fence: fenceA2,
			copyId: 'dup-copy',
			classification: 'controlled_cache',
			localPath: 'docs/dup.bin',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		}).state;
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents).toHaveLength(2);
		const intentA1 = revoked.decision.purgeIntents.find(
			(intent) => intent.scopeKey === sessionFenceKey(fenceA1),
		);
		const intentA2 = revoked.decision.purgeIntents.find(
			(intent) => intent.scopeKey === sessionFenceKey(fenceA2),
		);
		expect(intentA1).toBeDefined();
		expect(intentA2).toBeDefined();
		state = revoked.state;

		// copyId-only, wrong-identity and mismatched-scope acknowledgements are
		// rejected and never clear any purge record.
		const beforeAck = clone(state);
		const unscoped = acknowledgePurge(state, { copyId: 'dup-copy', outcome: 'deleted' });
		expect(unscoped.decision.ok).toBe(false);
		expect(unscoped.decision.code).toBe('invalid_purge_acknowledgement');
		expect(unscoped.state).toEqual(beforeAck);
		const wrongIdentity = acknowledgePurge(state, {
			fence: makeFence({ accountId: ACCOUNT_B, sessionEpoch: 1 }),
			copyId: 'dup-copy',
			outcome: 'deleted',
		});
		expect(wrongIdentity.decision.ok).toBe(false);
		expect(wrongIdentity.decision.code).toBe('purge_record_not_found');
		expect(wrongIdentity.state).toEqual(beforeAck);
		const mismatchedScope = acknowledgePurge(state, {
			fence: intentA1!.fence,
			scopeKey: intentA2!.scopeKey,
			copyId: 'dup-copy',
			outcome: 'deleted',
		});
		expect(mismatchedScope.decision.ok).toBe(false);
		expect(mismatchedScope.decision.code).toBe('invalid_purge_acknowledgement');
		expect(mismatchedScope.state).toEqual(beforeAck);

		// Both duplicate (copyId, localPath) records are independently
		// addressable by scopeKey/fence.
		const ackA1 = acknowledgePurge(state, {
			scopeKey: intentA1!.scopeKey,
			copyId: intentA1!.copyId,
			localPath: intentA1!.localPath,
			outcome: 'failed',
		});
		expect(ackA1.decision).toMatchObject({
			ok: true,
			removed: false,
			manualReviewRequired: true,
			purgeState: 'quarantined',
		});
		state = ackA1.state;
		const ackA2 = acknowledgePurge(state, {
			fence: intentA2!.fence,
			copyId: intentA2!.copyId,
			localPath: intentA2!.localPath,
			outcome: 'deleted',
		});
		expect(ackA2.decision).toMatchObject({
			ok: true,
			removed: true,
			manualReviewRequired: false,
			purgeState: null,
		});
		state = ackA2.state;
		expect(state.controlledCache).toHaveLength(1);
		expect(state.controlledCache[0]?.scopeKey).toBe(sessionFenceKey(fenceA1));
		expect(state.controlledCache[0]?.purgeState).toBe('quarantined');

		// A late cross-identity copyId-only acknowledgment cannot clear the
		// remaining quarantined record.
		const crossIdentityAck = acknowledgePurge(state, {
			copyId: 'dup-copy',
			outcome: 'deleted',
		});
		expect(crossIdentityAck.decision.ok).toBe(false);
		expect(crossIdentityAck.decision.code).toBe('invalid_purge_acknowledgement');
		expect(crossIdentityAck.state).toEqual(state);
	});

	it('fails closed on same-identity controlled_cache path collisions across epochs and conflicting hydrated records', () => {
		let state = mustAttach(createRevocationState(), { grant: { grantEpoch: 1 } }).state;
		const fenceA1 = state.active!.fence;
		const shaV1 = '1'.repeat(64);
		const shaV2 = '2'.repeat(64);
		const initial = registerCopy(state, {
			fence: fenceA1,
			copyId: 'report-copy',
			classification: 'controlled_cache',
			localPath: 'docs/report.pdf',
			contentSha256: shaV1,
			nowMs: T0,
		});
		expect(initial.decision.ok).toBe(true);
		state = initial.state;
		const relogin = mustAttach(state, { auto: true, grant: { grantEpoch: 2 } });
		state = relogin.state;
		const fenceA2 = relogin.fence;
		const conflicting = registerCopy(state, {
			fence: fenceA2,
			copyId: 'report-copy',
			classification: 'controlled_cache',
			localPath: 'Docs/Report.PDF',
			contentSha256: shaV2,
			nowMs: T0,
		});
		expect(conflicting.decision.ok).toBe(false);
		expect(conflicting.decision.code).toBe('local_path_collision');
		expect(conflicting.state).toEqual(state);
		const otherCopyId = registerCopy(state, {
			fence: fenceA2,
			copyId: 'report-copy-other',
			classification: 'controlled_cache',
			localPath: 'docs/report.pdf',
			contentSha256: shaV1,
			nowMs: T0,
		});
		expect(otherCopyId.decision.ok).toBe(false);
		expect(otherCopyId.decision.code).toBe('local_path_collision');
		expect(otherCopyId.state).toEqual(state);
		const revoked = revokeGrant(state, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.decision.purgeIntents).toHaveLength(1);
		expect(revoked.decision.purgeIntents[0]).toMatchObject({
			copyId: 'report-copy',
			localPath: 'docs/report.pdf',
			expectedContentSha256: shaV1,
		});
		expect(revoked.decision.blockedPurges).toEqual([]);

		// Hydrated legacy state may still contain two same-identity records on
		// one path. Conflicting or missing digests block every record at that
		// path with zero destructive intents.
		const activeState = mustAttach(createRevocationState(), { auto: true }).state;
		const fenceLegacy = activeState.active!.fence;
		const seeded = registerCopy(activeState, {
			fence: fenceLegacy,
			copyId: 'legacy-base',
			classification: 'controlled_cache',
			localPath: 'docs/report.pdf',
			contentSha256: shaV1,
			nowMs: T0,
		}).state;
		const template = seeded.controlledCache[0]!;
		const legacyScenarios = [
			{
				label: 'mismatched digests',
				record: {
					...template,
					copyId: 'legacy-conflict',
					localPath: 'DOCS/REPORT.PDF',
					contentSha256: shaV2,
				},
				expectedCodes: ['path_collision_same_identity', 'path_collision_same_identity'],
			},
			{
				label: 'one missing digest',
				record: {
					...template,
					copyId: 'legacy-missing',
					localPath: 'docs/report.pdf',
					contentSha256: null,
				},
				expectedCodes: ['missing_content_sha256', 'path_collision_same_identity'],
			},
		];
		for (const scenario of legacyScenarios) {
			const hydrated = clone(seeded);
			hydrated.controlledCache = [...hydrated.controlledCache, scenario.record];
			const hydratedBefore = clone(hydrated);
			const legacyRevoked = revokeGrant(hydrated, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			});
			expect(legacyRevoked.decision.ok, scenario.label).toBe(true);
			expect(legacyRevoked.decision.purgeIntents, scenario.label).toEqual([]);
			expect(legacyRevoked.decision.blockedPurges, scenario.label).toHaveLength(2);
			expect(
				legacyRevoked.decision.blockedPurges.every(
					(report) =>
						report.action === 'manual_review' &&
						report.pathPreserved === true &&
						(report.localPath ?? '').toLowerCase() === 'docs/report.pdf',
				),
				scenario.label,
			).toBe(true);
			expect(
				legacyRevoked.decision.blockedPurges.map((report) => report.code).sort(),
				scenario.label,
			).toEqual([...scenario.expectedCodes].sort());
			expect(legacyRevoked.decision.manualReviewRequired, scenario.label).toBe(true);
			expect(legacyRevoked.state.controlledCache, scenario.label).toEqual(
				hydratedBefore.controlledCache,
			);
		}
	});

	it('refuses to overwrite purge_pending or quarantined controlled_cache records even on matching scopeKey and copyId', () => {
		const active = mustAttach(createRevocationState(), { auto: true }).state;
		const fence = active.active!.fence;
		const registered = registerCopy(active, {
			fence,
			copyId: 'cache-owned',
			classification: 'controlled_cache',
			localPath: 'docs/owned.bin',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		});
		expect(registered.decision.ok).toBe(true);
		for (const purgeState of ['purge_pending', 'quarantined'] as const) {
			const hydrated = clone(registered.state);
			hydrated.controlledCache = hydrated.controlledCache.map((item) => ({ ...item, purgeState }));
			const before = clone(hydrated);
			const overwrite = registerCopy(hydrated, {
				fence,
				copyId: 'cache-owned',
				classification: 'controlled_cache',
				localPath: 'docs/owned.bin',
				contentSha256: 'b'.repeat(64),
				nowMs: T0,
			});
			expect(overwrite.decision.ok, purgeState).toBe(false);
			expect(overwrite.decision.code, purgeState).toBe('local_path_collision');
			expect(overwrite.state, purgeState).toEqual(before);
		}
	});

	it('blocks legacy backslash path collisions on register and revocation', () => {
		const shaA = 'a'.repeat(64);
		const shaB = 'b'.repeat(64);
		const base = mustAttach(createRevocationState(), { grant: { grantEpoch: 1 } }).state;
		const seeded = registerCopy(base, {
			fence: base.active!.fence,
			copyId: 'c1',
			classification: 'controlled_cache',
			localPath: 'docs/report.docx',
			contentSha256: shaA,
			nowMs: T0,
		}).state;
		const legacy = seeded.controlledCache.find((item) => item.copyId === 'c1')!;
		const hydratedLegacy = clone(seeded);
		hydratedLegacy.controlledCache = [{ ...legacy, localPath: 'docs\\report.docx' }];
		const relogin = mustAttach(hydratedLegacy, { auto: true, grant: { grantEpoch: 2 } });
		const beforeRegister = clone(relogin.state);
		const rejected = registerCopy(relogin.state, {
			fence: relogin.fence,
			copyId: 'c1',
			classification: 'controlled_cache',
			localPath: 'docs/report.docx',
			contentSha256: shaA,
			nowMs: T0,
		});
		expect(rejected.decision.ok).toBe(false);
		expect(rejected.decision.code).toBe('local_path_collision');
		expect(rejected.state).toEqual(beforeRegister);

		const validRecord = {
			copyId: 'c1',
			classification: 'controlled_cache' as const,
			remotelyRevocable: true as const,
			fence: relogin.fence,
			scopeKey: sessionFenceKey(relogin.fence),
			localPath: 'docs/report.docx',
			nodeId: null,
			contentSha256: shaA,
			sizeBytes: null,
		};
		const scenarios = [
			{
				label: 'same digest',
				record: { ...validRecord, contentSha256: shaA },
				expectedCodes: ['invalid_local_path', 'path_collision_same_identity'],
			},
			{
				label: 'conflicting digest',
				record: { ...validRecord, contentSha256: shaB },
				expectedCodes: ['invalid_local_path', 'path_collision_same_identity'],
			},
			{
				label: 'missing digest',
				record: { ...validRecord, contentSha256: null },
				expectedCodes: ['invalid_local_path', 'missing_content_sha256'],
			},
		];
		for (const scenario of scenarios) {
			const hydrated = clone(relogin.state);
			hydrated.controlledCache = [
				...hydrated.controlledCache,
				scenario.record,
			];
			const beforeRevoke = clone(hydrated);
			const revoked = revokeGrant(hydrated, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			});
			expect(revoked.decision.ok, scenario.label).toBe(true);
			expect(revoked.decision.purgeIntents, scenario.label).toEqual([]);
			expect(revoked.decision.blockedPurges, scenario.label).toHaveLength(2);
			expect(
				revoked.decision.blockedPurges.every(
					(report) => report.action === 'manual_review' && report.pathPreserved === true,
				),
				scenario.label,
			).toBe(true);
			expect(
				revoked.decision.blockedPurges.map((report) => report.code).sort(),
				scenario.label,
			).toEqual([...scenario.expectedCodes].sort());
			expect(revoked.state.controlledCache, scenario.label).toEqual(beforeRevoke.controlledCache);
		}
	});

	it('enforces observed grant epoch monotonicity on re-attach and allows equal-generation re-attach', () => {
		const first = mustAttach(createRevocationState(), {
			auto: true,
			grant: { grantEpoch: 5, capabilities: [...CAPS_READ] },
		});
		expect(
			first.state.observedGrantEpochs.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch,
		).toBe(5);
		const stale = attachActive(first.state, {
			auto: true,
			grant: { grantEpoch: 4, capabilities: [...CAPS_ALL] },
		});
		expect(stale.result.decision.ok).toBe(false);
		expect(stale.result.decision.code).toBe('grant_epoch_stale');
		expect(stale.result.state.active).toBeNull();
		expect(
			authorizeAccess(stale.result.state, {
				fence: first.fence,
				operation: 'transfer',
				nowMs: T0,
			}).allowed,
		).toBe(false);
		expect(
			authorizeAccess(stale.result.state, {
				fence: stale.fence,
				operation: 'transfer',
				nowMs: T0,
			}).allowed,
		).toBe(false);
		const equal = mustAttach(stale.result.state, {
			auto: true,
			grant: { grantEpoch: 5, capabilities: [...CAPS_READ] },
		});
		expect(equal.state.active?.grant.grantEpoch).toBe(5);
		expect(equal.state.active?.grant.capabilities).toEqual(['read_metadata']);
	});

	it.each([{}, { capabilities: null }])('records inactive offers without capabilities (%j)', (fields) => {
		const fence = makeFence();
		for (const state of ['revoked', 'denied', 'expired'] as const) {
			const result = attachSession(createRevocationState(), {
				...fence,
				grant: { ...fence, grantEpoch: 5, state, ...fields },
				nowMs: T0,
			});
			expect(result.decision.ok).toBe(false);
			expect(result.state.observedGrantEpochs).toMatchObject([{ grantEpoch: 5 }]);
			if (state === 'revoked') {
				expect(result.state.revocations).toMatchObject([{ grantEpoch: 5, reason: 'grant_revoked' }]);
			} else {
				expect(result.state.revocations).toEqual([]);
			}
			for (const grantEpoch of state === 'revoked' ? [4, 5] : [4]) {
				const replay = attachActive(result.state, { grant: { grantEpoch } });
				expect(replay.result.decision).toMatchObject({
					ok: false,
					code: state === 'revoked' ? 'grant_revoked' : 'grant_epoch_stale',
				});
				expect(replay.result.state.active).toBeNull();
			}
		}
	});

	it('ignores malformed capabilities even on a revoked offer', () => {
		const fence = makeFence();
		for (const capabilities of ['download', ['download', 1], ['']]) {
			const result = attachSession(createRevocationState(), {
				...fence,
				grant: { ...fence, grantEpoch: 999, state: 'revoked', capabilities },
				nowMs: T0,
			});
			expect(result.state.observedGrantEpochs).toEqual([]);
			expect(result.state.revocations).toEqual([]);
		}
	});

	it('records structurally valid revoked grant offers and rejects later stale active offers', () => {
		let state = mustAttach(createRevocationState(), { auto: true, grant: { grantEpoch: 3 } }).state;
		const revokedOffer = attachActive(state, {
			auto: true,
			grant: { grantEpoch: 5, state: 'revoked' },
		});
		expect(revokedOffer.result.decision.ok).toBe(false);
		expect(revokedOffer.result.decision.code).toBe('grant_revoked');
		state = revokedOffer.result.state;
		expect(
			state.observedGrantEpochs.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch,
		).toBe(5);
		expect(state.revocations).toHaveLength(1);
		expect(state.revocations[0]).toMatchObject({
			accountId: ACCOUNT_A,
			spaceId: SPACE,
			grantEpoch: 5,
			reason: 'grant_revoked',
		});
		const stale = attachActive(state, {
			auto: true,
			grant: { grantEpoch: 4, capabilities: [...CAPS_ALL] },
		});
		expect(stale.result.decision.ok).toBe(false);
		expect(stale.result.decision.code).toBe('grant_revoked');
		expect(stale.result.state.active).toBeNull();
		expect(stale.result.state.revocations).toHaveLength(1);
		expect(stale.result.state.revocations[0]?.grantEpoch).toBe(5);
	});

	it('never records observed grant epochs from malformed grants with inflated grantEpoch', () => {
		let state = mustAttach(createRevocationState(), { auto: true, grant: { grantEpoch: 2 } }).state;
		const baseline = clone(state.observedGrantEpochs);
		expect(baseline.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch).toBe(2);
		const malformedFactories = [
			(fence: CanonicalSessionFence) => ({
				...makeGrant(fence, { grantEpoch: 999 }),
				capabilities: ['read_metadata', 42 as unknown as string],
			}),
			(fence: CanonicalSessionFence) => ({
				...makeGrant(fence, { grantEpoch: 999 }),
				sessionEpoch: 0,
			}),
			(fence: CanonicalSessionFence) => ({
				...makeGrant(fence, { grantEpoch: 999 }),
				expiresAtMs: 0,
			}),
			(fence: CanonicalSessionFence) => ({
				...makeGrant(fence, { grantEpoch: 999 }),
				accountId: '041',
			}),
		];
		for (let index = 0; index < malformedFactories.length; index++) {
			const candidateEpoch = state.lastEpoch + 1;
			const fence = makeFence({ sessionEpoch: candidateEpoch });
			const result = attachSession(state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
				sessionEpoch: candidateEpoch,
				grant: malformedFactories[index]!(fence),
				nowMs: T0,
			});
			expect(result.decision.ok, `malformed ${index}`).toBe(false);
			expect(result.decision.code, `malformed ${index}`).toBe('grant_invalid');
			expect(result.state.active, `malformed ${index}`).toBeNull();
			expect(result.state.observedGrantEpochs, `malformed ${index}`).toEqual(baseline);
			state = result.state;
		}
	});

	it('rejects duplicate scoped ids in restored state, including copies across classifications', () => {
		const { state, fence } = mustAttach(createRevocationState());
		const request = { fence, nowMs: T0 };
		const queued = enqueueTransfer(state, {
			...request, transferId: 't1', direction: 'download', relPath: 'f.txt',
		}).state;
		const written = writeCursor(queued, { ...request, cursor: 'c1' }).state;
		const cached = registerCopy(written, {
			...request, copyId: 'c1', classification: 'controlled_cache',
			localPath: 'f.txt', contentSha256: 'a'.repeat(64),
		}).state;
		const valid = registerCopy(cached, {
			...request, copyId: 'e1', classification: 'exported_local_copy', localPath: 'export.txt',
		}).state;
		expect(readScopedState(valid, request).allowed).toBe(true);
		for (const key of ['transfers', 'cursors', 'controlledCache', 'exportedCopies'] as const) {
			expect(valid[key]).toHaveLength(1);
			const duplicate = { ...valid, [key]: [...valid[key], ...valid[key]] };
			expect(readScopedState(duplicate, request).code, key).toBe('invalid_state');
		}
		const ambiguous = {
			...valid,
			exportedCopies: valid.exportedCopies.map((item) => ({ ...item, copyId: 'c1' })),
		};
		expect(readScopedState(ambiguous, request).code).toBe('invalid_state');
	});

	it('readState rejects revocation records beyond lastEpoch and duplicate identityKey entries', () => {
		const attached = mustAttach(createRevocationState(), { auto: true }).state;
		const fence = attached.active!.fence;
		const revoked = revokeGrant(attached, {
			sourceOrigin: ORIGIN,
			accountId: ACCOUNT_A,
			spaceId: SPACE,
		});
		expect(revoked.decision.ok).toBe(true);
		expect(revoked.state.revocations).toHaveLength(1);
		const record = revoked.state.revocations[0]!;
		const readRequest = { fence, operation: 'read', nowMs: T0 };

		const futureRevocationEpoch = {
			...revoked.state,
			revocations: revoked.state.revocations.map((entry) => ({
				...entry,
				revokedAtSessionEpoch: revoked.state.lastEpoch + 1,
			})),
		};
		expect(authorizeAccess(futureRevocationEpoch as RevocationState, readRequest).code).toBe(
			'invalid_state',
		);
		expect(
			readScopedState(futureRevocationEpoch as RevocationState, { fence, nowMs: T0 }).code,
		).toBe('invalid_state');
		expect(
			revokeGrant(futureRevocationEpoch as RevocationState, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			}).decision.code,
		).toBe('invalid_state');

		const duplicateIdentityEntries = {
			...revoked.state,
			revocations: [record, { ...record, grantEpoch: record.grantEpoch + 4 }],
		};
		expect(
			authorizeAccess(duplicateIdentityEntries as RevocationState, readRequest).code,
		).toBe('invalid_state');
		expect(
			readScopedState(duplicateIdentityEntries as RevocationState, { fence, nowMs: T0 }).code,
		).toBe('invalid_state');
		expect(
			revokeGrant(duplicateIdentityEntries as RevocationState, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			}).decision.code,
		).toBe('invalid_state');
		// The valid single-record state remains accepted.
		expect(
			revokeGrant(revoked.state, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			}).decision.ok,
		).toBe(true);
	});
});

// ── Wave 11J Astra P1 blocker regressions ──────────────────────────────────

describe('Wave 11J revocation P1 blocker regressions', () => {
	it('halts active transfers and clears authorization on invalid origin or identity attach', () => {
		let state = mustAttach(createRevocationState()).state;
		const activeFence = state.active!.fence;
		for (const [transferId, begin] of [
			['t-inflight', true],
			['t-queued', false],
		] as const) {
			state = enqueueTransfer(state, {
				fence: activeFence,
				transferId,
				direction: 'download',
				relPath: `docs/${transferId}.txt`,
				nowMs: T0,
			}).state;
			if (begin) {
				state = beginTransfer(state, { fence: activeFence, transferId, nowMs: T0 }).state;
			}
		}
		const invalidRequests = [
			{ sourceOrigin: 'ftp://invalid.example.test', accountId: ACCOUNT_A, spaceId: SPACE },
			{ sourceOrigin: ORIGIN, accountId: '041', spaceId: SPACE },
		];
		for (const invalid of invalidRequests) {
			const result = attachSession(state, { ...invalid, nowMs: T0 });
			expect(result.decision.ok).toBe(false);
			expect(result.decision.code).toBe('invalid_identity');
			expect(result.decision.previousFence).toEqual(activeFence);
			expect(result.decision.haltedTransferIds).toEqual(['t-inflight', 't-queued']);
			expect(result.state.active).toBeNull();
			for (const transferId of ['t-inflight', 't-queued']) {
				expect(result.state.transfers.find((transfer) => transfer.transferId === transferId)).toMatchObject({
					status: 'halted',
					haltedReason: 'account_switch',
				});
			}
			expect(
				authorizeAccess(result.state, { fence: activeFence, operation: 'transfer', nowMs: T0 }).allowed,
			).toBe(false);
		}
	});

	it('rejects an active offer at the revoked observation generation and accepts only a newer generation', () => {
		let state = mustAttach(createRevocationState(), { auto: true, grant: { grantEpoch: 3 } }).state;
		const revokedOffer = attachActive(state, {
			auto: true,
			grant: { grantEpoch: 5, state: 'revoked' },
		});
		expect(revokedOffer.result.decision.ok).toBe(false);
		expect(revokedOffer.result.decision.code).toBe('grant_revoked');
		state = revokedOffer.result.state;
		expect(state.revocations.find((record) => record.accountId === ACCOUNT_A)?.grantEpoch).toBe(5);

		const sameGeneration = attachActive(state, {
			auto: true,
			grant: { grantEpoch: 5, capabilities: [...CAPS_ALL] },
		});
		expect(sameGeneration.result.decision.ok).toBe(false);
		expect(sameGeneration.result.decision.code).toBe('grant_revoked');
		expect(sameGeneration.result.state.active).toBeNull();

		const newer = mustAttach(sameGeneration.result.state, {
			auto: true,
			grant: { grantEpoch: 6, capabilities: [...CAPS_ALL] },
		});
		expect(newer.state.active?.grant.grantEpoch).toBe(6);
	});

	it('rejects hydrating an active session whose epoch is below lastEpoch', () => {
		const attached = mustAttach(createRevocationState(), { auto: true });
		const fence = attached.fence;
		const superseded = { ...clone(attached.state), lastEpoch: attached.state.lastEpoch + 1 };

		const read = authorizeAccess(superseded as RevocationState, {
			fence,
			operation: 'read',
			nowMs: T0,
		});
		expect(read.allowed).toBe(false);
		expect(read.code).toBe('invalid_state');

		const receipt = applyReceipt(superseded as RevocationState, {
			fence,
			cursor: 'stale-session',
			nowMs: T0,
		});
		expect(receipt.decision.accepted).toBe(false);
		expect(receipt.decision.code).toBe('invalid_state');
		expect(authorizeAccess(attached.state, { fence, operation: 'read', nowMs: T0 }).allowed).toBe(true);
	});

	it('normalizes dot segments, repeated separators and parent segments in copy path collisions', () => {
		const sha = 'a'.repeat(64);
		let base = mustAttach(createRevocationState()).state;
		const fence = base.active!.fence;
		base = registerCopy(base, {
			fence,
			copyId: 'cache-target',
			classification: 'controlled_cache',
			localPath: 'dir/file.txt',
			contentSha256: sha,
			nowMs: T0,
		}).state;
		base = registerCopy(base, {
			fence,
			copyId: 'export-legacy',
			classification: 'exported_local_copy',
			localPath: 'other/file.txt',
			nowMs: T0,
		}).state;

		const legacyVariants = [
			'dir/./file.txt',
			'dir//file.txt',
			'dir\\file.txt',
			'dir\\.\\file.txt',
			'dir/Sub/../file.txt',
		];
		for (const variant of legacyVariants) {
			const hydrated = clone(base);
			hydrated.exportedCopies = hydrated.exportedCopies.map((item) =>
				item.copyId === 'export-legacy' ? { ...item, localPath: variant } : item,
			);
			const collision = registerCopy(hydrated, {
				fence,
				copyId: 'cache-new',
				classification: 'controlled_cache',
				localPath: 'dir/file.txt',
				contentSha256: sha,
				nowMs: T0,
			});
			expect(collision.decision.ok, variant).toBe(false);
			expect(collision.decision.code, variant).toBe('local_path_collision');

			const revoked = revokeGrant(hydrated, {
				sourceOrigin: ORIGIN,
				accountId: ACCOUNT_A,
				spaceId: SPACE,
			});
			expect(revoked.decision.ok, variant).toBe(true);
			expect(revoked.decision.purgeIntents, variant).toEqual([]);
			expect(
				revoked.decision.blockedPurges.find((report) => report.copyId === 'cache-target'),
				variant,
			).toMatchObject({
				action: 'manual_review',
				code: 'path_collision_exported_copy',
				pathPreserved: true,
			});
		}
	});

	it('keeps the original controlled cache path purgeable after attempted reassignment', () => {
		const { state, fence } = mustAttach(createRevocationState());
		const copy = {
			fence,
			copyId: 'c1',
			classification: 'controlled_cache',
			localPath: 'docs/secret.bin',
			contentSha256: 'a'.repeat(64),
			nowMs: T0,
		};
		const registered = registerCopy(state, copy);
		expect(registered.decision.ok).toBe(true);
		let current = registered.state;
		for (const localPath of ['docs/other.bin', null]) {
			const result = registerCopy(current, { ...copy, localPath });
			expect(result.decision).toMatchObject({ ok: false, code: 'local_path_collision' });
			expect(result.state.controlledCache).toMatchObject([{ localPath: copy.localPath }]);
			current = result.state;
		}
		const revoked = revokeGrant(current, fence);
		expect(revoked.decision.purgeIntents).toMatchObject([
			{ copyId: 'c1', localPath: copy.localPath, expectedContentSha256: copy.contentSha256 },
		]);
		const updated = registerCopy(registered.state, {
			...copy,
			localPath: 'DOCS/Secret.bin',
			contentSha256: 'b'.repeat(64),
		});
		expect(updated.decision.ok).toBe(true);
		expect(updated.state.controlledCache).toMatchObject([{ contentSha256: 'b'.repeat(64) }]);
	});

	it('refuses to overwrite an existing exported copy path with a different path', () => {
		let state = mustAttach(createRevocationState()).state;
		const fence = state.active!.fence;
		state = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/original.txt',
			nowMs: T0,
		}).state;
		const before = clone(state);

		const moved = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/moved.txt',
			nowMs: T0,
		});
		expect(moved.decision.ok).toBe(false);
		expect(moved.decision.code).toBe('local_path_collision');
		expect(moved.state).toEqual(before);

		const clearedPath = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: null,
			nowMs: T0,
		});
		expect(clearedPath.decision.ok).toBe(false);
		expect(clearedPath.state).toEqual(before);

		const cacheOverOriginal = registerCopy(state, {
			fence,
			copyId: 'cache-1',
			classification: 'controlled_cache',
			localPath: 'docs/original.txt',
			contentSha256: 'b'.repeat(64),
			nowMs: T0,
		});
		expect(cacheOverOriginal.decision.ok).toBe(false);
		expect(cacheOverOriginal.decision.code).toBe('local_path_collision');
		expect(cacheOverOriginal.state).toEqual(before);

		const samePath = registerCopy(state, {
			fence,
			copyId: 'export-1',
			classification: 'exported_local_copy',
			localPath: 'docs/original.txt',
			sizeBytes: 12,
			nowMs: T0,
		});
		expect(samePath.decision.ok).toBe(true);
		expect(samePath.state.exportedCopies).toHaveLength(1);
		expect(samePath.state.exportedCopies[0]?.localPath).toBe('docs/original.txt');
		expect(samePath.state.exportedCopies[0]?.sizeBytes).toBe(12);
	});
});
