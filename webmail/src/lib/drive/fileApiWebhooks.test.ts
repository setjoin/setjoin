// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	createFileApi,
	type FileAction,
	type FileGrant,
	type FileSubscription,
	type FileTarget,
} from './fileApiWebhooks';

const now = Date.parse('2024-06-15T12:00:00Z');
const minute = 60_000;
const scope = {
	tenantId: 'tenant-a', spaceId: 'space-a', principalId: 'user-a',
	appId: 'app-a', grantId: 'grant-a',
};
const actions: readonly FileAction[] = ['list', 'download', 'write'];
const grant: FileGrant = {
	...scope, permissions: [...actions, 'notify'], status: 'active', expiresAtMs: now + 60 * minute,
};
const target: FileTarget = { ...scope, nodeId: 'node-a', permissions: actions };
const tokenKey = new Uint8Array(32).fill(17);
const subscription: FileSubscription = {
	...scope, subscriptionId: 'sub-a', verified: true,
	expiresAtMs: now + 30 * minute, signingKey: new Uint8Array(32).fill(23),
};

function setup() {
	return createFileApi(grant, tokenKey, subscription);
}

function success<R extends { readonly ok: true } | { readonly ok: false; readonly reason: string }>(result: R): Extract<R, { readonly ok: true }> {
	expect(Object.isFrozen(result)).toBe(true);
	if (!result.ok) throw new Error(result.reason);
	return result as Extract<R, { readonly ok: true }>;
}

describe('controlled file operations', () => {
	it.each(actions)('requires both the application and object to allow %s independently', (action) => {
		const limited = createFileApi({ ...grant, permissions: [action] }, tokenKey);
		const full = setup();
		for (const request of actions) {
			expect(limited.authorize(request, target, now).ok).toBe(request === action);
			expect(full.authorize(request, { ...target, permissions: [action] }, now).ok).toBe(request === action);
		}
	});

	it.each(['tenantId', 'spaceId', 'principalId', 'appId', 'grantId'] as const)(
		'isolates %s even for identical node ids and shared synthetic keys', (field) => {
			const api = setup();
			const foreign = { ...scope, [field]: 'other' };
			const object = { ...target, ...foreign };
			const other = createFileApi({ ...grant, ...foreign }, tokenKey, { ...subscription, ...foreign });
			for (const action of actions) {
				expect(api.authorize(action, object, now)).toEqual({ ok: false, reason: 'scope' });
			}
			for (const kind of ['cursor', 'delta'] as const) {
				const { token } = success(api.issueToken(kind, target, 7, now));
				expect(api.issueToken(kind, object, 7, now).ok).toBe(false);
				expect(api.resume(kind, object, token, now).ok).toBe(false);
				expect(other.resume(kind, object, token, now).ok).toBe(false);
			}
			const { notice } = success(api.signNotice(scope, 1, now));
			expect(api.signNotice(foreign, 1, now).ok).toBe(false);
			expect(api.receiveNotice(foreign, notice, now).ok).toBe(false);
			expect(other.receiveNotice(foreign, notice, now).ok).toBe(false);
			const wrongSubscription = createFileApi(grant, tokenKey, { ...subscription, ...foreign });
			expect(wrongSubscription.signNotice(scope, 1, now).ok).toBe(false);
			expect(wrongSubscription.receiveNotice(scope, notice, now).ok).toBe(false);
		},
	);

	it.each(['revoked', 'invalid-credential', 'rate-limited'] as const)(
		'stops all operations on %s, including previously signed data', (status) => {
			const api = setup();
			const { token } = success(api.issueToken('delta', target, 3, now));
			const { notice } = success(api.signNotice(scope, 1, now));
			api.invalidate(status);
			for (const blocked of [api, createFileApi({ ...grant, status }, tokenKey, subscription)]) {
				const denial = { ok: false, reason: status };
				for (const action of actions) expect(blocked.authorize(action, target, now)).toEqual(denial);
				expect(blocked.issueToken('cursor', target, 0, now)).toEqual(denial);
				expect(blocked.resume('delta', target, token, now)).toEqual(denial);
				expect(blocked.receiveNotice(scope, notice, now)).toEqual(denial);
				expect(blocked.signNotice(scope, 2, now + minute)).toEqual(denial);
			}
		},
	);

	it('rejects malformed scope, invalid time and expired credentials without revival', () => {
		const invalid = { ...grant, tenantId: '' };
		const api = createFileApi(invalid, tokenKey);
		expect(api.authorize('write', { ...target, tenantId: '' }, now).ok).toBe(false);
		const live = setup();
		expect(live.authorize('list', target, NaN).ok).toBe(false);
		expect(live.authorize('download', target, grant.expiresAtMs)).toEqual({ ok: false, reason: 'expired' });
		expect(live.authorize('download', target, now).ok).toBe(false);
	});

	it('snapshots approval, rights and keys without retaining mutable caller data', () => {
		const permissions: FileAction[] = ['list'];
		const pending = { ...subscription, verified: false };
		const restricted = createFileApi({ ...grant, permissions }, tokenKey);
		const unverified = createFileApi(grant, tokenKey, pending);
		permissions.push('write');
		pending.verified = true;
		expect(restricted.authorize('write', target, now).ok).toBe(false);
		expect(unverified.signNotice(scope, 1, now).ok).toBe(false);

		const signingKey = subscription.signingKey.slice();
		const api = createFileApi(grant, tokenKey, { ...subscription, signingKey });
		signingKey.fill(0);
		expect(api.signNotice(scope, 1, now)).toEqual(setup().signNotice(scope, 1, now));
	});
});

describe('scoped page and delta tokens', () => {
	it.each(['cursor', 'delta'] as const)('binds %s to its purpose, node, position, expiry and key', (kind) => {
		const api = setup();
		const { token } = success(api.issueToken(kind, target, 42, now));
		expect(api.resume(kind, target, token, now + minute)).toEqual({ ok: true, position: 42 });
		const other = kind === 'cursor' ? 'delta' : 'cursor';
		expect(api.resume(other, target, token, now).ok).toBe(false);
		expect(api.resume(kind, { ...target, nodeId: 'node-b' }, token, now).ok).toBe(false);
		expect(api.resume(kind, { ...target, permissions: ['download'] }, token, now).ok).toBe(false);
		expect(api.resume(kind, target, token, now + 15 * minute).ok).toBe(false);
		expect(createFileApi(grant, subscription.signingKey).resume(kind, target, token, now).ok).toBe(false);
		for (const bad of [
			token.replace('.42.', '.43.'), token.replace('.42.', '.042.'),
			token.replace(String(now + 15 * minute), String(now + 16 * minute)),
			token + '\n', token.repeat(100), null, { token },
		]) {
			expect(api.resume(kind, target, bad, now)).toEqual({ ok: false, reason: 'invalid-token' });
		}
	});

	it('requires list permission, safe positions and a usable token key', () => {
		const write = createFileApi({ ...grant, permissions: ['write'] }, tokenKey);
		expect(write.issueToken('delta', target, 0, now).ok).toBe(false);
		expect(createFileApi(grant, new Uint8Array()).issueToken('cursor', target, 0, now).ok).toBe(false);
		for (const invalid of [-1, 0.5, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(setup().issueToken('cursor', target, invalid, now).ok).toBe(false);
		}
	});
});

describe('change notifications', () => {
	it('only requests reconciliation, including after missed notifications and reordering', () => {
		const api = setup();
		const { token } = success(api.issueToken('delta', target, 0, now));
		const { notice: first } = success(api.signNotice(scope, 1, now));
		const { notice: newest } = success(api.signNotice(scope, 9, now));
		// Polling still works with no deliveries. A hint cannot advance this position.
		expect(api.resume('delta', target, token, now)).toEqual({ ok: true, position: 0 });
		expect(api.receiveNotice(scope, newest, now)).toEqual({ ok: true, action: 'reconcile' });
		const retry = success(api.signNotice(scope, 9, now + 1));
		for (const duplicate of [newest, first, retry.notice]) {
			expect(api.receiveNotice(scope, duplicate, now + 1)).toEqual({ ok: false, reason: 'replay' });
		}
		expect(api.resume('delta', target, token, now + minute)).toEqual({ ok: true, position: 0 });
	});

	it('authenticates the entire message before consuming sequence numbers', () => {
		const api = setup();
		const { notice } = success(api.signNotice(scope, 8, now));
		const otherKey = createFileApi(grant, tokenKey, { ...subscription, signingKey: tokenKey });
		const otherSub = createFileApi(grant, tokenKey, { ...subscription, subscriptionId: 'sub-b' });
		for (const bad of [
			notice.replace('.8.', '.99.'), notice.replace(String(now), String(now - 1)),
			notice.replace('changed', 'deleted'), notice.slice(0, -1),
			success(otherKey.signNotice(scope, 8, now)).notice,
			success(otherSub.signNotice(scope, 8, now)).notice,
		]) {
			expect(api.receiveNotice(scope, bad, now)).toEqual({ ok: false, reason: 'invalid-notice' });
		}
		expect(api.receiveNotice(scope, notice, now).ok).toBe(true);
	});

	it.each([-1, 1])('checks both sides of the clock window (direction %i)', (direction) => {
		const api = setup();
		const { notice } = success(api.signNotice(scope, 1, now));
		const edge = now + direction * 5 * minute;
		expect(api.receiveNotice(scope, notice, edge + direction)).toEqual({ ok: false, reason: 'skew' });
		expect(api.receiveNotice(scope, notice, edge).ok).toBe(true);
	});

	it('requires a verified, live subscription, signing key and both list and notify grants', () => {
		const { notice } = success(setup().signNotice(scope, 1, now));
		for (const sub of [
			null, { ...subscription, verified: false }, { ...subscription, expiresAtMs: now },
			{ ...subscription, signingKey: new Uint8Array(0) }, { ...subscription, subscriptionId: '' },
		]) {
			const api = createFileApi(grant, tokenKey, sub);
			expect(api.signNotice(scope, 1, now)).toEqual({ ok: false, reason: 'unverified' });
			expect(api.receiveNotice(scope, notice, now)).toEqual({ ok: false, reason: 'unverified' });
		}
		for (const permissions of [['list'], ['notify']] as const) {
			const api = createFileApi({ ...grant, permissions }, tokenKey, subscription);
			expect(api.signNotice(scope, 1, now).ok).toBe(false);
			expect(api.receiveNotice(scope, notice, now).ok).toBe(false);
		}
	});

	it('stops queued and new notifications on unsubscribe while independent polling survives', () => {
		const api = setup();
		const { notice } = success(api.signNotice(scope, 1, now));
		const { token } = success(api.issueToken('delta', target, 2, now));
		api.unsubscribe();
		expect(api.receiveNotice(scope, notice, now)).toEqual({ ok: false, reason: 'unsubscribed' });
		expect(api.signNotice(scope, 2, now)).toEqual({ ok: false, reason: 'unsubscribed' });
		expect(api.resume('delta', target, token, now)).toEqual({ ok: true, position: 2 });
	});

	it('bounds the wire format and never serializes file details, extra fields or rejected input', () => {
		const api = setup();
		const event = {
			...scope, body: 'private text'.repeat(1000), fileName: 'private.txt', secret: 'private-key',
			downloadUrl: 'https://example.test/private', token: 'private-credential',
		};
		const signed = success(api.signNotice(event, Number.MAX_SAFE_INTEGER, now));
		expect(signed).toEqual(api.signNotice(scope, Number.MAX_SAFE_INTEGER, now));
		expect(signed.notice).toMatch(/^changed\.\d{1,16}\.\d{1,16}\.[a-f0-9]{64}$/);
		expect(signed.notice.length).toBeLessThanOrEqual(106);
		for (const bad of [event, signed.notice + event.secret, event.body, null]) {
			const refusal = api.receiveNotice(scope, bad, now);
			expect(Object.isFrozen(refusal)).toBe(true);
			expect(refusal).toEqual({ ok: false, reason: 'invalid-notice' });
		}
		expect(api.receiveNotice(scope, signed.notice, now)).toEqual({ ok: true, action: 'reconcile' });
	});
});
