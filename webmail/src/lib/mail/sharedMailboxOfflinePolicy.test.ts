import { describe, expect, it } from 'vitest';
import {
	evaluateSharedMailboxOfflinePolicy, sharedMailboxCacheKey,
	type SharedMailboxOfflineGrant, type SharedMailboxOfflineInput, type SharedMailboxScope
} from './sharedMailboxOfflinePolicy';

const verifiedAtMs = Date.parse('2024-06-15T08:00:00Z');
const minute = 60_000;
const scope: SharedMailboxScope = Object.freeze({
	tenantId: 'tenant:a', deviceId: 'device', userId: 7,
	primaryMailboxId: '11', mailboxId: '22', content: 'metadata'
});
const grant: SharedMailboxOfflineGrant = Object.freeze({
	scope, tenantOptIn: true, mailboxOptIn: true, offlineApproval: 'approved',
	delegateGrants: Object.freeze(['read']), verifiedAtMs,
	expiresAtMs: verifiedAtMs + 60 * minute, ttlMs: 15 * minute
});

function inventory(owner: SharedMailboxScope, copies: number) {
	const key = sharedMailboxCacheKey(owner);
	if (key === null) throw new Error('Invalid fixture scope');
	return Object.freeze({ key, copies });
}

const cache = inventory(scope, 3);
function decide(overrides: Partial<SharedMailboxOfflineInput> = {}) {
	return evaluateSharedMailboxOfflinePolicy({
		scope, grant, cache, nowMs: verifiedAtMs + 5 * minute,
		authority: 'offline', remoteWipe: false, ...overrides
	});
}

describe('controlled shared mailbox offline reads (#1015)', () => {
	it('reports the bounded offline window and observed copies without authorizing replay', () => {
		const result = decide();
		expect(result).toEqual({
			mode: 'offline-read', reason: 'allowed', cacheKey: cache.key, cacheAction: 'retain',
			localCopies: 3, reconnectByMs: verifiedAtMs + 15 * minute, remainingMs: 10 * minute,
			pendingActions: 'require-reauthorization'
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(decide({ cache: null }).localCopies).toBe(0);
	});

	for (const [reason, change] of [
		['tenant-disabled', { tenantOptIn: false }],
		['mailbox-disabled', { mailboxOptIn: false }],
		['offline-unapproved', { offlineApproval: 'pending' }],
		['offline-unapproved', { offlineApproval: 'denied' }],
		['revoked', { offlineApproval: 'revoked' }],
		['no-read-grant', { delegateGrants: [] }],
		['no-read-grant', { delegateGrants: ['send_as', 'send_on_behalf'] }],
		['no-read-grant', { delegateGrants: ['read', 'unknown'] }],
		['no-read-grant', { delegateGrants: ['read', 'read'] }]
	] as const) {
		it('refuses offline reads for ' + JSON.stringify(change), () => {
			expect(decide({ grant: { ...grant, ...change } })).toMatchObject({
				mode: 'online-only', reason, cacheAction: 'evict', localCopies: 3, remainingMs: 0
			});
		});
	}

	it('uses the earlier grant expiry even with full access and never slides the TTL', () => {
		const expiry = verifiedAtMs + 6 * minute;
		const shorter = { ...grant, delegateGrants: ['full_access'], expiresAtMs: expiry };
		for (const lease of [shorter, grant]) {
			const end = lease === shorter ? expiry : verifiedAtMs + 15 * minute;
			expect(decide({ grant: lease, nowMs: end - 1 })).toMatchObject({
				mode: 'offline-read', reconnectByMs: end, remainingMs: 1
			});
			expect(decide({ grant: lease, nowMs: end })).toMatchObject({
				mode: 'online-only', reason: 'expired', cacheAction: 'evict', remainingMs: 0
			});
		}
	});

	it('rejects future verification, malformed times, nonpositive TTL and overflow', () => {
		for (const change of [
			{ verifiedAtMs: verifiedAtMs + 10 * minute }, { expiresAtMs: NaN },
			{ ttlMs: 0 }, { ttlMs: -1 }, { ttlMs: 0.5 }, { ttlMs: Number.MAX_SAFE_INTEGER }
		]) {
			expect(decide({ grant: { ...grant, ...change } }).reason).toBe('invalid-window');
		}
		expect(decide({ nowMs: Infinity }).reason).toBe('invalid-window');
	});

	it('never reads or reports a neighboring cache, even with a matching foreign grant', () => {
		for (const change of [
			{ tenantId: 'tenant:b' }, { deviceId: 'other' }, { userId: 8 },
			{ primaryMailboxId: '12' }, { mailboxId: '23' }, { content: 'body' }, { content: 'attachment' },
			{ tenantId: 'tenant', deviceId: 'a:device' }
		] as const) {
			const other = { ...scope, ...change };
			const foreign = inventory(other, 42);
			expect(foreign.key).not.toBe(cache.key);
			expect(decide({ cache: foreign })).toMatchObject({
				mode: 'online-only', reason: 'cache-mismatch', cacheAction: 'none', localCopies: null
			});
			expect(decide({ cache: foreign, grant: { ...grant, scope: other } })).toMatchObject({
				mode: 'online-only', reason: 'grant-mismatch', cacheAction: 'none',
				localCopies: null, cacheKey: cache.key
			});
			expect(decide({ remoteWipe: true, cache: foreign })).toMatchObject({
				reason: 'remote-wipe', cacheAction: 'evict', cacheKey: cache.key, localCopies: null
			});
		}
	});

	it('rejects personal, empty and noncanonical identities without targeting a cache', () => {
		for (const change of [
			{ tenantId: ' ' }, { deviceId: '' }, { userId: 0 }, { mailboxId: '11' },
			{ mailboxId: '022' }, { primaryMailboxId: '0' }, { mailboxId: '9223372036854775808' }
		]) {
			expect(decide({ scope: { ...scope, ...change } })).toMatchObject({
				reason: 'invalid-scope', cacheKey: null, localCopies: null, cacheAction: 'none'
			});
		}
		expect(decide({ cache: inventory(scope, -1) }).reason).toBe('invalid-inventory');
	});

	it('hides stale reads throughout reconnect and leaves every action subject to a fresh check', () => {
		expect(decide({ authority: 'revalidating' })).toMatchObject({
			mode: 'online-only', cacheAction: 'retain', localCopies: 3, remainingMs: 0
		});
		expect(decide({ authority: 'revalidating', nowMs: verifiedAtMs + grant.ttlMs }).reason).toBe('expired');
		expect(decide({ authority: 'verified', grant: null }).reason).toBe('missing-grant');
		expect(decide({ authority: 'verified', grant: { ...grant, delegateGrants: ['send_as'] } })
			.reason).toBe('no-read-grant');
		expect(decide({ authority: 'verified' })).toMatchObject({
			mode: 'offline-read', pendingActions: 'require-reauthorization'
		});
	});

	it('refuses a still-live snapshot on revocation, lost authority or wipe until cleanup is observed', () => {
		for (const [change, reason] of [
			[{ authority: 'revoked' }, 'revoked'],
			[{ authority: 'unknown' }, 'unverified'],
			[{ remoteWipe: true }, 'remote-wipe']
		] as const) {
			const result = decide(change);
			expect(Object.isFrozen(result)).toBe(true);
			expect(result).toMatchObject({
				mode: 'online-only', reason, cacheKey: cache.key, cacheAction: 'evict',
				localCopies: 3, remainingMs: 0, pendingActions: 'require-reauthorization'
			});
			expect(decide({ ...change, cache: null })).toMatchObject({
				mode: 'online-only', reason, localCopies: 0, cacheAction: 'none'
			});
		}
	});
});
