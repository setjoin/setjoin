import type { OfflineApprovalState } from '../offline/caps';

/** Synthetic projection for one class of shared mail. The caller supplies the
 * active identity independently of both the server grant and local inventory. */
export type SharedMailboxScope = Readonly<{
	tenantId: string;
	deviceId: string;
	userId: number;
	primaryMailboxId: string;
	mailboxId: string;
	content: 'metadata' | 'body' | 'attachment';
}>;

export type SharedMailboxOfflineGrant = Readonly<{
	scope: SharedMailboxScope;
	tenantOptIn: boolean;
	mailboxOptIn: boolean;
	/** Independent of the personal mailbox's device approval. */
	offlineApproval: OfflineApprovalState;
	delegateGrants: readonly string[];
	verifiedAtMs: number;
	expiresAtMs: number;
	ttlMs: number;
}>;

export type SharedMailboxOfflineInput = Readonly<{
	scope: SharedMailboxScope;
	grant: SharedMailboxOfflineGrant | null;
	cache: Readonly<{ key: string; copies: number }> | null;
	nowMs: number;
	remoteWipe: boolean;
	/** Only an uninterrupted offline lease can use the last verified snapshot.
	 * Reconnect invalidates it until fresh discovery confirms the grant. */
	authority: 'offline' | 'revalidating' | 'verified' | 'revoked' | 'unknown';
}>;

type Refusal =
	| 'invalid-scope' | 'cache-mismatch' | 'invalid-inventory'
	| 'remote-wipe' | 'revoked' | 'unverified' | 'revalidating'
	| 'missing-grant' | 'grant-mismatch' | 'tenant-disabled' | 'mailbox-disabled'
	| 'offline-unapproved' | 'no-read-grant' | 'invalid-window' | 'expired';

export type SharedMailboxOfflineDecision = Readonly<{
	mode: 'online-only' | 'offline-read';
	reason: Refusal | 'allowed';
	cacheKey: string | null;
	cacheAction: 'retain' | 'evict' | 'none';
	/** Observed before cleanup. Null means the inventory cannot be trusted. */
	localCopies: number | null;
	reconnectByMs: number | null;
	remainingMs: number;
	pendingActions: 'require-reauthorization';
}>;

function validMailbox(id: string): boolean {
	return typeof id === 'string' && id.length <= 19 && /^[1-9][0-9]*$/.test(id) &&
		BigInt(id) <= 9223372036854775807n;
}

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id.trim() === id;
}

/** Tuple encoding keeps opaque IDs distinct even when they contain separators. */
export function sharedMailboxCacheKey(scope: SharedMailboxScope): string | null {
	if (!scope || !validId(scope.tenantId) || !validId(scope.deviceId) ||
		!Number.isSafeInteger(scope.userId) || scope.userId <= 0 ||
		!validMailbox(scope.primaryMailboxId) || !validMailbox(scope.mailboxId) ||
		scope.primaryMailboxId === scope.mailboxId ||
		!['metadata', 'body', 'attachment'].includes(scope.content)) return null;
	return JSON.stringify(['shared-mail', scope.tenantId, scope.deviceId, scope.userId,
		scope.primaryMailboxId, scope.mailboxId, scope.content]);
}

function hasReadGrant(grants: readonly string[]): boolean {
	if (!Array.isArray(grants) || grants.length > 4) return false;
	const seen = new Set<string>();
	for (const right of grants) {
		if (right !== 'read' && right !== 'full_access' && right !== 'send_as' && right !== 'send_on_behalf') return false;
		if (seen.has(right)) return false;
		seen.add(right);
	}
	return seen.has('read') || seen.has('full_access');
}

export function evaluateSharedMailboxOfflinePolicy(input: SharedMailboxOfflineInput): SharedMailboxOfflineDecision {
	const { scope, grant, cache, nowMs, authority } = input;
	const cacheKey = sharedMailboxCacheKey(scope);
	const localCopies = cache === null ? 0 :
		cacheKey !== null && cache?.key === cacheKey && Number.isSafeInteger(cache.copies) && cache.copies >= 0
			? cache.copies : null;
	const base = { cacheKey, localCopies, pendingActions: 'require-reauthorization' } as const;
	function deny(reason: Refusal, action: 'retain' | 'evict' | 'none' = 'evict'): SharedMailboxOfflineDecision {
		return Object.freeze({
			...base, mode: 'online-only', reason, reconnectByMs: null, remainingMs: 0,
			cacheAction: cacheKey === null || localCopies === 0 ? 'none' : action
		});
	}

	if (cacheKey === null) return deny('invalid-scope');
	// Even on a bad inventory response, eviction only ever names the active key.
	if (input.remoteWipe === true) return deny('remote-wipe');
	if (authority === 'revoked') return deny('revoked');
	if (input.remoteWipe !== false || (authority !== 'offline' && authority !== 'verified' &&
		authority !== 'revalidating')) return deny('unverified');
	if (!grant) return deny('missing-grant');
	if (sharedMailboxCacheKey(grant.scope) !== cacheKey) return deny('grant-mismatch', 'none');
	if (grant.offlineApproval === 'revoked') return deny('revoked');
	if (grant.tenantOptIn !== true) return deny('tenant-disabled');
	if (grant.mailboxOptIn !== true) return deny('mailbox-disabled');
	if (grant.offlineApproval !== 'approved') return deny('offline-unapproved');
	if (!hasReadGrant(grant.delegateGrants)) return deny('no-read-grant');

	// Reading the cache never renews its revocation window.
	const { verifiedAtMs, expiresAtMs, ttlMs } = grant;
	if (!Number.isSafeInteger(nowMs) || !Number.isSafeInteger(verifiedAtMs) || verifiedAtMs < 0 ||
		nowMs < verifiedAtMs || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= verifiedAtMs ||
		!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || !Number.isSafeInteger(verifiedAtMs + ttlMs)) {
		return deny('invalid-window');
	}
	const reconnectByMs = Math.min(expiresAtMs, verifiedAtMs + ttlMs);
	if (nowMs >= reconnectByMs) return deny('expired');
	if (cache !== null && cache?.key !== cacheKey) return deny('cache-mismatch', 'none');
	if (localCopies === null) return deny('invalid-inventory');
	if (authority === 'revalidating') return deny('revalidating', 'retain');
	return Object.freeze({
		...base, mode: 'offline-read', reason: 'allowed', cacheAction: 'retain',
		reconnectByMs, remainingMs: reconnectByMs - nowMs
	});
}
