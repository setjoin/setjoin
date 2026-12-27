// F17 synthetic contract. One trusted, in-memory instance per grant generation.
// No transport, ambient clock, persistent state or production signing keys.
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

export interface FileScope {
	readonly tenantId: string;
	readonly spaceId: string;
	readonly principalId: string;
	readonly appId: string;
	/** Fresh for each approval, credential replacement or ACL generation. */
	readonly grantId: string;
}

export type FileAction = 'list' | 'download' | 'write';
export type StopReason = 'revoked' | 'invalid-credential' | 'rate-limited';
type TokenKind = 'cursor' | 'delta';

export interface FileGrant extends FileScope {
	readonly status: 'active' | StopReason;
	readonly expiresAtMs: number;
	readonly permissions: readonly (FileAction | 'notify')[];
}

/** Fresh server-resolved object and effective rights for this principal. */
export interface FileTarget extends FileScope {
	readonly nodeId: string;
	readonly permissions: readonly FileAction[];
}

export interface FileSubscription extends FileScope {
	/** Unique per verification, including re-subscription. */
	readonly subscriptionId: string;
	readonly verified: boolean;
	readonly expiresAtMs: number;
	readonly signingKey: Uint8Array;
}

const skewMs = 5 * 60_000;
const tokenLifetimeMs = 15 * 60_000;
// ASCII kind, two safe integers, three separators and a 64-character tag.
const maxWireLength = 7 + 2 * 16 + 3 + 64;
const reconcile = Object.freeze({ ok: true, action: 'reconcile' } as const);
const allowed = Object.freeze({ ok: true } as const);

type Refusal = StopReason | 'expired' | 'scope' | 'forbidden' | 'invalid-token'
	| 'unverified' | 'unsubscribed' | 'invalid-notice' | 'skew' | 'replay';

function refuse(reason: Refusal) {
	return Object.freeze({ ok: false, reason } as const);
}

function validId(value: string): boolean {
	return typeof value === 'string' && value.length <= 128 && /^[A-Za-z0-9_-]+$/.test(value);
}

function validNumber(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function copyKey(key: Uint8Array): Uint8Array | null {
	return key instanceof Uint8Array && key.length === 32 ? new Uint8Array(key) : null;
}

function sign(key: Uint8Array, binding: string, message: string): string {
	return bytesToHex(hmac(sha256, key, utf8ToBytes(JSON.stringify([binding, message]))));
}

// Both inputs are fixed-width hex. Always examine the entire tag.
function matches(expected: string, supplied: string): boolean {
	let difference = 0;
	for (let i = 0; i < 64; i++) difference |= expected.charCodeAt(i) ^ supplied.charCodeAt(i);
	return difference === 0;
}

/** Only the trusted host holds this controller. Pass current time in Unix ms.
 *  Token issuance follows an authoritative page read. A notice never issues
 *  a position or grants access. Poll independently from the last confirmed delta.
 */
export function createFileApi(
	grant: FileGrant,
	tokenKey: Uint8Array,
	subscription?: FileSubscription | null,
) {
	const { tenantId, spaceId, principalId, appId, grantId, expiresAtMs } = grant;
	const ids = [tenantId, spaceId, principalId, appId, grantId];
	const permissions = new Set<FileAction | 'notify'>(Array.isArray(grant.permissions) ? grant.permissions : []);
	let stopped: StopReason | 'expired' | null = null;
	if (grant.status !== 'active' || !ids.every(validId) || !validNumber(expiresAtMs)) {
		stopped = grant.status === 'revoked' || grant.status === 'rate-limited'
			? grant.status : 'invalid-credential';
	}
	let pageKey = stopped ? null : copyKey(tokenKey);
	const pageBinding = stopped ? '' : JSON.stringify(['drive.page.v1', ...ids]);

	function sameScope(scope: FileScope): boolean {
		return scope?.tenantId === tenantId && scope.spaceId === spaceId &&
			scope.principalId === principalId && scope.appId === appId && scope.grantId === grantId;
	}

	const verified = !stopped && subscription?.verified === true && sameScope(subscription) &&
		validId(subscription.subscriptionId) && validNumber(subscription.expiresAtMs);
	let hookKey = verified ? copyKey(subscription.signingKey) : null;
	const hookBinding = verified ? JSON.stringify(['drive.hook.v1', ...ids, subscription.subscriptionId]) : '';
	const hookExpiry = verified ? subscription.expiresAtMs : 0;
	let unsubscribed = false;
	let lastSequence = 0;

	function invalidate(reason: StopReason | 'expired') {
		stopped ??= reason === 'revoked' || reason === 'rate-limited' || reason === 'expired'
			? reason : 'invalid-credential';
		pageKey = null;
		unsubscribe();
	}

	function unsubscribe() {
		unsubscribed = true;
		hookKey = null;
	}

	function checkScope(scope: FileScope, nowMs: number) {
		if (stopped) return refuse(stopped);
		if (!validNumber(nowMs)) return refuse('invalid-credential');
		if (nowMs >= expiresAtMs) {
			invalidate('expired');
			return refuse('expired');
		}
		return sameScope(scope) ? allowed : refuse('scope');
	}

	function authorize(action: FileAction, target: FileTarget, nowMs: number) {
		const access = checkScope(target, nowMs);
		if (!access.ok) return access;
		if ((action !== 'list' && action !== 'download' && action !== 'write') ||
			!validId(target.nodeId) || !permissions.has(action) ||
			!Array.isArray(target.permissions) || !target.permissions.includes(action)) {
			return refuse('forbidden');
		}
		return allowed;
	}

	function issueToken(kind: TokenKind, target: FileTarget, position: number, nowMs: number) {
		const access = authorize('list', target, nowMs);
		if (!access.ok) return access;
		if (!pageKey || (kind !== 'cursor' && kind !== 'delta') || !validNumber(position)) {
			return refuse('invalid-token');
		}
		const expiry = Math.min(expiresAtMs, nowMs + tokenLifetimeMs);
		const data = [kind, position, expiry].join('.');
		const tag = sign(pageKey, pageBinding, target.nodeId + '.' + data);
		return Object.freeze({ ok: true, token: data + '.' + tag } as const);
	}

	function resume(kind: TokenKind, target: FileTarget, token: unknown, nowMs: number) {
		const access = authorize('list', target, nowMs);
		if (!access.ok) return access;
		const parts = typeof token === 'string' && token.length <= maxWireLength
			? /^(cursor|delta)\.(0|[1-9]\d{0,15})\.([1-9]\d{0,15})\.([a-f0-9]{64})$/.exec(token) : null;
		if (!pageKey || !parts || parts[1] !== kind) return refuse('invalid-token');
		const position = Number(parts[2]);
		const expiry = Number(parts[3]);
		const data = [kind, position, expiry].join('.');
		if (!validNumber(position) || !validNumber(expiry) || nowMs >= expiry || expiry > expiresAtMs ||
			!matches(sign(pageKey, pageBinding, target.nodeId + '.' + data), parts[4])) {
			return refuse('invalid-token');
		}
		return Object.freeze({ ok: true, position } as const);
	}

	function checkHook(scope: FileScope, nowMs: number) {
		const access = checkScope(scope, nowMs);
		if (!access.ok) return access;
		if (unsubscribed) return refuse('unsubscribed');
		if (nowMs >= hookExpiry) hookKey = null;
		if (!hookKey) return refuse('unverified');
		if (!permissions.has('list') || !permissions.has('notify')) return refuse('forbidden');
		return Object.freeze({ ok: true, key: hookKey } as const);
	}

	// Construct the complete wire payload from two bounded integers. No file
	// metadata, identifiers, credentials, source body or extension fields.
	function signNotice(scope: FileScope, sequence: number, nowMs: number) {
		const access = checkHook(scope, nowMs);
		if (!access.ok) return access;
		if (!validNumber(sequence) || sequence === 0) return refuse('invalid-notice');
		const data = ['changed', sequence, nowMs].join('.');
		const notice = data + '.' + sign(access.key, hookBinding, data);
		return Object.freeze({ ok: true, notice } as const);
	}

	// One high-water mark per subscription. Gaps and reordering are safe
	// because even the newest hint only requests an authoritative read.
	function receiveNotice(scope: FileScope, notice: unknown, nowMs: number) {
		const access = checkHook(scope, nowMs);
		if (!access.ok) return access;
		const parts = typeof notice === 'string' && notice.length <= maxWireLength
			? /^changed\.([1-9]\d{0,15})\.(0|[1-9]\d{0,15})\.([a-f0-9]{64})$/.exec(notice) : null;
		if (!parts) return refuse('invalid-notice');
		const sequence = Number(parts[1]);
		const timestamp = Number(parts[2]);
		const data = ['changed', sequence, timestamp].join('.');
		if (!validNumber(sequence) || !validNumber(timestamp) || timestamp >= hookExpiry ||
			timestamp >= expiresAtMs || !matches(sign(access.key, hookBinding, data), parts[3])) {
			return refuse('invalid-notice');
		}
		if (Math.abs(nowMs - timestamp) > skewMs) return refuse('skew');
		if (sequence <= lastSequence) return refuse('replay');
		lastSequence = sequence;
		return reconcile;
	}

	return Object.freeze({ authorize, issueToken, resume, signNotice, receiveNotice, unsubscribe, invalidate });
}
