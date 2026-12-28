import {
	DEFAULT_RETRY_POLICY,
	parseRetryAfterMs,
} from '../../../../../webmail/src/lib/drive/sync/resume.js';
import { normalizeServerOrigin } from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';

/** Main supplies the authenticated identity of the selected Drive space. */
export interface DriveBinding {
	serverOrigin: string;
	accountId: number;
	spaceId: number;
}

export type DriveScope = 'list' | 'download' | 'write';

export interface DriveCredential extends DriveBinding {
	scopes: readonly DriveScope[];
	expiresAtMs: number;
	revoked: boolean;
}

/** V023 version-list fields and their local equivalents. Missing protection
 * evidence must never be interpreted as an unprotected version. */
export interface VersionRetention extends DriveBinding {
	id: number;
	deleteProtected?: boolean;
	legalHold?: boolean;
	wormLock?: boolean;
	legalHoldActive?: boolean;
	wormActive?: boolean;
	effectiveDeleteProtected?: boolean;
}

export type DriveCommand =
	| { kind: DriveScope }
	| { kind: 'delete' | 'purge'; versionId: number; version: VersionRetention | null };

type Stop = {
	kind: 'stop';
	reason: 'invalid-state' | 'revoked' | 'expired' | 'auth-required';
};
type Pause = { kind: 'pause'; retryAtMs: number };
export type DriveSyncState = { kind: 'ready' } | Pause | Stop;
export type DriveDecision =
	| { kind: 'allow' }
	| { kind: 'deny'; reason: 'missing-scope' | 'unknown-version' | 'retained' }
	| Pause
	| Stop;

function validTime(ms: number): boolean {
	return Number.isSafeInteger(ms) && ms >= 0;
}

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function validState(state: DriveSyncState): boolean {
	return (
		state?.kind === 'ready' ||
		state?.kind === 'stop' ||
		(state?.kind === 'pause' && validTime(state.retryAtMs))
	);
}

function matches(target: DriveBinding, observed: DriveBinding): boolean {
	return (
		!!target &&
		!!observed &&
		normalizeServerOrigin(target.serverOrigin) !== null &&
		target.serverOrigin === observed.serverOrigin &&
		validId(target.accountId) &&
		target.accountId === observed.accountId &&
		validId(target.spaceId) &&
		target.spaceId === observed.spaceId
	);
}

function explicitlyClear(local?: boolean, wire?: boolean): boolean {
	if (local === undefined) return wire === false;
	return local === false && (wire === undefined || wire === false);
}

function checkRetention(
	target: DriveBinding,
	versionId: number,
	version: VersionRetention | null,
): DriveDecision {
	if (!version || !matches(target, version) || !validId(versionId) || version.id !== versionId) {
		return { kind: 'deny', reason: 'unknown-version' };
	}
	// An aggregate false cannot override any individual protection.
	if (
		version.deleteProtected || version.legalHold || version.wormLock ||
		version.legalHoldActive || version.wormActive || version.effectiveDeleteProtected
	) {
		return { kind: 'deny', reason: 'retained' };
	}
	if (
		version.deleteProtected !== false ||
		!explicitlyClear(version.legalHold, version.legalHoldActive) ||
		!explicitlyClear(version.wormLock, version.wormActive) ||
		(version.effectiveDeleteProtected !== undefined && version.effectiveDeleteProtected !== false)
	) {
		return { kind: 'deny', reason: 'unknown-version' };
	}
	return { kind: 'allow' };
}

/** Keep the returned state per credential across polls and wakeups. A late
 * success cannot clear an auth stop or shorten another request's cooldown.
 * DriveHttp still handles the outcome of the individual operation. */
export function recordDriveResponse(
	state: DriveSyncState,
	response: Pick<Response, 'status' | 'headers'>,
	nowMs: number,
): DriveSyncState {
	if (state?.kind === 'stop') return state;
	if (
		!validState(state) || !validTime(nowMs) || !response ||
		!Number.isInteger(response.status) || response.status < 100 || response.status > 599
	) {
		return { kind: 'stop', reason: 'invalid-state' };
	}
	if (response.status === 401 || response.status === 403) {
		return { kind: 'stop', reason: 'auth-required' };
	}
	if (response.status !== 429) return state;
	if (typeof response.headers?.get !== 'function') return { kind: 'stop', reason: 'invalid-state' };

	const retryAfter = response.headers.get('Retry-After');
	const delay = parseRetryAfterMs(retryAfter, nowMs);
	// Never substitute a short fallback for an unrepresentably long delay.
	if (delay === null && retryAfter !== null && /^\d+$/.test(retryAfter.trim())) {
		return { kind: 'stop', reason: 'invalid-state' };
	}
	const retryAtMs = Math.max(
		state.kind === 'pause' ? state.retryAtMs : 0,
		nowMs + Math.max(DEFAULT_RETRY_POLICY.baseDelayMs, delay ?? 0),
	);
	if (!validTime(retryAtMs)) return { kind: 'stop', reason: 'invalid-state' };
	return { kind: 'pause', retryAtMs };
}

/** Recheck before each Controlled API operation. Delete and purge target a
 * specific version. They never authorize or prevent FolderMirror.revoke,
 * which separately removes clean managed plaintext and quarantines dirty
 * copies after confirmed access loss. A sync stop alone proves no such loss. */
export function checkDriveCommand(
	target: DriveBinding,
	credential: DriveCredential | null,
	state: DriveSyncState,
	command: DriveCommand,
	nowMs: number,
): DriveDecision {
	if (
		!credential || !matches(target, credential) || !validState(state) || !validTime(nowMs) ||
		!validTime(credential.expiresAtMs) || typeof credential.revoked !== 'boolean'
	) {
		return { kind: 'stop', reason: 'invalid-state' };
	}
	if (credential.revoked) return { kind: 'stop', reason: 'revoked' };
	if (nowMs >= credential.expiresAtMs) return { kind: 'stop', reason: 'expired' };
	if (state.kind === 'stop') return state;
	if (state.kind === 'pause' && nowMs < state.retryAtMs) return state;

	const scopes = credential.scopes;
	if (!Array.isArray(scopes)) return { kind: 'stop', reason: 'invalid-state' };
	switch (command?.kind) {
		case 'list':
		case 'download':
		case 'write':
			return scopes.includes(command.kind)
				? { kind: 'allow' }
				: { kind: 'deny', reason: 'missing-scope' };
		case 'delete':
		case 'purge':
			if (!scopes.includes('write')) return { kind: 'deny', reason: 'missing-scope' };
			return checkRetention(target, command.versionId, command.version);
		default:
			return { kind: 'stop', reason: 'invalid-state' };
	}
}
