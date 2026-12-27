/** Synthetic SP-A projection only. The server must authorize each operation independently. */
interface PilotSubject {
	readonly tenantId: string;
	readonly userId: string;
}

export interface PilotGrant extends PilotSubject {
	readonly kind: 'user' | 'group' | 'guest';
	readonly approvalId: string;
	readonly status: 'approved' | 'revoked';
	readonly expiresAtMs: number;
}

export interface PilotSession extends PilotSubject {
	readonly authGeneration: number;
	readonly approvalId: string;
}

export interface PilotCheck {
	readonly enabled?: boolean;
	readonly spAApproved?: boolean;
	readonly grants: readonly PilotGrant[];
	readonly actor: (PilotSubject & {
		readonly kind: 'member' | 'guest' | 'external';
		readonly authGeneration: number;
	}) | null;
	readonly session?: PilotSession | null;
	readonly nowMs: number;
	readonly entry: 'page' | 'direct-request' | 'subscription';
	readonly feature: 'internal-chat' | 'file-sharing' | 'attachments' | 'media' | 'recording' | 'external';
}

type PilotReason =
	| 'disabled' | 'unapproved' | 'invalid-context' | 'not-member' | 'session-changed'
	| 'not-listed' | 'ambiguous' | 'revoked' | 'invalid-grant' | 'expired'
	| 'out-of-scope' | 'allowed';

// Opaque synthetic identifiers. Never trim, fold case or interpret patterns.
function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value);
}

function validCounter(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function sameSubject(left: PilotSubject, right: PilotSubject): boolean {
	return left.tenantId === right.tenantId && left.userId === right.userId;
}

/** Supply a fresh snapshot on each check, including reconnects and changes of authority. */
export function evaluatePilotAccess(check: PilotCheck) {
	const { actor, session, nowMs, entry } = check;
	const surface = entry === 'page' || entry === 'direct-request' || entry === 'subscription'
		? entry : null;

	function decide(reason: PilotReason, approvalId: string | null = null) {
		const allowed = reason === 'allowed';
		const audit = Object.freeze({
			entry: surface, reason, approvalId, checkedAtMs: validCounter(nowMs) ? nowMs : null,
		});
		// A blocked feature does not invalidate an otherwise current chat session.
		const dropSession = session != null && !allowed && reason !== 'out-of-scope';
		return Object.freeze({ allowed, dropSession, audit });
	}

	if (check.enabled !== true) return decide('disabled');
	if (check.spAApproved !== true) return decide('unapproved');
	if (!actor || actor.kind !== 'member') return decide('not-member');
	if (!validId(actor.tenantId) || !validId(actor.userId) || !validCounter(actor.authGeneration) ||
		!validCounter(nowMs) || !Array.isArray(check.grants)) return decide('invalid-context');
	if (session != null && (!sameSubject(session, actor) || session.authGeneration !== actor.authGeneration)) {
		return decide('session-changed');
	}

	// A second row must never let a stale approval mask a revocation, in either order.
	let match: PilotGrant | undefined;
	for (const grant of check.grants) {
		if (grant?.kind !== 'user' || !sameSubject(grant, actor)) continue;
		if (match) return decide('ambiguous');
		match = grant;
	}
	if (!match) return decide('not-listed');
	const { approvalId, status, expiresAtMs } = match;
	if (!validId(approvalId)) return decide('invalid-grant');
	if (status === 'revoked') return decide('revoked', approvalId);
	if (status !== 'approved' || !validCounter(expiresAtMs)) return decide('invalid-grant');
	if (nowMs >= expiresAtMs) return decide('expired', approvalId);
	if (session != null && session.approvalId !== approvalId) return decide('session-changed');
	if (!surface || check.feature !== 'internal-chat') return decide('out-of-scope', approvalId);
	return decide('allowed', approvalId);
}
