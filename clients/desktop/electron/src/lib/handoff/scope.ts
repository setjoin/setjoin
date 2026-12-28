/** Main supplies stable IDs for the authenticated origin and managed mirror.
 * Advance sessionEpoch even when signing back into the same account. */
export interface DocumentScope {
	readonly originId: number;
	readonly accountId: number;
	readonly rootId: number;
	readonly spaceId: number;
	readonly nodeId: number;
	readonly sessionEpoch: number;
	readonly aclEpoch: number;
}

export interface Grant {
	readonly scope: DocumentScope;
	readonly access: "write" | "read-only" | "revoked";
	readonly expiresAtMs: number;
}

export function validId(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

export function validTime(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

export function validDigest(value: string): boolean {
	return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

export function sameScope(a: DocumentScope, b: DocumentScope): boolean {
	return (
		!!a &&
		!!b &&
		validId(a.originId) &&
		a.originId === b.originId &&
		validId(a.accountId) &&
		a.accountId === b.accountId &&
		validId(a.rootId) &&
		a.rootId === b.rootId &&
		validId(a.spaceId) &&
		a.spaceId === b.spaceId &&
		validId(a.nodeId) &&
		a.nodeId === b.nodeId &&
		validId(a.sessionEpoch) &&
		a.sessionEpoch === b.sessionEpoch &&
		validTime(a.aclEpoch) &&
		a.aclEpoch === b.aclEpoch
	);
}

export function hasAccess(
	scope: DocumentScope,
	grant: Grant | null,
	nowMs: number,
): grant is Grant {
	return (
		!!grant &&
		sameScope(scope, grant.scope) &&
		(grant.access === "write" || grant.access === "read-only") &&
		validTime(nowMs) &&
		validTime(grant.expiresAtMs) &&
		nowMs < grant.expiresAtMs
	);
}
