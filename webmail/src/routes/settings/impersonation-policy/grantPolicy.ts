/** Current server-resolved target and effective assignments, never delegate ACLs or OU filters. */
export interface ImpersonationPolicy {
	readonly actorTenantId: number;
	readonly target: {
		readonly tenantId: number;
		readonly mailboxId: number;
		readonly ownerId: number;
		readonly adminOnly: boolean;
	};
	readonly allowlist: readonly {
		readonly permission: 'ApplicationImpersonation';
		readonly actorId: number;
		readonly tenantId: number;
		readonly mailboxId: number;
		readonly status: 'active' | 'revoked';
	}[];
}

function validId(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function hasFields(value: unknown, fields: readonly string[]): boolean {
	return !!value && typeof value === 'object' && !Array.isArray(value)
		&& fields.every(field => Object.hasOwn(value, field));
}

/** A match only permits collecting a reason for review. The server authorizes each operation. */
export function impersonationReviewTarget(actorId: number | undefined, policy: ImpersonationPolicy | null) {
	if (!validId(actorId) || !policy || !hasFields(policy, ['actorTenantId', 'target', 'allowlist'])) return null;
	const { actorTenantId, target, allowlist } = policy;
	if (!hasFields(target, ['tenantId', 'mailboxId', 'ownerId', 'adminOnly'])
		|| !validId(actorTenantId) || target.tenantId !== actorTenantId
		|| !validId(target.mailboxId) || !validId(target.ownerId)
		|| target.ownerId === actorId || target.adminOnly !== false
		|| !Array.isArray(allowlist) || !allowlist.length || allowlist.length > 4096) return null;

	// Match a whole assignment. A malformed row or conflicting match invalidates the snapshot.
	let matched = false;
	for (let index = 0; index < allowlist.length; index++) {
		if (!Object.hasOwn(allowlist, index)) return null;
		const entry = allowlist[index];
		if (!hasFields(entry, ['permission', 'actorId', 'tenantId', 'mailboxId', 'status'])
			|| entry.permission !== 'ApplicationImpersonation' || !validId(entry.actorId)
			|| !validId(entry.tenantId) || !validId(entry.mailboxId)
			|| (entry.status !== 'active' && entry.status !== 'revoked')) return null;
		if (entry.actorId !== actorId || entry.tenantId !== actorTenantId
			|| entry.mailboxId !== target.mailboxId) continue;
		if (matched || entry.status !== 'active') return null;
		matched = true;
	}
	return matched ? { tenantId: actorTenantId, mailboxId: target.mailboxId } : null;
}

/** Check the original single line against the grant guard's 512-byte audit limit. */
export function validAuditReason(reason: unknown): boolean {
	return typeof reason === 'string' && reason.length <= 512 && reason.trim() === reason
		&& /[\p{L}\p{N}]/u.test(reason)
		&& !/[\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\s/u.test(reason)
		&& new TextEncoder().encode(reason).length <= 512;
}
