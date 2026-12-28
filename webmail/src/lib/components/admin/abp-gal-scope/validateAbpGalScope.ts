// EX13-18 (#1566). One synthetic directory revision, never an authorization decision.
export const protocols = ['LDAP', 'NSPI', 'OAB', 'EAS'] as const;

interface Publication {
	tenantId: number;
	policyId: number;
	oabId: number;
	generation: number;
	enabled: boolean;
}

/** A resolved assignment requires one active viewer and enabled policy lists. */
export interface GalScope extends Publication {
	galId: number;
}

export interface AbpGalPreview {
	assignment: GalScope | null;
	request: GalScope;
	// Membership after directory filters, restricted to the two lists being previewed.
	recipient: {
		tenantId: number;
		enabled: boolean;
		hidden: boolean;
		galId: number | null;
		oabId: number | null;
	};
	publication: Publication | null;
}

type Denial = 'unassigned' | 'invalid' | 'tenantMismatch' | 'policyMismatch'
	| 'galMismatch' | 'stale' | 'unavailable' | 'outsideGal';
export type PreviewReason = Denial | 'publicationMismatch' | 'outsideOab' | 'visible';

interface PreviewResult {
	reason: PreviewReason;
	visible: Record<(typeof protocols)[number], boolean>;
}

function deny(reason: Denial): PreviewResult {
	return { reason, visible: { LDAP: false, NSPI: false, OAB: false, EAS: false } };
}

function validScope(scope: GalScope): boolean {
	return scope?.enabled === true && scope.galId !== scope.oabId
		&& [scope.tenantId, scope.policyId, scope.galId, scope.oabId, scope.generation]
			.every(id => Number.isSafeInteger(id) && id > 0);
}

export function validateAbpGalScope(input: AbpGalPreview | null): PreviewResult {
	if (!input) return deny('invalid');
	if (!input.assignment) return deny('unassigned');
	const { assignment, request, recipient, publication } = input;
	if (!validScope(assignment) || !validScope(request)) return deny('invalid');
	if (request.tenantId !== assignment.tenantId || recipient?.tenantId !== assignment.tenantId) {
		return deny('tenantMismatch');
	}
	// Even a shared list does not permit reuse across policy boundaries.
	if (request.policyId !== assignment.policyId) return deny('policyMismatch');
	if (request.generation !== assignment.generation) return deny('stale');
	if (request.galId !== assignment.galId || request.oabId !== assignment.oabId) {
		return deny('galMismatch');
	}
	if (recipient.enabled !== true || recipient.hidden !== false) return deny('unavailable');
	if (recipient.galId !== assignment.galId) return deny('outsideGal');

	// Offline publication may narrow GAL visibility, never expand it.
	const current = publication?.enabled === true
		&& publication.tenantId === assignment.tenantId
		&& publication.policyId === assignment.policyId
		&& publication.generation === assignment.generation
		&& publication.oabId === assignment.oabId;
	const reason = !current ? 'publicationMismatch'
		: recipient.oabId !== assignment.oabId ? 'outsideOab' : 'visible';
	return { reason, visible: { LDAP: true, NSPI: true, OAB: reason === 'visible', EAS: true } };
}
