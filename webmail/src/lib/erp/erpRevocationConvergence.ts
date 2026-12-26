// T05.b Stage-0 pure synthetic TypeScript ERP boundary model. No live authority.
const onDenial = Object.freeze({
	navigation: 'hide',
	page: 'clear',
	'history-back': 'discard',
	'direct-link': 'block',
	query: 'discard',
	list: 'clear',
	search: 'clear',
	export: 'block',
	attachment: 'block',
	file: 'block',
	download: 'block',
	subscription: 'disconnect',
	'late-response': 'discard',
} as const);

export type ErpRevocationSurface = keyof typeof onDenial;
export const erpRevocationSurfaces = Object.freeze(Object.keys(onDenial) as ErpRevocationSurface[]);

/** Upstream projections must advance revisions across disable/reopen and withdrawal/regrant. */
export type ErpAccessScope = Readonly<{
	appId: string;
	dependencies: readonly string[];
	catalogVersion: number;
	switchRevision: number;
	organizationId: number;
	subjectId: number;
	deviceId: number;
	companyId: number;
	role: 'employee' | 'app-admin' | 'guest';
	eligibilityRevision: number;
	membershipRevision: number;
	selectionGeneration: number;
}>;

type Grant = Readonly<{
	grantId: string;
	scope: ErpAccessScope;
	status: 'active' | 'revoked';
	issuedAtMs: number;
	expiresAtMs: number;
	surfaces: readonly ErpRevocationSurface[];
}>;

/** One app and authenticated subject at delivery time. Permissions are fixture inputs. */
export type ErpRevocationSnapshot = Readonly<{
	scope: ErpAccessScope;
	nowMs: number;
	switchResult: 'enabled' | 'disabled' | 'emergency-revoked';
	membership: 'active' | 'withdrawn';
	grant: Grant | null;
	availableSurfaces: readonly ErpRevocationSurface[];
}>;

/** The original proof stays bound to its entry, including on retry or delayed delivery. */
export type ErpRevocationEntry = Readonly<{
	surface: ErpRevocationSurface;
	receipt: Readonly<{
		receiptId: string;
		grantId: string;
		surface: ErpRevocationSurface;
		scope: ErpAccessScope;
	}> | null;
}>;

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validId(value: string): boolean {
	return typeof value === 'string' && /^[a-z][a-z0-9._-]{0,63}$/.test(value);
}

function validScope(scope: ErpAccessScope): boolean {
	if (!scope || !validId(scope.appId)
		|| (scope.role !== 'employee' && scope.role !== 'app-admin')
		|| !Array.isArray(scope.dependencies)) return false;
	const seen = new Set<string>();
	for (const id of scope.dependencies) {
		if (!validId(id) || id === scope.appId || seen.has(id)) return false;
		seen.add(id);
	}
	return [scope.organizationId, scope.subjectId, scope.deviceId, scope.companyId,
		scope.catalogVersion, scope.switchRevision, scope.eligibilityRevision,
		scope.membershipRevision, scope.selectionGeneration].every(positive);
}

function matches(current: ErpAccessScope, proof: ErpAccessScope): boolean {
	return validScope(proof) && proof.appId === current.appId
		&& proof.organizationId === current.organizationId && proof.subjectId === current.subjectId
		&& proof.deviceId === current.deviceId && proof.companyId === current.companyId
		&& proof.role === current.role && proof.catalogVersion === current.catalogVersion
		&& proof.switchRevision === current.switchRevision
		&& proof.eligibilityRevision === current.eligibilityRevision
		&& proof.membershipRevision === current.membershipRevision
		&& proof.selectionGeneration === current.selectionGeneration
		&& proof.dependencies.length === current.dependencies.length
		&& proof.dependencies.every(id => current.dependencies.includes(id));
}

function validSurfaces(surfaces: readonly ErpRevocationSurface[]): boolean {
	if (!Array.isArray(surfaces) || surfaces.length > erpRevocationSurfaces.length) return false;
	const seen = new Set<ErpRevocationSurface>();
	for (const surface of surfaces) {
		if (!erpRevocationSurfaces.includes(surface) || seen.has(surface)) return false;
		seen.add(surface);
	}
	return true;
}

function indexEntries(entries: readonly ErpRevocationEntry[]) {
	if (!Array.isArray(entries) || entries.length > erpRevocationSurfaces.length) return null;
	const index = new Map<ErpRevocationSurface, ErpRevocationEntry>();
	const receipts = new Set<string>();
	for (const entry of entries) {
		if (!entry || !erpRevocationSurfaces.includes(entry.surface) || index.has(entry.surface)) return null;
		if (entry.receipt != null) {
			const { receiptId, surface } = entry.receipt;
			if (!validId(receiptId) || receipts.has(receiptId) || surface !== entry.surface) return null;
			receipts.add(receiptId);
		}
		index.set(entry.surface, entry);
	}
	return index;
}

// Bind the entire matrix to one revision and invalidation target. Copy only known fields.
function project(current: ErpRevocationSnapshot) {
	const { scope, switchResult } = current;
	if (!validScope(scope) || !positive(current.nowMs)
		|| (switchResult !== 'enabled' && switchResult !== 'disabled' && switchResult !== 'emergency-revoked')
		|| (current.membership !== 'active' && current.membership !== 'withdrawn')) return null;
	return Object.freeze({
		appId: scope.appId,
		organizationId: scope.organizationId,
		subjectId: scope.subjectId,
		companyId: scope.companyId,
		deviceId: scope.deviceId,
		role: scope.role,
		catalogVersion: scope.catalogVersion,
		dependencies: Object.freeze([...scope.dependencies]),
		eligibilityRevision: scope.eligibilityRevision,
		membershipRevision: scope.membershipRevision,
		selectionGeneration: scope.selectionGeneration,
		switchRevision: scope.switchRevision,
		switchResult,
	});
}

function checkCurrent(current: ErpRevocationSnapshot) {
	if (current.switchResult !== 'enabled') return current.switchResult;
	if (current.membership !== 'active') return 'inactive-membership';
	const grant = current.grant;
	if (!grant || grant.status !== 'active' || !validId(grant.grantId)
		|| !matches(current.scope, grant.scope) || !validSurfaces(grant.surfaces)
		|| !positive(grant.issuedAtMs) || !positive(grant.expiresAtMs)
		|| grant.issuedAtMs > current.nowMs || grant.expiresAtMs <= current.nowMs) {
		return 'invalid-grant';
	}
	return grant;
}

/** Recheck all old entries against the same snapshot. Missing surfaces remain evidence gaps. */
export function evaluateErpRevocationConvergence(
	current: ErpRevocationSnapshot | null,
	entries: readonly ErpRevocationEntry[],
) {
	const index = indexEntries(entries);
	const projection = current && project(current);
	const checked = current && projection && checkCurrent(current);
	const inventory = current && validSurfaces(current.availableSurfaces) ? current.availableSurfaces : null;

	function reasonFor(surface: ErpRevocationSurface) {
		if (!inventory) return 'invalid-inventory';
		if (!inventory.includes(surface)) return 'gap';
		if (!index) return 'invalid-entries';
		if (!current || !checked) return 'invalid-context';
		if (typeof checked === 'string') return checked;
		if (!checked.surfaces.includes(surface)) return 'not-granted';
		const receipt = index.get(surface)?.receipt;
		if (!receipt) return 'missing-receipt';
		if (receipt.grantId !== checked.grantId || !matches(current.scope, receipt.scope)) {
			return 'stale-receipt';
		}
		return 'current';
	}

	const matrix = erpRevocationSurfaces.map(surface => {
		const reason = reasonFor(surface);
		return Object.freeze({
			surface,
			reason,
			returnsNewContent: reason === 'current',
			action: reason === 'gap' ? 'unavailable' : reason === 'current' ? 'retain' : onDenial[surface],
		} as const);
	});
	return Object.freeze({
		enabled: false,
		g0Status: 'no-go',
		liveVerification: 'pending',
		projection,
		matrix: Object.freeze(matrix),
		invalidationScope: Object.freeze(matrix
			.filter(row => !row.returnsNewContent && row.reason !== 'gap')
			.map(row => row.surface)),
		gaps: Object.freeze(matrix.filter(row => row.reason === 'gap').map(row => row.surface)),
	} as const);
}
