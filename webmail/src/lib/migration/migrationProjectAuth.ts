// H01 Stage 0. Only synthetic snapshots, never a source of live authority.
type ProjectRequest = Readonly<{
	enabled?: boolean;
	projectId: string;
	sourceId: string;
	organizationId: string;
	actor: Readonly<{ id: string; organizationId: string; isOrganizationAdmin: boolean }>;
}>;

type ActiveProject = Readonly<{
	status: 'active';
	projectId: string;
	sourceId: string;
	organizationId: string;
	ownerId: string;
	targetWrites: false;
}>;

const issuedProjects = new WeakSet<ActiveProject>();

export type MigrationProject = ActiveProject | Readonly<{
	status: 'disabled' | 'denied' | 'invalid' | 'cancelled';
	targetWrites: false;
}>;

export type InventoryScope = 'files' | 'teams';

// Capture the active project at authorization and inventory start. Each new
// authorization (including a renewal) must have its own grant ID.
type InventoryBinding = Readonly<{
	project: ActiveProject;
	scope: InventoryScope;
	grantId: string;
}>;

export type InventoryGrant = InventoryBinding & Readonly<{
	kind: 'inventory';
	status: 'active' | 'revoked';
	expiresAtMs: number;
	coveredObjectIds: readonly string[];
}>;

export type InventoryResult = InventoryBinding & Readonly<{
	complete: boolean;
	objectIds: readonly string[];
}>;

type InventoryStatus =
	| Exclude<MigrationProject['status'], 'active'>
	| 'expired' | 'revoked' | 'stale' | 'out-of-scope'
	| 'incomplete' | 'empty' | 'complete';

export type InventoryView = Readonly<{
	scope: InventoryScope;
	status: InventoryStatus;
	expiresAtMs: number | null;
	coveredObjectIds: readonly string[];
	inventoriedObjectIds: readonly string[];
	targetWrites: false;
}>;

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id.trim() === id &&
		!id.includes('*') && !/\p{Cc}/u.test(id);
}

function validProjectIds(project: ActiveProject): boolean {
	return [project.projectId, project.sourceId, project.organizationId, project.ownerId].every(validId);
}

function validTime(ms: number): boolean {
	return Number.isSafeInteger(ms) && ms >= 0 && ms <= 8_640_000_000_000_000;
}

/** Create a fresh snapshot on every source change, even when returning to the same source. */
export function createMigrationProject(request: ProjectRequest): MigrationProject {
	if (request.enabled !== true) return Object.freeze({ status: 'disabled', targetWrites: false });
	const { actor, projectId, sourceId, organizationId } = request;
	if (actor?.isOrganizationAdmin !== true || actor.organizationId !== organizationId) {
		return Object.freeze({ status: 'denied', targetWrites: false });
	}
	const project: ActiveProject = Object.freeze({
		status: 'active', projectId, sourceId, organizationId, ownerId: actor.id, targetWrites: false,
	});
	if (!validProjectIds(project)) return Object.freeze({ status: 'invalid', targetWrites: false });
	issuedProjects.add(project);
	return project;
}

export function cancelMigrationProject(project: MigrationProject): MigrationProject {
	const status = project.status === 'active' ? 'cancelled' : project.status;
	return Object.freeze({ status, targetWrites: false });
}

const empty: readonly string[] = Object.freeze([]);

function snapshotIds(ids: readonly string[]): readonly string[] | null {
	if (!Array.isArray(ids)) return null;
	const copy: string[] = [...ids];
	if (!copy.every(validId) || new Set(copy).size !== copy.length) return null;
	return Object.freeze(copy);
}

/** Recheck the current project, grant and clock before exposing even a cached result. */
export function reviewMigrationInventory(
	project: MigrationProject,
	scope: InventoryScope,
	nowMs: number,
	grant?: InventoryGrant | Readonly<{ kind: 'mailbox' | 'desktop-session' }>,
	result?: InventoryResult,
): InventoryView {
	function view(
		status: InventoryStatus,
		expiresAtMs: number | null = null,
		coveredObjectIds: readonly string[] = empty,
		inventoriedObjectIds: readonly string[] = empty,
	): InventoryView {
		return Object.freeze({
			scope, status, expiresAtMs, coveredObjectIds, inventoriedObjectIds, targetWrites: false,
		});
	}

	if (project.status !== 'active') return view(project.status);
	if (!issuedProjects.has(project)) return view('denied');
	if (!validProjectIds(project)) return view('invalid');
	if (
		(scope !== 'files' && scope !== 'teams') || grant?.kind !== 'inventory' ||
		grant.project !== project || grant.scope !== scope || !validId(grant.grantId)
	) return view('denied');
	if (grant.status === 'revoked') return view('revoked');
	const { expiresAtMs } = grant;
	if (grant.status !== 'active' || !validTime(nowMs) || !validTime(expiresAtMs)) {
		return view('invalid');
	}
	const coverage = snapshotIds(grant.coveredObjectIds);
	if (!coverage?.length) return view('denied');
	if (nowMs >= expiresAtMs) return view('expired', expiresAtMs);

	if (!result) return view('incomplete', expiresAtMs, coverage);
	if (result.project !== project || result.scope !== scope || result.grantId !== grant.grantId) {
		return view('stale', expiresAtMs, coverage);
	}

	const ids = snapshotIds(result.objectIds);
	if (!ids || typeof result.complete !== 'boolean') return view('invalid', expiresAtMs, coverage);
	const allowed = new Set(coverage);
	if (ids.some(id => !allowed.has(id))) return view('out-of-scope', expiresAtMs, coverage);
	const status = !result.complete ? 'incomplete' : ids.length === 0 ? 'empty' : 'complete';
	return view(status, expiresAtMs, coverage, ids);
}
