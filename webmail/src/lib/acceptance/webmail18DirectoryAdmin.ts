/** W18 #908. Synthetic acceptance fixtures only. No live authorization or writes. */
import { SvelteSet } from 'svelte/reactivity';
import { hasGrant, hasMissingEntry } from './evidenceBounds';

export const directoryAdminStage = Object.freeze({
	stage: 0, enabled: false, liveVerification: 'pending'
} as const);

type Identity = Readonly<{ tenantId: number; actorId: number; session: string }>;
type Target = Readonly<{ tenantId: number; id: number }>;
type Gate = 'denied' | 'feature-off' | 'available';

function validId(id: number) {
	return Number.isSafeInteger(id) && id > 0;
}

function validRef(ref: string) {
	return typeof ref === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/.test(ref);
}

function inTenant(identity: Identity, target: Target) {
	return validId(identity.tenantId) && validId(identity.actorId) && validRef(identity.session)
		&& target.tenantId === identity.tenantId && validId(target.id);
}

function sameIdentity(a: Identity, b: Identity) {
	return a.tenantId === b.tenantId && a.actorId === b.actorId && a.session === b.session;
}

// The subject is the selected account, scope row or directory. Each retry gets a new attempt.
type Surface = 'channels' | 'guests' | 'recordings' | 'peers' | 'roles' | 'scope-members'
	| 'aliases' | 'app-passwords' | 'retained-mailboxes' | 'rebind' | 'approvers'
	| 'members' | 'departments' | 'policies' | 'samples';

export type DirectoryRequest = Identity & Readonly<{
	surface: Surface;
	subjectId: number;
	query: string;
	offset: number;
	attempt: number;
}>;

type Row = Target & Readonly<{ subjectId: number }> & (
	| Readonly<{ surface: 'app-passwords'; name: string | null; createdAt: string | null;
		lastUsedAt: string | null; revokedAt: string | null }>
	| Readonly<{ surface: 'aliases'; address: string; primary: boolean }>
	| Readonly<{ surface: 'peers'; domain: string; enabled: boolean }>
	| Readonly<{ surface: 'members'; name: string; departmentPath: string | null }>
	| Readonly<{ surface: 'roles'; name: string; description: string; memberCount: number }>
	| Readonly<{ surface: 'rebind' | 'approvers'; email: string; manageable: boolean; mailboxId: number | null }>
	| Readonly<{ surface: Exclude<Surface, 'aliases' | 'app-passwords' | 'peers' | 'members' | 'roles' | 'rebind' | 'approvers'>;
		label: string }>
);

export type DirectoryReply = Readonly<{ request: DirectoryRequest }> & (
	| Readonly<{ state: 'failed' }>
	| Readonly<{ state: 'loaded'; rows: readonly Row[] }>
);

function sameRequest(a: DirectoryRequest, b: DirectoryRequest) {
	return sameIdentity(a, b)
		&& a.surface === b.surface && a.subjectId === b.subjectId && a.query === b.query
		&& a.offset === b.offset && a.attempt === b.attempt;
}

// Project only public display fields. In particular, never spread a credential record.
function displayRow(row: Row) {
	const { id } = row;
	switch (row.surface) {
		case 'app-passwords':
			return Object.freeze({ id, label: row.name?.trim() || 'untitled', created: row.createdAt || 'unknown',
				lastUsed: row.lastUsedAt || 'never', status: row.revokedAt ? 'revoked' : 'active' });
		case 'aliases':
			return Object.freeze({ id, label: row.address, primary: row.primary });
		case 'peers':
			return Object.freeze({ id, label: row.domain, enabled: row.enabled });
		case 'members':
			return Object.freeze({ id, label: row.name, department: row.departmentPath ?? 'unassigned' });
		case 'roles':
			return Object.freeze({ id, label: row.name, description: row.description, members: row.memberCount });
		case 'approvers':
		case 'rebind':
			return Object.freeze({ id, label: row.email });
		default:
			return Object.freeze({ id, label: row.label });
	}
}

/** Discard an ignored reply without replacing the current view, including a newer failure. */
export function assessDirectoryRead(
	identity: Identity, gate: Gate, current: DirectoryRequest, reply?: DirectoryReply
) {
	if (gate === 'denied' || !inTenant(identity, { tenantId: current.tenantId, id: current.subjectId })
		|| !sameIdentity(identity, current) || !validId(current.attempt)
		|| !Number.isSafeInteger(current.offset) || current.offset < 0) {
		return Object.freeze({ state: 'denied', next: 'request-access' } as const);
	}
	if (gate !== 'available') return Object.freeze({ state: 'feature-off', next: 'check-configuration' } as const);
	if (reply && (!reply.request || !sameRequest(current, reply.request))) return Object.freeze({ state: 'ignored' } as const);

	const { query, offset, surface, subjectId } = current;
	const context = { query, offset, surface, subjectId };
	if (!reply) return Object.freeze({ ...context, state: 'loading' } as const);
	if (reply.state !== 'loaded' || hasMissingEntry(reply.rows) || !Number.isSafeInteger(offset + reply.rows.length)
		|| reply.rows.some(row => !inTenant(identity, row)
		|| row.subjectId !== subjectId || row.surface !== surface)) {
		return Object.freeze({ ...context, state: surface === 'scope-members' ? 'scope-unknown' : 'failed',
			next: 'retry-read' } as const);
	}
	const rows = reply.rows.filter(row => {
		if (row.surface === 'rebind') return row.manageable === true && row.mailboxId === null;
		if (row.surface === 'approvers') return row.manageable === true;
		return true;
	}).map(displayRow);
	if (!rows.length) {
		if (offset > 0) return Object.freeze({ ...context, state: 'end-of-page', next: 'previous-page' } as const);
		if (query.trim()) return Object.freeze({ ...context, state: 'no-match', next: 'clear-search' } as const);
		return Object.freeze({ ...context, state: 'empty' } as const);
	}
	return Object.freeze({ ...context, state: 'ready', first: offset + 1, last: offset + rows.length,
		rows: Object.freeze(rows) } as const);
}

type Delegation = Target & Readonly<{ permissions: readonly string[] }>;

export type DirectoryOperator = Identity & Readonly<{
	/** Existing view, feature and resource checks for the current selection. */
	gate: Gate;
	permissions: readonly string[];
	/** Explicitly delegable permissions by tenant and domain, independent of roles.manage. */
	domains: readonly Delegation[];
}>;

type GuestProfile = Target & Readonly<{
	apps: readonly ('chat' | 'drive' | 'meet')[];
	canPost: boolean;
	allowDownload: boolean;
	allowMeetCreate: boolean;
	allowMeetHost: boolean;
	allowNativeShell: boolean;
}>;

/** A disabled app leaves its configured options dormant. Native shell access is independent. */
export function reviewGuestProfile(operator: DirectoryOperator, profile: GuestProfile) {
	if (!inTenant(operator, profile) || operator.gate !== 'available'
		|| !Array.isArray(profile.apps) || !Array.isArray(operator.permissions)
		|| [profile.canPost, profile.allowDownload, profile.allowMeetCreate, profile.allowMeetHost,
			profile.allowNativeShell].some(value => typeof value !== 'boolean')
		|| !operator.permissions.some(p => p === 'guests.view' || p === 'guests.manage')) {
		return Object.freeze({ state: 'unavailable' } as const);
	}
	function option(enabled: boolean, configured: boolean) {
		return Object.freeze({ enabled, configured, effective: enabled && configured });
	}
	return Object.freeze({
		state: 'ready', profileId: profile.id, editable: operator.permissions.includes('guests.manage'),
		post: option(profile.apps.includes('chat'), profile.canPost),
		download: option(profile.apps.includes('drive'), profile.allowDownload),
		createMeeting: option(profile.apps.includes('meet'), profile.allowMeetCreate),
		hostMeeting: option(profile.apps.includes('meet'), profile.allowMeetHost),
		nativeShell: profile.allowNativeShell
	} as const);
}

type Account = Readonly<{ name: string; email: string; manageable: boolean }>;
type Selection = Readonly<{ current: DirectoryRequest; reply?: DirectoryReply; selectedId: number }>;
type AccountChange = Account & (
	| Readonly<{ action: 'local-admin'; grant: boolean }>
	| Readonly<{ action: 'impersonate' | 'reset-password' }>
	| Readonly<{ action: 'remove-alias' | 'revoke-key'; selection: Selection }>
	| Readonly<{ action: 'assign-department'; currentPath: string | null;
		destination: (Target & Readonly<{ path: string }>) | null }>
);

export type PolicyJob = Target & Readonly<{
	policyId: number;
	state: 'running' | 'status-unknown' | 'failed' | 'completed';
}>;

export type DirectoryChange = Target & (
	| AccountChange
	| Readonly<{ action: 'edit-role'; name: string; builtin: boolean; affectsActor: boolean;
		domain: number | null; proposedDomain: number | null;
		before: readonly string[]; after: readonly string[] }>
	| Readonly<{ action: 'delete-department'; path: string; empty: boolean }>
	| Readonly<{ action: 'rename-department'; path: string; name: string }>
	| Readonly<{ action: 'delete-peer'; domain: string; enabled: boolean }>
	| Readonly<{ action: 'revoke-invite'; recipient: string; inviteId: string; pending: boolean }>
	| Readonly<{ action: 'delete-retention'; name: string; exposedChannels: number }>
	| Readonly<{ action: 'apply-policy'; updatedAt: string; template: string; conditions: string;
		count: number | null; dirty: boolean; job: PolicyJob | 'enqueue-unknown' | null }>
);

const required = Object.freeze({
	'edit-role': 'roles.manage', 'delete-peer': 'federation.manage', 'revoke-invite': 'guests.manage',
	'delete-retention': 'chat.compliance_manage', 'apply-policy': 'identity.write',
	'delete-department': 'users.create', 'assign-department': 'users.create', 'rename-department': 'users.create',
	'local-admin': 'users.suspend', impersonate: 'users.impersonate', 'reset-password': 'users.password_reset',
	'remove-alias': 'users.create', 'revoke-key': 'users.create'
} satisfies Record<DirectoryChange['action'], string>);

function roleReview(operator: DirectoryOperator, change: Extract<DirectoryChange, { action: 'edit-role' }>) {
	const { name, domain, proposedDomain, before, after } = change;
	if (change.builtin !== false || change.affectsActor !== false || !name.trim() || domain === null || proposedDomain !== domain
		|| hasMissingEntry(before) || hasMissingEntry(after)
		|| !after.length || hasMissingEntry(operator.domains) || new SvelteSet(after).size !== after.length) return null;
	const grants = operator.domains.filter(d => inTenant(operator, d) && d.id === domain);
	if (grants.length !== 1) return null;
	const [grant] = grants;
	// Both sides matter: replacing the list can silently remove a more privileged grant.
	if (!Array.isArray(grant.permissions) || hasMissingEntry(grant.permissions) || hasMissingEntry(operator.permissions)
		|| ![...before, ...after].every(p => validRef(p) && grant.permissions.includes(p)
		&& operator.permissions.includes(p) && !['roles.manage', 'system.config', 'system.upgrade'].includes(p))) {
		return null;
	}
	return { name, domain, before: Object.freeze([...before].sort()), after: Object.freeze([...after].sort()),
		impact: 'replace-role-permissions' };
}

function accountReview(operator: DirectoryOperator, change: AccountChange & Target) {
	const { name, email } = change;
	if (change.manageable !== true || operator.actorId === change.id || !name.trim() || !email.trim()) return null;
	switch (change.action) {
		case 'local-admin':
			if (typeof change.grant !== 'boolean') return null;
			return { name, email, impact: change.grant ? 'grant-local-admin' : 'remove-local-admin' };
		case 'impersonate':
			return { name, email, impact: 'switch-identity', banner: 'show-identity-and-exit' };
		case 'reset-password':
			return { name, email, impact: 'replace-password' };
		case 'remove-alias':
		case 'revoke-key': {
			const { current, reply, selectedId } = change.selection;
			if (current.subjectId !== change.id || reply?.state !== 'loaded'
				|| assessDirectoryRead(operator, operator.gate, current, reply).state !== 'ready') return null;
			const matches = reply.rows.filter(row => row.id === selectedId);
			const [row] = matches;
			if (!row || matches.length !== 1) return null;
			if (change.action === 'remove-alias') {
				if (row.surface !== 'aliases' || row.primary !== false || !row.address.trim()) return null;
				return { name, email, aliasId: row.id, address: row.address, impact: 'stop-delivery-to-alias' };
			}
			if (row.surface !== 'app-passwords' || row.revokedAt !== null) return null;
			return { name, email, keyId: row.id, label: row.name?.trim() || 'untitled',
				lastUsed: row.lastUsedAt || 'never', impact: 'disconnect-this-key' };
		}
		case 'assign-department': {
			const to = change.destination;
			if (to !== null && (!to || !inTenant(operator, to) || !to.path.trim())) return null;
			return { name, email, current: change.currentPath ?? 'unassigned', destinationId: to?.id ?? null,
				proposed: to?.path ?? 'unassigned', impact: 'change-membership' };
		}
	}
}

function describeChange(operator: DirectoryOperator, change: DirectoryChange) {
	switch (change.action) {
		case 'edit-role':
			return roleReview(operator, change);
		case 'delete-department':
			return change.empty === true && change.path.trim() ? { path: change.path, impact: 'delete-empty-department' } : null;
		case 'rename-department':
			return change.path.trim() && change.name.trim()
				? { path: change.path, name: change.name.trim(), impact: 'rename-department' } : null;
		case 'delete-peer':
			return change.enabled === false && change.domain.trim() ? { domain: change.domain, impact: 'remove-peer' } : null;
		case 'revoke-invite':
			return change.pending === true && change.recipient.trim() && validRef(change.inviteId)
				? { recipient: change.recipient, inviteId: change.inviteId, impact: 'invalidate-invite' } : null;
		case 'delete-retention':
			if (!change.name.trim() || !Number.isSafeInteger(change.exposedChannels) || change.exposedChannels < 0) return null;
			return { name: change.name, exposedChannels: change.exposedChannels,
				impact: change.exposedChannels ? 'shorten-retention' : 'remove-policy' };
		case 'apply-policy': {
			const { updatedAt, template, conditions, count } = change;
			if (!updatedAt.trim() || !template.trim() || !conditions.trim()
				|| (count !== null && (!Number.isSafeInteger(count) || count < 0))) return null;
			return { updatedAt, template, conditions, count: count ?? 'unknown', impact: 'apply-saved-policy' };
		}
		default:
			return accountReview(operator, change);
	}
}

/** Job state comes from the original scoped submission. A status error never unlocks apply. */
export function reviewDirectoryChange(operator: DirectoryOperator, change: DirectoryChange) {
	if (!inTenant(operator, change) || operator.gate !== 'available'
		|| !hasGrant(operator.permissions, required[change.action])) {
		return Object.freeze({ state: 'denied' } as const);
	}
	if (change.action === 'rename-department' && !change.name.trim()) {
		return Object.freeze({ state: 'name-required', next: 'correct-name' } as const);
	}
	if (change.action === 'apply-policy') {
		const { job } = change;
		if (job !== null) {
			if (!job || job === 'enqueue-unknown' || !inTenant(operator, job) || job.policyId !== change.id
				|| !['running', 'status-unknown', 'failed', 'completed'].includes(job.state)) {
				return Object.freeze({ state: 'uncertain', next: 'reconcile' } as const);
			}
			return Object.freeze({ state: job.state, jobId: job.id,
				next: job.state === 'running' || job.state === 'status-unknown' ? 'read-status' : 'review-result'
			} as const);
		}
		if (change.dirty !== false) return Object.freeze({ state: 'preview-stale', next: 'save-and-preview' } as const);
	}
	const details = describeChange(operator, change);
	if (!details) return Object.freeze({ state: 'blocked' } as const);
	return Object.freeze({
		state: 'review', tenantId: operator.tenantId, actorId: operator.actorId, session: operator.session,
		action: change.action, targetId: change.id, details: Object.freeze(details),
		requireDestroy: change.action === 'delete-retention' && change.exposedChannels > 0
	} as const);
}

type SavedPolicy = Extract<DirectoryChange, { action: 'apply-policy' }>;
type Sample = Target & Readonly<{ mailboxId: number }>;
type Preview = Identity & Pick<SavedPolicy, 'id' | 'updatedAt' | 'template' | 'conditions'>
	& Readonly<{ userId: number; mailboxId: number; primary: string }>;

/** The fixture records the saved version at dispatch. The preview endpoint itself takes IDs. */
export function assessPolicyPreview(
	operator: DirectoryOperator, policy: SavedPolicy, sample: Sample, preview: Preview
) {
	if (operator.gate !== 'available' || !hasGrant(operator.permissions, 'identity.write')
		|| !inTenant(operator, policy) || !inTenant(operator, sample) || !validId(sample.mailboxId)) {
		return Object.freeze({ state: 'denied' } as const);
	}
	if (policy.dirty !== false || !sameIdentity(operator, preview) || preview.id !== policy.id
		|| preview.userId !== sample.id || preview.mailboxId !== sample.mailboxId
		|| !policy.updatedAt.trim() || preview.updatedAt !== policy.updatedAt
		|| preview.template !== policy.template || preview.conditions !== policy.conditions
		|| !preview.primary.trim()) {
		return Object.freeze({ state: 'preview-stale' } as const);
	}
	return Object.freeze({ state: 'ready', policyId: policy.id, updatedAt: policy.updatedAt,
		userId: sample.id, mailboxId: sample.mailboxId, primary: preview.primary } as const);
}

type Review = Extract<ReturnType<typeof reviewDirectoryChange>, { state: 'review' }>;
type AuditPlan = Readonly<{
	tenantId: number;
	actorId: number;
	action: DirectoryChange['action'];
	targetId: number;
	relatedId: number | string | null;
	reasonRef: string;
	requestRef: string;
}>;

export type DirectoryDecision =
	| Readonly<{ state: 'cancel' }>
	| Readonly<{ state: 'busy' }>
	| Readonly<{ state: 'confirm'; reviewed: Review; reasonRef: string; requestRef: string; typed?: string }>;

/** Compare only snapshots constructed above. A match describes a synthetic request, never a grant. */
export function confirmDirectoryChange(
	operator: DirectoryOperator, change: DirectoryChange, decision: DirectoryDecision
) {
	if (decision.state === 'busy') return Object.freeze({ state: 'busy' } as const);
	if (decision.state !== 'confirm') return Object.freeze({ state: 'unchanged' } as const);
	const current = reviewDirectoryChange(operator, change);
	if (current.state !== 'review') return current;
	if (JSON.stringify(decision.reviewed) !== JSON.stringify(current)) {
		return Object.freeze({ state: 'review-again' } as const);
	}
	if (current.requireDestroy && decision.typed !== 'DESTROY') {
		return Object.freeze({ state: 'type-destroy' } as const);
	}
	const { reasonRef, requestRef } = decision;
	if (!validRef(reasonRef) || !validRef(requestRef)) return Object.freeze({ state: 'audit-required' } as const);
	const { tenantId, actorId, action, targetId } = current;
	let relatedId: number | string | null = null;
	switch (change.action) {
		case 'revoke-key':
		case 'remove-alias':
			relatedId = change.selection.selectedId;
			break;
		case 'revoke-invite':
			relatedId = change.inviteId;
			break;
		case 'assign-department':
			relatedId = change.destination?.id ?? null;
			break;
		case 'edit-role':
			relatedId = change.domain;
			break;
	}
	const audit: AuditPlan = Object.freeze({ tenantId, actorId, action, targetId, relatedId, reasonRef, requestRef });
	return Object.freeze({ state: 'confirmed', review: current, audit } as const);
}

type Confirmation = Extract<ReturnType<typeof confirmDirectoryChange>, { state: 'confirmed' }>;
export type DirectoryReceipt = AuditPlan & Readonly<{
	eventRef: string;
	outcome: 'applied' | 'conflict' | 'rejected';
}>;

/** A missing or mismatched audit record cannot prove either success or safe replay. */
export function assessDirectoryOutcome(
	operator: DirectoryOperator, confirmed: Confirmation, receipt: DirectoryReceipt | null
) {
	const { audit, review } = confirmed;
	if (!sameIdentity(operator, review) || operator.gate !== 'available'
		|| !hasGrant(operator.permissions, required[review.action])) {
		return Object.freeze({ state: 'ignored' } as const);
	}
	if (!receipt || !validRef(receipt.eventRef) || receipt.tenantId !== audit.tenantId
		|| receipt.actorId !== audit.actorId || receipt.action !== audit.action || receipt.targetId !== audit.targetId
		|| receipt.relatedId !== audit.relatedId || receipt.reasonRef !== audit.reasonRef
		|| receipt.requestRef !== audit.requestRef
		|| (receipt.outcome !== 'applied' && receipt.outcome !== 'conflict' && receipt.outcome !== 'rejected')) {
		return Object.freeze({ state: 'uncertain', next: 'reconcile', review } as const);
	}
	if (receipt.outcome === 'applied') {
		return Object.freeze({ state: 'applied', eventRef: receipt.eventRef, review, next: 'refresh-target' } as const);
	}
	const row = review.action === 'assign-department';
	return Object.freeze({ state: receipt.outcome, review, eventRef: receipt.eventRef,
		location: row ? 'original-row' : 'dialog', next: row ? 'restore-confirmed-and-retry' : 'correct-and-review'
	} as const);
}
