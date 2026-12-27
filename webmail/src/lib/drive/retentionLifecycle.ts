// Synthetic previews only. All timestamps are UTC epoch milliseconds supplied by the caller.
interface Scope {
	readonly tenantId: string;
	readonly accountId: string;
}

export interface LifecycleContext extends Scope {
	readonly actorId: number;
	readonly now: number;
}

export interface LifecycleTarget extends Scope {
	readonly spaceId: number;
	readonly fileId: number;
	readonly versionId: number | null; // null identifies the whole file
}

export type LifecycleAction =
	| 'delete'
	| 'purge'
	| 'prune-version'
	| 'restore'
	| 'export'
	| 'approve'
	| 'reject'
	| 'dispose'
	| 'auto-dispose'
	| 'retire-source';

export type RetentionLabel =
	| { readonly kind: 'none' | 'indefinite' }
	| { readonly kind: 'until'; readonly expiresAt: number; readonly onExpiry: 'release' | 'auto-dispose' }
	| {
			readonly kind: 'until';
			readonly expiresAt: number;
			readonly onExpiry: 'review';
			readonly review: 'pending' | 'approved' | 'rejected';
	  };

interface Lookup {
	readonly target: LifecycleTarget;
	readonly checkedAt: number;
	readonly validUntil: number;
}

export interface LifecyclePolicy extends Lookup {
	readonly actorId: number;
	readonly permissions: readonly LifecycleAction[];
	readonly itemState: 'active' | 'trash' | 'admin-bin' | 'head' | 'history' | 'pinned';
	readonly label: RetentionLabel;
	readonly sourceGovernance?: {
		readonly required: readonly string[];
		readonly covered: readonly string[];
	};
}

export interface LifecycleItem {
	readonly target: LifecycleTarget;
	// Both lookups must cover the entire affected set, including inherited restrictions
	// on a version and protected child versions on a whole-file operation.
	readonly policy: LifecyclePolicy | null;
	readonly hold: (Lookup & { readonly status: 'held' | 'clear' }) | null;
}

type RetentionState =
	| 'unknown'
	| 'unlabelled'
	| 'retained'
	| 'released'
	| 'review-pending'
	| 'review-approved'
	| 'review-rejected'
	| 'auto-dispose-due';

type Refusal =
	| 'scope-mismatch'
	| 'missing-policy'
	| 'stale-policy'
	| 'missing-hold'
	| 'stale-hold'
	| 'permission-denied'
	| 'legal-hold'
	| 'retained'
	| 'invalid-target'
	| 'invalid-transition'
	| 'governance-gap';

type Effect =
	| 'move-to-trash'
	| 'move-to-admin-bin'
	| 'remove-history-version'
	| 'restore-file'
	| 'restore-as-new-version'
	| 'export-copy'
	| 'record-approval'
	| 'record-rejection'
	| 'request-file-disposition'
	| 'eligible-for-retirement';

function validTime(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0 && value <= 8.64e15;
}

export function evaluateRetentionLabel(label: RetentionLabel, now: number): RetentionState {
	if (!validTime(now)) return 'unknown';
	if (label?.kind === 'none') return 'unlabelled';
	if (label?.kind === 'indefinite') return 'retained';
	if (label?.kind !== 'until' || !validTime(label.expiresAt)) return 'unknown';
	const expired = now >= label.expiresAt;
	switch (label.onExpiry) {
		case 'release':
			return expired ? 'released' : 'retained';
		case 'auto-dispose':
			return expired ? 'auto-dispose-due' : 'retained';
		case 'review':
			if (label.review === 'pending') return expired ? 'review-pending' : 'retained';
			if (!expired) return 'unknown';
			if (label.review === 'approved') return 'review-approved';
			if (label.review === 'rejected') return 'review-rejected';
	}
	return 'unknown';
}

function positiveId(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function matches(a: LifecycleTarget, b: LifecycleTarget): boolean {
	return a.tenantId === b?.tenantId && a.accountId === b.accountId && a.spaceId === b.spaceId
		&& a.fileId === b.fileId && a.versionId === b.versionId;
}

function fresh(lookup: Lookup, now: number): boolean {
	return validTime(lookup.checkedAt) && validTime(lookup.validUntil)
		&& lookup.checkedAt <= now && now < lookup.validUntil;
}

function governanceCovered(source: LifecyclePolicy['sourceGovernance']): boolean {
	if (!source || !Array.isArray(source.required) || !Array.isArray(source.covered)) return false;
	const covered = new Set(source.covered);
	for (const requirement of source.required) {
		if (typeof requirement !== 'string' || !requirement.trim() || !covered.has(requirement)) return false;
	}
	return true;
}

/** Re-evaluate both lookups for every action, including execution after a review. */
export function evaluateLifecycle(context: LifecycleContext, item: LifecycleItem, action: LifecycleAction) {
	const { actorId, now } = context;
	const { target, policy, hold } = item;
	let state: RetentionState = 'unknown';

	// Only project opaque identifiers from a matching scope. Never copy input objects into the audit.
	function audit(reason: Refusal | 'allowed') {
		const ids = reason === 'scope-mismatch' || reason === 'invalid-target'
			? {}
			: { spaceId: target.spaceId, fileId: target.fileId, versionId: target.versionId };
		return Object.freeze({ actorId, at: now, action, reason, ...ids });
	}
	function deny(reason: Refusal) {
		return Object.freeze({ allowed: false, state, reason, effect: 'preserve', audit: audit(reason) } as const);
	}
	function allow(effect: Effect, nextState: RetentionState = state) {
		return Object.freeze({ allowed: true, state, nextState, effect, audit: audit('allowed') } as const);
	}

	if (
		!context.tenantId?.trim() || !context.accountId?.trim() || !positiveId(actorId)
		|| target.tenantId !== context.tenantId || target.accountId !== context.accountId
		|| (policy && (policy.actorId !== actorId || !matches(target, policy.target)))
		|| (hold && !matches(target, hold.target))
	) return deny('scope-mismatch');
	const file = target.versionId === null;
	if (!positiveId(target.spaceId) || !positiveId(target.fileId)
		|| (target.versionId !== null && !positiveId(target.versionId))) return deny('invalid-target');
	if (!policy) return deny('missing-policy');
	if (!fresh(policy, now)) return deny('stale-policy');
	if (!hold || (hold.status !== 'held' && hold.status !== 'clear')) return deny('missing-hold');
	if (!fresh(hold, now)) return deny('stale-hold');
	if (!Array.isArray(policy.permissions) || !policy.permissions.includes(action)) return deny('permission-denied');

	const { itemState } = policy;
	const validStates = file ? ['active', 'trash', 'admin-bin'] : ['head', 'history', 'pinned'];
	if (!validStates.includes(itemState)) return deny('invalid-target');
	state = evaluateRetentionLabel(policy.label, now);
	if (state === 'unknown') return deny('missing-policy');

	// These actions preserve the original and still require an exact, per-item grant.
	if (action === 'export') return allow('export-copy');
	if (action === 'restore') {
		if (!file) return allow('restore-as-new-version');
		return itemState === 'active' ? deny('invalid-target') : allow('restore-file');
	}
	if (hold.status === 'held') return deny('legal-hold');
	if (state === 'retained' || state === 'review-rejected') return deny('retained');

	if (action === 'approve' || action === 'reject') {
		if (state !== 'review-pending') return deny('invalid-transition');
		return action === 'approve'
			? allow('record-approval', 'review-approved')
			: allow('record-rejection', 'review-rejected');
	}
	if (action === 'dispose' || action === 'auto-dispose') {
		const required = action === 'dispose' ? 'review-approved' : 'auto-dispose-due';
		if (state !== required) return deny('invalid-transition');
		if (file) return allow('request-file-disposition');
		return itemState === 'history' ? allow('remove-history-version') : deny('invalid-target');
	}

	// Manual cleanup cannot bypass a pending review or substitute for a disposition.
	if (state !== 'unlabelled' && state !== 'released') return deny('invalid-transition');
	switch (action) {
		case 'delete':
			return itemState === 'active' ? allow('move-to-trash') : deny('invalid-target');
		case 'purge':
			return itemState === 'trash' ? allow('move-to-admin-bin') : deny('invalid-target');
		case 'prune-version':
			return itemState === 'history' ? allow('remove-history-version') : deny('invalid-target');
		case 'retire-source':
			return governanceCovered(policy.sourceGovernance) ? allow('eligible-for-retirement') : deny('governance-gap');
		default:
			return deny('invalid-transition');
	}
}

export function evaluateExports(context: LifecycleContext, items: readonly LifecycleItem[]) {
	return Object.freeze(items.map((item) => evaluateLifecycle(context, item, 'export')));
}
