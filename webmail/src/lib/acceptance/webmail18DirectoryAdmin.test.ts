import { describe, expect, it } from 'vitest';
import {
	assessDirectoryOutcome, assessDirectoryRead, confirmDirectoryChange, directoryAdminStage,
	assessPolicyPreview, reviewDirectoryChange, reviewGuestProfile,
	type DirectoryChange, type DirectoryOperator, type DirectoryReply,
	type DirectoryRequest
} from './webmail18DirectoryAdmin';

const identity = { tenantId: 1, actorId: 7, session: 'session-1' } as const;
const operator: DirectoryOperator = {
	...identity, gate: 'available',
	permissions: ['users.read', 'users.create', 'users.suspend', 'users.impersonate', 'users.password_reset',
		'roles.manage', 'guests.manage', 'chat.compliance_manage', 'federation.manage', 'identity.write'],
	domains: [{ tenantId: 1, id: 3, permissions: ['users.read', 'users.create'] }]
};
const account = { tenantId: 1, id: 23, name: 'Lin', email: 'lin@example.test', manageable: true } as const;
const audit = { reasonRef: 'ticket-908', requestRef: 'change-1' } as const;
const missingFlag = undefined as unknown as boolean;
const textFalse = 'false' as unknown as boolean;

function request(surface: DirectoryRequest['surface'], query = ''): DirectoryRequest {
	return { ...identity, subjectId: account.id, surface, query, offset: 0, attempt: 1 };
}

function review(change: DirectoryChange) {
	const result = reviewDirectoryChange(operator, change);
	if (result.state !== 'review') throw new Error('Expected a scoped review');
	return result;
}

function confirm(change: DirectoryChange) {
	const result = confirmDirectoryChange(operator, change, { state: 'confirm', reviewed: review(change), ...audit });
	if (result.state !== 'confirmed') throw new Error('Expected a synthetic confirmation');
	return result;
}

describe('W18 Stage 0 — scoped reads (T37, T39)', () => {
	it('keeps restricted and disabled views free of rows, empty guidance and actions', () => {
		expect(directoryAdminStage).toEqual({ stage: 0, enabled: false, liveVerification: 'pending' });
		expect(Object.isFrozen(directoryAdminStage)).toBe(true);
		const current = request('guests');
		const loaded: DirectoryReply = { request: current, state: 'loaded',
			rows: [{ tenantId: 1, id: 1, subjectId: 23, surface: 'guests', label: 'guest@example.test' }] };
		expect(assessDirectoryRead(identity, 'denied', current, loaded))
			.toEqual({ state: 'denied', next: 'request-access' });
		expect(assessDirectoryRead(identity, 'feature-off', current, loaded))
			.toEqual({ state: 'feature-off', next: 'check-configuration' });
		expect(assessDirectoryRead({ ...identity, tenantId: 2 }, 'available', current, loaded).state).toBe('denied');
	});

	it('rejects an overflowing page range even when the offset itself is representable', () => {
		const row = { tenantId: 1, id: 1, subjectId: 23, surface: 'guests', label: 'Guest' } as const;
		const page = (offset: number) => {
			const current = { ...request('guests'), offset };
			return assessDirectoryRead(identity, 'available', current, { request: current, state: 'loaded', rows: [row] });
		};
		expect(page(Number.MAX_SAFE_INTEGER - 1)).toMatchObject({ state: 'ready', last: Number.MAX_SAFE_INTEGER });
		expect(page(Number.MAX_SAFE_INTEGER)).toMatchObject({ state: 'failed', next: 'retry-read' });
	});

	it('does not infer an empty scope from an incomplete page', () => {
		const current = request('scope-members');
		expect(assessDirectoryRead(identity, 'available', current, {
			request: current, state: 'loaded', rows: new Array<never>(1)
		})).toMatchObject({ state: 'scope-unknown', next: 'retry-read' });
		for (const page of [{ state: 'unknown', rows: [] }, { state: 'loaded' }]) {
			const reply = { request: current, ...page } as unknown as DirectoryReply;
			expect(assessDirectoryRead(identity, 'available', current, reply))
				.toMatchObject({ state: 'scope-unknown', next: 'retry-read' });
		}
		const unbound = { state: 'loaded', rows: [] } as unknown as DirectoryReply;
		expect(assessDirectoryRead(identity, 'available', current, unbound)).toEqual({ state: 'ignored' });
	});

	it('distinguishes configured guest options from effective access for read-only viewers', () => {
		const profile = { tenantId: 1, id: 3, apps: ['chat'], canPost: true, allowDownload: true,
			allowMeetCreate: false, allowMeetHost: true, allowNativeShell: false } as const;
		const viewer = { ...operator, permissions: ['guests.view'] };
		expect(reviewGuestProfile(viewer, profile)).toMatchObject({
			editable: false, post: { effective: true }, nativeShell: false,
			download: { enabled: false, configured: true, effective: false },
			hostMeeting: { effective: false }
		});
		expect(reviewGuestProfile({ ...viewer, gate: 'feature-off' }, profile)).toEqual({ state: 'unavailable' });
		expect(reviewGuestProfile(viewer, { ...profile, apps: 'chat-extra' as unknown as typeof profile.apps }))
			.toEqual({ state: 'unavailable' });
		for (const key of ['canPost', 'allowDownload', 'allowMeetCreate', 'allowMeetHost', 'allowNativeShell']) {
			expect(reviewGuestProfile(viewer, { ...profile, [key]: 'false' })).toEqual({ state: 'unavailable' });
		}
	});

	it('distinguishes retry, successful empty, no match and per-row unknown scope', () => {
		for (const surface of ['channels', 'recordings', 'peers', 'retained-mailboxes', 'samples', 'scope-members'] as const) {
			const current = request(surface);
			expect(assessDirectoryRead(identity, 'available', current, { request: current, state: 'failed' }))
				.toMatchObject({ state: surface === 'scope-members' ? 'scope-unknown' : 'failed',
					subjectId: 23, next: 'retry-read' });
			const retry = { ...current, attempt: 2 };
			expect(assessDirectoryRead(identity, 'available', retry,
				{ request: retry, state: 'loaded', rows: [] }).state).toBe('empty');
		}
		const roles = request('roles', 'billing');
		expect(assessDirectoryRead(identity, 'available', roles, { request: roles, state: 'loaded', rows: [] }))
			.toMatchObject({ state: 'no-match', query: 'billing', next: 'clear-search' });
	});

	it('keeps external targets distinct and requires active confirmation even for ordinary deletion', () => {
		const peer = { tenantId: 1, id: 4, action: 'delete-peer', domain: 'first.test', enabled: false } as const;
		const invite = { tenantId: 1, id: 5, action: 'revoke-invite', inviteId: 'invite-2',
			recipient: 'guest@example.test', pending: true } as const;
		const policy = { tenantId: 1, id: 9, name: 'Archive', action: 'delete-retention', exposedChannels: 0 } as const;
		for (const change of [peer, invite, policy]) {
			expect(confirmDirectoryChange(operator, change, { state: 'cancel' })).toEqual({ state: 'unchanged' });
			expect(confirmDirectoryChange(operator, change, {
				...audit, state: undefined as unknown as 'confirm', reviewed: review(change)
			})).toEqual({ state: 'unchanged' });
			expect(reviewDirectoryChange({ ...operator, gate: 'feature-off' }, change).state).toBe('denied');
		}
		expect(reviewDirectoryChange(operator, { ...peer, enabled: true }).state).toBe('blocked');
		expect(reviewDirectoryChange(operator, { ...peer, enabled: missingFlag }).state).toBe('blocked');
		expect(confirmDirectoryChange(operator, { ...peer, domain: 'second.test' },
			{ ...audit, state: 'confirm', reviewed: review(peer) }).state).toBe('review-again');
		expect(review(invite).details).toMatchObject({ recipient: invite.recipient, impact: 'invalidate-invite' });
		expect(reviewDirectoryChange(operator, { ...invite, pending: textFalse }).state).toBe('blocked');
		expect(confirm(policy).review.requireDestroy).toBe(false);
		const shorter = { ...policy, exposedChannels: 2 };
		const decision = { ...audit, state: 'confirm', reviewed: review(shorter) } as const;
		expect(confirmDirectoryChange(operator, shorter, decision).state).toBe('type-destroy');
		expect(confirmDirectoryChange(operator, shorter, { ...decision, typed: 'DESTROY' }).state).toBe('confirmed');
	});
});

describe('T39 — least privilege and audit', () => {
	const role = { tenantId: 1, id: 10, action: 'edit-role', name: 'Support', builtin: false, affectsActor: false,
		domain: 3, proposedDomain: 3, before: ['users.read'], after: ['users.read', 'users.create'] } as const;

	it('requires management and exact delegated scope over both sides of the edit', () => {
		for (const patch of [{ tenantId: 2 }, { affectsActor: true }, { builtin: true }, { proposedDomain: null },
			{ proposedDomain: 4 }, { domain: null, proposedDomain: null }, { before: ['users.suspend'] },
			{ after: ['users.suspend'] }, { after: ['roles.manage'] }, { after: [] }]) {
			expect(reviewDirectoryChange(operator, { ...role, ...patch }).state).not.toBe('review');
		}
		for (const permissions of [['users.read'], ['users.read', 'users.create'], ['roles.manage']]) {
			expect(reviewDirectoryChange({ ...operator, permissions }, role).state).not.toBe('review');
		}
		const foreign = { tenantId: 2, id: 3, permissions: role.after };
		expect(reviewDirectoryChange({ ...operator, domains: [foreign] }, role).state).toBe('blocked');
	});

	it('rejects scalar permissions for the operator and the delegated domain', () => {
		const permissions = 'roles.manage.extra users.read.extra users.create.extra' as unknown as readonly string[];
		expect(reviewDirectoryChange({ ...operator, permissions }, role).state).toBe('denied');
		const domains = [{ ...operator.domains[0], permissions }];
		expect(reviewDirectoryChange({ ...operator, domains }, role).state).toBe('blocked');
	});

	it('does not treat malformed role permissions as a reviewed empty list', () => {
		const decision = { ...audit, state: 'confirm', reviewed: review({ ...role, before: [] }) } as const;
		for (const value of ['', null]) {
			const permissions = value as unknown as readonly string[];
			expect(confirmDirectoryChange(operator, { ...role, before: permissions }, decision).state).toBe('blocked');
			expect(reviewDirectoryChange(operator, { ...role, after: permissions }).state).toBe('blocked');
		}
	});

	it('blocks a reviewed role edit when protection flags are no longer explicit', () => {
		const decision = { ...audit, state: 'confirm', reviewed: review(role) } as const;
		for (const field of ['builtin', 'affectsActor'] as const) {
			const incomplete = { ...role, [field]: missingFlag };
			expect(confirmDirectoryChange(operator, incomplete, decision).state).toBe('blocked');
		}
	});

	it('blocks conflicting grants for the same tenant and domain in either order', () => {
		const full = operator.domains[0];
		const limited = { ...full, permissions: ['users.read'] };
		const decision = { ...audit, state: 'confirm', reviewed: review(role) } as const;
		for (const domains of [[full, limited], [limited, full]]) {
			expect(confirmDirectoryChange({ ...operator, domains }, role, decision).state).toBe('blocked');
		}
	});

	it('blocks incomplete domain lists even when the matching grant comes first', () => {
		const domains = [...operator.domains];
		domains.length = 2;
		expect(reviewDirectoryChange({ ...operator, domains }, role).state).toBe('blocked');
		expect(reviewDirectoryChange({ ...operator, domains: domains.reverse() }, role).state).toBe('blocked');
		const permissions = [...operator.permissions];
		permissions.length += 1;
		expect(reviewDirectoryChange({ ...operator, permissions }, role).state).toBe('blocked');
		const grant = operator.domains[0];
		const delegated = [...grant.permissions];
		delegated.length += 1;
		expect(reviewDirectoryChange({ ...operator, domains: [{ ...grant, permissions: delegated }] }, role).state)
			.toBe('blocked');
	});

	it('copies and freezes permission lists and rechecks them and the actor at confirmation', () => {
		const after = [...role.after];
		const reviewed = review({ ...role, after });
		after.pop();
		expect(reviewed.details).toMatchObject({ after: ['users.create', 'users.read'] });
		expect(Object.isFrozen(reviewed.details)).toBe(true);
		if (!('after' in reviewed.details)) throw new Error('Missing role snapshot');
		expect(Object.isFrozen(reviewed.details.after)).toBe(true);
		const decision = { ...audit, state: 'confirm', reviewed } as const;
		expect(confirmDirectoryChange(operator, { ...role, after }, decision).state).toBe('review-again');
		expect(confirmDirectoryChange({ ...operator, actorId: 8 }, role, decision).state).toBe('review-again');
		expect(confirmDirectoryChange({ ...operator, session: 'new' }, role, decision).state).toBe('review-again');
		expect(confirmDirectoryChange({ ...operator, permissions: [] }, role, decision).state).toBe('denied');
		expect(confirmDirectoryChange(operator, role, { ...decision, reasonRef: ' ' }).state).toBe('audit-required');
	});

	it('requires a matching audit event and never retries uncertain writes', () => {
		const confirmed = confirm(role);
		expect(Object.isFrozen(confirmed.audit)).toBe(true);
		const event = { ...confirmed.audit, eventRef: 'event-4', outcome: 'applied' } as const;
		expect(assessDirectoryOutcome(operator, confirmed, event).state).toBe('applied');
		expect(assessDirectoryOutcome({ ...operator, session: 'session-2' }, confirmed, event))
			.toEqual({ state: 'ignored' });
		for (const receipt of [null, { ...event, tenantId: 2 }, { ...event, actorId: 3 }, { ...event, eventRef: '' },
			{ ...event, targetId: 11 }, { ...event, requestRef: 'change-2' }, { ...event, reasonRef: 'other' }]) {
			expect(assessDirectoryOutcome(operator, confirmed, receipt))
				.toMatchObject({ state: 'uncertain', next: 'reconcile' });
		}
	});
});

describe('T48 — account ownership and safe failure context', () => {
	it('never enables alias editing on loading, failure, old reads or mixed tenant rows', () => {
		const current = request('aliases');
		const alias = { tenantId: 1, subjectId: 23, surface: 'aliases', id: 5,
			address: 'support@example.test', primary: false } as const;
		const loaded = { request: current, state: 'loaded', rows: [alias] } as const;
		const remove = { ...account, action: 'remove-alias', selection: { current, selectedId: 5, reply: loaded } } as const;
		expect(review(remove).details).toMatchObject({ email: account.email, address: alias.address });
		expect(assessDirectoryRead(identity, 'available', current).state).toBe('loading');
		const failed = { request: current, state: 'failed' } as const;
		expect(assessDirectoryRead(identity, 'available', current, failed).state).toBe('failed');
		const late = { ...loaded, request: { ...current, subjectId: 20 } };
		expect(assessDirectoryRead(identity, 'available', current, late)).toEqual({ state: 'ignored' });
		for (const reply of [undefined, failed, late, { ...loaded, request: { ...current, attempt: 2 } },
			{ ...loaded, rows: [alias, { ...alias, tenantId: 2 }] }, { ...loaded, rows: [{ ...alias, primary: true }] },
			{ ...loaded, rows: [{ ...alias, primary: missingFlag }] }]) {
			expect(reviewDirectoryChange(operator, { ...remove, selection: { current, selectedId: 5, reply } }).state)
				.toBe('blocked');
		}
		expect(reviewDirectoryChange(operator, { ...remove, id: 24 }).state).toBe('blocked');
	});

	it('shows two labelled keys without secrets, cancels safely and binds revocation to one key', () => {
		const current = request('app-passwords');
		const first = { tenantId: 1, subjectId: 23, surface: 'app-passwords', id: 101, name: 'Laptop',
			createdAt: '2024-06-15', lastUsedAt: '2024-06-17', revokedAt: null, secret: 'must-not-leak' } as const;
		const second = { ...first, id: 102, name: 'Phone', createdAt: null, lastUsedAt: null };
		const reply = { request: current, state: 'loaded', rows: [first, second] } as const;
		const view = assessDirectoryRead(identity, 'available', current, reply);
		if (view.state !== 'ready') throw new Error('Expected key list');
		expect(view.rows).toEqual([
			{ id: 101, label: 'Laptop', created: '2024-06-15', lastUsed: '2024-06-17', status: 'active' },
			{ id: 102, label: 'Phone', created: 'unknown', lastUsed: 'never', status: 'active' }
		]);
		expect(Object.isFrozen(view.rows) && view.rows.every(row => Object.isFrozen(row))).toBe(true);
		const revoke = { ...account, action: 'revoke-key', selection: { current, reply, selectedId: 102 } } as const;
		expect(confirmDirectoryChange(operator, revoke, { state: 'cancel' }).state).toBe('unchanged');
		expect(view.rows).toHaveLength(2);
		const confirmed = confirm(revoke);
		expect(confirmed.review.details).toMatchObject({ keyId: 102, label: 'Phone', lastUsed: 'never' });
		expect(confirmed.audit.relatedId).toBe(102);
		expect(assessDirectoryOutcome(operator, confirmed, {
			...confirmed.audit, relatedId: 101, eventRef: 'event-3', outcome: 'applied'
		}).state).toBe('uncertain');
		expect(JSON.stringify(confirmed)).not.toContain(first.secret);
		expect(assessDirectoryRead(identity, 'available', current, { request: current, state: 'failed' }))
			.toMatchObject({ state: 'failed', next: 'retry-read', subjectId: account.id });
	});

	it('requires explicit account eligibility and grant direction again at confirmation', () => {
		for (const grant of [true, false]) {
			const admin = { ...account, action: 'local-admin', grant } as const;
			const decision = { ...audit, state: 'confirm', reviewed: review(admin) } as const;
			expect(confirmDirectoryChange(operator, admin, decision).state).toBe('confirmed');
			expect(confirmDirectoryChange(operator, { ...admin, manageable: textFalse }, decision).state).toBe('blocked');
			expect(confirmDirectoryChange(operator, { ...admin, grant: grant ? textFalse : missingFlag }, decision).state)
				.toBe('blocked');
		}
	});

	it('checks protected accounts, prevents duplicate actions and keeps rejection in the dialog', () => {
		const admin = { ...account, action: 'local-admin', grant: true } as const;
		expect(reviewDirectoryChange(operator, { ...admin, id: identity.actorId }).state).toBe('blocked');
		expect(reviewDirectoryChange(operator, { ...admin, manageable: false }).state).toBe('blocked');
		expect(confirmDirectoryChange(operator, admin, { state: 'busy' })).toEqual({ state: 'busy' });
		expect(review({ ...account, action: 'impersonate' }).details)
			.toMatchObject({ email: account.email, banner: 'show-identity-and-exit' });
		const reset = confirm({ ...account, action: 'reset-password' });
		const event = { ...reset.audit, eventRef: 'event-7', outcome: 'rejected', error: 'private detail' } as const;
		const result = assessDirectoryOutcome(operator, reset, event);
		expect(result).toMatchObject({ state: 'rejected', location: 'dialog', next: 'correct-and-review',
			review: { targetId: account.id, details: { email: account.email } } });
		expect(JSON.stringify(result)).not.toContain(event.error);
	});

	it('counts only visible candidates in the page range', () => {
		for (const surface of ['rebind', 'approvers'] as const) {
			const current = { ...request(surface), offset: 20 };
			const candidate = { tenantId: 1, id: 42, subjectId: 23, surface, email: 'candidate@example.test',
				mailboxId: null, manageable: true };
			expect(assessDirectoryRead(identity, 'available', current, { request: current, state: 'loaded',
				rows: [candidate, { ...candidate, id: 43, manageable: false }, { ...candidate, id: 44, manageable: textFalse }] }))
				.toMatchObject({ state: 'ready', first: 21, last: 21, rows: [{ id: 42, label: candidate.email }] });
		}
	});

	it('keeps eligible approvers independent of rebind candidates', () => {
		const candidate = { tenantId: 1, id: 42, subjectId: 23, email: 'candidate@example.test',
			mailboxId: 4, manageable: true } as const;
		for (const surface of ['rebind', 'approvers'] as const) {
			const current = request(surface, 'candidate');
			const result = assessDirectoryRead(identity, 'available', current, { request: current, state: 'loaded',
				rows: [{ ...candidate, surface }, { ...candidate, surface, id: 43, manageable: false }] });
			expect(result.state).toBe(surface === 'rebind' ? 'no-match' : 'ready');
			if (result.state === 'ready') expect(result.rows).toEqual([{ id: 42, label: candidate.email }]);
		}
	});
});

describe('T49 — department and saved policy changes', () => {
	it('reaches member 501, retains the original department on failure and rejects foreign destinations', () => {
		const current = { ...request('members', 'Lin'), offset: 500 };
		const rows = Array.from({ length: 501 }, (_, i) => ({ tenantId: 1, id: i + 1, subjectId: 23,
			surface: 'members' as const, name: 'Lin', departmentPath: null }));
		expect(assessDirectoryRead(identity, 'available', current,
			{ request: current, state: 'loaded', rows: rows.slice(current.offset) }))
			.toMatchObject({ first: 501, last: 501, query: 'Lin', rows: [{ id: 501, department: 'unassigned' }] });
		const destination = { tenantId: 1, id: 3, path: 'HQ / Finance' };
		const assign = { ...account, id: 501, action: 'assign-department', currentPath: null, destination } as const;
		expect(reviewDirectoryChange(operator, { ...assign, destination: { ...destination, tenantId: 2 } }).state)
			.toBe('blocked');
		const unassign = { ...assign, currentPath: destination.path, destination: null };
		expect(confirmDirectoryChange(operator, { ...unassign, destination: undefined as unknown as null },
			{ ...audit, state: 'confirm', reviewed: review(unassign) }).state).toBe('blocked');
		const confirmed = confirm(assign);
		expect(assessDirectoryOutcome(operator, confirmed, {
			...confirmed.audit, eventRef: 'event-6', outcome: 'unknown' as unknown as 'conflict'
		})).toMatchObject({ state: 'uncertain', next: 'reconcile' });
		expect(assessDirectoryOutcome(operator, confirmed, { ...confirmed.audit, eventRef: 'event-6', outcome: 'conflict' }))
			.toMatchObject({ location: 'original-row', next: 'restore-confirmed-and-retry',
				review: { targetId: 501, details: { current: 'unassigned', proposed: destination.path } } });
		const remove = { ...destination, action: 'delete-department', empty: true } as const;
		expect(reviewDirectoryChange(operator, { ...remove, empty: false }).state).toBe('blocked');
		expect(reviewDirectoryChange(operator, { ...remove, empty: textFalse }).state).toBe('blocked');
		expect(review(remove).details).toMatchObject({ path: destination.path });
		expect(reviewDirectoryChange(operator, { ...destination, action: 'rename-department', name: '  ' }).state)
			.toBe('name-required');
	});

	const policy = { tenantId: 1, id: 6, action: 'apply-policy', updatedAt: '2024-06-15', template: 'first.last',
		conditions: 'department=3', count: 4, dirty: false, job: null } as const;

	it('only shows a preview for the saved version and selected sample mailbox', () => {
		const sample = { tenantId: 1, id: 23, mailboxId: 42 };
		const preview = { ...identity, ...policy, userId: 23, mailboxId: 42, primary: 'lin@example.test' };
		expect(assessPolicyPreview(operator, policy, sample, preview))
			.toMatchObject({ state: 'ready', userId: 23, updatedAt: policy.updatedAt });
		for (const patch of [{ userId: 24 }, { mailboxId: 43 }, { template: 'old' }, { session: 'old' },
			{ primary: '' }, { primary: ' \t ' }]) {
			expect(assessPolicyPreview(operator, policy, sample, { ...preview, ...patch }))
				.toEqual({ state: 'preview-stale' });
		}
		expect(assessPolicyPreview(operator, { ...policy, dirty: true }, sample, preview).state).toBe('preview-stale');
		expect(assessPolicyPreview(operator, { ...policy, dirty: missingFlag }, sample, preview).state).toBe('preview-stale');
	});

	it('withdraws confirmation on draft, revision, scope, template or count changes', () => {
		const decision = { state: 'confirm', reviewed: review(policy), ...audit } as const;
		expect(confirmDirectoryChange(operator, { ...policy, dirty: true }, decision).state).toBe('preview-stale');
		expect(confirmDirectoryChange(operator, { ...policy, dirty: missingFlag }, decision).state).toBe('preview-stale');
		for (const patch of [{ updatedAt: '2024-06-16' }, { template: 'first' }, { conditions: 'department=4' },
			{ count: null }, { count: 0 }]) {
			expect(confirmDirectoryChange(operator, { ...policy, ...patch }, decision).state).toBe('review-again');
		}
		expect(review({ ...policy, count: null }).details).toMatchObject({ count: 'unknown' });
	});

	it('preserves the job lock across status failures and distinguishes execution failures', () => {
		const job = { tenantId: 1, policyId: 6, id: 15, state: 'status-unknown' } as const;
		const decision = { state: 'confirm', reviewed: review(policy), ...audit } as const;
		expect(confirmDirectoryChange(operator, { ...policy, job }, decision))
			.toEqual({ state: 'status-unknown', jobId: 15, next: 'read-status' });
		expect(reviewDirectoryChange(operator, { ...policy, job: { ...job, state: 'failed' } }))
			.toEqual({ state: 'failed', jobId: 15, next: 'review-result' });
		expect(reviewDirectoryChange(operator, { ...policy, job: 'enqueue-unknown' }))
			.toEqual({ state: 'uncertain', next: 'reconcile' });
		for (const invalid of [undefined, { ...job, state: 'review' }]) {
			expect(confirmDirectoryChange(operator, { ...policy, job: invalid as unknown as typeof job }, decision))
				.toEqual({ state: 'uncertain', next: 'reconcile' });
		}
	});
});
