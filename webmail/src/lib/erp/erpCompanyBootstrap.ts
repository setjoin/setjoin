/** T03.a Stage-0 pure synthetic TypeScript ERP boundary model. */
export const erpCompanyBootstrapStage = Object.freeze({
	stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Action = 'assign' | 'revoke' | 'regrant';
type Role = 'administrator' | 'employee' | 'guest' | 'customer';

type Operator = Readonly<{
	organizationId: number;
	actorId: number;
	deviceId: number;
}>;

type Member = Readonly<{
	organizationId: number;
	memberKey: number;
	subjectId: number;
}>;

type AdminGrant = Operator & Readonly<{
	grantId: number;
	source: 'company-administration';
	status: 'active' | 'revoked';
	companyIds: readonly number[];
	startsAtMs: number;
	expiresAtMs: number;
}>;

type Revision = Readonly<{
	membershipRevision: number;
	selectionGeneration: number;
}>;

export type CompanyBootstrapReceipt = Member & Operator & Revision & Readonly<{
	receiptId: number;
	grantId: number;
	action: Action;
	/** Companies changed by this action, independent of the resulting active set. */
	companyIds: readonly number[];
	revocationResult: 'revoked' | 'not-applicable';
}>;

export type CompanyBootstrapInput = Readonly<{
	nowMs: number;
	directory: Readonly<{ organizationId: number; companyIds: readonly number[] }>;
	actor: Operator & Readonly<{ authenticated: boolean; role: Role }>;
	grant: AdminGrant | null;
	member: Member & Readonly<{ role: Role; formalAccount: boolean }>;
	/** Independently observed counters before the proposed change. */
	current: Revision;
	history: readonly CompanyBootstrapReceipt[];
	change: Readonly<{
		action: Action;
		companyIds: readonly number[];
		expected: Revision;
		receipt: CompanyBootstrapReceipt | null;
	}>;
}>;

type Membership = Member & Revision & Readonly<{ companyIds: readonly number[] }>;
export type CompanyBootstrapResult =
	| Readonly<{ outcome: 'denied' }>
	| Readonly<{ outcome: 'simulated'; membership: Membership; receipt: CompanyBootstrapReceipt }>;

const denied = Object.freeze({ outcome: 'denied' } as const);

function positiveInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function validCompanies(ids: readonly number[], scope?: readonly number[]): boolean {
	if (!Array.isArray(ids) || ids.length === 0) return false;
	const seen = new Set<number>();
	for (const id of ids) {
		if (!positiveInteger(id) || seen.has(id) || (scope && !scope.includes(id))) return false;
		seen.add(id);
	}
	return true;
}

function authorized(input: CompanyBootstrapInput, grant: AdminGrant): boolean {
	const { directory, actor, member, nowMs } = input;
	return positiveInteger(directory?.organizationId) && validCompanies(directory.companyIds)
		&& actor?.authenticated === true && actor.role === 'administrator'
		&& actor.organizationId === directory.organizationId
		&& positiveInteger(actor.actorId) && positiveInteger(actor.deviceId)
		&& member?.formalAccount === true && member.role === 'employee'
		&& member.organizationId === directory.organizationId && positiveInteger(member.memberKey)
		&& positiveInteger(member.subjectId) && member.subjectId !== actor.actorId
		&& grant.source === 'company-administration' && grant.status === 'active' && positiveInteger(grant.grantId)
		&& grant.organizationId === directory.organizationId && grant.actorId === actor.actorId
		&& grant.deviceId === actor.deviceId && validCompanies(grant.companyIds, directory.companyIds)
		&& positiveInteger(nowMs) && positiveInteger(grant.startsAtMs) && positiveInteger(grant.expiresAtMs)
		&& grant.startsAtMs <= nowMs && nowMs < grant.expiresAtMs;
}

function matchesScope(entry: CompanyBootstrapReceipt, member: Member, grant: AdminGrant): boolean {
	return entry?.organizationId === member.organizationId && entry.memberKey === member.memberKey
		&& entry.subjectId === member.subjectId && entry.actorId === grant.actorId
		&& entry.deviceId === grant.deviceId && entry.grantId === grant.grantId
		&& validCompanies(entry.companyIds, grant.companyIds);
}

/** One synthetic bootstrap sequence uses a single scoped administrator grant. */
export function modelErpCompanyBootstrap(input: CompanyBootstrapInput): CompanyBootstrapResult {
	const grant = input?.grant;
	if (!grant || !authorized(input, grant)) return denied;
	const { member, current, history, change } = input;
	if (!Array.isArray(history) || current?.membershipRevision !== history.length
		|| !Number.isSafeInteger(current.selectionGeneration) || current.selectionGeneration < 0
		|| change?.expected?.membershipRevision !== current.membershipRevision
		|| change.expected.selectionGeneration !== current.selectionGeneration
		|| !validCompanies(change.companyIds, grant.companyIds)) return denied;

	const receipt = change.receipt;
	if (!receipt || receipt.action !== change.action
		|| !validCompanies(receipt.companyIds, change.companyIds)
		|| receipt.companyIds.length !== change.companyIds.length
		|| receipt.selectionGeneration !== current.selectionGeneration + 1) return denied;

	// Replay from an empty membership. Remember withdrawn companies even after the last removal.
	const active = new Set<number>();
	const withdrawn = new Set<number>();
	const seen = new Set<number>();
	let revision = 0;
	let generation = 0;
	const timeline: readonly CompanyBootstrapReceipt[] = [...history, receipt];
	for (const entry of timeline) {
		if (!matchesScope(entry, member, grant) || !positiveInteger(entry.receiptId) || seen.has(entry.receiptId)
			|| entry.membershipRevision !== revision + 1
			|| !positiveInteger(entry.selectionGeneration) || entry.selectionGeneration <= generation
			|| entry.revocationResult !== (entry.action === 'revoke' ? 'revoked' : 'not-applicable')) {
			return denied;
		}
		for (const id of entry.companyIds) {
			switch (entry.action) {
				case 'assign':
					if (active.has(id) || withdrawn.has(id)) return denied;
					active.add(id);
					break;
				case 'revoke':
					if (!active.delete(id)) return denied;
					withdrawn.add(id);
					break;
				case 'regrant':
					if (!withdrawn.delete(id)) return denied;
					active.add(id);
					break;
				default:
					return denied;
			}
		}
		seen.add(entry.receiptId);
		revision = entry.membershipRevision;
		generation = entry.selectionGeneration;
	}

	const { organizationId, memberKey, subjectId } = member;
	const next = { organizationId, memberKey, subjectId, membershipRevision: revision, selectionGeneration: generation };
	return Object.freeze({
		outcome: 'simulated',
		membership: Object.freeze({ ...next, companyIds: Object.freeze([...active].sort((a, b) => a - b)) }),
		receipt: Object.freeze({
			...next, actorId: grant.actorId, deviceId: grant.deviceId, grantId: grant.grantId,
			receiptId: receipt.receiptId, action: receipt.action, revocationResult: receipt.revocationResult,
			companyIds: Object.freeze([...receipt.companyIds])
		})
	} as const);
}
