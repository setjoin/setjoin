/** T03.b Stage-0 pure synthetic TypeScript ERP boundary model. */
export const erpNoMailCompanySwitch = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

/** The host binds one complete eligibility receipt to this account and device. */
interface EligibilityBinding {
	readonly sourceId: string;
	readonly organizationId: string;
	readonly subjectId: string;
	readonly deviceId: string;
	readonly memberKey: string;
	readonly sessionGeneration: number;
	readonly membershipRevision: number;
	readonly receiptId: string;
}

export interface ErpCompanyScope extends EligibilityBinding {
	readonly selectionGeneration: number;
	readonly companyId: string | null;
}

export interface ErpCompanySession extends ErpCompanyScope {
	readonly authenticated: boolean;
	readonly role: 'employee' | 'guest' | 'customer';
}

interface CompanyEntry {
	readonly companyId: string;
	readonly entryId: string;
}

export interface ErpCompanyGrant extends CompanyEntry {
	readonly status: 'active' | 'revoked';
	readonly expiresAtMs: number;
}

export interface ErpEligibilityProjection extends EligibilityBinding {
	readonly status: 'active' | 'revoked';
	readonly grants: readonly ErpCompanyGrant[];
}

/** Supply the current host observations independently of the page being checked. */
export interface ErpCompanyContext {
	readonly session: ErpCompanySession | null;
	readonly projection: ErpEligibilityProjection | null;
	readonly nowMs: number;
}

type Directory = Readonly<{
	status: 'denied' | 'empty' | 'single' | 'multiple';
	companies: readonly CompanyEntry[];
}>;

const denied: Directory = Object.freeze({ status: 'denied', companies: Object.freeze([]) });

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validSession(session: ErpCompanySession): boolean {
	return session.authenticated === true && session.role === 'employee' &&
		validId(session.sourceId) && validId(session.organizationId) &&
		validId(session.subjectId) && validId(session.deviceId) &&
		validId(session.memberKey) && validId(session.receiptId) &&
		positive(session.sessionGeneration) && positive(session.membershipRevision) &&
		Number.isSafeInteger(session.selectionGeneration) && session.selectionGeneration >= 0 &&
		(session.companyId === null || (validId(session.companyId) && session.selectionGeneration > 0));
}

function sameBinding(current: EligibilityBinding, observed: EligibilityBinding): boolean {
	return current.sourceId === observed.sourceId && current.organizationId === observed.organizationId &&
		current.subjectId === observed.subjectId && current.deviceId === observed.deviceId &&
		current.memberKey === observed.memberKey && current.sessionGeneration === observed.sessionGeneration &&
		current.membershipRevision === observed.membershipRevision && current.receiptId === observed.receiptId;
}

function sameSelection(current: ErpCompanyScope, observed: ErpCompanyScope): boolean {
	return observed != null && sameBinding(current, observed) &&
		current.companyId === observed.companyId && current.selectionGeneration === observed.selectionGeneration;
}

/** Discovery consumes only the formal account projection. Even a sole entry needs selection. */
export function discoverErpCompanies(context: ErpCompanyContext): Directory {
	const { session, projection, nowMs } = context;
	if (!session || !validSession(session) || !positive(nowMs) || projection?.status !== 'active' ||
		!sameBinding(session, projection) || !Array.isArray(projection.grants)) return denied;

	const companies: CompanyEntry[] = [];
	const companyIds = new Set<string>();
	const entryIds = new Set<string>();
	for (const grant of projection.grants) {
		if (!grant || !validId(grant.companyId) || !validId(grant.entryId) ||
			!positive(grant.expiresAtMs) || (grant.status !== 'active' && grant.status !== 'revoked') ||
			companyIds.has(grant.companyId) || entryIds.has(grant.entryId)) return denied;

		// Count inactive rows too, so a conflicting active row cannot mask a withdrawal.
		companyIds.add(grant.companyId);
		entryIds.add(grant.entryId);
		if (grant.status === 'active' && grant.expiresAtMs > nowMs) {
			companies.push(Object.freeze({ companyId: grant.companyId, entryId: grant.entryId }));
		}
	}
	const status = companies.length === 0 ? 'empty' : companies.length === 1 ? 'single' : 'multiple';
	return Object.freeze({ status, companies: Object.freeze(companies) });
}

const pageItems = Object.freeze(['response', 'draft', 'pagination', 'subscription', 'offline'] as const);
export type ErpPageItem = typeof pageItems[number];

export type ErpCompanyAction =
	| Readonly<{ type: 'select'; from: ErpCompanyScope; companyId: string }>
	| Readonly<{ type: 'logout' }>;

const cleared = Object.freeze({ status: 'denied', session: null, discard: pageItems } as const);

/** Replace the prior session with the result, including on denial and logout. */
export function switchErpCompany(context: ErpCompanyContext, action: ErpCompanyAction) {
	if (action?.type === 'logout') {
		return Object.freeze({ status: 'signed-out', session: null, discard: pageItems } as const);
	}
	const { session } = context;
	if (action?.type !== 'select' || !session || !sameSelection(session, action.from) ||
		!validId(action.companyId) || session.selectionGeneration === Number.MAX_SAFE_INTEGER ||
		!discoverErpCompanies(context).companies.some(({ companyId }) => companyId === action.companyId)) {
		return cleared;
	}

	// Copy only validated scalars. A return to the same company also starts a new generation.
	const next: ErpCompanySession = Object.freeze({
		authenticated: true,
		role: 'employee',
		sourceId: session.sourceId,
		organizationId: session.organizationId,
		subjectId: session.subjectId,
		deviceId: session.deviceId,
		memberKey: session.memberKey,
		sessionGeneration: session.sessionGeneration,
		membershipRevision: session.membershipRevision,
		receiptId: session.receiptId,
		selectionGeneration: session.selectionGeneration + 1,
		companyId: action.companyId
	});
	return Object.freeze({ status: 'selected', session: next, discard: pageItems } as const);
}

/** Capture the scope at dispatch or save time. Recheck the grant on every reuse. */
export function canReuseErpPageItem(
	context: ErpCompanyContext, kind: ErpPageItem, captured: ErpCompanyScope
): boolean {
	const { session } = context;
	return pageItems.includes(kind) && session != null && session.companyId !== null &&
		sameSelection(session, captured) &&
		discoverErpCompanies(context).companies.some(({ companyId }) => companyId === session.companyId);
}
