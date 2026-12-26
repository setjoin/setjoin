// Stage-0 pure synthetic TypeScript ERP boundary model. All evidence is fixture data.
export const erpCardT39 = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Grant = Readonly<{
	subjectId: string;
	companyId: string;
	teamId: string;
	role: 'sales-supervisor' | 'quotation-handler';
	revoked: boolean;
	expiresOn: string;
}>;

type MasterEntry = Readonly<{ id: string; companyId: string; restricted: boolean }>;
type Master = Readonly<{
	revision: number;
	validFrom: string;
	validThrough: string;
	currency: 'USD';
	partners: readonly (MasterEntry & Readonly<{ displayName: string }>)[];
	products: readonly (MasterEntry & Readonly<{
		unitCategoryId: string;
		salesUnitCategoryId: string;
		conversionFactor: number;
	}>)[];
}>;

/** The approved revision fixes the parties, destination and T38 lookup key. */
export type T39Terms = Readonly<{
	companyId: string;
	opportunityId: string;
	revision: number;
	masterRevision: number;
	partnerId: string;
	productId: string;
	quantity: number;
	sourceTeamId: string;
	targetTeamId: string;
	handlerId: string;
	key: string;
}>;

type Evidence = Readonly<{ receiptId: string; terms: T39Terms }>;
type Link = Evidence & Readonly<{ result: 'created' | 'found'; quotationId: string }>;
type Receipt = Link | (Evidence & Readonly<{ result: 'rejected'; quotationId: null }>);
type State =
	| Readonly<{ stage: 'qualified'; link: null }>
	| Readonly<{ stage: 'quoted'; link: Link }>;

export type T39Snapshot = Readonly<{
	asOf: string;
	companyId: string;
	service: Readonly<{
		home: 'sale';
		installed: boolean;
		companyCount: number;
		locale: 'en_US';
		demo: boolean;
		invoicePolicy: 'ordered';
	}>;
	master: Master;
	grants: readonly Grant[];
	opportunities: readonly Readonly<{ terms: T39Terms; approved: boolean; state: State }>[];
}>;

export type T39Request = Readonly<{ subjectId: string }> & (
	| Readonly<{ action: 'convert'; confirmed: boolean; selection: T39Terms; receipt: Receipt | null }>
	| Readonly<{ action: 'read'; via: 'search' | 'activity' | 'old-address'; opportunityId: string }>
);

const blocked = Object.freeze({ ...erpCardT39, status: 'blocked' } as const);

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function revision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function indexById<T>(entries: readonly T[], key: (entry: T) => string) {
	if (!Array.isArray(entries)) return null;
	const index = new Map<string, T>();
	for (const entry of entries) {
		if (!entry) return null;
		const value = key(entry);
		if (!id(value) || index.has(value)) return null;
		index.set(value, entry);
	}
	return index;
}

function matches(a: T39Terms, b: T39Terms): boolean {
	return !!b && a.companyId === b.companyId && a.opportunityId === b.opportunityId
		&& a.revision === b.revision && a.masterRevision === b.masterRevision
		&& a.partnerId === b.partnerId && a.productId === b.productId && a.quantity === b.quantity
		&& a.sourceTeamId === b.sourceTeamId && a.targetTeamId === b.targetTeamId
		&& a.handlerId === b.handlerId && a.key === b.key;
}

function validLink(terms: T39Terms, link: Link): boolean {
	return !!link && (link.result === 'created' || link.result === 'found')
		&& id(link.receiptId) && id(link.quotationId) && matches(terms, link.terms);
}

// Project only validated primitives. Fixture extensions never enter the returned state.
function copyLink(link: Link): Link {
	const { companyId, opportunityId, revision, masterRevision, partnerId, productId,
		quantity, sourceTeamId, targetTeamId, handlerId, key } = link.terms;
	const terms = Object.freeze({ companyId, opportunityId, revision, masterRevision,
		partnerId, productId, quantity, sourceTeamId, targetTeamId, handlerId, key });
	return Object.freeze({ terms, receiptId: link.receiptId, result: link.result,
		quotationId: link.quotationId });
}

function checkSnapshot(snapshot: T39Snapshot) {
	const { asOf, companyId, service, master } = snapshot;
	if (!day(asOf) || !id(companyId) || service?.home !== 'sale' || service.installed !== true
		|| service.companyCount !== 1 || service.locale !== 'en_US' || service.demo !== false
		|| service.invoicePolicy !== 'ordered' || master?.currency !== 'USD'
		|| !revision(master.revision) || !day(master.validFrom) || !day(master.validThrough)
		|| asOf < master.validFrom || asOf > master.validThrough) return null;

	const grants = indexById(snapshot.grants, grant => grant.subjectId);
	const partners = indexById(master.partners, partner => partner.id);
	const products = indexById(master.products, product => product.id);
	const opportunities = indexById(snapshot.opportunities, row => row.terms?.opportunityId);
	if (!grants || !partners || !products || !opportunities) return null;
	for (const partner of partners.values()) {
		if (partner.companyId !== companyId || typeof partner.restricted !== 'boolean') return null;
	}
	for (const product of products.values()) {
		if (product.companyId !== companyId || typeof product.restricted !== 'boolean'
			|| !id(product.unitCategoryId) || product.unitCategoryId !== product.salesUnitCategoryId
			|| !Number.isFinite(product.conversionFactor) || product.conversionFactor <= 0) return null;
	}
	for (const grant of grants.values()) {
		if (grant.companyId !== companyId || !id(grant.teamId) || !day(grant.expiresOn)
			|| typeof grant.revoked !== 'boolean'
			|| (grant.role !== 'sales-supervisor' && grant.role !== 'quotation-handler')) return null;
	}

	const keys = new Set<string>();
	const quotations = new Set<string>();
	const receipts = new Set<string>();
	for (const { terms, state, approved } of opportunities.values()) {
		const product = products.get(terms.productId);
		if (typeof approved !== 'boolean' || terms.companyId !== companyId || !revision(terms.revision)
			|| terms.masterRevision !== master.revision || !id(terms.sourceTeamId)
			|| !id(terms.targetTeamId) || !id(terms.handlerId) || !id(terms.key)
			|| keys.has(terms.key) || !partners.has(terms.partnerId) || !product
			|| !Number.isFinite(terms.quantity) || terms.quantity <= 0) return null;
		const converted = terms.quantity * product.conversionFactor;
		if (!Number.isFinite(converted) || converted <= 0) return null;
		keys.add(terms.key);
		if (state?.stage === 'qualified' && state.link === null) continue;
		if (state?.stage !== 'quoted' || !approved || !validLink(terms, state.link)
			|| quotations.has(state.link.quotationId) || receipts.has(state.link.receiptId)) return null;
		quotations.add(state.link.quotationId);
		receipts.add(state.link.receiptId);
	}
	return { grants, partners, products, opportunities, quotations, receipts };
}

/** Replay against the latest synthetic snapshot. Only a linked quote transfers ownership. */
export function modelErpCardT39(snapshot: T39Snapshot, request: T39Request) {
	if (!snapshot || !request || (request.action !== 'read' && request.action !== 'convert')) return blocked;
	const checked = checkSnapshot(snapshot);
	if (!checked) return blocked;
	const { grants, partners, products, opportunities, quotations, receipts } = checked;
	const actor = grants.get(request.subjectId);
	const row = opportunities.get(request.action === 'read'
		? request.opportunityId : request.selection?.opportunityId);
	if (!actor || actor.revoked || actor.expiresOn < snapshot.asOf || !row?.approved) return blocked;

	const { terms, state } = row;
	const teamId = state.link ? terms.targetTeamId : terms.sourceTeamId;
	if (actor.teamId !== teamId || partners.get(terms.partnerId)?.restricted !== false
		|| products.get(terms.productId)?.restricted !== false) return blocked;

	if (request.action === 'read') {
		if (request.via !== 'search' && request.via !== 'activity' && request.via !== 'old-address') return blocked;
		if (actor.role === 'quotation-handler' && (!state.link || actor.subjectId !== terms.handlerId)) return blocked;
		return Object.freeze({ ...erpCardT39, status: 'visible', teamId,
			opportunityId: terms.opportunityId, partnerId: terms.partnerId,
			stage: state.stage, quotationId: state.link?.quotationId ?? null } as const);
	}

	const handler = grants.get(terms.handlerId);
	const { receipt } = request;
	if (actor.role !== 'sales-supervisor' || request.confirmed !== true || !matches(terms, request.selection)
		|| !handler || handler.role !== 'quotation-handler' || handler.teamId !== terms.targetTeamId
		|| handler.revoked || handler.expiresOn < snapshot.asOf || !receipt) return blocked;

	if (receipt.result === 'rejected') {
		if (state.link || receipt.quotationId !== null || !id(receipt.receiptId)
			|| receipts.has(receipt.receiptId) || !matches(terms, receipt.terms)) return blocked;
		return Object.freeze({ ...erpCardT39, status: 'rejected',
			state: Object.freeze({ stage: 'qualified', link: null } as const) } as const);
	}
	if (!validLink(terms, receipt)) return blocked;
	if (state.link) {
		if (receipt.quotationId !== state.link.quotationId) return blocked;
		if (receipt.receiptId === state.link.receiptId) {
			if (receipt.result !== state.link.result) return blocked;
		} else if (receipt.result !== 'found' || receipts.has(receipt.receiptId)) return blocked;
	} else if (quotations.has(receipt.quotationId) || receipts.has(receipt.receiptId)) return blocked;

	const link = copyLink(state.link ?? receipt);
	return Object.freeze({ ...erpCardT39, status: state.link || receipt.result === 'found' ? 'reused' : 'linked',
		state: Object.freeze({ stage: 'quoted', link } as const) } as const);
}
