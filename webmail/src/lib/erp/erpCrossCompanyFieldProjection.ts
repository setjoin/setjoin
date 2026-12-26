/** T27 Stage-0 pure synthetic TypeScript ERP boundary model. No live authority. */
export const ERP_CROSS_COMPANY_FIELD_PROJECTION_POSTURE = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

export const PROJECTION_FIELDS = Object.freeze({
	partner: Object.freeze({
		exclusive: Object.freeze(['name', 'contactName', 'paymentTermsDays', 'quoteBasis'] as const),
		shared: Object.freeze(['name'] as const),
		parent: Object.freeze(['name'] as const),
	}),
	product: Object.freeze({
		exclusive: Object.freeze([
			'name', 'sku', 'unitCategory', 'conversionFactor', 'currency', 'cost', 'quoteBasis',
		] as const),
		shared: Object.freeze(['name', 'sku', 'unitCategory'] as const),
		parent: Object.freeze(['name', 'sku'] as const),
	}),
});

type Model = keyof typeof PROJECTION_FIELDS;
type Scope = keyof typeof PROJECTION_FIELDS[Model];
type Field = typeof PROJECTION_FIELDS[Model]['exclusive'][number];
type Row = Readonly<Partial<Record<Field, string | number>>>;

interface Membership {
	readonly organizationId: string;
	readonly subjectId: string;
	readonly deviceId: string;
	readonly companyId: string;
	readonly role: 'sales' | 'manager' | 'guest';
	readonly membershipRevision: number;
	readonly selectionGeneration: number;
}

interface Validity {
	readonly validFrom: string;
	readonly expiresOn: string;
}

interface Source {
	readonly organizationId: string;
	readonly ownerCompanyId: string;
	readonly masterId: string;
	readonly revision: number;
}

export type ProjectionMaster = Source & Validity & Readonly<{
	importId: string;
	name: string;
	quoteBasis: string;
}> & (
	| Readonly<{
		model: 'partner';
		contactId: string;
		contactName: string;
		paymentTermsDays: number;
	}>
	| Readonly<{
		model: 'product';
		sku: string;
		unitCategory: string;
		conversionFactor: number;
		currency: string;
		cost: number;
	}>
);

/** Evidence for an existing association. Only T36 or T37 can establish it. */
export type ProjectionReceipt = Source & Readonly<{
	receiptId: string;
	companyId: string;
	targetId: string;
	mappingRevision: number;
	status: 'verified' | 'disconnected';
}> & (
	| Readonly<{ kind: 'T36'; contactId: string; targetContactId: string }>
	| Readonly<{ kind: 'T37' }>
);

type Request = Readonly<{ fields: readonly Field[] }> & (
	| Readonly<{ action: 'list' | 'export' }>
	| Readonly<{ action: 'search'; query: string }>
	| Readonly<{ action: 'readback'; targetId: string; targetContactId: string | null }>
);

export interface ProjectionGrant extends Membership, Validity {
	readonly receiptId: string;
	readonly status: 'approved' | 'revoked';
	readonly ownerCompanyId: string;
	readonly model: Model;
	readonly scope: Scope;
	readonly action: Request['action'];
	readonly fields: readonly Field[];
}

/** One T04 company selection and one owner/model batch, scoped to a single operation. */
export interface ProjectionInput {
	readonly asOf: string;
	readonly actor: Membership & Readonly<{ authenticated: boolean }>;
	readonly ownerCompanyId: string;
	readonly parentCompanyId: string | null;
	readonly model: Model;
	readonly mappingRevision: number;
	readonly request: Request;
	readonly grants: readonly ProjectionGrant[];
	readonly masters: readonly ProjectionMaster[];
	readonly receipts: readonly ProjectionReceipt[];
}

export interface ProjectionResult {
	readonly allowed: boolean;
	readonly rows: readonly Row[];
}

const denied: ProjectionResult = Object.freeze({ allowed: false, rows: Object.freeze([]) });

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
}

function positiveRevision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validText(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function current(window: Validity, day: string): boolean {
	return validDay(window.validFrom) && validDay(window.expiresOn) &&
		window.validFrom <= day && day < window.expiresOn;
}

function subset(fields: readonly Field[], permitted: readonly Field[]): boolean {
	return Array.isArray(fields) && fields.length > 0 && new Set(fields).size === fields.length &&
		Array.from(fields).every((field) => permitted.includes(field));
}

function authorized(input: ProjectionInput, grant: ProjectionGrant): boolean {
	const { actor, ownerCompanyId, parentCompanyId, model, request, asOf } = input;
	if (!actor || actor.authenticated !== true || !request || !grant ||
		(actor.role !== 'sales' && actor.role !== 'manager') ||
		(model !== 'partner' && model !== 'product') ||
		![actor.organizationId, actor.subjectId, actor.deviceId, actor.companyId,
			ownerCompanyId, grant.receiptId].every(validId) ||
		(parentCompanyId !== null && (!validId(parentCompanyId) || parentCompanyId === ownerCompanyId)) ||
		!positiveRevision(actor.membershipRevision) || !positiveRevision(actor.selectionGeneration) ||
		!positiveRevision(input.mappingRevision) || !validDay(asOf)) return false;

	if (grant.status !== 'approved' || !current(grant, asOf) ||
		grant.organizationId !== actor.organizationId || grant.subjectId !== actor.subjectId ||
		grant.deviceId !== actor.deviceId || grant.companyId !== actor.companyId ||
		grant.role !== actor.role || grant.membershipRevision !== actor.membershipRevision ||
		grant.selectionGeneration !== actor.selectionGeneration || grant.ownerCompanyId !== ownerCompanyId ||
		grant.model !== model || grant.action !== request.action) return false;

	const scope = actor.companyId === ownerCompanyId ? 'exclusive'
		: actor.companyId === parentCompanyId ? 'parent' : 'shared';
	if (grant.scope !== scope || (scope === 'parent' && actor.role !== 'manager') ||
		!subset(grant.fields, PROJECTION_FIELDS[model][scope]) ||
		!subset(request.fields, grant.fields)) return false;

	switch (request.action) {
		case 'list':
		case 'export': return true;
		case 'search': return validText(request.query);
		case 'readback': return validId(request.targetId) && (model === 'partner'
			? request.targetContactId !== null && validId(request.targetContactId)
			: request.targetContactId === null);
		default: return false;
	}
}

function validMaster(master: ProjectionMaster, input: ProjectionInput): boolean {
	if (!master || master.model !== input.model || master.organizationId !== input.actor.organizationId ||
		master.ownerCompanyId !== input.ownerCompanyId || !validId(master.masterId) ||
		!validId(master.importId) || !positiveRevision(master.revision) || !current(master, input.asOf) ||
		!validText(master.name) || !validText(master.quoteBasis)) return false;
	if (master.model === 'partner') {
		return validId(master.contactId) && validText(master.contactName) &&
			Number.isSafeInteger(master.paymentTermsDays) && master.paymentTermsDays >= 0;
	}
	return validId(master.sku) && validId(master.unitCategory) &&
		typeof master.currency === 'string' && /^[A-Z]{3}$/.test(master.currency) &&
		Number.isFinite(master.conversionFactor) && master.conversionFactor > 0 &&
		Number.isFinite(master.cost) && master.cost >= 0;
}

function matches(master: ProjectionMaster, receipt: ProjectionReceipt, input: ProjectionInput): boolean {
	const local = input.actor.companyId === input.ownerCompanyId;
	if (receipt.status !== 'verified' || receipt.organizationId !== master.organizationId ||
		receipt.ownerCompanyId !== master.ownerCompanyId || receipt.companyId !== input.actor.companyId ||
		receipt.revision !== master.revision || receipt.mappingRevision !== input.mappingRevision ||
		(local && receipt.targetId !== master.masterId)) return false;
	if (master.model === 'product') return receipt.kind === 'T37';
	return receipt.kind === 'T36' && receipt.contactId === master.contactId &&
		validId(receipt.targetContactId) && (!local || receipt.targetContactId === master.contactId);
}

/** Reject the entire batch on ambiguous evidence, including rows outside a search or readback. */
export function erpCrossCompanyFieldProjection(input: ProjectionInput): ProjectionResult {
	const grant = input?.grants?.[0];
	if (!grant || !Array.isArray(input.grants) || input.grants.length !== 1 ||
		!authorized(input, grant) || !Array.isArray(input.masters) || input.masters.length === 0 ||
		!Array.isArray(input.receipts) || input.masters.length !== input.receipts.length) return denied;

	const receipts = new Map<string, ProjectionReceipt>();
	const receiptIds = new Set([grant.receiptId]);
	const targets = new Set<string>();
	const targetContacts = new Set<string>();
	for (const receipt of input.receipts) {
		if (!receipt || !validId(receipt.receiptId) || !validId(receipt.targetId) ||
			!validId(receipt.masterId) || receiptIds.has(receipt.receiptId) ||
			receipts.has(receipt.masterId) || targets.has(receipt.targetId)) return denied;
		if (receipt.kind === 'T36') {
			if (targetContacts.has(receipt.targetContactId)) return denied;
			targetContacts.add(receipt.targetContactId);
		}
		receiptIds.add(receipt.receiptId);
		targets.add(receipt.targetId);
		receipts.set(receipt.masterId, receipt);
	}

	const { request } = input;
	const imports = new Set<string>();
	const contacts = new Set<string>();
	const rows: Row[] = [];
	for (const master of input.masters) {
		if (!validMaster(master, input) || imports.has(master.importId)) return denied;
		imports.add(master.importId);
		if (master.model === 'partner') {
			if (contacts.has(master.contactId)) return denied;
			contacts.add(master.contactId);
		}
		const receipt = receipts.get(master.masterId);
		if (!receipt || !matches(master, receipt, input)) return denied;
		receipts.delete(master.masterId);
		if (request.action === 'readback') {
			if (receipt.targetId !== request.targetId) continue;
			if (receipt.kind === 'T36' && receipt.targetContactId !== request.targetContactId) return denied;
		}

		const row: Partial<Record<Field, string | number>> = {};
		const values: Row = master;
		for (const field of request.fields) {
			const value = values[field];
			if (typeof value !== 'string' && typeof value !== 'number') return denied;
			row[field] = value;
		}
		if (request.action === 'search' && !Object.values(row).some((value) =>
			String(value).toLowerCase().includes(request.query.toLowerCase()))) continue;
		rows.push(Object.freeze(row));
	}
	if (request.action === 'readback' && rows.length !== 1) return denied;
	return Object.freeze({ allowed: true, rows: Object.freeze(rows) });
}
