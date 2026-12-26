// T33 Stage-0 pure synthetic TypeScript ERP boundary model.
export const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Source = 'sales' | 'invoicing';
type Field = 'title' | 'summary' | 'suggestion';

export type SearchScope = Readonly<{
	organizationId: string;
	subjectId: string;
	deviceId: string;
	companyId: string;
	membershipRevision: number;
	accessRevision: number;
	selectionGeneration: number;
	role: 'salesperson' | 'guest';
	action: 'search';
}>;

export type SearchRequest = SearchScope & Readonly<{
	requestId: string;
	asOf: string;
	query: string;
	pageSize: number;
}>;

export type SearchGrant = Readonly<{
	scope: SearchScope;
	receiptId: string;
	status: 'active' | 'revoked';
	validFrom: string;
	validThrough: string;
	sources: readonly Readonly<{ source: Source; fields: readonly Field[] }>[];
}>;

// The index supplies only a key and a revision. The source owns the current
// decision and text for that key under the enclosing response's request.
export type SearchCandidate = Readonly<{
	organizationId: string;
	companyId: string;
	documentId: string;
	indexedRevision: number;
	recheck: Readonly<{
		receiptId: string;
		accessRevision: number;
		revision: number;
		decision: 'read' | 'denied';
		fields: readonly Field[];
		title: string | null;
		summary: string | null;
		suggestion: string | null;
	}>;
}>;

export type SearchResponse = Readonly<{
	request: SearchRequest;
	source: Source;
	receiptId: string;
	status: 'available' | 'unavailable';
	candidates: readonly SearchCandidate[];
}>;

type ResultRow = Readonly<{
	source: Source;
	documentId: string;
	title: string;
	summary: string | null;
}>;

// In-memory continuation only. Neither source positions nor document keys
// are exposed on the cursor. Recompute the authorized projection on every call.
class SearchCursor {
	readonly #binding: string;
	readonly #offset: number;

	constructor(binding: string, offset: number) {
		this.#binding = binding;
		this.#offset = offset;
		Object.freeze(this);
	}

	static resume(cursor: SearchCursor | null, binding: string): number {
		if (cursor === null) return 0;
		return typeof cursor === 'object' && #binding in cursor && cursor.#binding === binding
			? cursor.#offset : -1;
	}
}

export type SearchPage = Readonly<{
	status: 'complete' | 'incomplete' | 'discarded';
	rows: readonly ResultRow[];
	suggestions: readonly string[];
	total: number | null;
	nextCursor: SearchCursor | null;
}>;

const discarded: SearchPage = Object.freeze({
	status: 'discarded',
	rows: Object.freeze([]),
	suggestions: Object.freeze([]),
	total: null,
	nextCursor: null
});

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new Date(value);
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function validText(value: string | null): value is string {
	return typeof value === 'string' && value.trim().length > 0 &&
		!/\p{Cc}/u.test(value);
}

function isList(value: unknown): boolean {
	return Array.isArray(value);
}

function validFields(fields: readonly Field[]): boolean {
	if (!isList(fields) || new Set(fields).size !== fields.length) return false;
	for (const field of fields) {
		if (field !== 'title' && field !== 'summary' && field !== 'suggestion') return false;
	}
	return true;
}

function sameScope(scope: SearchScope, current: SearchRequest): boolean {
	return scope?.organizationId === current.organizationId &&
		scope.subjectId === current.subjectId && scope.deviceId === current.deviceId &&
		scope.companyId === current.companyId && scope.role === current.role &&
		scope.action === current.action && scope.membershipRevision === current.membershipRevision &&
		scope.accessRevision === current.accessRevision &&
		scope.selectionGeneration === current.selectionGeneration;
}

function currentRequest(request: SearchRequest, current: SearchRequest): boolean {
	return sameScope(request, current) && request.requestId === current.requestId &&
		request.query === current.query && request.pageSize === current.pageSize &&
		request.asOf === current.asOf;
}

function authorized(current: SearchRequest, grant: SearchGrant): boolean {
	return validId(current?.organizationId) && validId(current.subjectId) &&
		validId(current.deviceId) && validId(current.companyId) && validId(current.requestId) &&
		positive(current.membershipRevision) && positive(current.accessRevision) &&
		positive(current.selectionGeneration) && positive(current.pageSize) &&
		current.role === 'salesperson' && current.action === 'search' &&
		validText(current.query) && validDay(current.asOf) &&
		sameScope(grant?.scope, current) && grant.status === 'active' && validId(grant.receiptId) &&
		validDay(grant.validFrom) && validDay(grant.validThrough) &&
		grant.validFrom <= current.asOf && current.asOf <= grant.validThrough &&
		isList(grant.sources) && grant.sources.length > 0;
}

function takeReceipt(seen: Set<string>, id: string): boolean {
	if (!validId(id) || seen.has(id)) return false;
	seen.add(id);
	return true;
}

function validCandidate(candidate: SearchCandidate, accessRevision: number, receipts: Set<string>): boolean {
	if (!validId(candidate?.organizationId) || !validId(candidate.companyId) ||
		!validId(candidate.documentId) || !positive(candidate.indexedRevision)) return false;
	const check = candidate.recheck;
	if (!takeReceipt(receipts, check?.receiptId) || check.accessRevision !== accessRevision ||
		!positive(check.revision) ||
		check.revision < candidate.indexedRevision || !validFields(check.fields)) return false;
	if (check.decision === 'denied') {
		return check.fields.length === 0 && check.title === null &&
			check.summary === null && check.suggestion === null;
	}
	return check.decision === 'read' &&
		(check.title === null ? !check.fields.includes('title') : validText(check.title)) &&
		(check.summary === null || validText(check.summary)) &&
		(check.suggestion === null || validText(check.suggestion));
}

type Match = Readonly<{ row: ResultRow; suggestion: string | null }>;

function project(
	current: SearchRequest,
	source: Source,
	fields: readonly Field[],
	candidate: SearchCandidate
): Match | null {
	const check = candidate.recheck;
	const readable = (field: Field) => fields.includes(field) && check.fields.includes(field);
	if (candidate.organizationId !== current.organizationId || candidate.companyId !== current.companyId ||
		check.decision !== 'read' || !readable('title') || check.title === null) return null;

	const summary = readable('summary') ? check.summary : null;
	const suggestion = readable('suggestion') ? check.suggestion : null;
	const term = current.query.trim().toLowerCase();
	if (![check.title, summary, suggestion].some(text => text?.toLowerCase().includes(term))) return null;
	const row = Object.freeze({ source, documentId: candidate.documentId, title: check.title, summary });
	return { row, suggestion };
}

export function erpCrossAppSearchBoundary(
	current: SearchRequest,
	grant: SearchGrant,
	responses: readonly SearchResponse[],
	cursor: SearchPage['nextCursor'] = null
): SearchPage {
	if (!authorized(current, grant) || !isList(responses) ||
		responses.length !== grant.sources.length) return discarded;

	const receipts = new Set([grant.receiptId]);
	const sources = new Set<Source>();
	const matches: Match[] = [];
	let incomplete = false;
	for (const permission of grant.sources) {
		const source = permission?.source;
		if ((source !== 'sales' && source !== 'invoicing') || sources.has(source) ||
			!validFields(permission.fields)) return discarded;
		sources.add(source);
		const response = responses.find(item => item?.source === source);
		if (!response || !currentRequest(response.request, current) ||
			!takeReceipt(receipts, response.receiptId) || !isList(response.candidates)) return discarded;
		if (response.status === 'unavailable') {
			if (response.candidates.length !== 0) return discarded;
			incomplete = true;
			continue;
		}
		if (response.status !== 'available') return discarded;
		const keys = new Set<string>();
		for (const candidate of response.candidates) {
			if (!validCandidate(candidate, current.accessRevision, receipts)) return discarded;
			const key = JSON.stringify([candidate.organizationId, candidate.companyId, candidate.documentId]);
			if (keys.has(key)) return discarded;
			keys.add(key);
			const match = project(current, source, permission.fields, candidate);
			if (match) matches.push(match);
		}
	}

	// Stable ordering ignores index ranks, hidden records and response arrival order.
	matches.sort((a, b) => {
		const left = a.row.source + ':' + a.row.documentId;
		const right = b.row.source + ':' + b.row.documentId;
		return left < right ? -1 : left > right ? 1 : 0;
	});
	const binding = JSON.stringify([
		current.organizationId, current.subjectId, current.deviceId, current.companyId,
		current.membershipRevision, current.accessRevision, current.selectionGeneration,
		current.requestId, current.asOf, current.query, current.pageSize, grant.receiptId,
		incomplete, matches
	]);
	const offset = SearchCursor.resume(cursor, binding);
	if (offset < 0) return discarded;
	const page = matches.slice(offset, offset + current.pageSize);
	const end = offset + page.length;
	const suggestions = new Set<string>();
	for (const match of page) {
		if (match.suggestion !== null) suggestions.add(match.suggestion);
	}
	return Object.freeze<SearchPage>({
		status: incomplete ? 'incomplete' : 'complete',
		rows: Object.freeze(page.map(match => match.row)),
		suggestions: Object.freeze([...suggestions]),
		total: incomplete ? null : matches.length,
		nextCursor: end < matches.length ? new SearchCursor(binding, end) : null
	});
}
