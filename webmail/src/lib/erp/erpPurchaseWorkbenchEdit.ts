// T26 Stage-0 pure synthetic TypeScript ERP boundary. No live authority or I/O.
const posture = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending',
} as const);

export type PurchaseScope = Readonly<{
	sampleKey: string;
	viewId: string;
	language: 'en' | 'zh' | 'de';
	organizationId: string;
	subjectId: string;
	deviceId: string;
	companyId: string;
	orderId: string;
	role: 'buyer' | 'viewer';
	membershipRevision: number;
	selectionGeneration: number;
	fieldRevision: number;
}>;

const surfaces = ['form', 'query', 'action', 'download'] as const;
const fields = ['productId', 'quantity', 'unitPriceMinor', 'plannedDate', 'title'] as const;
type Surface = typeof surfaces[number];
type Field = typeof fields[number];

export type PurchaseAccess = Readonly<{
	current: PurchaseScope;
	today: string;
	orderRevision: number;
	grant: Readonly<{
		scope: PurchaseScope;
		expiresOn: string;
		revoked: boolean;
		surfaces: readonly Surface[];
		fields: readonly Field[];
	}>;
}>;

export type PurchaseRow =
	| Readonly<{ kind: 'section'; key: string; title: string }>
	| Readonly<{
		kind: 'line';
		key: string;
		productId: string;
		quantity: number;
		unitPriceMinor: number;
		plannedDate: string;
	}>;

export type PurchaseReadback = Readonly<{
	companyId: string;
	orderId: string;
	revision: number;
	rows: readonly PurchaseRow[];
	totalMinor: number;
}>;

type KeyMapping = Readonly<{ temporary: string; persistent: string }>;
type Warning = 'price-changed' | 'delivery-delay';
type Control = 'generic' | 'business-with-fallback' | 'business-only';

export type PurchaseSaveReceipt = Readonly<{
	receiptId: string;
	scope: PurchaseScope;
	baseRevision: number;
	sequence: number;
	mapping: readonly KeyMapping[];
	readback: PurchaseReadback;
}>;

export type PurchaseAction =
	| Readonly<{ kind: 'form' | 'query' | 'download' | 'cancel' }>
	| Readonly<{ kind: 'insert'; index: number; row: PurchaseRow; control: Control }>
	| Readonly<{ kind: 'edit'; row: PurchaseRow; control: Control }>
	| Readonly<{ kind: 'link'; key: string; unitPriceMinor: number; warning: Warning | null }>
	| Readonly<{ kind: 'save'; receipt: PurchaseSaveReceipt | null }>
	| Readonly<{ kind: 'refresh'; readback: PurchaseReadback }>;

export type PurchaseWorkbenchEdit = Readonly<{
	p2: PurchaseScope;
	retest: Readonly<{ receiptId: string; purpose: 'T26'; scope: PurchaseScope }>;
	original: PurchaseReadback;
	access: PurchaseAccess;
	steps: readonly Readonly<{ access: PurchaseAccess; sequence: number; action: PurchaseAction }>[];
}>;

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function date(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new Date(value + 'T00:00:00Z');
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function validScope(scope: PurchaseScope): boolean {
	return !!scope && scope.role === 'buyer' && ['en', 'zh', 'de'].includes(scope.language)
		&& [scope.sampleKey, scope.viewId, scope.organizationId, scope.subjectId, scope.deviceId,
			scope.companyId, scope.orderId].every(id)
		&& [scope.membershipRevision, scope.selectionGeneration, scope.fieldRevision].every(positive);
}

function sameScope(p2: PurchaseScope, observed: PurchaseScope): boolean {
	return validScope(observed) && p2.sampleKey === observed.sampleKey && p2.viewId === observed.viewId
		&& p2.language === observed.language && p2.organizationId === observed.organizationId
		&& p2.subjectId === observed.subjectId && p2.deviceId === observed.deviceId
		&& p2.companyId === observed.companyId && p2.orderId === observed.orderId
		&& p2.membershipRevision === observed.membershipRevision
		&& p2.selectionGeneration === observed.selectionGeneration && p2.fieldRevision === observed.fieldRevision;
}

function subset<T>(values: readonly T[], allowed: readonly T[]): boolean {
	return Array.isArray(values) && new Set(values).size === values.length
		&& Array.from(values).every((value) => allowed.includes(value));
}

// Each surface exposes the full synthetic grid, including both row kinds.
function permits(scope: PurchaseScope, access: PurchaseAccess, surface: Surface): boolean {
	const grant = access?.grant;
	return !!grant && sameScope(scope, access.current) && sameScope(scope, grant.scope)
		&& grant.revoked === false && date(access.today) && date(grant.expiresOn)
		&& access.today < grant.expiresOn && subset(grant.surfaces, surfaces)
		&& grant.surfaces.includes('form') && grant.surfaces.includes(surface) && subset(grant.fields, fields)
		&& grant.fields.length === fields.length;
}

function surfaceFor(action: PurchaseAction): Surface | null {
	switch (action?.kind) {
		case 'form': case 'query': case 'download': return action.kind;
		case 'refresh': return 'query';
		case 'edit': case 'insert': case 'link': case 'cancel': case 'save': return 'action';
		default: return null;
	}
}

// Project only validated primitives. Section rows cannot carry hidden line amounts.
function copyRow(row: PurchaseRow): PurchaseRow | null {
	if (!row || !id(row.key)) return null;
	const { key, kind } = row;
	if (kind === 'section' && Object.keys(row).length === 3 && typeof row.title === 'string'
		&& row.title.trim() && !/\p{Cc}/u.test(row.title)) {
		return Object.freeze({ kind, key, title: row.title });
	}
	if (kind !== 'line' || Object.keys(row).length !== 6) return null;
	const { productId, quantity, unitPriceMinor, plannedDate } = row;
	if (!id(productId) || !positive(quantity) || !Number.isSafeInteger(unitPriceMinor)
		|| unitPriceMinor < 0 || !date(plannedDate)) return null;
	return Object.freeze({ kind, key, productId, quantity, unitPriceMinor, plannedDate });
}

function total(rows: readonly PurchaseRow[]): number {
	return rows.reduce((sum, row) =>
		row.kind === 'line' ? sum + row.quantity * row.unitPriceMinor : sum, 0);
}

function readOrder(scope: PurchaseScope, order: PurchaseReadback): PurchaseReadback | null {
	if (!order || order.companyId !== scope.companyId || order.orderId !== scope.orderId
		|| !positive(order.revision) || !Array.isArray(order.rows)) return null;
	const rows: PurchaseRow[] = [];
	const seen = new Set<string>();
	for (const input of order.rows) {
		const row = copyRow(input);
		if (!row || row.key.startsWith('tmp-') || seen.has(row.key)) return null;
		seen.add(row.key);
		rows.push(row);
	}
	if (!Number.isSafeInteger(order.totalMinor) || total(rows) !== order.totalMinor) return null;
	return Object.freeze({
		orderId: order.orderId, companyId: order.companyId, revision: order.revision,
		rows: Object.freeze(rows), totalMinor: order.totalMinor,
	});
}

function matches(rows: readonly PurchaseRow[], readback: PurchaseReadback): boolean {
	return rows.length === readback.rows.length && rows.every((row, index) => {
		const actual = readback.rows[index];
		if (actual.key !== row.key) return false;
		if (row.kind === 'section') return actual.kind === 'section' && row.title === actual.title;
		return actual.kind === 'line' && row.productId === actual.productId
			&& row.quantity === actual.quantity && row.unitPriceMinor === actual.unitPriceMinor
			&& row.plannedDate === actual.plannedDate;
	});
}

function reconcile(rows: readonly PurchaseRow[], receipt: PurchaseSaveReceipt, saved: PurchaseReadback) {
	const temporary = new Set(rows.filter((row) => row.key.startsWith('tmp-')).map((row) => row.key));
	if (!Array.isArray(receipt.mapping) || receipt.mapping.length !== temporary.size) return null;
	const keys = new Map<string, string>();
	for (const pair of receipt.mapping) {
		if (!pair || !temporary.delete(pair.temporary) || !id(pair.persistent)) return null;
		keys.set(pair.temporary, pair.persistent);
	}
	// The readback already guarantees unique persistent keys, including pre-existing rows.
	const expected = rows.map((row) => ({ ...row, key: keys.get(row.key) ?? row.key }));
	if (!matches(expected, saved)) return null;
	return Array.from(keys, ([temporary, persistent]) => Object.freeze({ temporary, persistent }));
}

function blocked(reason: 'p2' | 'access' | 'original' | 'invalid-step') {
	return Object.freeze({ ...posture, reason, draft: null, saved: null } as const);
}

type Outcome = 'ready' | 'stale' | 'pending-support' | 'invalid-edit' | 'save-failed'
	| 'readback-mismatch' | 'dirty-refresh';

/** Replay one synthetic order. The original P2 sample and all supplied receipts stay untouched. */
export function evaluatePurchaseWorkbenchEdit(input: PurchaseWorkbenchEdit) {
	const { p2, retest, original, access, steps } = input;
	if (!validScope(p2) || retest?.purpose !== 'T26' || !id(retest.receiptId)
		|| !sameScope(p2, retest.scope)) return blocked('p2');
	if (!permits(p2, access, 'form')) return blocked('access');
	const initial = readOrder(p2, original);
	if (!initial || initial.revision !== access.orderRevision) return blocked('original');
	if (!Array.isArray(steps)) return blocked('invalid-step');

	let saved = initial;
	let rows = saved.rows;
	let sequence = 0;
	let ignoredLinks = 0;
	let linkKey: string | null = null;
	let today = access.today;
	const warnings = new Map<string, Warning>();
	const mapping: KeyMapping[] = [];
	const usedKeys = new Set<string>();
	const receipts = new Set([retest.receiptId]);

	function result(reason: Outcome) {
		return Object.freeze({
			...posture, reason, saved, sequence, ignoredLinks,
			draft: Object.freeze({
				rows, totalMinor: total(rows), dirty: rows !== saved.rows,
				warnings: Object.freeze(Array.from(warnings, ([key, warning]) => Object.freeze({ key, warning }))),
			}),
			mapping: Object.freeze(mapping),
		});
	}

	for (const step of steps) {
		const action: PurchaseAction = step?.action;
		const surface = surfaceFor(action);
		if (!surface) return blocked('invalid-step');
		const current: PurchaseAccess = step.access;
		if (!permits(p2, current, surface) || current.today < today
			|| (action.kind === 'save' && !current.grant.surfaces.includes('query'))
			|| current.orderRevision !== saved.revision) return blocked('access');
		today = current.today;
		if (!Number.isSafeInteger(step.sequence) || step.sequence < 0) return blocked('invalid-step');
		if (action.kind === 'link') {
			if (!id(action.key) || !Number.isSafeInteger(action.unitPriceMinor)
				|| action.unitPriceMinor < 0 || (action.warning !== null
					&& action.warning !== 'price-changed' && action.warning !== 'delivery-delay')) {
				return result('invalid-edit');
			}
			if (step.sequence < sequence) {
				ignoredLinks++;
				continue;
			}
		}
		if (step.sequence !== sequence) return result('stale');

		switch (action.kind) {
			case 'form': case 'query': case 'download':
				continue;
			case 'insert': case 'edit': {
				if (action.control === 'business-only') return result('pending-support');
				if (action.control !== 'generic' && action.control !== 'business-with-fallback') {
					return blocked('invalid-step');
				}
				const row = copyRow(action.row);
				if (!row) return result('invalid-edit');
				const next = [...rows];
				if (action.kind === 'insert') {
					if (!row.key.startsWith('tmp-') || !id(row.key.slice(4)) || usedKeys.has(row.key)
						|| !Number.isSafeInteger(action.index) || action.index < 0 || action.index > rows.length) {
						return result('invalid-edit');
					}
					usedKeys.add(row.key);
					next.splice(action.index, 0, row);
				} else {
					const index = rows.findIndex((item) => item.key === row.key);
					if (index < 0 || rows[index].kind !== row.kind) return result('invalid-edit');
					next[index] = row;
				}
				if (!Number.isSafeInteger(total(next))) return result('invalid-edit');
				rows = Object.freeze(next);
				linkKey = row.kind === 'line' ? row.key : null;
				warnings.delete(row.key);
				break;
			}
			case 'link': {
				if (!linkKey || action.key !== linkKey) return result('invalid-edit');
				const next = rows.map((row) => row.key === linkKey && row.kind === 'line'
					? Object.freeze({ ...row, unitPriceMinor: action.unitPriceMinor }) : row);
				if (!Number.isSafeInteger(total(next))) return result('invalid-edit');
				rows = Object.freeze(next);
				if (action.warning) warnings.set(linkKey, action.warning);
				linkKey = null;
				break;
			}
			case 'cancel':
				rows = saved.rows;
				warnings.clear();
				linkKey = null;
				break;
			case 'save': {
				const receipt = action.receipt;
				if (rows === saved.rows || !receipt || !id(receipt.receiptId) || receipts.has(receipt.receiptId)
					|| !sameScope(p2, receipt.scope) || receipt.sequence !== sequence
					|| receipt.baseRevision !== saved.revision) return result('save-failed');
				const readback = readOrder(p2, receipt.readback);
				if (!readback || readback.revision <= saved.revision) return result('save-failed');
				const pairs = reconcile(rows, receipt, readback);
				if (!pairs) return result('readback-mismatch');
				receipts.add(receipt.receiptId);
				for (const pair of pairs) mapping.push(pair);
				saved = readback;
				rows = saved.rows;
				warnings.clear();
				linkKey = null;
				break;
			}
			case 'refresh': {
				if (rows !== saved.rows) return result('dirty-refresh');
				const readback = readOrder(p2, action.readback);
				if (!readback || readback.revision !== saved.revision || !matches(rows, readback)) {
					return result('readback-mismatch');
				}
				continue;
			}
		}
		sequence++;
	}
	return result('ready');
}
