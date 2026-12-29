/** Synthetic workflows only. The trusted caller owns the current state and supplies live grants. */
type Macro = 'PostExpenseTotal' | 'PostAndNotifyExpenseTotal';

interface Request {
	readonly macro: Macro;
	readonly idempotencyKey: string;
	readonly reportId: string;
	readonly amountsCents: readonly number[];
	readonly recipientId: string | null;
}

type Scope =
	| { readonly action: 'write-total'; readonly reportId: string }
	| { readonly action: 'notify'; readonly reportId: string; readonly recipientId: string };

type Grant = Scope & { readonly macro: Macro; readonly approverId: string };

interface Identity {
	readonly tenantId: string;
	readonly actorId: string;
}

export interface NativeMacroAccess extends Identity {
	readonly grants: readonly Grant[];
	/** Maximum number of simulated notifications in this snapshot. */
	readonly outboxLimit: number;
}

interface Report {
	readonly reportId: string;
	readonly totalCents: number;
}

type Effect = Scope & { readonly approverId: string };

export interface NativeMacroPreview extends Request, Identity {
	readonly calculation: { readonly action: 'sum-cents'; readonly totalCents: number };
	readonly previousTotalCents: number | null;
	readonly effects: readonly Effect[];
	readonly legacyCodeExecuted: false;
}

type Outcome =
	| 'invalid-input' | 'overflow' | 'wrong-identity' | 'permission-denied'
	| 'preview' | 'unconfirmed' | 'stale-preview' | 'key-conflict' | 'replayed'
	| 'rolled-back' | 'applied';

export interface NativeMacroAudit {
	readonly tenantId: string | null;
	readonly actorId: string | null;
	readonly macro: Macro | null;
	readonly idempotencyKey: string | null;
	readonly outcome: Outcome;
	readonly effects: readonly Effect[];
	readonly failedStep: 'sum-cents' | Scope['action'] | null;
	readonly legacyCodeExecuted: false;
}

export interface NativeMacroState extends Identity {
	readonly reports: readonly Report[];
	readonly outbox: readonly (Report & { readonly recipientId: string })[];
	readonly receipts: readonly NativeMacroPreview[];
	readonly pending: NativeMacroPreview | null;
	readonly audit: readonly NativeMacroAudit[];
}

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value);
}

export function createNativeMacroState({ tenantId, actorId }: Identity): NativeMacroState {
	if (!identifier(tenantId) || !identifier(actorId)) throw new TypeError('Invalid macro identity');
	return Object.freeze({
		tenantId, actorId, pending: null, reports: Object.freeze([]), outbox: Object.freeze([]),
		receipts: Object.freeze([]), audit: Object.freeze([])
	});
}

// Accept only the two data shapes. Never read inherited fields or invoke accessors.
function parseRequest(input: unknown): Request | null {
	if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
	const prototype = Object.getPrototypeOf(input);
	if (prototype !== null && prototype !== Object.prototype) return null;
	const field = (key: string): unknown => Object.getOwnPropertyDescriptor(input, key)?.value;
	const macro = field('macro');
	const idempotencyKey = field('idempotencyKey');
	const reportId = field('reportId');
	const amounts = field('amountsCents');
	if (macro !== 'PostExpenseTotal' && macro !== 'PostAndNotifyExpenseTotal') return null;
	const notify = macro === 'PostAndNotifyExpenseTotal';
	const recipientId = notify ? field('recipientId') : null;
	if (Reflect.ownKeys(input).length !== (notify ? 5 : 4) ||
		!identifier(idempotencyKey) || !identifier(reportId) ||
		(notify && !identifier(recipientId)) ||
		!Array.isArray(amounts)) return null;
	const count: unknown = Object.getOwnPropertyDescriptor(amounts, 'length')?.value;
	if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 1 || count > 1000) return null;
	const amountsCents: number[] = [];
	for (let index = 0; index < count; index++) {
		const amount: unknown = Object.getOwnPropertyDescriptor(amounts, index)?.value;
		if (typeof amount !== 'number' || !Number.isSafeInteger(amount) || amount < 0) return null;
		amountsCents.push(amount);
	}
	return Object.freeze({
		macro, idempotencyKey, reportId, amountsCents: Object.freeze(amountsCents),
		recipientId: typeof recipientId === 'string' ? recipientId : null
	});
}

function sameOwner(state: Identity, access: Identity): boolean {
	return state.tenantId === access.tenantId && state.actorId === access.actorId;
}

function approver(access: NativeMacroAccess, macro: Macro, scope: Scope): string | null {
	if (!Array.isArray(access.grants)) return null;
	const matches: readonly Grant[] = access.grants.filter((grant: Grant) =>
		grant?.macro === macro && grant.reportId === scope.reportId &&
		(scope.action === 'write-total' ? grant.action === 'write-total' :
			grant.action === 'notify' && grant.recipientId === scope.recipientId));
	return matches.length === 1 && identifier(matches[0].approverId) ? matches[0].approverId : null;
}

function sameInput(a: Request, b: Request): boolean {
	return a.macro === b.macro && a.reportId === b.reportId && a.recipientId === b.recipientId &&
		a.amountsCents.length === b.amountsCents.length &&
		a.amountsCents.every((value, index) => value === b.amountsCents[index]);
}

// Each attempt retires the previous review. Keep raw expense lines out of audit entries.
function record(
	state: NativeMacroState, outcome: Outcome, request: Request | null,
	effects: readonly Effect[] = [], failedStep: NativeMacroAudit['failedStep'] = null
): NativeMacroState {
	const entry: NativeMacroAudit = Object.freeze({
		tenantId: outcome === 'wrong-identity' ? null : state.tenantId,
		actorId: outcome === 'wrong-identity' ? null : state.actorId,
		macro: request?.macro ?? null,
		idempotencyKey: request?.idempotencyKey ?? null, outcome,
		effects: Object.freeze(effects), failedStep, legacyCodeExecuted: false
	});
	return Object.freeze({ ...state, pending: null, audit: Object.freeze([...state.audit, entry]) });
}

/** Dry run. Only the audit and pending review change, and no key is reserved. */
export function previewNativeMacro(
	state: NativeMacroState, input: unknown, access: NativeMacroAccess
): NativeMacroState {
	if (!sameOwner(state, access)) return record(state, 'wrong-identity', null);
	let request: Request | null;
	try {
		request = parseRequest(input);
	} catch {
		// A revoked proxy can throw during inspection. Still retire any previous preview.
		return record(state, 'invalid-input', null);
	}
	if (!request) return record(state, 'invalid-input', null);
	const { macro, reportId, recipientId, idempotencyKey, amountsCents } = request;
	const scopes: Scope[] = [{ action: 'write-total', reportId }];
	if (recipientId) scopes.push({ action: 'notify', reportId, recipientId });
	const effects: Effect[] = [];
	for (const scope of scopes) {
		const approverId = approver(access, macro, scope);
		if (!approverId) return record(state, 'permission-denied', request, effects, scope.action);
		effects.push(Object.freeze({ ...scope, approverId }));
	}

	const prior = state.receipts.find(item => item.idempotencyKey === idempotencyKey);
	if (prior) {
		return sameInput(prior, request)
			? record(state, 'replayed', prior, prior.effects)
			: record(state, 'key-conflict', request, effects);
	}
	const totalCents = amountsCents.reduce((sum, amount) => sum + amount, 0);
	if (!Number.isSafeInteger(totalCents)) return record(state, 'overflow', request, effects, 'sum-cents');
	const pending: NativeMacroPreview = Object.freeze({
		...request, tenantId: state.tenantId, actorId: state.actorId,
		calculation: Object.freeze({ action: 'sum-cents', totalCents } as const),
		previousTotalCents: state.reports.find(report => report.reportId === reportId)?.totalCents ?? null,
		effects: Object.freeze(effects), legacyCodeExecuted: false
	});
	return Object.freeze({ ...record(state, 'preview', request, effects), pending });
}

/** Confirm the exact current review. Publish staged changes and the receipt together. */
export function executeNativeMacro(
	state: NativeMacroState, access: NativeMacroAccess,
	confirmation: { readonly confirmed: boolean; readonly preview: NativeMacroPreview } | null
): NativeMacroState {
	if (!sameOwner(state, access)) return record(state, 'wrong-identity', null);
	const review = state.pending;
	if (confirmation?.confirmed !== true) {
		return record(state, 'unconfirmed', review, review?.effects);
	}
	const confirmed = confirmation.preview;
	if (!review && state.receipts.includes(confirmed)) {
		for (const effect of confirmed.effects) {
			if (!approver(access, confirmed.macro, effect)) {
				return record(state, 'permission-denied', confirmed, [], effect.action);
			}
		}
		return record(state, 'replayed', confirmed, confirmed.effects);
	}
	if (!review || review !== confirmed) return record(state, 'stale-preview', null);

	const report = Object.freeze({ reportId: review.reportId, totalCents: review.calculation.totalCents });
	let reports = state.reports;
	let outbox = state.outbox;
	for (const effect of review.effects) {
		if (approver(access, review.macro, effect) !== effect.approverId) {
			return record(state, 'permission-denied', review, review.effects, effect.action);
		}
		if (effect.action === 'write-total') {
			reports = Object.freeze([...reports.filter(item => item.reportId !== report.reportId), report]);
		} else {
			if (!Number.isSafeInteger(access.outboxLimit) || outbox.length >= access.outboxLimit) {
				return record(state, 'rolled-back', review, review.effects, effect.action);
			}
			const notification = Object.freeze({ ...report, recipientId: effect.recipientId });
			outbox = Object.freeze([...outbox, notification]);
		}
	}
	return record({
		...state, reports, outbox, receipts: Object.freeze([...state.receipts, review])
	}, 'applied', review, review.effects);
}
