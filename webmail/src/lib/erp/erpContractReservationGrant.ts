/** T06. Stage-0 pure synthetic TypeScript ERP boundary model. No live execution. */
export const erpContractReservationGrantPosture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Company = Readonly<{ tenantId: number; companyId: number }>;
type Principal = Company & Readonly<{ actorId: number }>;
type Confirmation = Principal & Readonly<{
	operationId: number;
	orderId: number;
	orderRevision: number;
	authorizationRevision: number;
	receiptId: number;
}>;

export type ErpReservationLine = Company & Readonly<{
	orderId: number;
	lineId: number;
	revision: number;
	kind: 'goods' | 'service';
	productId: number;
	quantity: number;
}>;

type Contract = Readonly<{
	consumerId: 'sales';
	providerId: 'inventory';
	version: number;
	operation: 'reserve-order';
	scope: 'order-lines';
}>;

type GrantPin = Readonly<{
	grantId: number;
	grantRevision: number;
	providerRevision: number;
	receiptId: number;
}>;

/** Internal snapshot from planning time, separate from the caller's request. */
export type ErpReservationPlan = Confirmation & Readonly<{
	consumerRevision: number;
	lines: readonly ErpReservationLine[];
	grant: GrantPin | null;
}>;

type Bridge = Readonly<{
	provider: Company & Readonly<{
		appId: 'inventory';
		active: boolean;
		revision: number;
		contract: Contract;
	}> | null;
	grant: Principal & Readonly<{
		grantId: number;
		revision: number;
		status: 'active' | 'revoked';
		validFromMs: number;
		expiresAtMs: number;
		contract: Contract;
	}> | null;
	/** Current grant generation and inclusive invalidation watermark from T05. */
	receipt: GrantPin & Readonly<{ revokedThrough: number }> | null;
}>;

/** Independent synthetic readbacks at invocation. T04 supplies the current scope. */
export type ErpReservationReadback = Readonly<{
	nowMs: number;
	subject: Principal & Readonly<{
		role: 'salesperson' | 'viewer';
		canEnterSales: boolean;
		hasInventoryMenu: boolean;
		canReadInventory: boolean;
	}>;
	authorization: Confirmation & Readonly<{
		source: 'current-company';
		canConfirm: boolean;
	}> | null;
	order: Company & Readonly<{
		orderId: number;
		revision: number;
		lines: readonly ErpReservationLine[];
	}>;
	consumer: Company & Readonly<{
		appId: 'sales';
		active: boolean;
		revision: number;
		declaration: Contract | null;
	}>;
	/** Per-confirmation evidence. A service-only order needs no inventory bridge. */
	bridge: Bridge | null;
}>;

export type ErpReservationRequest = Readonly<{
	operation: 'confirm-order' | 'browse-inventory' | 'read-stock';
	operationId: number;
	orderId: number;
}>;

type Refusal =
	| 'request' | 'entry' | 'authorization' | 'order' | 'lines'
	| 'consumer' | 'declaration' | 'provider' | 'grant' | 'receipt' | 'stale-plan';

function deny(reason: Refusal) {
	return Object.freeze({
		outcome: 'deny', reason, wouldRollback: true, reservations: Object.freeze([])
	} as const);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function sameCompany(a: Company, b: Company): boolean {
	return a.tenantId === b.tenantId && a.companyId === b.companyId;
}

function samePrincipal(a: Principal, b: Principal): boolean {
	return sameCompany(a, b) && a.actorId === b.actorId;
}

function supported(contract: Contract | null): boolean {
	return contract?.consumerId === 'sales' && contract.providerId === 'inventory' &&
		contract.version === 1 && contract.operation === 'reserve-order' &&
		contract.scope === 'order-lines';
}

function checkConfirmation(
	request: ErpReservationRequest,
	plan: ErpReservationPlan,
	current: ErpReservationReadback
): Refusal | null {
	// The caller may select a confirmation, never supply scope, quantities or a read filter.
	if (request?.operation !== 'confirm-order' || !positive(request.operationId) ||
		!positive(request.orderId)) return 'request';
	const keys = Reflect.ownKeys(request);
	if (keys.length !== 3 || keys.some(key =>
		key !== 'operation' && key !== 'operationId' && key !== 'orderId'
	)) {
		return 'request';
	}
	const { subject, authorization, order, consumer } = current;
	if (!subject || !positive(subject.actorId) || !positive(subject.tenantId) ||
		!positive(subject.companyId) || subject.role !== 'salesperson' ||
		subject.canEnterSales !== true || typeof subject.hasInventoryMenu !== 'boolean' ||
		typeof subject.canReadInventory !== 'boolean') return 'entry';
	if (!authorization || authorization.source !== 'current-company' ||
		authorization.canConfirm !== true || !samePrincipal(subject, authorization) ||
		!positive(authorization.receiptId) || !positive(authorization.authorizationRevision) ||
		authorization.orderId !== request.orderId || authorization.operationId !== request.operationId) {
		return 'authorization';
	}
	if (!order || !sameCompany(subject, order) || order.orderId !== request.orderId ||
		!positive(order.revision) || order.revision !== authorization.orderRevision) return 'order';
	if (!consumer || consumer.appId !== 'sales' || consumer.active !== true ||
		!sameCompany(subject, consumer) || !positive(consumer.revision)) return 'consumer';
	if (!plan || !samePrincipal(subject, plan) || plan.receiptId !== authorization.receiptId ||
		plan.authorizationRevision !== authorization.authorizationRevision ||
		plan.orderId !== order.orderId || plan.orderRevision !== order.revision ||
		plan.operationId !== request.operationId || plan.consumerRevision !== consumer.revision) {
		return 'stale-plan';
	}
	return null;
}

/** Match the complete line set by key, including service lines. Consume each key once. */
function matchesLines(plan: ErpReservationPlan, lines: readonly ErpReservationLine[]): boolean {
	if (!Array.isArray(lines) || !lines.length || !Array.isArray(plan.lines) ||
		lines.length !== plan.lines.length) return false;
	const expected = new Map<number, ErpReservationLine>();
	for (const line of plan.lines) {
		if (!line || !sameCompany(plan, line) || line.orderId !== plan.orderId ||
			!positive(line.lineId) || expected.has(line.lineId)) return false;
		expected.set(line.lineId, line);
	}
	for (const line of lines) {
		if (!line || !sameCompany(plan, line) || line.orderId !== plan.orderId ||
			!positive(line.revision) || !positive(line.productId) || !positive(line.quantity) ||
			(line.kind !== 'goods' && line.kind !== 'service')) return false;
		const prior = expected.get(line.lineId);
		if (!prior || prior.revision !== line.revision || prior.kind !== line.kind ||
			prior.productId !== line.productId || prior.quantity !== line.quantity) return false;
		expected.delete(line.lineId);
	}
	return expected.size === 0;
}

function checkBridge(
	pin: GrantPin | null,
	{ subject, bridge, nowMs }: ErpReservationReadback
): Refusal | null {
	const provider = bridge?.provider;
	if (!provider || provider.appId !== 'inventory' || provider.active !== true ||
		!sameCompany(subject, provider) || !positive(provider.revision) ||
		!supported(provider.contract)) return 'provider';
	const grant = bridge?.grant;
	if (!grant || grant.status !== 'active' || !samePrincipal(subject, grant) ||
		!supported(grant.contract) || !positive(grant.grantId) || !positive(grant.revision) ||
		!positive(grant.validFromMs) || !positive(grant.expiresAtMs) ||
		nowMs < grant.validFromMs || nowMs >= grant.expiresAtMs) return 'grant';
	const receipt = bridge?.receipt;
	if (!receipt || !positive(receipt.receiptId) || receipt.grantId !== grant.grantId ||
		receipt.grantRevision !== grant.revision || receipt.providerRevision !== provider.revision ||
		!Number.isSafeInteger(receipt.revokedThrough) || receipt.revokedThrough < 0 ||
		receipt.revokedThrough >= grant.revision) return 'receipt';
	if (!pin || pin.grantId !== receipt.grantId || pin.receiptId !== receipt.receiptId ||
		pin.grantRevision !== receipt.grantRevision ||
		pin.providerRevision !== receipt.providerRevision) return 'stale-plan';
	return null;
}

/** Model one atomic decision. No inventory ACL is conferred and no writes occur. */
export function evaluateErpContractReservationGrant(
	request: ErpReservationRequest,
	plan: ErpReservationPlan,
	current: ErpReservationReadback
) {
	if (!current || !positive(current.nowMs)) return deny('authorization');
	const refusal = checkConfirmation(request, plan, current);
	if (refusal) return deny(refusal);
	const { lines } = current.order;
	if (!matchesLines(plan, lines)) return deny('lines');
	const goods = lines.filter(line => line.kind === 'goods');
	const declaration = current.consumer.declaration;
	if ((goods.length > 0 || declaration !== null) && !supported(declaration)) return deny('declaration');
	if (!goods.length) {
		if (plan.grant !== null || current.bridge !== null) return deny('stale-plan');
		return Object.freeze({
			outcome: 'service-only', wouldRollback: false, reservations: Object.freeze([])
		} as const);
	}
	const bridgeRefusal = checkBridge(plan.grant, current);
	if (bridgeRefusal) return deny(bridgeRefusal);
	const reservations = goods.map(({ lineId, productId, quantity }) =>
		Object.freeze({ lineId, productId, quantity })
	);
	return Object.freeze({
		outcome: 'would-reserve', wouldRollback: false, reservations: Object.freeze(reservations)
	} as const);
}
