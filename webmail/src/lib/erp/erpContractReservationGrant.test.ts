import { describe, expect, it } from 'vitest';
import {
	erpContractReservationGrantPosture,
	evaluateErpContractReservationGrant as evaluate,
	type ErpReservationPlan,
	type ErpReservationReadback,
	type ErpReservationRequest
} from './erpContractReservationGrant';

const nowMs = Date.parse('2024-06-15T12:00:00Z');

function fixture() {
	const company = { tenantId: 1, companyId: 2 };
	const principal = { ...company, actorId: 3 };
	const request = { operation: 'confirm-order', operationId: 4, orderId: 5 } as const;
	const confirmation = {
		...principal, operationId: 4, orderId: 5, orderRevision: 6,
		authorizationRevision: 7, receiptId: 8
	};
	const goods = {
		...company, orderId: 5, lineId: 10, revision: 2,
		kind: 'goods' as const, productId: 20, quantity: 3
	};
	const service = { ...goods, lineId: 11, productId: 21, kind: 'service' as const };
	const last = { ...goods, lineId: 12, productId: 22, quantity: 1 };
	const lines = [goods, service, last];
	const contract = {
		consumerId: 'sales', providerId: 'inventory', version: 1,
		operation: 'reserve-order', scope: 'order-lines'
	} as const;
	const pin = { grantId: 30, grantRevision: 4, providerRevision: 2, receiptId: 31 };
	const plan = {
		...confirmation, consumerRevision: 3, grant: { ...pin }, lines: lines.map(line => ({ ...line }))
	} satisfies ErpReservationPlan;
	const current = {
		nowMs,
		subject: {
			...principal, role: 'salesperson', canEnterSales: true,
			hasInventoryMenu: false, canReadInventory: false
		},
		authorization: { ...confirmation, source: 'current-company', canConfirm: true },
		order: { ...company, orderId: 5, revision: 6, lines },
		consumer: {
			...company, appId: 'sales', active: true, revision: 3, declaration: { ...contract }
		},
		bridge: {
			provider: { ...company, appId: 'inventory', active: true, revision: 2, contract: { ...contract } },
			grant: {
				...principal, grantId: 30, revision: 4, status: 'active',
				validFromMs: nowMs - 1000, expiresAtMs: nowMs + 1000, contract: { ...contract }
			},
			receipt: { ...pin, revokedThrough: 3 }
		}
	} satisfies ErpReservationReadback;
	return { request, plan, current, goods, service, last, contract };
}

type Refusal = Extract<ReturnType<typeof evaluate>, { outcome: 'deny' }>['reason'];

function expectRollback(
	reason: Refusal,
	current: ErpReservationReadback,
	plan: ErpReservationPlan = fixture().plan,
	request: ErpReservationRequest = fixture().request
) {
	const result = evaluate(request, plan, current);
	expect(result).toStrictEqual({ outcome: 'deny', reason, wouldRollback: true, reservations: [] });
	expect(Object.isFrozen(result)).toBe(true);
	expect(Object.isFrozen(result.reservations)).toBe(true);
}

describe('T06 Stage-0 synthetic reservation boundary', () => {
	it('stays default OFF and proposes only the current goods without inventory access', () => {
		expect(erpContractReservationGrantPosture).toStrictEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		});
		expect(Object.isFrozen(erpContractReservationGrantPosture)).toBe(true);
		const sample = fixture();
		const { request, plan, current, goods } = sample;
		const result = evaluate(request, plan, current);
		expect(evaluate(request, { ...plan, lines: [...plan.lines].reverse() }, current)).toEqual(result);
		expect(result).toStrictEqual({
			outcome: 'would-reserve', wouldRollback: false,
			reservations: [
				{ lineId: 10, productId: 20, quantity: 3 },
				{ lineId: 12, productId: 22, quantity: 1 }
			]
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.reservations)).toBe(true);
		for (const row of result.reservations) expect(Object.isFrozen(row)).toBe(true);
		expect(sample).toStrictEqual(fixture());
		for (const input of [
			request, plan, plan.lines, ...plan.lines, plan.grant, current, current.subject,
			current.order, current.order.lines, ...current.order.lines, current.bridge.receipt
		]) expect(Object.isFrozen(input)).toBe(false);
		goods.quantity = 9;
		expect(result.reservations[0]).toEqual({ lineId: 10, productId: 20, quantity: 3 });
		expectRollback('lines', current, plan, request);
	});

	it('skips inventory for explicitly service-only lines while retaining sales checks', () => {
		const { request, plan, current, service } = fixture();
		const services = { ...plan, grant: null, lines: [{ ...service }] };
		const readback = {
			...current, order: { ...current.order, lines: [service] },
			consumer: { ...current.consumer, declaration: null }, bridge: null
		};
		const result = evaluate(request, services, readback);
		expect(result).toStrictEqual({ outcome: 'service-only', wouldRollback: false, reservations: [] });
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.reservations)).toBe(true);
		expectRollback('authorization', { ...readback, authorization: null }, services);
		expectRollback('stale-plan', readback, { ...services, grant: plan.grant });
		expectRollback('lines', readback, plan);
		expectRollback('provider', { ...current, bridge: null });
	});
});

describe('T06.AC1 consumer, provider and current authority', () => {
	const { current, contract, plan, request } = fixture();
	const { subject, authorization, consumer, bridge, order } = current;
	const { grant, provider, receipt } = bridge;

	it('requires a current scoped subject and confirmation receipt for this operation', () => {
		expectRollback('authorization', { ...current, authorization: null });
		for (const change of [
			{ actorId: 9 }, { companyId: 9 }, { tenantId: 9 }, { canConfirm: false },
			{ orderId: 9 }, { operationId: 9 }, { receiptId: 0 }, { authorizationRevision: -1 }
		]) {
			expectRollback('authorization', { ...current, authorization: { ...authorization, ...change } });
		}
		expectRollback('entry', { ...current, subject: { ...subject, role: 'viewer' } });
		expectRollback('entry', { ...current, subject: { ...subject, role: 'unknown' as never } });
		expectRollback('order', { ...current, order: { ...order, companyId: 9 } });
		expectRollback('order', { ...current, order: { ...order, revision: 7 } });
		expectRollback('stale-plan', {
			...current, authorization: { ...authorization, authorizationRevision: 8 }
		});
	});

	it('checks both active apps and their company and revision independently', () => {
		for (const change of [{ active: false }, { companyId: 9 }, { tenantId: 9 }, { revision: 0 }]) {
			expectRollback('consumer', { ...current, consumer: { ...consumer, ...change } });
			expectRollback('provider', {
				...current, bridge: { ...bridge, provider: { ...provider, ...change } }
			});
		}
		expectRollback('stale-plan', { ...current, consumer: { ...consumer, revision: 4 } });
		expectRollback('stale-plan', current, { ...plan, grant: { ...plan.grant, providerRevision: 1 } });
		expectRollback('declaration', { ...current, consumer: { ...consumer, declaration: null } });
		expectRollback('provider', { ...current, bridge: { ...bridge, provider: null } });
	});

	it('rejects unsupported declarations, provider contracts and grant scopes separately', () => {
		for (const change of [
			{ consumerId: 'other' }, { providerId: 'other' }, { version: 2 },
			{ operation: 'read-stock' }, { scope: 'all-orders' }
		]) {
			const invalid = { ...contract, ...change } as typeof contract;
			expectRollback('declaration', { ...current, consumer: { ...consumer, declaration: invalid } });
			expectRollback('provider', {
				...current, bridge: { ...bridge, provider: { ...provider, contract: invalid } }
			});
			expectRollback('grant', {
				...current, bridge: { ...bridge, grant: { ...grant, contract: invalid } }
			});
		}
	});

	it.each([NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])(
		'refuses invalid numeric evidence %s even when repeated across snapshots',
		value => {
			expectRollback('request', current, plan, { ...request, orderId: value });
			expectRollback('entry', { ...current, subject: { ...subject, actorId: value } });
			expectRollback('authorization', { ...current, nowMs: value });
			expectRollback('grant', { ...current, bridge: { ...bridge, grant: { ...grant, expiresAtMs: value } } });
			expectRollback('receipt', { ...current, bridge: { ...bridge, receipt: { ...receipt, receiptId: value } } });
			for (const change of [{ quantity: value }, { lineId: value }, { productId: value }, { revision: value }]) {
				const lines = order.lines.map(line => ({ ...line, ...change }));
				expectRollback('lines', { ...current, order: { ...order, lines } }, { ...plan, lines });
			}
		}
	);
});

describe('T06.AC2 entry, execution and inventory ACL remain separate', () => {
	const { current, plan, request } = fixture();
	const { subject, bridge } = current;
	const { grant, receipt } = bridge;

	it('never substitutes menu visibility or read access for entry or an active grant', () => {
		const inventoryUser = { ...subject, hasInventoryMenu: true, canReadInventory: true };
		expectRollback('entry', { ...current, subject: { ...inventoryUser, canEnterSales: false } });
		expectRollback('grant', { ...current, subject: inventoryUser, bridge: { ...bridge, grant: null } });
		for (const change of [
			{ status: 'revoked' as const }, { status: 'unknown' as never },
			{ companyId: 9 }, { tenantId: 9 }, { actorId: 9 },
			{ validFromMs: nowMs + 1 }, { expiresAtMs: nowMs }
		]) {
			expectRollback('grant', { ...current, bridge: { ...bridge, grant: { ...grant, ...change } } });
		}
	});

	it('rejects missing, contradictory and revoked generation receipts', () => {
		expectRollback('receipt', { ...current, bridge: { ...bridge, receipt: null } });
		for (const change of [
			{ grantId: 99 }, { grantRevision: 3 }, { providerRevision: 8 },
			{ revokedThrough: 4 }, { revokedThrough: NaN }, { revokedThrough: -1 }
		]) {
			expectRollback('receipt', { ...current, bridge: { ...bridge, receipt: { ...receipt, ...change } } });
		}
		expectRollback('stale-plan', current, { ...plan, grant: null });
	});

	it('requires a fresh plan after revocation and regrant under the same grant ID', () => {
		const nextPin = { ...plan.grant, grantRevision: 5, receiptId: 32 };
		const regranted = {
			...current, bridge: {
				...bridge, grant: { ...grant, revision: 5 }, receipt: { ...nextPin, revokedThrough: 4 }
			}
		};
		expectRollback('stale-plan', regranted, plan);
		expectRollback('stale-plan', regranted, { ...plan, grant: { ...nextPin, grantRevision: 4 } });
		expect(evaluate(request, { ...plan, grant: nextPin }, regranted).outcome).toBe('would-reserve');
	});
});

describe('T06.AC3 whole confirmation refusal', () => {
	const { request, plan, current, goods, service, last } = fixture();
	const { order } = current;

	it('refuses browsing, wider reads, target swaps and caller-supplied scope or quantities', () => {
		for (const operation of ['browse-inventory', 'read-stock', 'unknown'] as const) {
			expectRollback('request', current, plan, { ...request, operation } as ErpReservationRequest);
		}
		for (const extra of [{ companyId: 2 }, { quantity: 99 }, { lines: [goods] }, { filter: '*' }]) {
			expectRollback('request', current, plan, { ...request, ...extra });
		}
		expectRollback('authorization', current, plan, { ...request, orderId: 9 });
		expectRollback('stale-plan', current, { ...plan, orderId: 9 });
		expectRollback('stale-plan', current, { ...plan, operationId: 9 });
		expectRollback('order', { ...current, order: { ...order, orderId: 9 } });
	});

	it('drops all proposals on a late line mismatch or incomplete or duplicate line set', () => {
		for (const change of [
			{ productId: 99 }, { quantity: 2 }, { revision: 3 }, { kind: 'service' as const },
			{ companyId: 9 }, { orderId: 9 }, { lineId: goods.lineId }
		]) {
			const lines = [goods, service, { ...last, ...change }];
			expectRollback('lines', { ...current, order: { ...order, lines } });
			expectRollback('lines', current, { ...plan, lines });
		}
		for (const lines of [[], [goods, goods], [{ ...goods, kind: 'unknown' as never }]]) {
			expectRollback('lines', { ...current, order: { ...order, lines } }, { ...plan, lines });
		}
		expectRollback('lines', { ...current, order: { ...order, lines: [goods, last] } });
		expectRollback('lines', current, { ...plan, lines: [goods, service] });
	});
});
