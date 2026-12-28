import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, assert, describe, expect, it, vi } from 'vitest';
import { createV032TradeClient, type V032TradeRoutes } from '$lib/api/erp/v032Trade';
import { httpRequest, ProblemError } from '$lib/http';
import { first, policy, second } from '../approvals-policy/fixtures';
import { validatePolicy, type ActivePolicy } from '../approvals-policy/policy';
import { validatePipeline, validateStageChange, type PipelineRecord } from '../crm-leads/pipeline';
import { validateQuotation, type DiscountApproval } from '../quotations/quotation';
import { quote, standard } from '../quotations/quotation.fixture';
import SalesOrderConfirmation from '../sales-orders/SalesOrderConfirmation.svelte';
import { validateSalesOrder, type ConfirmationRequest, type SalesOrder } from '../sales-orders/salesOrder';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

// Only the host supplies routes. All requests stop at the mocked HTTP boundary.
const routes = {
	erp_warehouse_create: '/api/fixtures/warehouse',
	erp_product_create: '/api/fixtures/product',
	erp_lot_create: '/api/fixtures/lot',
	erp_sales_order_create: '/api/fixtures/sale',
	erp_sales_order_confirm: '/api/fixtures/confirm',
	erp_purchase_order_create: '/api/fixtures/purchase',
	erp_purchase_order_approve: '/api/fixtures/approve',
	erp_stock_move_post: '/api/fixtures/move',
	erp_vendor_bill_three_way_match: '/api/fixtures/match'
} satisfies V032TradeRoutes;
const trade = createV032TradeClient(routes);
const send = vi.mocked(httpRequest);
const company = { tenantId: '41', companyId: '9007199254740993' };
const scope = { ...company, userId: 17, authGeneration: 4, capabilityGeneration: 2 };
const lead = {
	...scope, access: 'active', id: 'lead-8', title: 'Paper supply', kind: 'lead', stage: 'new'
} satisfies PipelineRecord;
const bulk = { sku: 'A', quantity: '10', discountPercent: '10' };
const sample = { sku: 'B', quantity: '1', discountPercent: '10.01' };
const proposal = {
	enabled: true,
	access: { activeCompanyId: company.companyId, actorUserId: scope.userId, canQuote: true, revoked: false },
	quote: {
		...quote, companyId: company.companyId, customerId: '71',
		priceLists: [{ ...standard, companyId: company.companyId }]
	},
	priceListId: standard.id,
	lines: [bulk, sample]
};

function discountRequest() {
	const result = validateQuotation(proposal);
	assert(result.ok && result.gate === 'required' && !result.canProceed);
	return result.calculation;
}

function appliedDiscount(termsKey: string, signer = 23): DiscountApproval {
	return {
		id: 38, termsKey, requesterUserId: scope.userId, approverKind: 'user',
		approverRef: signer, decidedByUserId: signer, status: 'applied'
	};
}

function approvedDraft(bulkUnitCost: number) {
	const approval = appliedDiscount(discountRequest().termsKey);
	const priced = validateQuotation({ ...proposal, approval });
	assert(priced.ok && priced.canProceed && priced.gate === 'applied');
	const { currency, lines, totals } = priced.calculation;
	const order: SalesOrder = {
		...company, revoked: false, orderId: '9007199254740995', status: 'draft', currency,
		lines: lines.map(({ sku, quantity, netMinor }) => {
			// Both fixture lines have exact net unit prices.
			assert(netMinor % quantity === 0n);
			return {
				lineId: sku, quantity: Number(quantity), unitPriceMinor: Number(netMinor / quantity),
				unitCostMinor: sku === 'A' ? bulkUnitCost : 113
			};
		})
	};
	const access = {
		...company, identityKey: String(scope.userId), sessionGeneration: scope.authGeneration,
		revoked: false, canConfirm: true
	};
	const fulfillment = {
		...company, revoked: false, orderId: order.orderId, deliveryId: 'D-8',
		deliveryDate: '2026-12-15', invoiceId: 'INV-8'
	};
	return { totals, draft: { enabled: true, access, order, fulfillment } };
}

afterEach(() => {
	cleanup();
	send.mockReset();
});

describe('CRM qualification and quotation approvals (#1940, #1941)', () => {
	it('requires conversion before proposal and a fresh approval on the linked review date', () => {
		const input = { enabled: true, scope, record: lead };
		const initial = validatePipeline(input);
		assert(initial.state === 'ready' && initial.kind === 'lead');
		expect(validateStageChange(initial.stage, 'proposal')).toEqual({ state: 'invalid', expected: 'qualified' });
		const change = validateStageChange(initial.stage, 'qualified');
		assert(change.state === 'valid');
		const record = { ...lead, stage: change.target };
		expect(validatePipeline({ ...input, record })).toEqual({ state: 'unavailable' });

		const opportunity = {
			...input, record: { ...record, kind: 'opportunity' } satisfies PipelineRecord,
			followUp: {
				...scope, access: 'active', recordId: record.id, calendarId: 'sales', eventId: 'review-8',
				title: 'Review quotation', startsAt: '2026-12-31T23:45:00Z'
			} as const
		};
		const review = validatePipeline(opportunity);
		assert(review.state === 'ready' && review.followUp.state === 'linked');
		expect(validateStageChange(review.stage, 'proposal')).toEqual({ state: 'valid', target: 'proposal' });
		const asOf = review.followUp.startsAt.slice(0, 10);
		const approval = appliedDiscount(discountRequest().termsKey);
		expect(validateQuotation({ ...proposal, approval })).toMatchObject({ gate: 'applied', canProceed: true });
		expect(validateQuotation({ ...proposal, approval, quote: { ...proposal.quote, asOf } })).toMatchObject({
			gate: 'required', canProceed: false,
			calculation: {
				totals: {
					listMinor: 90_125n, discountMinor: 9_013n, netMinor: 81_112n,
					taxMinor: 10_530n, grossMinor: 91_642n
				}
			}
		});
		expect(validatePipeline({ ...opportunity, scope: { ...scope, capabilityGeneration: 3 } }))
			.toStrictEqual({ state: 'unavailable' });
	});

	it('requires a distinct finance signer at the discount floor and waits for application', () => {
		const { termsKey, totals } = discountRequest();
		const context = { ...company, identityId: String(scope.userId), canPreview: true };
		const approvers = [{ id: '17', name: 'Sam' }, { id: '22', name: 'Alex' }, { id: '23', name: 'Blair' }];
		const snapshot: ActivePolicy = {
			...policy, ...company, identityId: context.identityId, requesterId: context.identityId,
			requestId: '38', subject: proposal.quote.quotationId, currency: 'CNY', amountMinor: totals.discountMinor,
			tiers: [
				{ ...first, approvers, approvedById: '22' },
				{ ...second, approvers, thresholdMinor: 9_013n }
			]
		};
		expect(validatePolicy(context, snapshot, ['', '17'])).toMatchObject({ outcome: 'self', preview: null });
		expect(validatePolicy(context, snapshot, ['', '22'])).toMatchObject({ outcome: 'repeated', preview: null });
		const routing = validatePolicy(context, snapshot, ['', '23']);
		assert(routing.state === 'visible' && routing.preview);
		expect(routing.preview.assignments).toStrictEqual([{ tierId: 'finance', approverId: '23' }]);
		const signer = Number(routing.preview.assignments[0].approverId);
		const approval = appliedDiscount(termsKey, signer);
		for (const [status, gate] of [
			['pending', 'pending'], ['approved', 'pending'], ['denied', 'denied'], ['apply_failed', 'required']
		] as const) {
			const decision = { ...approval, status, decidedByUserId: status === 'pending' ? undefined : signer };
			expect(validateQuotation({ ...proposal, approval: decision }))
				.toMatchObject({ ok: true, gate, canProceed: false });
		}
		expect(validateQuotation({ ...proposal, approval: { ...approval, decidedByUserId: 22 } }))
			.toMatchObject({ gate: 'required', canProceed: false });
		expect(validateQuotation({ ...proposal, approval })).toMatchObject({ gate: 'applied', canProceed: true });
	});

	it('distinguishes one basis point from a formatting change even when all rounded amounts match', () => {
		const request = discountRequest();
		const approval = appliedDiscount(request.termsKey);
		function reprice(discountPercent: string) {
			const result = validateQuotation({ ...proposal, approval, lines: [bulk, { ...sample, discountPercent }] });
			assert(result.ok);
			expect(result.calculation.totals).toStrictEqual(request.totals);
			return result;
		}
		expect(reprice('10')).toMatchObject({ gate: 'withinLimit', canProceed: true });
		expect(reprice('10,01')).toMatchObject({ gate: 'applied', canProceed: true });
		expect(reprice('10.02')).toMatchObject({ gate: 'required', canProceed: false });
	});
});

describe('Sales order margin guard (#1942)', () => {
	it('blocks confirmation for a one-cent line loss despite a profitable approved quotation', async () => {
		const { draft } = approvedDraft(8_000);
		expect(validateSalesOrder(draft)).toMatchObject({
			state: 'belowCost', request: null,
			review: { revenueMinor: 81_112n, costMinor: 80_113n, marginMinor: 999n, belowCostLines: ['B'] }
		});
		const onConfirm = vi.fn(({ orderId }: ConfirmationRequest) => trade.salesOrderConfirm(
			{ ...company, orderId }, { enabled: true, stillCurrent: () => true, idempotencyKey: 'confirm-8' }
		));
		const { rerender } = render(SalesOrderConfirmation, { ...draft, onConfirm });
		const confirm = screen.getByRole('button');
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(onConfirm).not.toHaveBeenCalled();
		expect(send).not.toHaveBeenCalled();

		await rerender({ access: { ...draft.access, canConfirmBelowCost: true } });
		expect(confirm).toBeEnabled();
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await fireEvent.click(confirm);
		expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
			orderId: draft.order.orderId, deliveryId: 'D-8', invoiceId: 'INV-8'
		});
		await expect(onConfirm.mock.results[0].value).resolves.toBeUndefined();
		expect(send).toHaveBeenCalledExactlyOnceWith(routes.erp_sales_order_confirm, expect.objectContaining({
			method: 'POST', body: JSON.stringify({ ...company, orderId: '9007199254740995' })
		}));
	});

	it('preserves a negative margin on create and surfaces a server refusal despite local override', async () => {
		const { draft, totals } = approvedDraft(8_100);
		const result = validateSalesOrder({ ...draft, access: { ...draft.access, canConfirmBelowCost: true } });
		assert(result.state === 'override' && result.review);
		expect(result.review.marginMinor).toBe(-1n);
		send.mockRejectedValueOnce(new ProblemError({ status: 403, code: 'Forbidden', detail: 'Access denied' }));
		await expect(trade.salesOrderCreate({
			...company, orderNumber: 'SO-8', partyId: proposal.quote.customerId, currencyCode: result.review.currency,
			totalMinor: totals.grossMinor, marginMinor: result.review.marginMinor
		}, { enabled: true, stillCurrent: () => true, idempotencyKey: 'create-8' })).rejects.toMatchObject({
			name: 'TradeError', problem: { status: 403, code: 'Forbidden' }
		});
		expect(send).toHaveBeenCalledExactlyOnceWith(routes.erp_sales_order_create, expect.objectContaining({
			headers: expect.objectContaining({
				'X-Tenant-Id': company.tenantId, 'X-Company-Id': company.companyId, 'Idempotency-Key': 'create-8'
			}),
			body: JSON.stringify({
				...company, orderNumber: 'SO-8', partyId: '71', currencyCode: 'CNY', totalMinor: 91_642, marginMinor: -1
			})
		}));
	});
});
