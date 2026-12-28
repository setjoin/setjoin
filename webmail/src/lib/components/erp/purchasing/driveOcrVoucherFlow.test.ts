import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	createV032TradeClient, type V032TradeRoutes, type VendorBillThreeWayMatchRequest,
} from '$lib/api/erp/v032Trade';
import { httpRequest } from '$lib/http';
import {
	DEFAULT_MIN_CONFIDENCE_BPS, reviewableVouchers, validateVoucher, type ReadableVoucher,
} from '../drive-ocr-vouchers/voucher';
import { voucher } from '../drive-ocr-vouchers/voucher.fixture';
import { validateSuiteBindings, type ErpRecord, type SuiteReference } from '../suite-bindings/suiteBindings';
import {
	prepareVendorBills, validateVendorBill, type VendorBillContext, type VendorBillDraft,
} from '../vendor-bills/vendorBills';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn(),
}));

// The host supplies the routes and rotates the opaque OCR scope on a tenant switch.
const routes = {
	erp_warehouse_create: '/api/fixtures/warehouse',
	erp_product_create: '/api/fixtures/product',
	erp_lot_create: '/api/fixtures/lot',
	erp_sales_order_create: '/api/fixtures/sale',
	erp_sales_order_confirm: '/api/fixtures/confirm',
	erp_purchase_order_create: '/api/fixtures/purchase',
	erp_purchase_order_approve: '/api/fixtures/approve',
	erp_stock_move_post: '/api/fixtures/move',
	erp_vendor_bill_three_way_match: '/api/fixtures/match',
} satisfies V032TradeRoutes;
const trade = createV032TradeClient(routes);
const send = vi.mocked(httpRequest);
const session = { tenantId: '9007199254740993', companyId: '42', scopeKey: voucher.scopeKey };
const other = { ...session, tenantId: '9007199254740992', scopeKey: 'session-b' };
const access = { identityId: 'buyer-1', activeCompanyId: session.companyId, revoked: false };
const source: ReadableVoucher = {
	...voucher, sha256: 'Ab09'.repeat(16),
	fields: { ...voucher.fields, total: { value: '90071992547409.93', confidenceBps: 9000 } },
};
const foreign = { ...source, scopeKey: other.scopeKey, sha256: 'cd'.repeat(32), fileName: 'other.pdf' };

function reviewedBill(extraction = source, versionId = 83) {
	const [selected] = reviewableVouchers([foreign, extraction], session.scopeKey);
	const review = validateVoucher(selected, session.scopeKey, DEFAULT_MIN_CONFIDENCE_BPS, true);
	if (!review.draft) throw new Error(review.status);
	const { draft } = review;
	// The host supplies the Drive version ID independently of the OCR extraction ID.
	const context: VendorBillContext = {
		identityId: access.identityId, companyId: session.companyId, vendorId: '19',
		vendorName: draft.supplier, currency: draft.currency, existing: [],
		voucher: { id: versionId, sha256: draft.sha256 },
	};
	const bill: VendorBillDraft = {
		kind: 'bill', invoiceNumber: draft.reference, originalInvoice: '',
		issueDate: draft.date, amount: draft.total,
	};
	const scope = prepareVendorBills(context, access);
	if (!scope) throw new Error('Missing vendor bill scope');
	const result = validateVendorBill(scope, bill);
	if (result.issue !== null) throw new Error(result.issue);
	const { reference } = result;
	const request: VendorBillThreeWayMatchRequest = {
		tenantId: session.tenantId, companyId: reference.companyId, poId: '51',
		invoiceNumber: reference.invoiceNumber, partyId: reference.vendorId,
		currencyCode: reference.currency, totalMinor: BigInt(reference.amount.replace('.', '')), qtyMilli: 1000,
	};
	return { draft, context, bill, reference, request, key: scope.key };
}

beforeEach(() => {
	send.mockReset();
});

describe('DriveSet OCR and vendor bill archive links (#1978)', () => {
	it('pins the reviewed version and sends only exact V032 matching fields for the active tenant', async () => {
		const { draft, reference, request } = reviewedBill();
		expect(draft).toStrictEqual({
			extractionId: 'scan-17', sha256: source.sha256, supplier: 'Sample Supplies',
			reference: 'V-17', date: '2024-02-29', currency: 'EUR', total: '90071992547409.93',
		});
		expect(reference).toStrictEqual({
			companyId: '42', vendorId: '19', kind: 'bill', invoiceNumber: 'V-17', originalInvoice: '',
			issueDate: '2024-02-29', currency: 'EUR', amount: '90071992547409.93',
			voucher: { id: 83, sha256: 'ab09'.repeat(16) },
		});
		expect(Object.isFrozen(reference.voucher)).toBe(true);

		const options = { enabled: true, idempotencyKey: 'match-51', stillCurrent: () => true };
		const withArchive = { ...request, voucher: reference.voucher };
		await expect(trade.vendorBillThreeWayMatch(withArchive, options)).rejects.toThrow('Unknown ERP request field');
		expect(send).not.toHaveBeenCalled();

		send.mockResolvedValueOnce(Response.json('72'));
		const recordId = await trade.vendorBillThreeWayMatch(request, options);
		expect(recordId).toBe('72');
		expect(send).toHaveBeenCalledTimes(1);
		expect(send).toHaveBeenCalledWith(routes.erp_vendor_bill_three_way_match, expect.objectContaining({
			method: 'POST', cache: 'no-store',
			headers: {
				'Content-Type': 'application/json', 'Idempotency-Key': 'match-51',
				'X-Tenant-Id': '9007199254740993', 'X-Company-Id': '42',
			},
			body: '{"tenantId":"9007199254740993","companyId":"42","poId":"51","invoiceNumber":"V-17",' +
				'"partyId":"19","currencyCode":"EUR","totalMinor":9007199254740993,"qtyMilli":1000}',
		}));

		const record = {
			tenantId: request.tenantId, companyId: request.companyId, recordId, access: 'granted',
		} satisfies ErpRecord;
		const link = {
			...record, app: 'DriveSet', itemId: String(reference.voucher.id), linked: true,
			label: source.fileName, updatedAt: '2024-02-29T12:00:00Z',
		} satisfies SuiteReference;
		expect(validateSuiteBindings(true, record, [link])).toStrictEqual({
			kind: 'ready', canManage: false,
			rows: [{
				kind: 'visible', app: 'DriveSet', itemId: '83', linked: true,
				label: 'receipt-17.pdf', updatedAt: link.updatedAt,
			}],
		});
		for (const target of [
			{ ...record, tenantId: other.tenantId }, { ...record, companyId: '43' }, { ...record, recordId: '73' },
		]) {
			expect(validateSuiteBindings(true, target, [link])).toStrictEqual({
				kind: 'ready', canManage: false, rows: [{ kind: 'tombstone' }],
			});
		}
	});

	it('invalidates the bill draft when the Drive version or digest changes under the same extraction ID', () => {
		const original = reviewedBill();
		const restored = reviewedBill(source, 84);
		const replaced = reviewedBill({ ...source, sha256: 'ef'.repeat(32) });
		expect(restored.key).not.toBe(original.key);
		expect(replaced.key).not.toBe(original.key);
		expect(restored.reference.voucher).toStrictEqual({ id: 84, sha256: 'ab09'.repeat(16) });
		expect(replaced.reference.voucher).toStrictEqual({ id: 83, sha256: 'ef'.repeat(32) });
		expect(original.reference.voucher).toStrictEqual({ id: 83, sha256: 'ab09'.repeat(16) });
	});

	it('requires confirmation, sufficient confidence and a valid source digest before releasing OCR fields', () => {
		expect(validateVoucher(source, session.scopeKey)).toStrictEqual({
			status: 'unconfirmed', issues: {}, draft: null,
		});
		expect(validateVoucher(source, session.scopeKey, 9001, true)).toStrictEqual({
			status: 'low', issues: { total: 'low' }, draft: null,
		});
		const damaged = { ...source, sha256: source.sha256.slice(1) };
		expect(validateVoucher(damaged, session.scopeKey, DEFAULT_MIN_CONFIDENCE_BPS, true)).toStrictEqual({
			status: 'invalid', issues: {}, draft: null,
		});
	});

	it('isolates identical extraction IDs and limits a revocation to its own tenant', () => {
		const revoked = {
			scopeKey: session.scopeKey, extractionId: source.extractionId, access: 'revoked',
		} as const;
		const snapshot = [source, revoked, foreign];
		expect(reviewableVouchers(snapshot, session.scopeKey)).toStrictEqual([]);
		expect(reviewableVouchers(snapshot, other.scopeKey)).toStrictEqual([foreign]);
		expect(validateVoucher(source, other.scopeKey, DEFAULT_MIN_CONFIDENCE_BPS, true)).toStrictEqual({
			status: 'unavailable', issues: {}, draft: null,
		});
		const { context, bill } = reviewedBill();
		const withdrawn = prepareVendorBills(context, { ...access, revoked: true });
		expect(validateVendorBill(withdrawn, bill)).toStrictEqual({ issue: 'unavailable' });
	});

	it('discards a late match and blocks resubmission after a tenant switch with the same company ID', async () => {
		const { request } = reviewedBill();
		let active = session;
		const options = {
			enabled: true, idempotencyKey: 'match-51',
			stillCurrent: () => active.tenantId === request.tenantId && active.companyId === request.companyId,
		};
		const response = Response.json('72');
		send.mockResolvedValueOnce(response);
		const pending = trade.vendorBillThreeWayMatch(request, options);
		expect(send).toHaveBeenCalledTimes(1);
		active = other;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
		await expect(trade.vendorBillThreeWayMatch(request, options)).rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledTimes(1);
	});
});
