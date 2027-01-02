import { httpRequest, ProblemError, problemFromResponse, type HttpOptions } from '$lib/http';
import {
	assertErpEnabled,
	buildCompanyHeaders,
	isErpApiPath,
	redactProblemDetails,
	validateIdempotencyKey,
	validateTenantId,
	type ErpApiPath,
	type ErpProblemDetails
} from './shared-types';

export interface TradeOptions extends Pick<HttpOptions, 'signal'> {
	enabled?: boolean;
	/** Verify the original session, tenant, company and ERP grant are still active. */
	stillCurrent: () => boolean;
	/** Keep the same key when retrying the same command. */
	idempotencyKey: string;
}

function text(value: unknown): string {
	if (typeof value !== 'string') throw new TypeError('Expected text');
	return value;
}

function id(value: unknown): string {
	if (typeof value !== 'string' || !/^[1-9][0-9]{0,18}$/.test(value) || BigInt(value) > 9223372036854775807n) {
		throw new TypeError('Invalid ERP ID');
	}
	return value;
}

function integer(value: unknown): number | bigint {
	if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
	if (typeof value === 'bigint' && BigInt.asIntN(64, value) === value) return value;
	throw new TypeError('Expected an exact signed 64-bit integer');
}

function trackLots(value: unknown): boolean | undefined {
	if (value !== undefined && typeof value !== 'boolean') throw new TypeError('Invalid trackLots');
	return value;
}

function nullableId(value: unknown) {
	return value === null ? null : id(value);
}

function optionalId(value: unknown) {
	return value === undefined ? undefined : nullableId(value);
}

function expiresOn(value: unknown): string | null | undefined {
	return value === undefined || value === null ? value : text(value);
}

// Keep the DTO field order and optionality from erp_api_contract.rs. SQL owns
// business rules such as which movement kinds can link to a purchase order.
const fields = {
	erp_warehouse_create: { code: text, name: text },
	erp_product_create: { sku: text, name: text, uom: text, costMethod: text, unitCostMinor: integer, trackLots },
	erp_lot_create: { productId: id, lotCode: text, expiresOn },
	erp_sales_order_create: {
		orderNumber: text, partyId: id, currencyCode: text, totalMinor: integer, marginMinor: integer
	},
	erp_sales_order_confirm: { orderId: id },
	erp_purchase_order_create: { poNumber: text, partyId: id, currencyCode: text, totalMinor: integer },
	erp_purchase_order_approve: { poId: id },
	erp_stock_move_post: {
		productId: id, warehouseId: id, lotId: nullableId, moveKind: text, qtyMilli: integer,
		unitCostMinor: integer, referenceKey: text, poId: optionalId, orderId: optionalId
	},
	erp_vendor_bill_three_way_match: {
		poId: id, invoiceNumber: text, partyId: id, currencyCode: text, totalMinor: integer, qtyMilli: integer
	}
};

type Reducer = keyof typeof fields;
export type V032TradeRoutes = Readonly<Record<Reducer, ErpApiPath>>;

type FieldValidator = (value: unknown) => string | boolean | number | bigint | null | undefined;

// Only validators accepting an omitted value produce optional properties.
type RequestFields<F extends Record<string, FieldValidator>> = {
	[K in keyof F as undefined extends ReturnType<F[K]> ? never : K]: ReturnType<F[K]>;
} & {
	[K in keyof F as undefined extends ReturnType<F[K]> ? K : never]?: ReturnType<F[K]>;
};
type TradeRequest<R extends Reducer> = {
	tenantId: string;
	companyId: string;
} & RequestFields<(typeof fields)[R]>;

export type WarehouseCreateRequest = TradeRequest<'erp_warehouse_create'>;
export type ProductCreateRequest = TradeRequest<'erp_product_create'>;
export type LotCreateRequest = TradeRequest<'erp_lot_create'>;
export type SalesOrderCreateRequest = TradeRequest<'erp_sales_order_create'>;
export type SalesOrderConfirmRequest = TradeRequest<'erp_sales_order_confirm'>;
export type PurchaseOrderCreateRequest = TradeRequest<'erp_purchase_order_create'>;
export type PurchaseOrderApproveRequest = TradeRequest<'erp_purchase_order_approve'>;
export type StockMovePostRequest = TradeRequest<'erp_stock_move_post'>;
export type VendorBillThreeWayMatchRequest = TradeRequest<'erp_vendor_bill_three_way_match'>;

function encode(reducer: Reducer, tenantId: string, companyId: string, input: Record<string, unknown>) {
	const schema: Record<string, FieldValidator> = fields[reducer];
	if (Object.keys(input).some(key => !Object.hasOwn(schema, key))) {
		throw new TypeError('Unknown ERP request field');
	}
	// All V032 fields are scalars. Emit exact bigint amounts as JSON numbers,
	// leaving string escaping (including every decimal ID) to JSON.stringify.
	const parts = [`"tenantId":${JSON.stringify(tenantId)}`, `"companyId":${JSON.stringify(companyId)}`];
	for (const [key, validate] of Object.entries(schema)) {
		const value = validate(input[key]);
		if (value === undefined) continue;
		const json = typeof value === 'bigint' ? value.toString() : JSON.stringify(value);
		parts.push(`"${key}":${json}`);
	}
	return `{${parts.join(',')}}`;
}

export class TradeError extends Error {
	readonly problem: ErpProblemDetails;

	constructor(cause: unknown) {
		super('ERP trade request failed', { cause });
		this.name = 'TradeError';
		this.problem = redactProblemDetails(cause instanceof ProblemError
			? { status: cause.status, code: cause.code, retryable: cause.extensions.retryable }
			: cause);
	}
}

function unit(value: unknown): void {
	if (value !== null) throw new TypeError('Expected an empty ERP result');
}

/** The reducer catalog defines no HTTP paths. Bind only routes supplied by the host. */
export function createV032TradeClient(routes: V032TradeRoutes) {
	function command<R extends Reducer, T>(reducer: R, decode: (value: unknown) => T) {
		return async (request: TradeRequest<R>, options: TradeOptions): Promise<T> => {
			assertErpEnabled(options.enabled);
			const path = routes[reducer];
			if (!isErpApiPath(path)) throw new TypeError('Invalid ERP route');
			const { tenantId, companyId, ...input } = request;
			const headers = {
				'Content-Type': 'application/json',
				'X-Tenant-Id': String(validateTenantId(text(tenantId))),
				...buildCompanyHeaders(text(companyId)),
				'Idempotency-Key': validateIdempotencyKey(options.idempotencyKey)
			};
			const body = encode(reducer, tenantId, companyId, input);
			const { signal, stillCurrent } = options;
			const requireCurrent = () => {
				if (signal?.aborted || typeof stillCurrent !== 'function' || stillCurrent() !== true) {
					throw new DOMException('Operation expired', 'AbortError');
				}
			};
			try {
				requireCurrent();
				const response = await httpRequest(path, {
					method: 'POST', headers, body, cache: 'no-store', signal, stillCurrent,
					onError: async res => {
						requireCurrent();
						const problem = await problemFromResponse(res);
						requireCurrent();
						return problem;
					}
				});
				requireCurrent();
				if (response.status === 204) return decode(null);
				if (response.status !== 200 && response.status !== 201) throw new Error('Unconfirmed ERP command');
				const result: unknown = await response.json();
				requireCurrent();
				return decode(result);
			} catch (cause) {
				if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
				requireCurrent();
				throw new TradeError(cause);
			}
		};
	}

	return {
		warehouseCreate: command('erp_warehouse_create', id),
		productCreate: command('erp_product_create', id),
		lotCreate: command('erp_lot_create', id),
		salesOrderCreate: command('erp_sales_order_create', id),
		salesOrderConfirm: command('erp_sales_order_confirm', unit),
		purchaseOrderCreate: command('erp_purchase_order_create', id),
		purchaseOrderApprove: command('erp_purchase_order_approve', unit),
		stockMovePost: command('erp_stock_move_post', id),
		vendorBillThreeWayMatch: command('erp_vendor_bill_three_way_match', id)
	};
}
