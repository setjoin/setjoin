import { describe, expect, it } from 'vitest';
import { buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import {
	DEFAULT_MIN_CONFIDENCE_BPS, reviewableVouchers, validateVoucher, voucherFields, type ReadableVoucher
} from '../drive-ocr-vouchers/voucher';
import { voucher } from '../drive-ocr-vouchers/voucher.fixture';
import { exampleDraft, validateAccounting } from '../enterprise-accounting/accounting';
import {
	validateBooking, visibleSchedule, type Booking, type ScheduleSnapshot
} from '../fleet-rental/schedule';
import {
	availability, prepareBoard, validateDispatch, type CalendarSlot, type DispatchBoard
} from '../helpdesk-field-service/dispatch';
import { validateEnvelope } from '../pdfset-sign/envelope';
import { company, envelope, first, proof } from '../pdfset-sign/fixtures';
import {
	previewPriceChange, transition, validateSubscription, type SubscriptionSnapshot
} from '../subscriptions/subscription';
import { validateSchema, type StudioField } from './schema';

const identity = { tenantId: '42', companyId: '9007199254740993', identityId: 'operator' };
const scope = {
	tenantId: String(validateTenantId(identity.tenantId)),
	companyId: buildCompanyHeaders(identity.companyId)['X-Company-Id'],
	identityId: identity.identityId,
	canPreview: true,
	revoked: false
};
const subscription: SubscriptionSnapshot = {
	...identity, revoked: false, status: 'active', cadence: 'yearly', anchor: '2024-01-01',
	periodIndex: 0, currency: 'EUR', priceMinor: 12000n, failedPayments: 0, pauseAfter: 2
};
const fleet: ScheduleSnapshot = {
	state: 'available', scope: identity, assets: [{ id: 'van', name: 'Service van' }], bookings: []
};

describe('ERP preview scope', () => {
	it('keeps adjacent large company IDs distinct across billing and fleet snapshots', () => {
		expect(validateSubscription(scope, subscription)).toMatchObject({ status: 'active' });
		expect(visibleSchedule(scope, 'read', fleet)?.assets.get('van')).toBe('Service van');

		const switched = { ...scope, companyId: buildCompanyHeaders('9007199254740992')['X-Company-Id'] };
		expect(validateSubscription(switched, subscription)).toBeNull();
		expect(visibleSchedule(switched, 'read', fleet)).toBeNull();
	});

	it('withdraws cached previews on revocation even when the company is unchanged', () => {
		expect(validateSubscription({ ...scope, revoked: true }, subscription)).toBe('revoked');
		expect(visibleSchedule(scope, 'revoked', fleet)).toBeNull();
	});
});

describe('DriveSet voucher handoffs', () => {
	function confirmedDraft(source: ReadableVoucher) {
		const review = validateVoucher(source, voucher.scopeKey, DEFAULT_MIN_CONFIDENCE_BPS, true);
		if (!review.draft) throw new Error(`Expected a confirmed voucher, got ${review.status}`);
		expect(review.status).toBe('ready');
		return review.draft;
	}

	it('accepts voucher fields in Studio but keeps company headers out of approval workflows', () => {
		const fields = voucherFields.map((key): StudioField => ({
			key, label: key, required: true,
			type: key === 'date' ? 'date' : key === 'total' ? 'number' : 'text',
			workflow: key === 'total' ? { trigger: 'changed', action: 'requestApproval' } : null
		}));
		const schema = validateSchema(fields);
		if (!schema.ok) throw new Error(schema.error);
		expect(schema.fields.map(field => field.key)).toEqual([
			'supplier', 'reference', 'date', 'currency', 'total'
		]);
		const total = schema.fields.find(field => field.key === 'total');
		if (!total?.workflow) throw new Error('Missing total approval workflow');
		const workflow = { ...total.workflow, ...buildCompanyHeaders(scope.companyId) };
		expect(validateSchema([{ ...total, workflow }])).toEqual({ ok: false, error: 'invalidWorkflow' });
	});

	const signedVoucher = { ...voucher, fileName: envelope.documentName, sha256: envelope.pdf.sha256 };

	it('checks the reviewed source digest against the restored signed PdfSet version', () => {
		const draft = confirmedDraft(signedVoucher);
		const signed = { ...envelope, signers: [first], pdf: { ...envelope.pdf, sha256: draft.sha256 } };
		expect(validateEnvelope(company, signed)).toMatchObject({ state: 'complete', preserved: true });
		const changed = { ...proof, restoredSha256: 'b'.repeat(64) };
		expect(validateEnvelope(company, {
			...signed, pdf: { ...signed.pdf, outerEnvelope: changed }
		})).toEqual({ state: 'unverified' });
	});

	it('withdraws the same document from DriveSet and PdfSet when both grants are revoked', () => {
		const { scopeKey, extractionId } = signedVoucher;
		expect(reviewableVouchers([signedVoucher], scopeKey)).toEqual([signedVoucher]);
		expect(validateEnvelope(company, envelope)).toMatchObject({
			state: 'pending', documentName: signedVoucher.fileName, preserved: true
		});
		expect(reviewableVouchers([signedVoucher, { scopeKey, extractionId, access: 'revoked' }], scopeKey))
			.toEqual([]);
		expect(validateEnvelope({ ...company, authorized: false }, envelope))
			.toEqual({ state: 'unavailable' });
	});

	it('allocates a confirmed leap-day expense without losing the remainder cents', () => {
		const [source] = reviewableVouchers([voucher], voucher.scopeKey);
		if (!source) throw new Error('Expected a readable voucher');
		expect(validateVoucher(source, voucher.scopeKey)).toMatchObject({ status: 'unconfirmed', draft: null });
		const draft = confirmedDraft(source);
		expect(validateAccounting({
			...exampleDraft(), kind: 'expense', start: draft.date.slice(0, 7), months: '3', amount: draft.total
		})).toEqual({
			kind: 'expense', total: 14750n, rows: [
				{ end: '2024-02-29', charge: 4917n, accumulated: 4917n, balance: 9833n },
				{ end: '2024-03-31', charge: 4917n, accumulated: 9834n, balance: 4916n },
				{ end: '2024-04-30', charge: 4916n, accumulated: 14750n, balance: 0n }
			]
		});
	});

	it('rejects a valid three-decimal voucher in a cents-only worksheet without rounding it', () => {
		const source: ReadableVoucher = {
			...voucher,
			fields: {
				...voucher.fields,
				currency: { value: 'KWD', confidenceBps: 10000 },
				total: { value: '12.345', confidenceBps: 10000 }
			}
		};
		const draft = confirmedDraft(source);
		expect(draft.total).toBe('12.345');
		expect(validateAccounting({ ...exampleDraft(), kind: 'expense', amount: draft.total }))
			.toEqual({ kind: 'invalid', field: 'amount' });
	});
});

describe('Annual subscription revenue', () => {
	it('prorates a one-cent increase at midyear and carries the full worksheet total into renewal', () => {
		const current = validateSubscription(scope, subscription);
		if (!current || current === 'revoked') throw new Error('Expected an active subscription');
		const revenue = validateAccounting({
			...exampleDraft(), kind: 'revenue', start: current.periodStart.slice(0, 7),
			months: '12', amount: '120.01'
		});
		if (revenue.kind !== 'revenue') throw new Error('Expected a revenue schedule');
		expect(revenue.rows[11]).toMatchObject({ end: '2024-12-31', accumulated: 12001n, balance: 0n });
		const change = previewPriceChange(current, revenue.total.toString(), '2024-07-02');
		if (!change) throw new Error('Expected a price change');
		expect(change.proration).toMatchObject({ totalDays: 366, remainingDays: 183, adjustmentMinor: 1n });
		expect(transition(change.next, 'renew')).toMatchObject({
			periodStart: '2025-01-01', periodEnd: '2026-01-01', priceMinor: 12001n
		});
	});
});

describe('Calendar dispatch and fleet maintenance', () => {
	const slot: CalendarSlot = {
		id: 'visit', technicianId: 'tech', technicianName: 'Lee', busy: false,
		startUtc: '2028-02-29T09:00:00Z', endUtc: '2028-02-29T10:00:00Z'
	};
	const board: DispatchBoard = {
		scopeKey: voucher.scopeKey,
		tickets: [{ id: 'service', subject: 'Inspect van', dueUtc: slot.endUtc }],
		slots: [slot]
	};

	it('hides both the dispatch board and voucher after the host rotates the scope', () => {
		const activeScope = 'session-b';
		expect(prepareBoard(activeScope, board)).toBeNull();
		expect(reviewableVouchers([voucher], activeScope)).toEqual([]);
	});

	it.each([
		{ startUtc: '2028-02-29T09:59:59Z', blocked: true, error: 'overlap' },
		{ startUtc: '2028-02-29T10:00:00Z', blocked: false, error: null },
		{ startUtc: '2028-02-29T10:00:00.125Z', blocked: false, error: 'invalidTime' }
	])('checks technician and van availability at $startUtc', ({ startUtc, blocked, error }) => {
		const next = { ...slot, id: 'follow-up', startUtc, endUtc: '2028-02-29T11:00:00Z' };
		const prepared = prepareBoard(board.scopeKey, { ...board, slots: [slot, next] });
		const schedule = visibleSchedule(scope, 'schedule', fleet);
		if (!prepared || !schedule) throw new Error('Expected both schedules');
		const now = Date.parse('2028-02-29T08:00:00Z');
		const visit = validateDispatch(availability(prepared, []), 'service', slot.id, now);
		if (!visit) throw new Error('Expected a dispatch preview');
		const view = availability(prepared, [visit]);
		expect(view.slots.find(row => row.id === next.id)?.blocked).toBe(blocked);

		const maintenance: Booking = {
			assetId: 'van', kind: 'maintenance', startUtc: visit.startUtc, endUtc: visit.endUtc
		};
		expect(validateBooking(maintenance, schedule.assets, schedule.bookings)).toBeNull();
		const rental: Booking = { assetId: 'van', kind: 'rental', startUtc, endUtc: next.endUtc };
		expect(validateBooking(rental, schedule.assets, [maintenance])).toBe(error);
	});
});
