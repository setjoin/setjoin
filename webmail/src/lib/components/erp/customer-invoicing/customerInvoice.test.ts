import { describe, expect, it } from 'vitest';
import { validateCustomerInvoice, type CustomerInvoice } from './customerInvoice';

const invoice = {
	companyId: 'company-a',
	issueDate: '2028-02-28',
	totalMinor: 10_001,
	currency: 'CNY',
	terms: [{ days: 1, shareBps: 5000 }, { days: 31, shareBps: 5000 }],
	recipient: 'accounts+receipts@example.test',
	taxId: 'TEST-001'
} as const satisfies CustomerInvoice;

describe('customer invoice validation', () => {
	it('uses calendar days from issue and reconciles an odd cent across a leap day', () => {
		expect(validateCustomerInvoice(invoice)).toEqual({
			ready: true,
			blockers: [],
			schedule: [
				{ dueDate: '2028-02-29', shareBps: 5000, amountMinor: 5001 },
				{ dueDate: '2028-03-30', shareBps: 5000, amountMinor: 5000 }
			]
		});
	});

	it('accepts payment on issue and a balance due in the next year', () => {
		const result = validateCustomerInvoice({
			...invoice, issueDate: '2026-12-31', totalMinor: 100,
			terms: [
				{ days: 0, shareBps: 3333 },
				{ days: 15, shareBps: 3333 },
				{ days: 30, shareBps: 3334 }
			]
		});
		expect(result.schedule).toEqual([
			{ dueDate: '2026-12-31', shareBps: 3333, amountMinor: 33 },
			{ dueDate: '2027-01-15', shareBps: 3333, amountMinor: 34 },
			{ dueDate: '2027-01-30', shareBps: 3334, amountMinor: 33 }
		]);
	});

	it('does not lose precision when the intermediate product exceeds safe integers', () => {
		const { schedule } = validateCustomerInvoice({ ...invoice, totalMinor: Number.MAX_SAFE_INTEGER });
		expect(schedule?.map((row) => row.amountMinor)).toEqual([4_503_599_627_370_496, 4_503_599_627_370_495]);
	});

	it('fails closed without an invoice', () => {
		expect(validateCustomerInvoice()).toEqual({ ready: false, blockers: ['invoice'], schedule: null });
	});

	it.each(['', '   ', '\u200b', '\u3164', 'company-a\u0000'])(
		'withholds readiness and the schedule for an invalid company (%j)', (companyId) => {
			expect(validateCustomerInvoice({ ...invoice, companyId })).toStrictEqual({
				ready: false, blockers: ['invoice'], schedule: null
			});
		}
	);

	it('retains the schedule when both dispatch fields are omitted', () => {
		const { companyId, issueDate, totalMinor, currency, terms } = invoice;
		expect(validateCustomerInvoice({ companyId, issueDate, totalMinor, currency, terms })).toEqual({
			ready: false,
			blockers: ['recipient', 'taxId'],
			schedule: validateCustomerInvoice(invoice).schedule
		});
	});

	it.each([null, '', '   ', 'name', 'a..b@example.test', 'a@-example.test',
		'a@example.test,b@example.test', 'a@example.test\nBcc: b@example.test',
		'a@example.test\u2028', '\u2029a@example.test'
	])('blocks a missing or malformed mailbox (%s)', (recipient) => {
		expect(validateCustomerInvoice({ ...invoice, recipient })).toStrictEqual({
			ready: false, blockers: ['recipient'], schedule: validateCustomerInvoice(invoice).schedule
		});
	});

	it('accepts a 254-character mailbox and blocks longer addresses', () => {
		const label = 'a'.repeat(63);
		const recipient = `${'b'.repeat(64)}@${label}.${label}.${'c'.repeat(61)}`;
		expect(validateCustomerInvoice({ ...invoice, recipient }).ready).toBe(true);
		for (const suffix of ['d', '@'.repeat(1024)]) {
			expect(validateCustomerInvoice({ ...invoice, recipient: recipient + suffix })).toStrictEqual({
				ready: false, blockers: ['recipient'], schedule: validateCustomerInvoice(invoice).schedule
			});
		}
	});

	it.each([null, '', ' \t ', '\u3000', '\u200b', '\u3164', '---', 'A\u2028B', 'A\u2029B'])(
		'blocks an absent or malformed tax ID (%s)', (taxId) => {
			expect(validateCustomerInvoice({ ...invoice, taxId })).toStrictEqual({
				ready: false, blockers: ['taxId'], schedule: validateCustomerInvoice(invoice).schedule
			});
		}
	);

	it.each(['', '2027-02-29', '2028-04-31', '2028-1-01', '2028-02-28T12:00:00Z', '0000-01-01'])(
		'rejects an invalid issue date (%s)', (issueDate) => {
			expect(validateCustomerInvoice({ ...invoice, issueDate })).toEqual({
				ready: false, blockers: ['issueDate'], schedule: null
			});
		}
	);

	it.each([0, -1, 1.1, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid minor units (%s)', (totalMinor) => {
			expect(validateCustomerInvoice({ ...invoice, totalMinor })).toEqual({
				ready: false, blockers: ['amount'], schedule: null
			});
		}
	);

	it.each([
		{ terms: [] },
		{ terms: [{ days: -1, shareBps: 10_000 }] },
		{ terms: [{ days: 0.5, shareBps: 10_000 }] },
		{ terms: [{ days: 0, shareBps: 0 }, { days: 1, shareBps: 10_000 }] },
		{ terms: [{ days: 1, shareBps: 3333.5 }, { days: 2, shareBps: 6666.5 }] },
		{ terms: [{ days: 30, shareBps: 9999 }] },
		{ terms: [{ days: 30, shareBps: 10_001 }] },
		{ terms: [invoice.terms[0], invoice.terms[0]] },
		{ terms: [invoice.terms[1], invoice.terms[0]] },
		{ issueDate: '9999-12-30' },
		{ totalMinor: 1 }
	])('rejects invalid terms without showing a partial schedule (%j)', (changes) => {
		expect(validateCustomerInvoice({ ...invoice, ...changes })).toEqual({
			ready: false, blockers: ['terms'], schedule: null
		});
	});
});
