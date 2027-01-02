import { describe, expect, it } from 'vitest';
import {
	validateDraft, visibleSnapshot,
	type Draft, type OriginalInvoice, type Snapshot
} from './validator';

const scope = { tenantId: 'tenant', companyId: 'east', identityId: 'reviewer' };
const invoice: OriginalInvoice = {
	number: '00123456789012345678', vatRate: 6, redLetterStatus: 'eligible'
};
const snapshot = {
	kind: 'available', scope, originals: [invoice],
	bank: { status: 'disconnected', checkedAtMs: null }
} satisfies Snapshot;
const red: Draft = {
	kind: 'red', vat: '6', originalNumber: invoice.number, reason: 'return'
};

describe('CompanyTx preview visibility', () => {
	it('requires both capability and an exact authenticated scope match', () => {
		expect(visibleSnapshot(scope, true, snapshot)).toBe(snapshot);
		expect(visibleSnapshot(null, true, snapshot)).toBeNull();
		expect(visibleSnapshot(scope, false, snapshot)).toBeNull();
		expect(visibleSnapshot(scope, true, null)).toBeNull();
		expect(visibleSnapshot(scope, true, { kind: 'revoked' })).toBeNull();
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)('fails closed on invalid %s', key => {
		const changed = { ...scope, [key]: 'different' };
		expect(visibleSnapshot(changed, true, snapshot)).toBeNull();
		const blank = { ...scope, [key]: ' ' };
		expect(visibleSnapshot(blank, true, { ...snapshot, scope: blank })).toBeNull();
	});

	it('rejects ambiguous or malformed source invoice numbers', () => {
		for (const number of ['', '1234567890123456789', '123456789012345678901', 'X1234567890123456789']) {
			const originals = [{ ...invoice, number }];
			expect(visibleSnapshot(scope, true, { ...snapshot, originals })).toBeNull();
		}
		expect(visibleSnapshot(scope, true, { ...snapshot, originals: [invoice, invoice] })).toBeNull();
	});
});

describe('CN digital invoice draft', () => {
	it.each([13, 9, 6, 0])('accepts %i%% VAT and omits stale red-letter fields', vatRate => {
		expect(validateDraft({ ...red, kind: 'blue', vat: String(vatRate) }, []))
			.toEqual({ ok: true, preview: { kind: 'blue', vatRate } });
	});

	it.each(['', ' ', '06', '6.0', '6%', '3', '-1', '13e0'])('rejects a noncanonical VAT selection "%s"', vat => {
		expect(validateDraft({ ...red, kind: 'blue', vat }, []))
			.toEqual({ ok: false, issue: 'vat' });
	});

	it('requires a known type, current original, matching VAT and a listed reason', () => {
		expect(validateDraft({ ...red, kind: 'other' }, [invoice])).toEqual({ ok: false, issue: 'kind' });
		expect(validateDraft(red, [])).toEqual({ ok: false, issue: 'original' });
		expect(validateDraft(red, [invoice, invoice])).toEqual({ ok: false, issue: 'original' });
		expect(validateDraft({ ...red, originalNumber: '123' }, [{ ...invoice, number: '123' }]))
			.toEqual({ ok: false, issue: 'original' });
		expect(validateDraft({ ...red, originalNumber: '12345678901234567890' }, [invoice]))
			.toEqual({ ok: false, issue: 'original' });
		expect(validateDraft({ ...red, vat: '9' }, [invoice])).toEqual({ ok: false, issue: 'vat' });
		for (const reason of ['', 'other']) {
			expect(validateDraft({ ...red, reason }, [invoice])).toEqual({ ok: false, issue: 'reason' });
		}
	});

	it.each([0, 6, 9, 13] as const)('requires the exact original %i%% rate for a red letter', vatRate => {
		const original = { ...invoice, vatRate };
		for (const vat of ['0', '6', '9', '13', '', '06', '600']) {
			const result = validateDraft({ ...red, vat }, [original]);
			if (vat === String(vatRate)) {
				expect(result).toStrictEqual({
					ok: true, preview: { kind: 'red', vatRate, originalNumber: original.number, reason: 'return' }
				});
			} else {
				expect(result).toStrictEqual({ ok: false, issue: 'vat' });
			}
		}
	});

	it.each(['pending', 'confirmed', 'issued'] as const)('blocks another request when %s', redLetterStatus => {
		expect(validateDraft(red, [{ ...invoice, redLetterStatus }])).toEqual({ ok: false, issue: 'blocked' });
	});

	it.each(['return', 'error', 'termination', 'discount'])('projects only red-letter details for %s', reason => {
		const draft = Object.freeze({ ...red, reason });
		expect(validateDraft(draft, [invoice])).toEqual({
			ok: true, preview: { kind: 'red', originalNumber: invoice.number, vatRate: 6, reason }
		});
	});
});
