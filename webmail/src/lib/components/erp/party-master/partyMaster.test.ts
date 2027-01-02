import { describe, expect, it } from 'vitest';
import {
	previewDocument, validateParty, type DocumentSequence, type Party
} from './partyMaster';

const party: Party = Object.freeze({
	companyId: 'north', name: 'Linden', taxId: 'DE123456789',
	customer: true, vendor: false, employee: false
});
const sequence: DocumentSequence = Object.freeze({
	companyId: 'north', series: 'INV', lastNumber: 0, asOfMs: Date.UTC(2026, 11, 31)
});

describe('unified partner validation', () => {
	it('accepts every nonempty combination of roles on one record', () => {
		for (const customer of [false, true]) {
			for (const vendor of [false, true]) {
				for (const employee of [false, true]) {
					expect(validateParty('north', { ...party, customer, vendor, employee }))
						.toBe(customer || vendor || employee ? null : 'missingRole');
				}
			}
		}
	});

	it('requires a nonempty name', () => {
		expect(validateParty('north', { ...party, name: '  ' })).toBe('missingName');
	});

	it.each(['', '  ', '123456', ' ab1234 ', 'A'.repeat(19) + '1'])('accepts tax ID %j', (taxId) => {
		expect(validateParty('north', { ...party, taxId })).toBeNull();
	});

	it.each(['12345', '1'.repeat(21), 'ABCDEF', 'DE 12345', 'DE/12345', '１２３４５６'])(
		'rejects tax ID %j', (taxId) => {
			expect(validateParty('north', { ...party, taxId })).toBe('invalidTaxId');
		}
	);

	it.each(['', ' ', ' north', 'north ', 'NORTH', 'south'])('rejects company %j', (companyId) => {
		expect(validateParty(companyId, party)).toBe('unavailable');
		expect(validateParty(companyId, { ...party, companyId: '' })).toBe('unavailable');
	});
});

describe('document sequence preview', () => {
	it('advances in single steps without mutating the snapshot or consuming rejected numbers', () => {
		const first = previewDocument('north', party, sequence);
		expect(first).toMatchObject({ ok: true, number: 1, documentId: 'INV-1' });
		if (!first.ok) throw new Error(first.error);
		Object.freeze(first);
		expect(previewDocument('north', { ...party, taxId: '?' }, sequence, first))
			.toEqual({ ok: false, error: 'invalidTaxId' });
		const second = previewDocument('north', party, sequence, first);
		expect(second).toMatchObject({ ok: true, number: 2, documentId: 'INV-2' });
		expect(previewDocument('north', party, sequence, first)).toEqual(second);
		expect(sequence.lastNumber).toBe(0);
	});

	it('rejects a failed preview even if it retains the last successful number', () => {
		const first = previewDocument('north', party, sequence);
		if (!first.ok) throw new Error(first.error);
		const retained = { ...first };
		Object.assign(retained, previewDocument('north', { ...party, name: '' }, sequence, first));
		expect(retained).toMatchObject({ ok: false, error: 'missingName', documentId: 'INV-1' });
		expect(previewDocument('north', party, sequence, retained))
			.toEqual({ ok: false, error: 'stale' });
		expect(previewDocument('north', party, sequence, first))
			.toMatchObject({ ok: true, documentId: 'INV-2' });
	});

	it('rejects a rolled-back preview counter that would repeat the previous document ID', () => {
		const first = previewDocument('north', party, sequence);
		if (!first.ok) throw new Error(first.error);
		const second = previewDocument('north', party, sequence, first);
		if (!second.ok) throw new Error(second.error);
		expect(second.documentId).toBe('INV-2');
		expect(previewDocument('north', party, sequence, { ...second, number: first.number }))
			.toEqual({ ok: false, error: 'stale' });
		expect(previewDocument('north', party, sequence, second))
			.toMatchObject({ ok: true, documentId: 'INV-3' });
	});

	it('follows a newer counter and rejects a rollback or a different series', () => {
		const first = previewDocument('north', party, sequence);
		if (!first.ok) throw new Error(first.error);
		const latest = { ...sequence, lastNumber: 99 };
		const step = previewDocument('north', party, latest, first);
		expect(step).toMatchObject({ ok: true, documentId: 'INV-100' });
		if (!step.ok) throw new Error(step.error);
		expect(previewDocument('north', party, sequence, step)).toEqual({ ok: false, error: 'stale' });
		expect(previewDocument('north', party, { ...latest, series: 'PO' }, step))
			.toEqual({ ok: false, error: 'stale' });
	});

	it.each([NaN, -Infinity, -1, 1.5])('rejects an invalid highest issued counter %s', (highestIssued) => {
		const current = { ...sequence, lastNumber: 2 };
		expect(previewDocument('north', party, current, null, highestIssued))
			.toEqual({ ok: false, error: 'stale' });
		expect(previewDocument('north', party, current, null, 2))
			.toMatchObject({ ok: true, documentId: 'INV-3' });
	});

	it('checks all three company references before returning a document number', () => {
		const first = previewDocument('north', party, sequence);
		if (!first.ok) throw new Error(first.error);
		const foreign = { companyId: 'south' };
		const blocked = { ok: false, error: 'unavailable' };
		expect(previewDocument('north', { ...party, ...foreign }, sequence)).toEqual(blocked);
		expect(previewDocument('north', party, { ...sequence, ...foreign })).toEqual(blocked);
		expect(previewDocument('north', party, sequence, { ...first, ...foreign })).toEqual(blocked);
	});

	it.each([
		{ lastNumber: -1 }, { lastNumber: 2.5 }, { lastNumber: NaN },
		{ lastNumber: Number.MAX_SAFE_INTEGER + 1 }, { series: ' ' },
		{ asOfMs: Infinity }, { asOfMs: Number.MAX_SAFE_INTEGER }
	])('rejects an invalid snapshot %j', (invalid) => {
		expect(previewDocument('north', party, { ...sequence, ...invalid }))
			.toEqual({ ok: false, error: 'invalidSequence' });
	});

	it('stops at the last exactly representable counter', () => {
		const last = { ...sequence, lastNumber: Number.MAX_SAFE_INTEGER - 1 };
		const step = previewDocument('north', party, last);
		if (!step.ok) throw new Error(step.error);
		expect(step.number).toBe(Number.MAX_SAFE_INTEGER);
		expect(previewDocument('north', party, last, step)).toEqual({ ok: false, error: 'exhausted' });
	});
});
