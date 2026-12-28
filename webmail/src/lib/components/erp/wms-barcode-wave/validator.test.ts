import { describe, expect, it } from 'vitest';
import { previewPutaway, validateScan, type PickLine, type PutawayRule } from './validator';

const line: PickLine = {
	sku: 'TAP-40', category: 'packing', gtin: '0214321700017',
	bin: 'A-01', picked: 0, required: 2
};

describe('validateScan', () => {
	it.each(['02100005', '020000000015', '0214321700017', '10214321700014'])(
		'checks the GTIN including the leading digits of %s',
		gtin => {
			const queue = [{ ...line, gtin }];
			expect(validateScan(gtin, queue)).toEqual({
				ok: true, index: 0, line: { ...line, gtin, picked: 1 }
			});
			expect(queue[0].picked).toBe(0);
			const badDigit = (Number(gtin.slice(-1)) + 1) % 10;
			expect(validateScan(gtin.slice(0, -1) + badDigit, queue)).toEqual({
				ok: false, error: 'checksum'
			});
		}
	);

	it('accepts scanner delimiters and a zero-padded GTIN-14 for the same product', () => {
		expect(validateScan(' 00214321700017\r\n', [line])).toEqual({
			ok: true, index: 0, line: { ...line, picked: 1 }
		});
	});

	it.each([
		['  ', 'empty'],
		['00000000', 'format'],
		['123456789', 'format'],
		['02143217000170', 'checksum'],
		['021432 700017', 'format'],
		['０214321700017', 'format'],
		['0214321700017x', 'format'],
		['0214321700031', 'mismatch']
	])('rejects "%s" with %s', (code, error) => {
		expect(validateScan(code, [line])).toEqual({ ok: false, error });
	});

	it('never skips an open bin, overpicks or reopens a finished batch', () => {
		const later = { ...line, sku: 'BOX-12', gtin: '0214321700024', bin: 'B-03', required: 1 };
		const done = { ...line, picked: 2 };
		expect(validateScan(later.gtin, [line, later])).toEqual({ ok: false, error: 'mismatch' });
		expect(validateScan(line.gtin, [done, later])).toEqual({ ok: false, error: 'mismatch' });
		expect(validateScan(later.gtin, [done, later])).toEqual({
			ok: true, index: 1, line: { ...later, picked: 1 }
		});
		expect(validateScan(line.gtin, [done])).toEqual({ ok: false, error: 'complete' });
		expect(validateScan(line.gtin, [])).toEqual({ ok: false, error: 'complete' });
	});
});

describe('previewPutaway', () => {
	const rules: readonly PutawayRule[] = [
		{ match: { category: 'printing' }, bin: 'C-01', available: 99 },
		{ match: { category: 'packing' }, bin: 'B-01', available: 12 },
		{ match: { sku: line.sku }, bin: 'A-01', available: 3 },
		{ match: { sku: line.sku }, bin: 'A-02', available: 5 }
	];

	it('prefers the first exact match with enough capacity, then the category', () => {
		expect(previewPutaway(line, '3', rules)).toEqual({ kind: 'bySku', bin: 'A-01', available: 3 });
		expect(previewPutaway(line, '4', rules)).toEqual({ kind: 'bySku', bin: 'A-02', available: 5 });
		expect(previewPutaway(line, '6', rules)).toEqual({ kind: 'byCategory', bin: 'B-01', available: 12 });
		expect(rules.map(rule => rule.available)).toEqual([99, 12, 3, 5]);
	});

	it('does not combine capacity or allocate to an unrelated bin', () => {
		expect(previewPutaway(line, '13', rules)).toEqual({ kind: 'noSpace' });
		expect(previewPutaway(line, '1', [])).toEqual({ kind: 'noSpace' });
	});

	it.each(['', '0', '-1', '1.5', '1e1', ' 3', '9007199254740992'])(
		'rejects an invalid unit count "%s"',
		quantity => {
			expect(previewPutaway(line, quantity, rules)).toEqual({ kind: 'invalidQuantity' });
		}
	);
});
