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

	it('requires a unique SKU for the normalized GTIN in the supplied catalog', () => {
		const alias = { ...line, gtin: '00214321700017', sku: 'BOX-12' };
		for (const catalog of [[], [alias], [line, alias], [alias, line]]) {
			expect(validateScan(line.gtin, [line], catalog)).toEqual({ ok: false, error: 'mismatch' });
		}
		expect(validateScan(line.gtin, [line, alias])).toEqual({ ok: false, error: 'mismatch' });
		expect(validateScan(line.gtin, [{ ...line, sku: ' ' }])).toEqual({ ok: false, error: 'mismatch' });
	});

	it('rejects conflicting queue entries even when the catalog lists only the next product', () => {
		const alias = { ...line, gtin: '00214321700017', bin: 'A-02' };
		for (const other of [{ ...alias, sku: 'BOX-12' }, { ...alias, trackLots: true }]) {
			const queue = [line, other];
			expect(validateScan(line.gtin, queue, [line])).toEqual({ ok: false, error: 'mismatch' });
			expect(queue.map(item => item.picked)).toEqual([0, 0]);
		}
	});

	it('does not credit a pick without a bin identifier', () => {
		const queue = [{ ...line, bin: '  ' }, { ...line, bin: 'A-02' }];
		expect(validateScan(line.gtin, queue)).toEqual({ ok: false, error: 'mismatch' });
		expect(queue.map(item => item.picked)).toEqual([0, 0]);
	});

	it('does not restore missing digits on a malformed pick line by padding it', () => {
		expect(validateScan('02100005', [{ ...line, gtin: '2100005' }]))
			.toEqual({ ok: false, error: 'mismatch' });
	});

	it('allows the same untracked SKU in successive bins up to their exact limits', () => {
		const first = { ...line, picked: 1, lotId: null };
		const second = { ...line, bin: 'A-02' };
		const catalog = [{ ...line, gtin: '00214321700017', trackLots: false }];
		const done = { ...first, picked: 2 };
		expect(validateScan(line.gtin, [first, second], catalog)).toEqual({ ok: true, index: 0, line: done });
		expect(validateScan(line.gtin, [done, second], catalog)).toEqual({
			ok: true, index: 1, line: { ...second, picked: 1 }
		});
	});

	it('never credits a lot-bound pick from a product barcode alone', () => {
		const assigned = { ...line, lotId: '41' };
		const tracked = { ...line, trackLots: true };
		expect(validateScan(line.gtin, [assigned], [line])).toEqual({ ok: false, error: 'mismatch' });
		expect(validateScan(line.gtin, [tracked], [line])).toEqual({ ok: false, error: 'mismatch' });
		expect(validateScan(line.gtin, [line], [tracked])).toEqual({ ok: false, error: 'mismatch' });
		expect(validateScan('(01)00214321700017(10)42', [assigned])).toEqual({ ok: false, error: 'format' });
		expect(assigned.picked).toBe(0);
	});

	it.each([
		[-1, 2], [0.5, 2], [3, 2], [0, 0], [1, 1.5], [0, Number.NaN], [0, Number.MAX_SAFE_INTEGER + 1]
	])('rejects invalid local progress %s / %s without advancing to a later bin', (picked, required) => {
		const queue = [{ ...line, picked, required }, { ...line, bin: 'A-02' }];
		expect(validateScan(line.gtin, queue)).toEqual({ ok: false, error: 'mismatch' });
		expect(queue.map(item => item.picked)).toEqual([picked, 0]);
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

	it.each([1.5, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1])(
		'ignores a bin with invalid unit capacity %s',
		available => {
			const invalid = { ...rules[2], available };
			expect(previewPutaway(line, '1', [invalid])).toEqual({ kind: 'noSpace' });
			expect(previewPutaway(line, '1', [invalid, rules[3]])).toEqual({
				kind: 'bySku', bin: 'A-02', available: 5
			});
		}
	);

	it('requires a bin identifier even for an exact capacity match', () => {
		expect(previewPutaway(line, '3', [{ ...rules[2], bin: '  ' }])).toEqual({ kind: 'noSpace' });
	});

	it.each(['', '0', '-1', '1.5', '1e1', ' 3', '9007199254740992'])(
		'rejects an invalid unit count "%s"',
		quantity => {
			expect(previewPutaway(line, quantity, rules)).toEqual({ kind: 'invalidQuantity' });
		}
	);
});
